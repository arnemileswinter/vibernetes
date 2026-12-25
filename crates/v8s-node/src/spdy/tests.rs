use std::time::Duration;

use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, duplex};

use super::connection::{Config, Connection, Error};
use super::frame::{
    Control, FLAG_FIN, FrameError, HEADER_LEN, Head, MAX_CONTROL_PAYLOAD, encode_data_head,
    encode_goaway, encode_ping, encode_rst_stream, encode_syn_reply, encode_syn_stream,
    parse_control,
};
use super::headers::{Deflater, Headers, Inflater, MAX_HEADER_BLOCK};

/// What the accepting side of a connection sees.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Event {
    Open {
        stream: u32,
        headers: Headers,
    },
    Data {
        stream: u32,
        data: Vec<u8>,
        fin: bool,
    },
    Reset {
        stream: u32,
    },
    WindowUpdate {
        stream: u32,
        delta: u32,
    },
    GoAway,
    Eof,
}

/// The accepting side of a SPDY connection, scripted by a test: the stand-in for the
/// runtime's streaming server.
pub(crate) struct Server<IO> {
    io: IO,
    inflater: Inflater,
    deflater: Deflater,
    pub(crate) answer_pings: bool,
}

impl<IO: AsyncRead + AsyncWrite + Unpin> Server<IO> {
    pub(crate) fn new(io: IO) -> Self {
        Self {
            io,
            inflater: Inflater::default(),
            deflater: Deflater::default(),
            answer_pings: true,
        }
    }

    pub(crate) async fn next(&mut self) -> Event {
        loop {
            let mut head = [0; HEADER_LEN];
            if self.io.read_exact(&mut head).await.is_err() {
                return Event::Eof;
            }
            match Head::parse(head).unwrap() {
                Head::Data { stream, flags, len } => {
                    let mut data = vec![0; len];
                    self.io.read_exact(&mut data).await.unwrap();
                    return Event::Data {
                        stream,
                        data,
                        fin: flags & FLAG_FIN != 0,
                    };
                }
                Head::Control { kind, flags, len } => {
                    let mut payload = vec![0; len];
                    self.io.read_exact(&mut payload).await.unwrap();
                    match parse_control(kind, flags, &payload, &mut self.inflater).unwrap() {
                        Control::SynStream {
                            stream, headers, ..
                        } => return Event::Open { stream, headers },
                        Control::RstStream { stream, .. } => return Event::Reset { stream },
                        Control::WindowUpdate { stream, delta } => {
                            return Event::WindowUpdate { stream, delta };
                        }
                        Control::GoAway { .. } => return Event::GoAway,
                        Control::Ping(id) => {
                            if self.answer_pings {
                                self.write(|out| encode_ping(out, id)).await;
                            }
                        }
                        other => panic!("unexpected frame {other:?}"),
                    }
                }
            }
        }
    }

    /// The next event that is not a window update.
    pub(crate) async fn next_payload(&mut self) -> Event {
        loop {
            match self.next().await {
                Event::WindowUpdate { .. } => {}
                event => return event,
            }
        }
    }

    pub(crate) async fn write(&mut self, encode: impl FnOnce(&mut BytesMut)) {
        let mut out = BytesMut::new();
        encode(&mut out);
        self.io.write_all(&out).await.unwrap();
    }

    pub(crate) async fn accept(&mut self, stream: u32) {
        let mut out = BytesMut::new();
        encode_syn_reply(&mut out, &mut self.deflater, stream, &[]);
        self.io.write_all(&out).await.unwrap();
    }

    /// Reads the next stream and accepts it; returns its id and `streamtype` header.
    pub(crate) async fn accept_next(&mut self) -> (u32, String) {
        let Event::Open { stream, headers } = self.next_payload().await else {
            panic!("expected a stream");
        };
        self.accept(stream).await;
        let kind = headers
            .into_iter()
            .find(|(name, _)| name == "streamtype")
            .map(|(_, value)| value)
            .unwrap_or_default();
        (stream, kind)
    }

    pub(crate) async fn data(&mut self, stream: u32, data: &[u8], fin: bool) {
        let mut out = BytesMut::new();
        encode_data_head(&mut out, stream, fin, data.len());
        out.extend_from_slice(data);
        self.io.write_all(&out).await.unwrap();
    }

    pub(crate) async fn reset(&mut self, stream: u32, status: u32) {
        self.write(|out| encode_rst_stream(out, stream, status))
            .await;
    }

    pub(crate) async fn go_away(&mut self) {
        self.write(|out| encode_goaway(out, 0)).await;
    }
}

fn pair(config: Config) -> (Connection, Server<DuplexStream>) {
    let (client, server) = duplex(64 * 1024);
    let (connection, driver) = Connection::start(client, config);
    tokio::spawn(driver);
    (connection, Server::new(server))
}

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn pairs(headers: &[(&str, &str)]) -> Headers {
    headers
        .iter()
        .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
        .collect()
}

/// Deterministic noise for the fuzz-style tests.
struct Noise(u64);

impl Noise {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next() as u8).collect()
    }
}

// Three header blocks of one connection as zlib writes them at level 9 with the SPDY
// dictionary and a sync flush after each: matches into the dictionary and into earlier
// blocks, which stored blocks never exercise.
const ZLIB_BLOCKS: [&str; 3] = [
    "78f9e3c6a7c202a62346703a2b294a4dcc851625aca9a08006000000ffff",
    "c22a054ccc29f9a52500000000ffff",
    "02b21800000000ffff",
];

#[test]
fn inflates_blocks_compressed_against_the_dictionary() {
    let mut inflater = Inflater::default();
    assert_eq!(
        inflater.read(&hex(ZLIB_BLOCKS[0])).unwrap(),
        pairs(&[("streamtype", "error")])
    );
    assert_eq!(
        inflater.read(&hex(ZLIB_BLOCKS[1])).unwrap(),
        pairs(&[("streamtype", "stdout")])
    );
    assert_eq!(inflater.read(&hex(ZLIB_BLOCKS[2])).unwrap(), pairs(&[]));
}

#[test]
fn written_blocks_read_back_across_many_windows() {
    let mut deflater = Deflater::default();
    let mut inflater = Inflater::default();
    let value = "v".repeat(3000);
    for round in 0..64 {
        let name = format!("header-{round}");
        let headers = [(name.as_str(), value.as_str()), ("streamtype", "stdin")];
        let mut block = BytesMut::new();
        deflater.write(&headers, &mut block);
        assert_eq!(inflater.read(&block).unwrap(), pairs(&headers));
    }
}

#[test]
fn rejects_bad_header_blocks() {
    let table: [(&str, &[u8], FrameError); 6] = [
        ("empty", &[], FrameError::Compression),
        (
            "no dictionary flag",
            &[0x78, 0x9c, 0, 0, 0, 0, 0],
            FrameError::Compression,
        ),
        (
            "another dictionary",
            &[0x78, 0xbb, 1, 2, 3, 4, 0],
            FrameError::Compression,
        ),
        (
            "reserved block type",
            &[0x78, 0xbb, 0xe3, 0xc6, 0xa7, 0xc2, 0x06],
            FrameError::Compression,
        ),
        (
            "final block",
            &[0x78, 0xbb, 0xe3, 0xc6, 0xa7, 0xc2, 0x01, 0, 0, 0xff, 0xff],
            FrameError::Compression,
        ),
        (
            "count without pairs",
            &[
                0x78, 0xbb, 0xe3, 0xc6, 0xa7, 0xc2, 0x00, 4, 0, 0xfb, 0xff, 0, 0, 0, 9, 0, 0, 0,
                0xff, 0xff,
            ],
            FrameError::Headers,
        ),
    ];
    for (name, input, expected) in table {
        assert_eq!(Inflater::default().read(input), Err(expected), "{name}");
    }
}

#[test]
fn rejects_a_header_block_over_the_limit() {
    let mut block = BytesMut::new();
    let value = "v".repeat(MAX_HEADER_BLOCK);
    Deflater::default().write(&[("name", &value)], &mut block);
    assert_eq!(
        Inflater::default().read(&block),
        Err(FrameError::Compression)
    );
}

#[test]
fn rejects_upper_case_names() {
    let mut block = BytesMut::new();
    Deflater::default().write(&[("Name", "value")], &mut block);
    assert_eq!(Inflater::default().read(&block), Err(FrameError::Headers));
}

#[test]
fn frame_heads() {
    assert_eq!(
        Head::parse([0x80, 0x03, 0x00, 0x06, 0x00, 0x00, 0x00, 0x04]),
        Ok(Head::Control {
            kind: 6,
            flags: 0,
            len: 4
        })
    );
    assert_eq!(
        Head::parse([0x00, 0x00, 0x00, 0x05, 0x01, 0x01, 0x02, 0x03]),
        Ok(Head::Data {
            stream: 5,
            flags: 1,
            len: 0x01_0203
        })
    );
    assert_eq!(
        Head::parse([0x80, 0x02, 0x00, 0x06, 0x00, 0x00, 0x00, 0x04]),
        Err(FrameError::Version(2))
    );
    assert_eq!(
        Head::parse([0x80, 0x03, 0x00, 0x01, 0x00, 0x00, 0x40, 0x01]),
        Err(FrameError::TooLarge(MAX_CONTROL_PAYLOAD + 1))
    );
}

#[test]
fn control_frames_as_spdystream_writes_them() {
    let mut inflater = Inflater::default();
    let mut syn_stream = hex("00000001000000000000");
    syn_stream.extend(hex(ZLIB_BLOCKS[0]));
    let mut syn_reply = hex("00000001");
    syn_reply.extend(hex(ZLIB_BLOCKS[1]));
    let table: Vec<(u16, u8, Vec<u8>, Control)> = vec![
        (
            1,
            0,
            syn_stream,
            Control::SynStream {
                stream: 1,
                fin: false,
                headers: pairs(&[("streamtype", "error")]),
            },
        ),
        (
            2,
            1,
            syn_reply,
            Control::SynReply {
                stream: 1,
                fin: true,
                headers: pairs(&[("streamtype", "stdout")]),
            },
        ),
        (
            3,
            0,
            hex("0000000300000005"),
            Control::RstStream {
                stream: 3,
                status: 5,
            },
        ),
        (4, 0, hex("00000001000000070000ffff"), Control::Settings),
        (6, 0, hex("00000002"), Control::Ping(2)),
        (
            7,
            0,
            hex("0000000700000000"),
            Control::GoAway {
                last_good_stream: 7,
                status: 0,
            },
        ),
        (
            9,
            0,
            hex("0000000100010000"),
            Control::WindowUpdate {
                stream: 1,
                delta: 65536,
            },
        ),
        (10, 0, hex("00"), Control::Unknown),
    ];
    for (kind, flags, payload, expected) in table {
        assert_eq!(
            parse_control(kind, flags, &payload, &mut inflater),
            Ok(expected),
            "type {kind}"
        );
    }
}

#[test]
fn truncated_control_frames_are_malformed() {
    let table: [(u16, &[u8]); 7] = [
        (1, &[0; 9]),
        (2, &[0; 3]),
        (3, &[0; 7]),
        (4, &[0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0]),
        (6, &[0; 5]),
        (7, &[0; 4]),
        (9, &[0; 9]),
    ];
    for (kind, payload) in table {
        assert_eq!(
            parse_control(kind, 0, payload, &mut Inflater::default()),
            Err(FrameError::Malformed),
            "type {kind}"
        );
    }
}

#[test]
fn arbitrary_control_payloads_never_panic() {
    let mut noise = Noise(0x9e37_79b9_7f4a_7c15);
    let mut inflater = Inflater::default();
    for _ in 0..20_000 {
        let kind = (noise.next() % 12) as u16;
        let len = (noise.next() % 64) as usize;
        let mut payload = noise.bytes(len);
        // Half of the header blocks start like a real one so that the inflater runs.
        if noise.next().is_multiple_of(2) && payload.len() >= 16 {
            payload[10..16].copy_from_slice(&[0x78, 0xbb, 0xe3, 0xc6, 0xa7, 0xc2]);
            payload[4..10].copy_from_slice(&[0x78, 0xbb, 0xe3, 0xc6, 0xa7, 0xc2]);
        }
        if parse_control(kind, noise.next() as u8, &payload, &mut inflater).is_err() {
            inflater = Inflater::default();
        }
    }
}

#[tokio::test]
async fn arbitrary_bytes_end_the_connection_without_panic() {
    let mut noise = Noise(0x2545_f491_4f6c_dd1d);
    for round in 0..300 {
        let (client, mut server) = duplex(4096);
        let (connection, driver) = Connection::start(client, Config::default());
        let driver = tokio::spawn(driver);
        let len = (noise.next() % 600) as usize;
        let mut bytes = noise.bytes(len);
        // Some rounds start with a well-formed head so that payload handling is reached.
        match round % 3 {
            0 if bytes.len() >= 8 => bytes[..5].copy_from_slice(&[0x80, 0x03, 0x00, 0x01, 0x00]),
            1 if bytes.len() >= 8 => bytes[..5].copy_from_slice(&[0x00, 0x00, 0x00, 0x01, 0x00]),
            _ => {}
        }
        let feeder = tokio::spawn(async move {
            let _ = server.write_all(&bytes).await;
            let _ = server.shutdown().await;
            let mut sink = Vec::new();
            let _ = server.read_to_end(&mut sink).await;
        });
        let _ = tokio::time::timeout(Duration::from_secs(5), driver)
            .await
            .expect("driver ends on end of input")
            .expect("driver does not panic");
        drop(connection);
        feeder.await.unwrap();
    }
}

#[tokio::test]
async fn opens_streams_and_carries_data_both_ways() {
    let (connection, mut server) = pair(Config::default());
    let client = tokio::spawn(async move {
        let (error_send, mut error) = connection.open(&[("streamtype", "error")]).await.unwrap();
        let (stdin, mut stdout) = connection.open(&[("streamtype", "stdin")]).await.unwrap();
        stdin.write(Bytes::from_static(b"hello")).await.unwrap();
        stdin.finish().await.unwrap();
        let mut echoed = Vec::new();
        while let Some(chunk) = stdout.read().await.unwrap() {
            echoed.extend_from_slice(&chunk);
        }
        assert_eq!(echoed, b"HELLO");
        assert_eq!(error.read().await.unwrap(), None);
        drop((error_send, connection));
    });
    assert_eq!(
        server.next().await,
        Event::Open {
            stream: 1,
            headers: pairs(&[("streamtype", "error")])
        }
    );
    server.accept(1).await;
    assert_eq!(
        server.next().await,
        Event::Open {
            stream: 3,
            headers: pairs(&[("streamtype", "stdin")])
        }
    );
    server.accept(3).await;
    assert_eq!(
        server.next().await,
        Event::Data {
            stream: 3,
            data: b"hello".to_vec(),
            fin: false
        }
    );
    assert_eq!(
        server.next().await,
        Event::Data {
            stream: 3,
            data: Vec::new(),
            fin: true
        }
    );
    server.data(3, b"HEL", false).await;
    server.data(3, b"LO", true).await;
    server.data(1, b"", true).await;
    assert_eq!(server.next().await, Event::GoAway);
    assert_eq!(server.next().await, Event::Eof);
    client.await.unwrap();
}

#[tokio::test]
async fn a_reset_stream_fails_its_reader_and_its_open() {
    let (connection, mut server) = pair(Config::default());
    let client = tokio::spawn(async move {
        let (_send, mut recv) = connection.open(&[]).await.unwrap();
        assert!(matches!(recv.read().await, Err(Error::Reset(5))));
        assert!(matches!(connection.open(&[]).await, Err(Error::Reset(3))));
    });
    assert_eq!(server.accept_next().await.0, 1);
    server.reset(1, 5).await;
    let Event::Open { stream, .. } = server.next().await else {
        panic!("expected a stream");
    };
    server.reset(stream, 3).await;
    client.await.unwrap();
}

#[tokio::test]
async fn refuses_streams_opened_by_the_peer_and_answers_pings() {
    let (connection, mut server) = pair(Config::default());
    let mut deflater = Deflater::default();
    server
        .write(|out| encode_syn_stream(out, &mut deflater, 2, &[("streamtype", "data")]))
        .await;
    assert_eq!(server.next().await, Event::Reset { stream: 2 });
    server.write(|out| encode_ping(out, 4)).await;
    let mut pong = [0; 12];
    server.io.read_exact(&mut pong).await.unwrap();
    assert_eq!(pong, [0x80, 0x03, 0, 6, 0, 0, 0, 4, 0, 0, 0, 4]);
    drop(connection);
}

#[tokio::test]
async fn a_slow_reader_holds_back_the_connection_and_loses_nothing() {
    let (connection, mut server) = pair(Config::default());
    let total = 4 * 1024 * 1024;
    let client = tokio::spawn(async move {
        let (_send, mut recv) = connection.open(&[]).await.unwrap();
        let mut received = 0usize;
        let mut expected = 0u8;
        while let Some(chunk) = recv.read().await.unwrap() {
            assert!(chunk.len() <= 16 * 1024);
            for byte in &chunk[..] {
                assert_eq!(*byte, expected);
                expected = expected.wrapping_add(1);
            }
            received += chunk.len();
            if received % (256 * 1024) < chunk.len() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        }
        assert_eq!(received, total);
    });
    let (stream, _) = server.accept_next().await;
    let payload: Vec<u8> = (0..total).map(|i| i as u8).collect();
    let (mut read, mut write) = tokio::io::split(server.io);
    let drain = tokio::spawn(async move {
        let mut updates = Vec::new();
        let _ = read.read_to_end(&mut updates).await;
        updates.len()
    });
    for frame in payload.chunks(100_000) {
        let mut out = BytesMut::new();
        encode_data_head(&mut out, stream, false, frame.len());
        write.write_all(&out).await.unwrap();
        write.write_all(frame).await.unwrap();
    }
    let mut out = BytesMut::new();
    encode_data_head(&mut out, stream, true, 0);
    write.write_all(&out).await.unwrap();
    client.await.unwrap();
    // Window updates for the stream and the session, then GOAWAY.
    assert!(drain.await.unwrap() > 16 * 2 * (total / (64 * 1024)));
}

#[tokio::test]
async fn limits_open_streams() {
    let config = Config {
        max_streams: 2,
        ..Config::default()
    };
    let (connection, mut server) = pair(config);
    let client = tokio::spawn(async move {
        let first = connection.open(&[]).await.unwrap();
        let _second = connection.open(&[]).await.unwrap();
        assert!(matches!(
            connection.open(&[]).await,
            Err(Error::TooManyStreams(2))
        ));
        // A stream finished by both sides frees its slot.
        first.0.finish().await.unwrap();
        let mut recv = first.1;
        assert_eq!(recv.read().await.unwrap(), None);
        connection.open(&[]).await.unwrap();
    });
    server.accept_next().await;
    server.accept_next().await;
    assert_eq!(
        server.next().await,
        Event::Data {
            stream: 1,
            data: Vec::new(),
            fin: true
        }
    );
    server.data(1, b"", true).await;
    assert_eq!(server.accept_next().await.0, 5);
    client.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn an_unanswered_ping_fails_the_connection() {
    let (client, server) = duplex(4096);
    let (connection, driver) = Connection::start(client, Config::default());
    let mut server = Server::new(server);
    server.answer_pings = false;
    let silent = tokio::spawn(async move { while server.next().await != Event::Eof {} });
    assert!(matches!(driver.await, Err(Error::PingTimeout)));
    drop(connection);
    silent.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn answered_pings_keep_the_connection() {
    let (connection, mut server) = pair(Config::default());
    let serve = tokio::spawn(async move {
        server.accept_next().await;
        server.next().await
    });
    let (send, _recv) = connection.open(&[]).await.unwrap();
    tokio::time::sleep(Duration::from_secs(600)).await;
    send.write(Bytes::from_static(b"still here")).await.unwrap();
    assert_eq!(
        serve.await.unwrap(),
        Event::Data {
            stream: 1,
            data: b"still here".to_vec(),
            fin: false
        }
    );
}

#[tokio::test(start_paused = true)]
async fn an_unaccepted_stream_times_out() {
    let (connection, mut server) = pair(Config::default());
    let silent = tokio::spawn(async move { while server.next().await != Event::Eof {} });
    assert!(matches!(
        connection.open(&[]).await,
        Err(Error::OpenTimeout)
    ));
    drop(connection);
    silent.await.unwrap();
}

#[tokio::test]
async fn go_away_and_a_lost_connection_end_the_streams() {
    let (connection, mut server) = pair(Config::default());
    let client = tokio::spawn(async move {
        let (send, mut recv) = connection.open(&[]).await.unwrap();
        assert_eq!(recv.read().await.unwrap().as_deref(), Some(&b"last"[..]));
        assert!(matches!(recv.read().await, Err(Error::Closed)));
        // The driver is gone; a write may still be queued but an open cannot succeed.
        let _ = send.write(Bytes::from_static(b"x")).await;
        assert!(matches!(connection.open(&[]).await, Err(Error::Closed)));
    });
    let (stream, _) = server.accept_next().await;
    server.data(stream, b"last", false).await;
    server.go_away().await;
    client.await.unwrap();
}

#[tokio::test]
async fn what_a_peer_sent_before_it_closed_is_delivered() {
    let (client, server) = duplex(16 * 1024);
    let (connection, driver) = Connection::start(client, Config::default());
    let driver = tokio::spawn(driver);
    let mut server = Server::new(server);
    let total = 512 * 1024;
    let serve = tokio::spawn(async move {
        let (stream, _) = server.accept_next().await;
        let (mut read, mut write) = tokio::io::split(server.io);
        let payload = vec![7u8; total];
        let mut out = BytesMut::new();
        encode_data_head(&mut out, stream, true, payload.len());
        // The peer reads nothing more: every window update of the client fails.
        drop(read.read(&mut [0; 1]));
        write.write_all(&out).await.unwrap();
        write.write_all(&payload).await.unwrap();
        drop(read);
    });
    let (_send, mut recv) = connection.open(&[]).await.unwrap();
    let mut received = 0;
    while let Some(chunk) = recv.read().await.unwrap() {
        received += chunk.len();
        tokio::task::yield_now().await;
    }
    assert_eq!(received, total);
    serve.await.unwrap();
    drop(connection);
    let _ = driver.await.unwrap();
}
