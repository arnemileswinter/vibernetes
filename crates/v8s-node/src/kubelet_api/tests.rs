use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method};
use k8s_openapi::jiff::Timestamp;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use v8s_api::client::{
    BoxFuture, Client, DeleteOptions, ListOptions, Object, ObjectList, Patch, Result as ApiResult,
    WatchOptions, WatchStream, WriteOptions,
};
use v8s_api::ident::{KUBELET_CLIENT, ResourceRef, ResourceScope};
use v8s_api::status::Status;

use super::auth::{Authorizer, Decision, User, subresources};
use super::exec::{Streams, translate};
use super::server::{
    KubeletApi, LogQuery, LogQueryError, Peer, Settings, StreamQuery, log_query, port_query,
    stream_query, valid_name,
};
use super::tls::{Tls, TlsError};
use super::token::Authenticator;
use super::websocket::{self, Incoming};
use super::{
    ContainerInstances, LookupError, PodHost, RuntimeRoute, StreamingRuntime, logs, tunnel,
};
use crate::cri::{self, v1};
use crate::spdy::tests::{Event, Server as SpdyServer};

// ---- helpers ----

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let name = format!(
            "v8s-kubelet-api-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        let path = std::env::temp_dir().join(name);
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

const MASK: [u8; 4] = [0x11, 0x22, 0x33, 0x44];

/// A frame as a client sends it: masked.
fn client_frame(opcode: u8, fin: bool, payload: &[u8]) -> Vec<u8> {
    let mut frame = vec![if fin { 0x80 } else { 0 } | opcode];
    match payload.len() {
        len @ 0..126 => frame.push(0x80 | len as u8),
        len @ 126..=0xffff => {
            frame.push(0x80 | 126);
            frame.extend_from_slice(&(len as u16).to_be_bytes());
        }
        len => {
            frame.push(0x80 | 127);
            frame.extend_from_slice(&(len as u64).to_be_bytes());
        }
    }
    frame.extend_from_slice(&MASK);
    frame.extend(payload.iter().enumerate().map(|(i, b)| b ^ MASK[i % 4]));
    frame
}

fn channel_message(channel: u8, data: &[u8]) -> Vec<u8> {
    let mut payload = vec![channel];
    payload.extend_from_slice(data);
    client_frame(2, true, &payload)
}

/// Reads one frame as a server sends it: opcode and payload.
async fn server_frame<R: AsyncRead + Unpin>(io: &mut R) -> (u8, Vec<u8>) {
    let mut head = [0; 2];
    io.read_exact(&mut head).await.unwrap();
    assert_eq!(head[0] & 0x80, 0x80, "servers send whole messages");
    assert_eq!(head[1] & 0x80, 0, "servers do not mask");
    let len = match head[1] {
        126 => u64::from(io.read_u16().await.unwrap()),
        127 => io.read_u64().await.unwrap(),
        len => u64::from(len),
    };
    let mut payload = vec![0; len as usize];
    io.read_exact(&mut payload).await.unwrap();
    (head[0] & 0x0f, payload)
}

/// Collects what a session sends per channel until the close frame.
async fn collect_channels<R: AsyncRead + Unpin>(io: &mut R) -> (HashMap<u8, Vec<u8>>, u16) {
    let mut channels: HashMap<u8, Vec<u8>> = HashMap::new();
    loop {
        let (opcode, payload) = server_frame(io).await;
        match opcode {
            2 => channels
                .entry(payload[0])
                .or_default()
                .extend_from_slice(&payload[1..]),
            8 => return (channels, u16::from_be_bytes([payload[0], payload[1]])),
            other => panic!("unexpected opcode {other}"),
        }
    }
}

fn status(channels: &HashMap<u8, Vec<u8>>) -> serde_json::Value {
    serde_json::from_slice(&channels[&3]).unwrap()
}

const IDLE: Duration = Duration::from_secs(3600);

/// A v5 session between a client and a scripted runtime, both in memory.
fn session(streams: Streams) -> (DuplexStream, SpdyServer<DuplexStream>) {
    let (client, served) = duplex(64 * 1024);
    let (runtime, server) = duplex(64 * 1024);
    tokio::spawn(async move {
        translate(served, async { Ok::<_, String>(runtime) }, streams, IDLE).await;
    });
    (client, SpdyServer::new(server))
}

const ALL: Streams = Streams {
    stdin: true,
    stdout: true,
    stderr: true,
    tty: false,
};

fn exit_status(code: u8) -> Vec<u8> {
    serde_json::json!({
        "metadata": {},
        "status": "Failure",
        "message": format!("command terminated with non-zero exit code: error executing command [sh], exit code {code}"),
        "reason": "NonZeroExitCode",
        "details": {"causes": [{"reason": "ExitCode", "message": code.to_string()}]},
    })
    .to_string()
    .into_bytes()
}

// ---- WebSocket ----

#[test]
fn accept_key_of_the_rfc_example() {
    let mut headers = HeaderMap::new();
    headers.insert(
        "connection",
        HeaderValue::from_static("keep-alive, Upgrade"),
    );
    headers.insert("upgrade", HeaderValue::from_static("WebSocket"));
    headers.insert("sec-websocket-version", HeaderValue::from_static("13"));
    headers.insert(
        "sec-websocket-key",
        HeaderValue::from_static("dGhlIHNhbXBsZSBub25jZQ=="),
    );
    assert_eq!(
        websocket::accept_key(&headers).as_deref(),
        Ok("s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")
    );
    headers.insert("sec-websocket-version", HeaderValue::from_static("8"));
    assert!(websocket::accept_key(&headers).is_err());
    headers.insert("sec-websocket-version", HeaderValue::from_static("13"));
    headers.insert("sec-websocket-key", HeaderValue::from_static("c2hvcnQ="));
    assert!(websocket::accept_key(&headers).is_err());
    headers.remove("upgrade");
    assert!(websocket::accept_key(&headers).is_err());
}

#[test]
fn offered_protocols_come_from_every_header_line() {
    let mut headers = HeaderMap::new();
    headers.append(
        "sec-websocket-protocol",
        HeaderValue::from_static("v5.channel.k8s.io, v4.channel.k8s.io"),
    );
    headers.append(
        "sec-websocket-protocol",
        HeaderValue::from_static("SPDY/3.1+portforward.k8s.io"),
    );
    let offered: Vec<_> = websocket::offered_protocols(&headers).collect();
    assert_eq!(
        offered,
        [
            "v5.channel.k8s.io",
            "v4.channel.k8s.io",
            "SPDY/3.1+portforward.k8s.io"
        ]
    );
    assert_eq!(tunnel::offered(offered.into_iter()), ["portforward.k8s.io"]);
}

async fn read_all(bytes: Vec<u8>) -> (Vec<Incoming>, Option<String>) {
    let mut reader = websocket::Reader::new(&bytes[..]);
    let mut seen = Vec::new();
    loop {
        match reader.next().await {
            Ok(incoming) => seen.push(incoming),
            Err(websocket::Error::Io(_)) => return (seen, None),
            Err(error) => return (seen, Some(error.to_string())),
        }
    }
}

fn data(start: bool, end: bool, data: &[u8]) -> Incoming {
    Incoming::Data {
        binary: true,
        start,
        end,
        data: Bytes::copy_from_slice(data),
    }
}

#[tokio::test]
async fn reads_frames_in_pieces() {
    let big: Vec<u8> = (0..40_000u32).map(|i| i as u8).collect();
    let mut bytes = client_frame(2, false, b"ab");
    bytes.extend(client_frame(9, true, b"ping"));
    bytes.extend(client_frame(0, false, b""));
    bytes.extend(client_frame(0, true, b"cd"));
    bytes.extend(client_frame(2, true, &big));
    bytes.extend(client_frame(10, true, b""));
    bytes.extend(client_frame(8, true, &[0x03, 0xe8]));
    let (seen, error) = read_all(bytes).await;
    assert_eq!(error, None);
    assert_eq!(
        seen,
        [
            data(true, false, b"ab"),
            Incoming::Ping(Bytes::from_static(b"ping")),
            data(false, false, b""),
            data(false, true, b"cd"),
            data(true, false, &big[..16384]),
            data(false, false, &big[16384..32768]),
            data(false, true, &big[32768..]),
            Incoming::Pong,
            Incoming::Close(Some(1000)),
        ]
    );
}

#[tokio::test]
async fn rejects_protocol_violations() {
    let unmasked = vec![0x82, 0x01, b'x'];
    let mut reserved = client_frame(2, true, b"x");
    reserved[0] |= 0x40;
    let mut nested = client_frame(2, false, b"x");
    nested.extend(client_frame(2, true, b"y"));
    let table = [
        ("unmasked", unmasked),
        ("reserved bit", reserved),
        ("continuation first", client_frame(0, true, b"x")),
        ("message in message", nested),
        ("fragmented control", client_frame(9, false, b"x")),
        ("long control", client_frame(9, true, &[0; 126])),
        ("unknown opcode", client_frame(3, true, b"x")),
        ("unknown control", client_frame(11, true, b"x")),
    ];
    for (name, bytes) in table {
        let (_, error) = read_all(bytes).await;
        assert!(error.is_some(), "{name}");
    }
}

#[tokio::test]
async fn arbitrary_bytes_never_panic_the_frame_reader() {
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for _ in 0..2000 {
        let len = (next() % 200) as usize;
        let mut bytes: Vec<u8> = (0..len).map(|_| next() as u8).collect();
        if let Some(second) = bytes.get_mut(1) {
            // Masked, with a short length, so that payload handling is reached.
            *second = 0x80 | (*second & 0x3f);
        }
        let _ = read_all(bytes).await;
    }
}

// ---- exec and attach translation ----

#[tokio::test]
async fn exec_carries_stdin_half_close_and_exit_code() {
    let (mut client, mut runtime) = session(ALL);
    let served = tokio::spawn(async move {
        let mut kinds = Vec::new();
        let mut ids = HashMap::new();
        for _ in 0..4 {
            let (stream, kind) = runtime.accept_next().await;
            ids.insert(kind.clone(), stream);
            kinds.push(kind);
        }
        assert_eq!(kinds, ["error", "stdin", "stdout", "stderr"]);
        let mut input = Vec::new();
        loop {
            match runtime.next_payload().await {
                Event::Data { stream, data, fin } => {
                    assert_eq!(stream, ids["stdin"]);
                    input.extend_from_slice(&data);
                    if fin {
                        break;
                    }
                }
                other => panic!("unexpected {other:?}"),
            }
        }
        runtime.data(ids["stdout"], &input, false).await;
        runtime.data(ids["stdout"], b"stdin closed\n", true).await;
        runtime.data(ids["stderr"], b"warning\n", true).await;
        runtime.data(ids["error"], &exit_status(3), true).await;
        runtime.go_away().await;
    });

    // The server announces itself on the lowest output channel.
    assert_eq!(server_frame(&mut client).await, (2, vec![1]));
    client
        .write_all(&channel_message(0, b"abcd"))
        .await
        .unwrap();
    // A message in two fragments belongs to one channel.
    client
        .write_all(&client_frame(2, false, &[0, b'1']))
        .await
        .unwrap();
    client
        .write_all(&client_frame(0, true, b"234"))
        .await
        .unwrap();
    client
        .write_all(&client_frame(2, true, &[255, 0]))
        .await
        .unwrap();

    let (channels, close) = collect_channels(&mut client).await;
    assert_eq!(channels[&1], b"abcd1234stdin closed\n");
    assert_eq!(channels[&2], b"warning\n");
    let status = status(&channels);
    assert_eq!(status["status"], "Failure");
    assert_eq!(status["reason"], "NonZeroExitCode");
    assert_eq!(status["details"]["causes"][0]["reason"], "ExitCode");
    assert_eq!(status["details"]["causes"][0]["message"], "3");
    assert_eq!(close, 1000);
    served.await.unwrap();
}

/// The runtime's server never finishes its streams: when the command is over it writes
/// the status, resets every stream and closes the connection.
async fn ends_by_reset(status: Option<Vec<u8>>) -> (HashMap<u8, Vec<u8>>, u16) {
    let (mut client, mut runtime) = session(ALL);
    let served = tokio::spawn(async move {
        let mut ids = HashMap::new();
        for _ in 0..4 {
            let (stream, kind) = runtime.accept_next().await;
            ids.insert(kind, stream);
        }
        // Standard input is closed by the client before the command ends.
        loop {
            match runtime.next_payload().await {
                Event::Data { fin: true, .. } => break,
                Event::Data { .. } => {}
                other => panic!("unexpected {other:?}"),
            }
        }
        runtime.data(ids["stdout"], b"hi\n", false).await;
        if let Some(status) = status {
            runtime.data(ids["error"], &status, false).await;
        }
        for kind in ["stdin", "stdout", "stderr", "error"] {
            runtime.reset(ids[kind], 5).await;
        }
    });
    assert_eq!(server_frame(&mut client).await, (2, vec![1]));
    client
        .write_all(&client_frame(2, true, &[255, 0]))
        .await
        .unwrap();
    let outcome = collect_channels(&mut client).await;
    served.await.unwrap();
    outcome
}

#[tokio::test]
async fn streams_reset_after_the_command_are_its_normal_end() {
    let success = br#"{"metadata":{},"status":"Success"}"#.to_vec();
    for reported in [Some(success), None] {
        let (channels, close) = ends_by_reset(reported).await;
        assert_eq!(channels[&1], b"hi\n");
        assert_eq!(
            status(&channels),
            serde_json::json!({"metadata": {}, "status": "Success"})
        );
        assert_eq!(close, 1000);
    }
    let (channels, close) = ends_by_reset(Some(exit_status(3))).await;
    assert_eq!(channels[&1], b"hi\n");
    assert_eq!(status(&channels)["reason"], "NonZeroExitCode");
    assert_eq!(status(&channels)["details"]["causes"][0]["message"], "3");
    assert_eq!(close, 1000);
}

#[tokio::test]
async fn a_terminal_gets_a_resize_stream_and_no_stderr() {
    let streams = Streams {
        stdin: true,
        stdout: true,
        stderr: false,
        tty: true,
    };
    let (mut client, mut runtime) = session(streams);
    let served = tokio::spawn(async move {
        let mut ids = HashMap::new();
        let mut kinds = Vec::new();
        for _ in 0..4 {
            let (stream, kind) = runtime.accept_next().await;
            ids.insert(kind.clone(), stream);
            kinds.push(kind);
        }
        assert_eq!(kinds, ["error", "stdin", "stdout", "resize"]);
        assert_eq!(
            runtime.next_payload().await,
            Event::Data {
                stream: ids["resize"],
                data: br#"{"Width":80,"Height":24}"#.to_vec(),
                fin: false
            }
        );
        runtime.data(ids["stdout"], b"$ ", true).await;
        runtime
            .data(ids["error"], br#"{"status":"Success"}"#, true)
            .await;
        runtime.go_away().await;
    });
    assert_eq!(server_frame(&mut client).await, (2, vec![1]));
    client
        .write_all(&channel_message(4, br#"{"Width":80,"Height":24}"#))
        .await
        .unwrap();
    let (channels, close) = collect_channels(&mut client).await;
    assert_eq!(channels[&1], b"$ ");
    assert_eq!(
        status(&channels),
        serde_json::json!({"metadata": {}, "status": "Success"})
    );
    assert_eq!(close, 1000);
    served.await.unwrap();
}

#[tokio::test]
async fn large_output_reaches_a_slow_client_whole() {
    let streams = Streams {
        stdout: true,
        ..Streams::default()
    };
    let (mut client, mut runtime) = session(streams);
    let total = 3 * 1024 * 1024;
    let served = tokio::spawn(async move {
        let (error, _) = runtime.accept_next().await;
        let (stdout, _) = runtime.accept_next().await;
        let payload: Vec<u8> = (0..total).map(|i| (i % 251) as u8).collect();
        for chunk in payload.chunks(64 * 1024) {
            runtime.data(stdout, chunk, false).await;
        }
        runtime.data(stdout, b"", true).await;
        runtime.data(error, b"", true).await;
        runtime.go_away().await;
    });
    assert_eq!(server_frame(&mut client).await, (2, vec![1]));
    let mut received = 0usize;
    loop {
        let (opcode, payload) = server_frame(&mut client).await;
        if opcode == 8 {
            break;
        }
        match payload[0] {
            1 => {
                assert!(payload.len() <= 16 * 1024 + 1, "bounded frames");
                for byte in &payload[1..] {
                    assert_eq!(*byte, (received % 251) as u8);
                    received += 1;
                }
                if received % (512 * 1024) < payload.len() {
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
            }
            3 => assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&payload[1..]).unwrap(),
                serde_json::json!({"metadata": {}, "status": "Success"})
            ),
            other => panic!("unexpected channel {other}"),
        }
    }
    assert_eq!(received, total);
    served.await.unwrap();
}

#[tokio::test]
async fn a_runtime_that_cannot_be_reached_is_reported_on_the_error_channel() {
    let (mut client, served) = duplex(4096);
    tokio::spawn(async move {
        let runtime = async { Err::<DuplexStream, _>("connection refused") };
        translate(served, runtime, ALL, IDLE).await;
    });
    assert_eq!(server_frame(&mut client).await, (2, vec![1]));
    let (channels, close) = collect_channels(&mut client).await;
    let status = status(&channels);
    assert_eq!(status["reason"], "InternalError");
    assert_eq!(status["code"], 500);
    assert_eq!(
        status["message"],
        "Internal error occurred: connection refused"
    );
    assert_eq!(close, 1000);
}

#[tokio::test]
async fn a_client_that_leaves_ends_the_runtime_session() {
    let (mut client, mut runtime) = session(ALL);
    for _ in 0..4 {
        runtime.accept_next().await;
    }
    assert_eq!(server_frame(&mut client).await, (2, vec![1]));
    client
        .write_all(&client_frame(8, true, &[0x03, 0xe8]))
        .await
        .unwrap();
    let end = runtime.next_payload().await;
    assert!(matches!(end, Event::GoAway | Event::Eof), "{end:?}");
}

#[tokio::test(start_paused = true)]
async fn an_idle_session_is_closed() {
    let (mut client, served) = duplex(4096);
    let (runtime, server) = duplex(4096);
    let mut runtime_side = SpdyServer::new(server);
    let session = tokio::spawn(async move {
        let runtime = async { Ok::<_, String>(runtime) };
        translate(served, runtime, ALL, Duration::from_secs(20)).await;
    });
    // Unanswered pings would end the session only later.
    runtime_side.answer_pings = false;
    let runtime_task = tokio::spawn(async move {
        for _ in 0..4 {
            runtime_side.accept_next().await;
        }
        while runtime_side.next().await != Event::Eof {}
    });
    assert_eq!(server_frame(&mut client).await, (2, vec![1]));
    session.await.unwrap();
    runtime_task.await.unwrap();
    let mut rest = Vec::new();
    client.read_to_end(&mut rest).await.unwrap();
}

#[test]
fn statuses_for_the_client() {
    let table: [(&[u8], &str, &str); 8] = [
        (b"", "Success", ""),
        (br#"{"status":"Success"}"#, "Success", ""),
        (
            br#"{"status":"Failure","reason":"NonZeroExitCode","details":{"causes":[{"reason":"ExitCode","message":"7"}]}}"#,
            "Failure",
            "command terminated with non-zero exit code: command terminated with exit code 7",
        ),
        (
            br#"{"status":"Failure","reason":"NonZeroExitCode","details":{"causes":[{"reason":"ExitCode","message":"300"}]}}"#,
            "Failure",
            "Internal error occurred: error stream protocol error: invalid exit code value \"300\"",
        ),
        (
            br#"{"status":"Failure","reason":"NonZeroExitCode"}"#,
            "Failure",
            "Internal error occurred: error stream protocol error: details must be set",
        ),
        (
            br#"{"status":"Failure","message":"container not running"}"#,
            "Failure",
            "Internal error occurred: container not running",
        ),
        (
            br#"{"status":"Weird"}"#,
            "Failure",
            "Internal error occurred: error stream protocol error: unknown error",
        ),
        (
            b"not json",
            "Failure",
            "Internal error occurred: error stream protocol error: invalid status \"not json\"",
        ),
    ];
    for (reported, expected, message) in table {
        let status = super::exec::client_status(reported);
        assert_eq!(
            status["status"],
            expected,
            "{}",
            String::from_utf8_lossy(reported)
        );
        assert_eq!(status["message"].as_str().unwrap_or(""), message);
    }
}

// ---- port forward tunnel ----

#[tokio::test]
async fn the_tunnel_carries_message_payloads_as_a_byte_stream() {
    let (mut client, served) = duplex(64 * 1024);
    let (runtime, mut server) = duplex(64 * 1024);
    let tunnel = tokio::spawn(tunnel::tunnel(served, runtime, IDLE));

    client
        .write_all(&client_frame(2, false, b"SPDY "))
        .await
        .unwrap();
    client
        .write_all(&client_frame(9, true, b"alive?"))
        .await
        .unwrap();
    client
        .write_all(&client_frame(0, true, b"frames"))
        .await
        .unwrap();
    let mut received = [0; 11];
    server.read_exact(&mut received).await.unwrap();
    assert_eq!(&received, b"SPDY frames");
    assert_eq!(server_frame(&mut client).await, (10, b"alive?".to_vec()));

    server.write_all(b"reply").await.unwrap();
    assert_eq!(server_frame(&mut client).await, (2, b"reply".to_vec()));

    // The runtime closing ends the tunnel with a normal close.
    drop(server);
    assert_eq!(server_frame(&mut client).await, (8, vec![0x03, 0xe8]));
    tunnel.await.unwrap();
}

#[tokio::test]
async fn a_client_close_ends_the_tunnel() {
    let (mut client, served) = duplex(4096);
    let (runtime, mut server) = duplex(4096);
    let tunnel = tokio::spawn(tunnel::tunnel(served, runtime, IDLE));
    client
        .write_all(&client_frame(8, true, &[0x03, 0xe8]))
        .await
        .unwrap();
    let mut rest = Vec::new();
    server.read_to_end(&mut rest).await.unwrap();
    assert!(rest.is_empty());
    drop(server);
    tunnel.await.unwrap();
}

// ---- logs ----

const LOG: &str = "\
2016-10-06T00:17:09.669794202Z stdout F line 1
2016-10-06T00:17:10.669794202Z stderr F line 2
2016-10-06T00:17:11.5Z stdout P par
2016-10-06T00:17:11.6Z stdout P ti
2016-10-06T00:17:11.7Z stdout F al
2016-10-06T02:17:12+02:00 stdout F:tag line 4
";

fn log_path(dir: &TempDir, path: &Path) -> logs::LogPath {
    logs::LogPath {
        logs_dir: dir.0.clone(),
        path: path.to_owned(),
    }
}

async fn read_log(content: &str, options: logs::Options) -> String {
    let dir = TempDir::new();
    let path = dir.0.join("0.log");
    std::fs::write(&path, content).unwrap();
    let (chunks, mut body) = mpsc::channel(64);
    let file = tokio::fs::File::open(&path).await.unwrap();
    logs::read(
        file,
        &log_path(&dir, &path),
        &options,
        || async { false },
        &chunks,
    )
    .await
    .unwrap();
    drop(chunks);
    let mut out = Vec::new();
    while let Some(chunk) = body.recv().await {
        out.extend_from_slice(&chunk);
    }
    String::from_utf8(out).unwrap()
}

fn timestamp(text: &str) -> Timestamp {
    text.parse().unwrap()
}

#[tokio::test]
async fn log_reader_table() {
    let all = "line 1\nline 2\npartial\nline 4\n";
    let options = logs::Options::default;
    let table: Vec<(&str, logs::Options, &str)> = vec![
        ("everything", options(), all),
        (
            "tail counts records, partial ones too",
            logs::Options {
                tail_lines: Some(2),
                ..options()
            },
            "al\nline 4\n",
        ),
        (
            "tail beyond the file",
            logs::Options {
                tail_lines: Some(100),
                ..options()
            },
            all,
        ),
        (
            "tail of nothing",
            logs::Options {
                tail_lines: Some(0),
                ..options()
            },
            "",
        ),
        (
            "since",
            logs::Options {
                since: Some(timestamp("2016-10-06T00:17:11.65Z")),
                ..options()
            },
            "al\nline 4\n",
        ),
        (
            "since compares instants across offsets",
            logs::Options {
                since: Some(timestamp("2016-10-06T00:17:12Z")),
                ..options()
            },
            "line 4\n",
        ),
        (
            "limit cuts inside a line",
            logs::Options {
                limit_bytes: Some(10),
                ..options()
            },
            "line 1\nlin",
        ),
        (
            "limit at a line end",
            logs::Options {
                limit_bytes: Some(7),
                ..options()
            },
            "line 1\n",
        ),
        (
            "timestamps once per line, nine digits",
            logs::Options {
                timestamps: true,
                ..options()
            },
            "2016-10-06T00:17:09.669794202Z line 1\n\
             2016-10-06T00:17:10.669794202Z line 2\n\
             2016-10-06T00:17:11.500000000Z partial\n\
             2016-10-06T02:17:12.000000000+02:00 line 4\n",
        ),
        (
            "limit counts the timestamp",
            logs::Options {
                timestamps: true,
                limit_bytes: Some(33),
                ..options()
            },
            "2016-10-06T00:17:09.669794202Z li",
        ),
    ];
    for (name, options, expected) in table {
        assert_eq!(read_log(LOG, options).await, expected, "{name}");
    }
}

#[tokio::test]
async fn log_reader_skips_what_is_not_a_record_and_reads_an_unfinished_last_line() {
    let content = "\
garbage
2016-10-06T00:17:09Z stdout F good
2016-10-06T00:17:09Z stdlog F wrong stream
not-a-time stdout F wrong time
2016-10-06T00:17:09Z stdout
2016-10-06T00:17:10Z stderr F unfinished";
    assert_eq!(
        read_log(content, logs::Options::default()).await,
        "good\nunfinished"
    );
}

#[tokio::test]
async fn log_reader_drops_an_oversized_record_only() {
    let mut content = String::from("2016-10-06T00:17:09Z stdout F before\n");
    content.push_str("2016-10-06T00:17:09Z stdout F ");
    content.push_str(&"x".repeat(600 * 1024));
    content.push('\n');
    content.push_str("2016-10-06T00:17:09Z stdout F after\n");
    assert_eq!(
        read_log(&content, logs::Options::default()).await,
        "before\nafter\n"
    );
}

#[tokio::test]
async fn following_a_log_survives_rotation_and_ends_with_the_container() {
    let dir = TempDir::new();
    let path = dir.0.join("0.log");
    std::fs::write(&path, "2016-10-06T00:17:09Z stdout F one\n").unwrap();
    let running = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let (chunks, mut body) = mpsc::channel(4);
    let reader = {
        let (log, running) = (log_path(&dir, &path), running.clone());
        tokio::spawn(async move {
            let options = logs::Options {
                follow: true,
                ..logs::Options::default()
            };
            let file = log.open().await.unwrap();
            let running = || async { running.load(Ordering::Relaxed) };
            logs::read(file, &log, &options, running, &chunks).await
        })
    };
    assert_eq!(&body.recv().await.unwrap()[..], b"one\n");

    let append = |path: &Path, text: &str| {
        use std::io::Write;
        let mut file = std::fs::OpenOptions::new().append(true).open(path).unwrap();
        file.write_all(text.as_bytes()).unwrap();
    };
    // A line that arrives in two writes is delivered once it is whole.
    append(&path, "2016-10-06T00:17:10Z stdout F tw");
    tokio::time::sleep(Duration::from_millis(400)).await;
    append(&path, "o\n");
    assert_eq!(&body.recv().await.unwrap()[..], b"two\n");

    std::fs::rename(&path, dir.0.join("0.log.20161006")).unwrap();
    std::fs::write(&path, "2016-10-06T00:17:11Z stdout F three\n").unwrap();
    assert_eq!(&body.recv().await.unwrap()[..], b"three\n");

    append(&path, "2016-10-06T00:17:12Z stdout F last words\n");
    running.store(false, Ordering::Relaxed);
    assert_eq!(&body.recv().await.unwrap()[..], b"last words\n");
    assert_eq!(body.recv().await, None);
    reader.await.unwrap().unwrap();
}

#[tokio::test]
async fn following_ends_when_the_client_leaves() {
    let dir = TempDir::new();
    let path = dir.0.join("0.log");
    std::fs::write(&path, "").unwrap();
    let (chunks, body) = mpsc::channel(1);
    let options = logs::Options {
        follow: true,
        ..logs::Options::default()
    };
    let file = tokio::fs::File::open(&path).await.unwrap();
    let log = log_path(&dir, &path);
    let reader = logs::read(file, &log, &options, || async { true }, &chunks);
    drop(body);
    tokio::time::timeout(Duration::from_secs(5), reader)
        .await
        .unwrap()
        .unwrap();
}

// ---- request parsing ----

#[test]
fn log_queries() {
    let now = timestamp("2024-01-01T00:10:00Z");
    let parse = |query: &str| log_query(Some(query), now);
    let options = |edit: fn(&mut LogQuery)| {
        let mut query = LogQuery {
            options: logs::Options::default(),
            previous: false,
        };
        edit(&mut query);
        Ok(query)
    };
    assert_eq!(log_query(None, now), options(|_| {}));
    assert_eq!(
        parse("follow=true&previous=1&timestamps=TRUE"),
        options(|q| {
            q.options.follow = true;
            q.options.timestamps = true;
            q.previous = true;
        })
    );
    assert_eq!(parse("follow=false&previous=0"), options(|_| {}));
    assert_eq!(
        parse("tailLines=5&limitBytes=100&sinceSeconds=60"),
        options(|q| {
            q.options.tail_lines = Some(5);
            q.options.limit_bytes = Some(100);
            q.options.since = Some("2024-01-01T00:09:00Z".parse().unwrap());
        })
    );
    assert_eq!(
        parse("sinceTime=2024-01-01T00%3A00%3A00Z&stream=All"),
        options(|q| q.options.since = Some("2024-01-01T00:00:00Z".parse().unwrap()))
    );
    assert_eq!(
        parse("tail=7&tailLines=3"),
        options(|q| q.options.tail_lines = Some(7))
    );
    assert_eq!(parse("tail=all&tailLines=3"), options(|_| {}));
    for undecodable in [
        "tailLines=x",
        "limitBytes=1.5",
        "sinceTime=yesterday",
        "tail=few",
        "a=%zz",
    ] {
        assert_eq!(
            parse(undecodable),
            Err(LogQueryError::Undecodable),
            "{undecodable}"
        );
    }
    for invalid in [
        "tailLines=-1",
        "limitBytes=0",
        "sinceSeconds=0",
        "sinceSeconds=5&sinceTime=2024-01-01T00:00:00Z",
    ] {
        assert_eq!(parse(invalid), Err(LogQueryError::Invalid), "{invalid}");
    }
    assert_eq!(
        parse("stream=Stderr"),
        Err(LogQueryError::Stream("Stderr".to_owned()))
    );
}

#[test]
fn stream_queries() {
    assert_eq!(
        stream_query(Some(
            "command=sh&command=-c&command=echo+a%26b&input=1&output=1&error=1"
        )),
        Ok(StreamQuery {
            streams: ALL,
            command: vec!["sh".to_owned(), "-c".to_owned(), "echo a&b".to_owned()],
        })
    );
    // A terminal has no separate stderr.
    assert_eq!(
        stream_query(Some("output=1&error=1&tty=1")).map(|q| q.streams),
        Ok(Streams {
            stdin: false,
            stdout: true,
            stderr: false,
            tty: true
        })
    );
    assert!(stream_query(Some("tty=1")).is_err());
    assert!(stream_query(None).is_err());
    assert!(stream_query(Some("input=true")).is_err());
}

#[test]
fn port_queries() {
    assert_eq!(
        port_query(Some("port=80,8080&port=443")),
        Ok(vec![80, 8080, 443])
    );
    for bad in [
        "",
        "port=",
        "port=0",
        "port=65536",
        "port=http",
        "port=80,,81",
    ] {
        assert!(port_query(Some(bad)).is_err(), "{bad}");
    }
}

#[test]
fn names_that_may_reach_a_lookup() {
    for good in ["default", "kube-system", "pod-0", "a.b", "0d3f-uid", "a"] {
        assert!(valid_name(good), "{good}");
    }
    let long = "a".repeat(254);
    for bad in [
        "", ".", "..", "a..b", "-a", "a-", "A", "a/b", "a%2fb", "a b", "a\0", &long,
    ] {
        assert!(!valid_name(bad), "{bad:?}");
    }
}

// ---- authorization ----

#[test]
fn request_paths_map_to_node_subresources() {
    let table: [(&str, &[&str]); 30] = [
        ("/attach/ns/pod/container", &["proxy"]),
        ("/attach/ns/pod/uid/container", &["proxy"]),
        ("/checkpoint/ns/pod/container", &["checkpoint"]),
        ("/configz", &["configz", "proxy"]),
        ("/flagz", &["configz"]),
        ("/statusz", &["statusz"]),
        ("/containerLogs/ns/pod/container", &["proxy"]),
        ("/debug/flags/v", &["proxy"]),
        ("/debug/pprof/heap", &["proxy"]),
        ("/exec/ns/pod/container", &["proxy"]),
        ("/exec/ns/pod/uid/container", &["proxy"]),
        ("/healthz", &["healthz", "proxy"]),
        ("/healthz/log", &["healthz", "proxy"]),
        ("/healthz/ping", &["healthz", "proxy"]),
        ("/healthz/syncloop", &["healthz", "proxy"]),
        ("/logs/", &["log"]),
        ("/logs/kubelet.log", &["log"]),
        ("/metrics", &["metrics"]),
        ("/metrics/slis", &["metrics"]),
        ("/metrics/cadvisor", &["metrics"]),
        ("/metrics/probes", &["metrics"]),
        ("/metrics/resource", &["metrics"]),
        ("/pods/", &["pods", "proxy"]),
        ("/portForward/ns/pod", &["proxy"]),
        ("/portForward/ns/pod/uid", &["proxy"]),
        ("/run/ns/pod/container", &["proxy"]),
        ("/runningpods/", &["pods", "proxy"]),
        ("/stats/", &["stats"]),
        ("/stats/summary", &["stats"]),
        ("/podsandmore", &["proxy"]),
    ];
    for (path, expected) in table {
        assert_eq!(subresources(path), expected, "{path}");
    }
}

/// An API server that answers subject access reviews from a table.
#[derive(Default)]
struct Reviews {
    /// Allowed (user, verb, subresource) triples.
    allowed: Vec<(&'static str, &'static str, &'static str)>,
    asked: Mutex<Vec<(String, String, String)>>,
    /// The users of the tokens the server knows, beside those of a tenant's accounts.
    tokens: Vec<(&'static str, &'static str)>,
    /// How many tokens were reviewed.
    reviewed: AtomicUsize,
    failing: bool,
}

impl Reviews {
    fn review_token(&self, mut review: serde_json::Value) -> ApiResult<Object> {
        self.reviewed.fetch_add(1, Ordering::Relaxed);
        if self.failing {
            return Err(Status::service_unavailable("down"));
        }
        let token = review["spec"]["token"].as_str().unwrap();
        let known = self.tokens.iter().find(|(known, _)| *known == token);
        let user = match token.strip_prefix("tenant-") {
            Some(name) => Some(format!("system:serviceaccount:tenant:{name}")),
            None => known.map(|(_, user)| (*user).to_owned()),
        };
        review["status"] = match user {
            Some(user) => serde_json::json!({"authenticated": true, "user": {
                "username": user, "uid": "uid-7", "groups": ["system:serviceaccounts"],
                "extra": {"authentication.kubernetes.io/pod-name": ["scraper"]}}}),
            None => serde_json::json!({"authenticated": false, "error": "invalid bearer token"}),
        };
        Ok(Object::from_bytes(Bytes::from(review.to_string())).unwrap())
    }
}

impl Client for Reviews {
    fn create<'a>(
        &'a self,
        scope: &'a ResourceScope,
        body: Bytes,
        _options: &'a WriteOptions,
    ) -> BoxFuture<'a, ApiResult<Object>> {
        Box::pin(async move {
            let mut review: serde_json::Value = serde_json::from_slice(&body).unwrap();
            if review["kind"] == "TokenReview" {
                assert_eq!(
                    scope.gvr.to_string(),
                    "authentication.k8s.io/v1, Resource=tokenreviews"
                );
                return self.review_token(review);
            }
            assert_eq!(
                scope.gvr.to_string(),
                "authorization.k8s.io/v1, Resource=subjectaccessreviews"
            );
            let spec = &review["spec"];
            let attributes = &spec["resourceAttributes"];
            assert_eq!(attributes["resource"], "nodes");
            assert_eq!(attributes["version"], "v1");
            assert_eq!(attributes["name"], "node-a");
            let asked = (
                spec["user"].as_str().unwrap().to_owned(),
                attributes["verb"].as_str().unwrap().to_owned(),
                attributes["subresource"].as_str().unwrap().to_owned(),
            );
            let allowed = self.allowed.iter().any(|(user, verb, sub)| {
                (*user, *verb, *sub) == (&asked.0[..], &asked.1[..], &asked.2[..])
            });
            self.asked.lock().unwrap().push(asked);
            if self.failing {
                return Err(Status::service_unavailable("down"));
            }
            review["status"] = serde_json::json!({"allowed": allowed});
            Ok(Object::from_bytes(Bytes::from(review.to_string())).unwrap())
        })
    }

    fn get<'a>(&'a self, _: &'a ResourceRef) -> BoxFuture<'a, ApiResult<Object>> {
        unimplemented!()
    }
    fn list<'a>(
        &'a self,
        _: &'a ResourceScope,
        _: &'a ListOptions,
    ) -> BoxFuture<'a, ApiResult<ObjectList>> {
        unimplemented!()
    }
    fn watch<'a>(
        &'a self,
        _: &'a ResourceScope,
        _: &'a WatchOptions,
    ) -> BoxFuture<'a, ApiResult<WatchStream>> {
        unimplemented!()
    }
    fn create_subresource<'a>(
        &'a self,
        _: &'a ResourceRef,
        _: Bytes,
        _: &'a WriteOptions,
    ) -> BoxFuture<'a, ApiResult<Bytes>> {
        unimplemented!()
    }
    fn update<'a>(
        &'a self,
        _: &'a ResourceRef,
        _: Bytes,
        _: &'a WriteOptions,
    ) -> BoxFuture<'a, ApiResult<Object>> {
        unimplemented!()
    }
    fn patch<'a>(
        &'a self,
        _: &'a ResourceRef,
        _: Patch,
        _: &'a WriteOptions,
    ) -> BoxFuture<'a, ApiResult<Object>> {
        unimplemented!()
    }
    fn delete<'a>(
        &'a self,
        _: &'a ResourceRef,
        _: &'a DeleteOptions,
    ) -> BoxFuture<'a, ApiResult<Option<Object>>> {
        unimplemented!()
    }
    fn delete_collection<'a>(
        &'a self,
        _: &'a ResourceScope,
        _: &'a ListOptions,
        _: &'a DeleteOptions,
    ) -> BoxFuture<'a, ApiResult<()>> {
        unimplemented!()
    }
}

fn user(name: &str) -> User {
    User {
        name: name.to_owned(),
        groups: vec!["system:authenticated".to_owned()],
        ..User::default()
    }
}

#[tokio::test(start_paused = true)]
async fn authorization_asks_the_api_server_and_remembers() {
    let reviews = Arc::new(Reviews {
        allowed: vec![
            ("apiserver", "get", "proxy"),
            ("apiserver", "create", "proxy"),
            ("monitor", "get", "healthz"),
        ],
        ..Reviews::default()
    });
    let authorizer = Authorizer::new(reviews.clone(), "node-a");
    let asked = || std::mem::take(&mut *reviews.asked.lock().unwrap()).len();

    let apiserver = user("apiserver");
    let exec = "/exec/ns/pod/c";
    assert_eq!(
        authorizer.authorize(&apiserver, &Method::POST, exec).await,
        Decision::Allowed
    );
    assert_eq!(asked(), 1);
    assert_eq!(
        authorizer.authorize(&apiserver, &Method::POST, exec).await,
        Decision::Allowed
    );
    assert_eq!(asked(), 0, "an allowed decision is cached");
    // The specific subresource is denied, the general one allowed.
    assert_eq!(
        authorizer
            .authorize(&apiserver, &Method::GET, "/pods")
            .await,
        Decision::Allowed
    );
    assert_eq!(asked(), 2);

    let monitor = user("monitor");
    assert_eq!(
        authorizer
            .authorize(&monitor, &Method::GET, "/healthz")
            .await,
        Decision::Allowed
    );
    assert_eq!(
        authorizer.authorize(&monitor, &Method::GET, "/pods").await,
        Decision::Denied
    );
    assert_eq!(
        authorizer
            .authorize(&monitor, &Method::DELETE, "/healthz")
            .await,
        Decision::Denied
    );
    asked();
    assert_eq!(
        authorizer.authorize(&monitor, &Method::GET, "/pods").await,
        Decision::Denied
    );
    assert_eq!(asked(), 0, "a denied decision is cached");
    tokio::time::advance(Duration::from_secs(31)).await;
    assert_eq!(
        authorizer.authorize(&monitor, &Method::GET, "/pods").await,
        Decision::Denied
    );
    assert_eq!(asked(), 2, "but not for long");
    tokio::time::advance(Duration::from_secs(301)).await;
    assert_eq!(
        authorizer.authorize(&apiserver, &Method::POST, exec).await,
        Decision::Allowed
    );
    assert_eq!(asked(), 1);
}

#[tokio::test]
async fn authorization_fails_closed_when_the_api_server_cannot_be_asked() {
    let reviews = Arc::new(Reviews {
        allowed: vec![("apiserver", "get", "proxy")],
        failing: true,
        ..Reviews::default()
    });
    let authorizer = Authorizer::new(reviews, "node-a");
    assert_eq!(
        authorizer
            .authorize(&user("apiserver"), &Method::GET, "/pods")
            .await,
        Decision::Unknown
    );
}

// ---- the server, end to end ----

struct Host {
    logs: PathBuf,
    /// Makes the health check panic, as a fault in a handler would.
    faulty: AtomicBool,
}

impl PodHost for Host {
    fn pods(&self) -> Vec<Bytes> {
        vec![
            Bytes::from_static(br#"{"metadata":{"name":"web","namespace":"default"}}"#),
            Bytes::from_static(br#"{"metadata":{"name":"db","namespace":"default"}}"#),
        ]
    }

    fn running_pods(&self) -> Vec<Bytes> {
        vec![Bytes::from_static(
            br#"{"metadata":{"name":"web","namespace":"default","uid":"uid-1"}}"#,
        )]
    }

    fn pod_uid(&self, namespace: &str, pod: &str) -> Option<String> {
        (namespace == "default" && pod == "web").then(|| "uid-1".to_owned())
    }

    fn container(
        &self,
        namespace: &str,
        pod: &str,
        container: &str,
    ) -> Result<ContainerInstances, LookupError> {
        if self.pod_uid(namespace, pod).is_none() {
            return Err(LookupError::NoSuchPod);
        }
        match container {
            "app" => Ok(ContainerInstances {
                id: Some("app-1".to_owned()),
                log_path: Some(self.logs.join("default_web_uid-1/app/1.log")),
                previous: Some((
                    "app-0".to_owned(),
                    self.logs.join("default_web_uid-1/app/0.log"),
                )),
            }),
            "escape" => Ok(ContainerInstances {
                id: Some("escape-0".to_owned()),
                log_path: Some(self.logs.join("default_web_uid-1/escape/0.log")),
                previous: None,
            }),
            "waiting" => Ok(ContainerInstances::default()),
            _ => Err(LookupError::NoSuchContainer),
        }
    }

    fn sandbox(&self, namespace: &str, pod: &str) -> Option<String> {
        self.pod_uid(namespace, pod).map(|_| "sandbox-1".to_owned())
    }

    fn health(&self) -> Result<(), String> {
        assert!(
            !self.faulty.load(Ordering::Relaxed),
            "a fault in the handler"
        );
        Ok(())
    }
}

/// A runtime whose streaming server is a listener of the test.
struct Runtime {
    base: String,
    calls: Mutex<Vec<String>>,
}

impl StreamingRuntime for Runtime {
    async fn exec(&self, request: v1::ExecRequest) -> cri::Result<String> {
        self.calls.lock().unwrap().push(format!(
            "exec {} {:?} stdin={} tty={}",
            request.container_id, request.cmd, request.stdin, request.tty
        ));
        Ok(format!("{}/exec/token", self.base))
    }

    async fn attach(&self, request: v1::AttachRequest) -> cri::Result<String> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("attach {}", request.container_id));
        Ok(format!("{}/attach/token", self.base))
    }

    async fn port_forward(&self, request: v1::PortForwardRequest) -> cri::Result<String> {
        self.calls.lock().unwrap().push(format!(
            "portforward {} {:?}",
            request.pod_sandbox_id, request.port
        ));
        Ok(format!("{}/portforward/token", self.base))
    }

    async fn run(
        &self,
        container_id: &str,
        command: Vec<String>,
        _limit: Duration,
    ) -> cri::Result<v1::ExecSyncResponse> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("run {container_id} {command:?}"));
        let failing = command.first().is_some_and(|program| program == "false");
        Ok(v1::ExecSyncResponse {
            stdout: b"out".to_vec(),
            stderr: b"err".to_vec(),
            exit_code: i32::from(failing),
        })
    }

    async fn checkpoint(&self, request: v1::CheckpointContainerRequest) -> cri::Result<()> {
        self.calls.lock().unwrap().push(format!(
            "checkpoint {} timeout={} {}",
            request.container_id, request.timeout, request.location
        ));
        Ok(())
    }

    async fn container_running(&self, _container_id: &str) -> bool {
        false
    }
}

/// Notes the addresses that are to be kept, and refuses when told to.
#[derive(Default)]
struct Route {
    kept: Mutex<Vec<std::net::SocketAddr>>,
    refuses: AtomicBool,
}

impl RuntimeRoute for Route {
    fn keep(&self, address: std::net::SocketAddr) -> BoxFuture<'_, Result<(), String>> {
        self.kept.lock().unwrap().push(address);
        let refused = self.refuses.load(Ordering::Relaxed);
        Box::pin(async move {
            if refused {
                Err("no rule".to_owned())
            } else {
                Ok(())
            }
        })
    }
}

struct Rig {
    address: std::net::SocketAddr,
    streaming: TcpListener,
    runtime: Arc<Runtime>,
    route: Arc<Route>,
    host: Arc<Host>,
    reviews: Arc<Reviews>,
    _logs: TempDir,
}

/// Starts the kubelet API on a loopback listener, without TLS: every connection is
/// taken for `caller`.
async fn rig(caller: &'static str) -> Rig {
    rig_with(Some(caller), None).await
}

/// Without a caller, requests have to carry a token. With TLS, the handshake tells who
/// the peer is.
async fn rig_with(caller: Option<&'static str>, tls: Option<Tls>) -> Rig {
    let logs = TempDir::new();
    let app = logs.0.join("default_web_uid-1/app");
    std::fs::create_dir_all(&app).unwrap();
    std::fs::write(app.join("1.log"), "2024-01-01T00:00:00Z stdout F current\n").unwrap();
    std::fs::write(
        app.join("0.log"),
        "2024-01-01T00:00:00Z stdout F previous\n",
    )
    .unwrap();
    let outside = TempDir::new();
    std::fs::write(
        outside.0.join("secret"),
        "2024-01-01T00:00:00Z stdout F secret\n",
    )
    .unwrap();
    std::fs::create_dir_all(logs.0.join("default_web_uid-1/escape")).unwrap();
    std::os::unix::fs::symlink(
        outside.0.join("secret"),
        logs.0.join("default_web_uid-1/escape/0.log"),
    )
    .unwrap();

    let streaming = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let runtime = Arc::new(Runtime {
        base: format!("http://{}", streaming.local_addr().unwrap()),
        calls: Mutex::default(),
    });
    let reviews = Arc::new(Reviews {
        allowed: vec![
            ("apiserver", "get", "proxy"),
            ("apiserver", "create", "proxy"),
            ("apiserver", "get", "metrics"),
            ("operator", "get", "proxy"),
            ("operator", "get", "log"),
            ("operator", "get", "statusz"),
            ("operator", "get", "configz"),
            ("operator", "create", "configz"),
            ("operator", "create", "checkpoint"),
            ("scraper", "get", "pods"),
            (KUBELET_CLIENT, "get", "pods"),
        ],
        tokens: vec![("good", "scraper")],
        ..Reviews::default()
    });
    let mut settings = Settings::new(&crate::Config::new("node-a", Vec::new()));
    settings.pod_logs_dir = logs.0.clone();
    settings.checkpoints_dir = logs.0.join("checkpoints");
    settings.system_logs = Some(logs.0.clone());
    settings.flags = [("node-name".to_owned(), "node-a".to_owned())].into();
    let host = Arc::new(Host {
        logs: logs.0.clone(),
        faulty: AtomicBool::new(false),
    });
    settings.token_auth = caller.is_none();
    let route = Arc::new(Route::default());
    let api = KubeletApi::new(
        host.clone(),
        runtime.clone(),
        route.clone(),
        reviews.clone(),
        settings,
    );
    let source = Arc::new(crate::metrics::tests::Fixed::default());
    api.serve_metrics(Arc::new(crate::metrics::Endpoints::new("node-a", source)));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        // Keeps what the symlink points to until the test is over.
        let _outside = outside;
        if let Some(tls) = tls {
            api.serve(listener, tls, std::future::pending()).await;
            return;
        }
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let peer = match caller {
                Some(caller) => Peer::Known(Arc::new(user(caller))),
                None => Peer::Unproven,
            };
            tokio::spawn(api.clone().connection(stream, peer, None));
        }
    });
    Rig {
        address,
        streaming,
        runtime,
        route,
        host,
        reviews,
        _logs: logs,
    }
}

/// Reads the head of an HTTP message: its first line and its headers in lower case.
async fn read_head<R: AsyncRead + Unpin>(io: &mut R) -> (String, HashMap<String, String>) {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(io.read_u8().await.unwrap());
    }
    let head = String::from_utf8(head).unwrap();
    let mut lines = head.trim_end().split("\r\n");
    let first = lines.next().unwrap().to_owned();
    let headers = lines
        .map(|line| {
            let (name, value) = line.split_once(':').unwrap();
            (name.to_ascii_lowercase(), value.trim().to_owned())
        })
        .collect();
    (first, headers)
}

/// One request on a connection of its own; returns the status line and the body.
async fn fetch(rig: &Rig, method: &str, target: &str) -> (String, String) {
    fetch_with(rig, method, target, "").await
}

async fn fetch_with(rig: &Rig, method: &str, target: &str, headers: &str) -> (String, String) {
    let mut stream = TcpStream::connect(rig.address).await.unwrap();
    let request =
        format!("{method} {target} HTTP/1.1\r\nHost: node\r\n{headers}Connection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.unwrap();
    let response = String::from_utf8(response).unwrap();
    let (head, body) = response.split_once("\r\n\r\n").unwrap();
    let chunked = head
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked");
    let body = if chunked {
        let mut out = String::new();
        let mut rest = body;
        while let Some((size, tail)) = rest.split_once("\r\n") {
            let size = usize::from_str_radix(size, 16).unwrap();
            if size == 0 {
                break;
            }
            out.push_str(&tail[..size]);
            rest = &tail[size + 2..];
        }
        out
    } else {
        body.to_owned()
    };
    (head.lines().next().unwrap().to_owned(), body)
}

#[tokio::test]
async fn serves_pods_health_and_configuration() {
    let rig = rig("apiserver").await;
    let (status, body) = fetch(&rig, "GET", "/pods").await;
    assert_eq!(status, "HTTP/1.1 200 OK");
    let list: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(list["kind"], "PodList");
    assert_eq!(list["items"][1]["metadata"]["name"], "db");
    assert_eq!(
        fetch(&rig, "GET", "/healthz").await,
        ("HTTP/1.1 200 OK".to_owned(), "ok".to_owned())
    );
    let (status, body) = fetch(&rig, "GET", "/configz").await;
    assert_eq!(status, "HTTP/1.1 200 OK");
    let config: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        config["kubeletconfig"]["authentication"]["anonymous"]["enabled"],
        false
    );
    assert_eq!(config["kubeletconfig"]["readOnlyPort"], 0);
}

#[tokio::test]
async fn refuses_what_it_does_not_serve() {
    let rig = rig("apiserver").await;
    let table = [
        ("GET", "/nothing", "404"),
        ("GET", "/logs/kubelet.log", "403"),
        ("GET", "/stats/summary", "403"),
        ("DELETE", "/pods", "403"),
        ("POST", "/pods", "405"),
        ("POST", "/containerLogs/default/web/app", "405"),
        ("GET", "/containerLogs/default/web/..", "404"),
        ("GET", "/containerLogs/default/web/a%2Fb", "404"),
        ("GET", "/containerLogs/default/WEB/app", "404"),
        ("GET", "/exec/default/web/uid-1/app/extra", "404"),
        ("GET", "/exec/default/web/app?output=1&command=ls", "400"),
        ("GET", "/portForward/default/web", "400"),
    ];
    for (method, target, expected) in table {
        let (status, _) = fetch(&rig, method, target).await;
        assert!(status.contains(expected), "{method} {target}: {status}");
    }
    let upgrades = [
        ("/exec/default/web/app?command=ls", "400"),
        ("/exec/default/gone/app?output=1", "404"),
        ("/exec/default/web/uid-2/app?output=1", "404"),
        ("/exec/default/web/missing?output=1", "404"),
        ("/exec/default/web/waiting?output=1", "500"),
        ("/portForward/default/gone", "404"),
    ];
    let spdy = "Connection: Upgrade\r\nUpgrade: SPDY/3.1\r\n";
    for (target, expected) in upgrades {
        let (_, status, _) = upgrade_at(rig.address, target, spdy).await;
        assert!(status.contains(expected), "{target}: {status}");
    }
    // Nothing reached the runtime: every refusal came first.
    assert!(rig.runtime.calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn an_unauthorized_caller_gets_nothing() {
    let rig = rig("stranger").await;
    for target in [
        "/pods",
        "/healthz",
        "/exec/default/web/app?output=1&command=id",
        "/nothing",
    ] {
        let (status, body) = fetch(&rig, "GET", target).await;
        assert_eq!(status, "HTTP/1.1 403 Forbidden", "{target}");
        let verb = if target.starts_with("/exec/") {
            "create"
        } else {
            "get"
        };
        let expected = format!("Forbidden (user=stranger, verb={verb}, resource=nodes");
        assert!(body.starts_with(&expected), "{body}");
    }
    assert!(rig.runtime.calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_token_names_the_caller_where_tokens_are_taken() {
    let rig = rig_with(None, None).await;
    let good = "Authorization: Bearer good\r\n";
    let reviewed = || rig.reviews.reviewed.load(Ordering::Relaxed);
    assert_eq!(
        fetch_with(&rig, "GET", "/pods", good).await.0,
        "HTTP/1.1 200 OK"
    );
    let (status, body) = fetch_with(&rig, "GET", "/healthz", good).await;
    assert_eq!(status, "HTTP/1.1 403 Forbidden");
    assert!(body.starts_with("Forbidden (user=scraper,"), "{body}");
    assert_eq!(reviewed(), 1, "a good token is remembered");
    let unauthorized = (
        "HTTP/1.1 401 Unauthorized".to_owned(),
        "Unauthorized".to_owned(),
    );
    assert_eq!(fetch(&rig, "GET", "/pods").await, unauthorized);
    assert_eq!(reviewed(), 1, "nothing to ask about");
    for asked in 2..4 {
        let bad = "Authorization: Bearer bad\r\n";
        assert_eq!(fetch_with(&rig, "GET", "/pods", bad).await, unauthorized);
        assert_eq!(reviewed(), asked, "a bad token is not remembered");
    }
}

#[tokio::test(start_paused = true)]
async fn a_token_is_reviewed_again_after_a_while_and_fails_closed() {
    let reviews = Arc::new(Reviews {
        tokens: vec![("good", "scraper")],
        ..Reviews::default()
    });
    let authenticator = Authenticator::new(reviews.clone());
    let user = authenticator.user("good").await.unwrap();
    assert_eq!((&user.name[..], &user.uid[..]), ("scraper", "uid-7"));
    assert_eq!(
        user.groups,
        ["system:serviceaccounts", "system:authenticated"]
    );
    assert_eq!(
        user.extra["authentication.kubernetes.io/pod-name"],
        ["scraper"]
    );
    tokio::time::advance(Duration::from_secs(119)).await;
    authenticator.user("good").await.unwrap();
    assert_eq!(reviews.reviewed.load(Ordering::Relaxed), 1);
    tokio::time::advance(Duration::from_secs(2)).await;
    authenticator.user("good").await.unwrap();
    assert_eq!(reviews.reviewed.load(Ordering::Relaxed), 2);

    let down = Authenticator::new(Arc::new(Reviews {
        tokens: vec![("good", "scraper")],
        failing: true,
        ..Reviews::default()
    }));
    assert!(down.user("good").await.is_none());
}

/// A node with a serving certificate, and the client certificate of the API server.
struct Certified {
    _files: TempDir,
    certificate: PathBuf,
    key: PathBuf,
    trust: v8s_crypto::cert::TrustBundle,
    client: (
        rustls_pki_types::CertificateDer<'static>,
        v8s_crypto::key::PrivateKey,
    ),
}

fn certified() -> Certified {
    use base64::Engine;
    use v8s_crypto::alg::KeyType;
    use v8s_crypto::cert::{CertificateAuthority, LeafSpec, TrustBundle, Usage, Validity};
    use v8s_crypto::key::PrivateKey;

    let now = Timestamp::now().as_second();
    let validity = Validity {
        not_before: now - 3600,
        not_after: now + 3600,
    };
    let (authority, _) =
        CertificateAuthority::generate(KeyType::DEFAULT, "nodes", validity).unwrap();
    let trust = TrustBundle::new([authority.certificate().clone()]).unwrap();
    let issue = |common_name, usage| {
        let key = PrivateKey::generate(KeyType::DEFAULT).unwrap();
        let spec = LeafSpec {
            common_name,
            organization: None,
            usage,
            dns_names: &[],
            ip_addresses: &[std::net::Ipv4Addr::LOCALHOST.into()],
        };
        let certificate = authority.issue(&spec, key.public_key(), validity).unwrap();
        (certificate, key)
    };
    let files = TempDir::new();
    let pem = |name: &str, label: &str, der: &[u8]| {
        let body = base64::engine::general_purpose::STANDARD.encode(der);
        let path = files.0.join(name);
        let text = format!("-----BEGIN {label}-----\n{body}\n-----END {label}-----\n");
        std::fs::write(&path, text).unwrap();
        path
    };
    let (certificate, key) = issue("node-a", Usage::Server);
    let certificate = pem("tls.crt", "CERTIFICATE", &certificate);
    let key = pem("tls.key", "PRIVATE KEY", key.pkcs8().secret_pkcs8_der());
    let refused = Tls::new(certificate.clone(), key.clone(), &trust, true);
    assert!(matches!(refused, Err(TlsError::Read(_))));
    let private = std::os::unix::fs::PermissionsExt::from_mode(0o600);
    std::fs::set_permissions(&key, private).unwrap();

    Certified {
        client: issue(KUBELET_CLIENT, Usage::Client),
        _files: files,
        certificate,
        key,
        trust,
    }
}

#[tokio::test]
async fn a_certificate_is_required_unless_tokens_are_taken() {
    let Certified {
        _files,
        certificate,
        key,
        trust,
        client,
    } = certified();
    for tokens in [false, true] {
        let tls = Tls::new(certificate.clone(), key.clone(), &trust, !tokens).unwrap();
        // A caller stands for tokens not being taken; TLS decides who it is.
        let rig = rig_with((!tokens).then_some("nobody"), Some(tls)).await;
        let answer = async |identity, headers: &str| {
            let config = v8s_crypto::tls::client_config(&trust, identity).unwrap();
            let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
            let stream = TcpStream::connect(rig.address).await.unwrap();
            let name = rustls_pki_types::ServerName::try_from("127.0.0.1").unwrap();
            let mut stream = connector.connect(name, stream).await.ok()?;
            let request =
                format!("GET /pods HTTP/1.1\r\nHost: n\r\n{headers}Connection: close\r\n\r\n");
            stream.write_all(request.as_bytes()).await.ok()?;
            let mut response = Vec::new();
            let _ = stream.read_to_end(&mut response).await;
            let response = String::from_utf8(response).unwrap();
            response.lines().next().map(str::to_owned)
        };
        let ok = Some("HTTP/1.1 200 OK".to_owned());
        assert_eq!(
            answer(Some((vec![client.0.clone()], &client.1)), "").await,
            ok
        );
        let bearer = "Authorization: Bearer good\r\n";
        assert_eq!(answer(None, bearer).await, ok.filter(|_| tokens));
        let refused = tokens.then(|| "HTTP/1.1 401 Unauthorized".to_owned());
        assert_eq!(answer(None, "").await, refused);
    }
}

#[tokio::test]
async fn who_may_do_nothing_takes_no_place_from_the_api_server() {
    let node = certified();
    let tls = Tls::new(node.certificate, node.key, &node.trust, false).unwrap();
    let rig = rig_with(None, Some(tls)).await;
    let connect = async |identity| {
        let config = v8s_crypto::tls::client_config(&node.trust, identity).unwrap();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
        let stream = TcpStream::connect(rig.address).await.unwrap();
        let name = rustls_pki_types::ServerName::try_from("127.0.0.1").unwrap();
        connector.connect(name, stream).await.unwrap()
    };
    let ask = async |stream: &mut tokio_rustls::client::TlsStream<TcpStream>, headers: &str| {
        let request = format!("GET /pods HTTP/1.1\r\nHost: n\r\n{headers}\r\n");
        stream.write_all(request.as_bytes()).await.unwrap();
        let (status, headers) = read_head(stream).await;
        let mut body = vec![0; headers["content-length"].parse().unwrap()];
        stream.read_exact(&mut body).await.unwrap();
        status
    };
    let mut server = Vec::new();
    for _ in 0..60 {
        let identity = Some((vec![node.client.0.clone()], &node.client.1));
        let mut stream = connect(identity).await;
        assert_eq!(ask(&mut stream, "").await, "HTTP/1.1 200 OK");
        server.push(stream);
    }
    let mut accounts = Vec::new();
    for n in 0..130 {
        let mut stream = connect(None).await;
        let token = format!("Authorization: Bearer tenant-{n}\r\n");
        assert_eq!(ask(&mut stream, &token).await, "HTTP/1.1 403 Forbidden");
        accounts.push(stream);
    }
    for stream in &mut server {
        assert_eq!(ask(stream, "").await, "HTTP/1.1 200 OK");
    }
    // They hold no more than others who proved nothing: the oldest made room.
    let mut rest = Vec::new();
    let oldest = accounts[0].read_to_end(&mut rest);
    let ended = tokio::time::timeout(Duration::from_secs(5), oldest).await;
    assert!(ended.is_ok() && rest.is_empty());
}

#[tokio::test]
async fn silent_connections_do_not_keep_a_known_caller_out() {
    let node = certified();
    let tls = Tls::new(node.certificate, node.key, &node.trust, true).unwrap();
    let rig = rig_with(Some("nobody"), Some(tls)).await;
    let mut silent = Vec::new();
    for _ in 0..150 {
        silent.push(TcpStream::connect(rig.address).await.unwrap());
    }
    let identity = Some((vec![node.client.0.clone()], &node.client.1));
    let config = v8s_crypto::tls::client_config(&node.trust, identity).unwrap();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let asking = async {
        let stream = TcpStream::connect(rig.address).await.unwrap();
        let name = rustls_pki_types::ServerName::try_from("127.0.0.1").unwrap();
        let mut stream = connector.connect(name, stream).await.unwrap();
        stream
            .write_all(b"GET /pods HTTP/1.1\r\nHost: n\r\n\r\n")
            .await
            .unwrap();
        read_head(&mut stream).await.0
    };
    let answer = tokio::time::timeout(Duration::from_secs(1), asking).await;
    assert_eq!(answer.unwrap(), "HTTP/1.1 200 OK");
}

#[tokio::test]
async fn serves_container_logs() {
    let rig = rig("apiserver").await;
    let ok = "HTTP/1.1 200 OK".to_owned();
    let logs = "/containerLogs/default/web";
    assert_eq!(
        fetch(&rig, "GET", &format!("{logs}/app")).await,
        (ok.clone(), "current\n".to_owned())
    );
    assert_eq!(
        fetch(
            &rig,
            "GET",
            &format!("{logs}/app?previous=true&timestamps=true")
        )
        .await,
        (
            ok.clone(),
            "2024-01-01T00:00:00.000000000Z previous\n".to_owned()
        )
    );
    // The container is not running, so following ends at the end of the file.
    assert_eq!(
        fetch(&rig, "GET", &format!("{logs}/app?follow=true")).await,
        (ok, "current\n".to_owned())
    );
    let table = [
        ("app?tailLines=x", "400"),
        ("app?limitBytes=0", "422"),
        ("app?stream=Stdout", "400"),
        ("waiting", "400"),
        ("waiting?previous=true", "400"),
        ("missing", "404"),
    ];
    for (target, expected) in table {
        let (status, _) = fetch(&rig, "GET", &format!("{logs}/{target}")).await;
        assert!(status.contains(expected), "{target}: {status}");
    }
    let (status, body) = fetch(&rig, "GET", &format!("{logs}/escape")).await;
    assert!(status.contains("500"), "{status}");
    assert!(!body.contains("secret"));
}

const WEBSOCKET: &str = "Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n";

#[tokio::test]
async fn exec_over_websocket_v5_is_translated_to_spdy() {
    let rig = rig("apiserver").await;
    let listener = rig.streaming;
    let streaming = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let (request, headers) = read_head(&mut stream).await;
        assert_eq!(request, "POST /exec/token HTTP/1.1");
        assert_eq!(headers["upgrade"], "SPDY/3.1");
        assert_eq!(headers["x-stream-protocol-version"], "v4.channel.k8s.io");
        stream
            .write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: SPDY/3.1\r\nX-Stream-Protocol-Version: v4.channel.k8s.io\r\n\r\n")
            .await
            .unwrap();
        let mut runtime = SpdyServer::new(stream);
        let (error, _) = runtime.accept_next().await;
        let (stdin, _) = runtime.accept_next().await;
        let (stdout, _) = runtime.accept_next().await;
        let mut input = Vec::new();
        loop {
            let Event::Data { stream, data, fin } = runtime.next_payload().await else {
                panic!("expected stdin");
            };
            assert_eq!(stream, stdin);
            input.extend_from_slice(&data);
            if fin {
                break;
            }
        }
        runtime.data(stdout, &input, true).await;
        runtime.data(error, &exit_status(3), true).await;
        runtime.go_away().await;
    });
    let target =
        "/exec/default/web/app?command=sh&command=-c&command=cat%3B+exit+3&input=1&output=1";
    let protocols = format!("{WEBSOCKET}Sec-WebSocket-Protocol: v5.channel.k8s.io\r\n");
    let (mut stream, status, headers) = upgrade_at(rig.address, target, &protocols).await;
    assert_eq!(status, "HTTP/1.1 101 Switching Protocols");
    assert_eq!(
        headers["sec-websocket-accept"],
        "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
    );
    assert_eq!(headers["sec-websocket-protocol"], "v5.channel.k8s.io");
    assert_eq!(server_frame(&mut stream).await, (2, vec![1]));
    stream
        .write_all(&channel_message(0, b"abcd1234"))
        .await
        .unwrap();
    stream
        .write_all(&client_frame(2, true, &[255, 0]))
        .await
        .unwrap();
    let (channels, close) = collect_channels(&mut stream).await;
    assert_eq!(channels[&1], b"abcd1234");
    assert_eq!(status_of(&channels), "3");
    assert_eq!(close, 1000);
    streaming.await.unwrap();
    assert_eq!(
        rig.runtime.calls.lock().unwrap()[..],
        [r#"exec app-1 ["sh", "-c", "cat; exit 3"] stdin=true tty=false"#]
    );
}

fn status_of(channels: &HashMap<u8, Vec<u8>>) -> String {
    status(channels)["details"]["causes"][0]["message"]
        .as_str()
        .unwrap()
        .to_owned()
}

#[tokio::test]
async fn what_the_runtime_speaks_itself_passes_through() {
    let rig = rig("apiserver").await;
    let streaming = rig.streaming;
    let served = tokio::spawn(async move {
        let (mut stream, _) = streaming.accept().await.unwrap();
        let (request, headers) = read_head(&mut stream).await;
        assert_eq!(request, "POST /attach/token HTTP/1.1");
        assert_eq!(headers["upgrade"], "SPDY/3.1");
        assert_eq!(headers["x-stream-protocol-version"], "v4.channel.k8s.io");
        stream
            .write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: SPDY/3.1\r\nX-Stream-Protocol-Version: v4.channel.k8s.io\r\n\r\n")
            .await
            .unwrap();
        let mut bytes = [0; 5];
        stream.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"hello");
        stream.write_all(b"world").await.unwrap();
    });
    let mut stream = TcpStream::connect(rig.address).await.unwrap();
    stream
        .write_all(b"POST /attach/default/web/uid-1/app?output=1 HTTP/1.1\r\nHost: node\r\nConnection: Upgrade\r\nUpgrade: SPDY/3.1\r\nX-Stream-Protocol-Version: v4.channel.k8s.io\r\nContent-Length: 0\r\n\r\n")
        .await
        .unwrap();
    let (status, headers) = read_head(&mut stream).await;
    assert_eq!(status, "HTTP/1.1 101 Switching Protocols");
    assert_eq!(headers["upgrade"], "SPDY/3.1");
    assert_eq!(headers["x-stream-protocol-version"], "v4.channel.k8s.io");
    stream.write_all(b"hello").await.unwrap();
    let mut rest = Vec::new();
    stream.read_to_end(&mut rest).await.unwrap();
    assert_eq!(rest, b"world");
    served.await.unwrap();
    assert_eq!(rig.runtime.calls.lock().unwrap()[..], ["attach app-1"]);
}

#[tokio::test]
async fn no_stream_is_opened_while_a_pod_could_catch_it() {
    let rig = rig("apiserver").await;
    rig.route.refuses.store(true, Ordering::Relaxed);
    let mut stream = TcpStream::connect(rig.address).await.unwrap();
    stream
        .write_all(b"POST /exec/default/web/app?output=1&command=ls HTTP/1.1\r\nHost: node\r\nConnection: Upgrade\r\nUpgrade: SPDY/3.1\r\n\r\n")
        .await
        .unwrap();
    let (status, _) = read_head(&mut stream).await;
    assert!(status.starts_with("HTTP/1.1 5"), "{status}");
    let listener = rig.streaming.local_addr().unwrap();
    assert_eq!(rig.route.kept.lock().unwrap()[..], [listener]);
    let opened = tokio::time::timeout(Duration::from_millis(100), rig.streaming.accept());
    assert!(opened.await.is_err());
}

#[tokio::test]
async fn a_refused_upgrade_is_passed_back() {
    let rig = rig("apiserver").await;
    let streaming = rig.streaming;
    tokio::spawn(async move {
        let (mut stream, _) = streaming.accept().await.unwrap();
        read_head(&mut stream).await;
        stream
            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\n\r\nnot found")
            .await
            .unwrap();
    });
    let mut stream = TcpStream::connect(rig.address).await.unwrap();
    stream
        .write_all(b"POST /exec/default/web/app?output=1&command=ls HTTP/1.1\r\nHost: node\r\nConnection: Upgrade\r\nUpgrade: SPDY/3.1\r\n\r\n")
        .await
        .unwrap();
    let (status, headers) = read_head(&mut stream).await;
    assert_eq!(status, "HTTP/1.1 404 Not Found");
    let mut body = vec![0; headers["content-length"].parse().unwrap()];
    stream.read_exact(&mut body).await.unwrap();
    assert_eq!(body, b"not found");
}

#[tokio::test]
async fn port_forward_over_the_websocket_tunnel() {
    let rig = rig("apiserver").await;
    let streaming = rig.streaming;
    let served = tokio::spawn(async move {
        let (mut stream, _) = streaming.accept().await.unwrap();
        let (request, headers) = read_head(&mut stream).await;
        assert_eq!(request, "POST /portforward/token HTTP/1.1");
        assert_eq!(headers["upgrade"], "SPDY/3.1");
        assert_eq!(headers["x-stream-protocol-version"], "portforward.k8s.io");
        assert!(!headers.contains_key("sec-websocket-key"));
        stream
            .write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: SPDY/3.1\r\nX-Stream-Protocol-Version: portforward.k8s.io\r\n\r\n")
            .await
            .unwrap();
        let mut bytes = [0; 4];
        stream.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"spdy");
        stream.write_all(b"frames").await.unwrap();
    });
    let protocols = format!("{WEBSOCKET}Sec-WebSocket-Protocol: SPDY/3.1+portforward.k8s.io\r\n");
    let (mut stream, status, headers) =
        upgrade_at(rig.address, "/portForward/default/web", &protocols).await;
    assert_eq!(status, "HTTP/1.1 101 Switching Protocols");
    assert_eq!(
        headers["sec-websocket-protocol"],
        "SPDY/3.1+portforward.k8s.io"
    );
    assert_eq!(
        headers["sec-websocket-accept"],
        "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
    );
    stream
        .write_all(&client_frame(2, true, b"spdy"))
        .await
        .unwrap();
    assert_eq!(server_frame(&mut stream).await, (2, b"frames".to_vec()));
    assert_eq!(server_frame(&mut stream).await, (8, vec![0x03, 0xe8]));
    served.await.unwrap();
    assert_eq!(
        rig.runtime.calls.lock().unwrap()[..],
        ["portforward sandbox-1 []"]
    );
}

async fn upgrade_at(
    address: std::net::SocketAddr,
    target: &str,
    headers: &str,
) -> (TcpStream, String, HashMap<String, String>) {
    let mut stream = TcpStream::connect(address).await.unwrap();
    let request = format!("GET {target} HTTP/1.1\r\nHost: node\r\n{headers}\r\n");
    stream.write_all(request.as_bytes()).await.unwrap();
    let (status, headers) = read_head(&mut stream).await;
    (stream, status, headers)
}

#[tokio::test]
async fn the_older_websocket_port_forward_names_its_ports() {
    let rig = rig("apiserver").await;
    let streaming = rig.streaming;
    tokio::spawn(async move {
        let (mut stream, _) = streaming.accept().await.unwrap();
        let (_, headers) = read_head(&mut stream).await;
        assert_eq!(headers["sec-websocket-protocol"], "v4.channel.k8s.io");
        stream
            .write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Protocol: v4.channel.k8s.io\r\n\r\n")
            .await
            .unwrap();
    });
    let protocols = format!("{WEBSOCKET}Sec-WebSocket-Protocol: v4.channel.k8s.io\r\n");
    let (_, status, _) = upgrade_at(
        rig.address,
        "/portForward/default/web?port=80,443",
        &protocols,
    )
    .await;
    assert_eq!(status, "HTTP/1.1 101 Switching Protocols");
    assert_eq!(
        rig.runtime.calls.lock().unwrap()[..],
        ["portforward sandbox-1 [80, 443]"]
    );
    let (_, status, _) = upgrade_at(rig.address, "/portForward/default/web", &protocols).await;
    assert_eq!(status, "HTTP/1.1 400 Bad Request");
}

#[tokio::test]
async fn metrics_are_served_to_whoever_may_read_node_metrics() {
    let rig = rig("apiserver").await;
    let (status, body) = fetch(&rig, "GET", "/metrics").await;
    assert_eq!(status, "HTTP/1.1 200 OK");
    let value = |body: &str, name: &str| {
        v8s_metrics::parse(body)
            .filter_map(Result::ok)
            .find(|sample| sample.name == name)
            .map(|sample| sample.value)
    };
    assert!(
        body.contains("kubelet_node_name{node=\"node-a\"} "),
        "{body}"
    );
    assert_eq!(value(&body, "kubelet_node_name"), Some(1.0), "{body}");
    let (status, body) = fetch(&rig, "GET", "/metrics/resource").await;
    assert_eq!(status, "HTTP/1.1 200 OK");
    assert_eq!(value(&body, "scrape_error"), Some(0.0), "{body}");
    for target in ["/metrics/cadvisor", "/metrics/probes"] {
        assert_eq!(
            fetch(&rig, "GET", target).await.0,
            "HTTP/1.1 200 OK",
            "{target}"
        );
    }
    assert!(fetch(&rig, "POST", "/metrics").await.0.contains("403"));
    assert!(
        fetch(&rig, "GET", "/metrics/nothing")
            .await
            .0
            .contains("404")
    );

    let stranger = self::rig("stranger").await;
    for target in ["/metrics", "/metrics/resource", "/stats/summary"] {
        assert_eq!(
            fetch(&stranger, "GET", target).await.0,
            "HTTP/1.1 403 Forbidden",
            "{target}"
        );
    }
}

#[tokio::test]
async fn lists_the_running_pods_and_tells_what_it_is() {
    let rig = rig("operator").await;
    let (status, body) = fetch(&rig, "GET", "/runningpods/").await;
    assert_eq!(status, "HTTP/1.1 200 OK");
    let list: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(list["kind"], "PodList");
    assert_eq!(list["items"][0]["metadata"]["uid"], "uid-1");

    let (status, body) = fetch(&rig, "GET", "/statusz").await;
    assert_eq!(status, "HTTP/1.1 200 OK");
    assert!(body.starts_with("\nkubelet statusz\nWarning: "), "{body}");
    assert!(body.contains("\nBinary version: 1.38.0\n"), "{body}");
    assert!(body.contains(" /runningpods /stats /statusz\n"), "{body}");

    let (status, body) = fetch(&rig, "GET", "/flagz").await;
    assert_eq!(status, "HTTP/1.1 200 OK");
    assert!(body.starts_with("\nkubelet flagz\n"), "{body}");
    assert!(
        body.ends_with("configuration.\nnode-name=node-a\n"),
        "{body}"
    );
    assert_eq!(
        fetch(&rig, "POST", "/flagz").await.0,
        "HTTP/1.1 405 Method Not Allowed"
    );
}

#[tokio::test]
async fn runs_a_command_in_a_container() {
    let rig = rig("apiserver").await;
    let (status, body) = fetch(&rig, "POST", "/run/default/web/app?cmd=echo+a%20b").await;
    assert_eq!(status, "HTTP/1.1 200 OK");
    assert_eq!(body, "outerr");
    assert_eq!(
        rig.runtime.calls.lock().unwrap().last().unwrap(),
        r#"run app-1 ["echo", "a", "b"]"#
    );
    let (status, body) = fetch(&rig, "POST", "/run/default/web/uid-1/app?cmd=false").await;
    assert_eq!(status, "HTTP/1.1 500 Internal Server Error");
    assert_eq!(body, "command 'false' exited with 1: err");
    assert_eq!(
        fetch(&rig, "POST", "/run/default/web/other-uid/app?cmd=true")
            .await
            .0,
        "HTTP/1.1 404 Not Found"
    );
    assert_eq!(
        fetch(&rig, "GET", "/run/default/web/app?cmd=true").await.0,
        "HTTP/1.1 405 Method Not Allowed"
    );
}

#[tokio::test]
async fn checkpoints_a_container_into_its_directory() {
    use std::os::unix::fs::PermissionsExt;

    let rig = rig("operator").await;
    let (status, body) = fetch(&rig, "POST", "/checkpoint/default/web/app?timeout=7").await;
    assert_eq!(status, "HTTP/1.1 200 OK", "{body}");
    let answer: serde_json::Value = serde_json::from_str(&body).unwrap();
    let location = answer["items"][0].as_str().unwrap();
    let directory = rig._logs.0.join("checkpoints");
    let name = Path::new(location).strip_prefix(&directory).unwrap();
    let name = name.to_str().unwrap();
    assert!(
        name.starts_with("checkpoint-web_default-app-") && name.ends_with("Z.tar"),
        "{name}"
    );
    assert_eq!(
        rig.runtime.calls.lock().unwrap().last().unwrap(),
        &format!("checkpoint app-1 timeout=7 {location}")
    );
    let mode = std::fs::metadata(&directory).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o700);

    assert_eq!(
        fetch(&rig, "POST", "/checkpoint/default/web/nothing").await,
        (
            "HTTP/1.1 404 Not Found".to_owned(),
            "container nothing does not exist".to_owned()
        )
    );
    assert_eq!(
        fetch(&rig, "POST", "/checkpoint/default/gone/app").await.0,
        "HTTP/1.1 404 Not Found"
    );
    let (status, body) = fetch(&rig, "POST", "/checkpoint/default/web/waiting").await;
    assert_eq!(status, "HTTP/1.1 500 Internal Server Error");
    assert_eq!(
        body,
        "checkpointing of default/web/waiting failed (container waiting not found)"
    );
}

#[tokio::test]
async fn serves_the_log_directory_and_nothing_outside_it() {
    let rig = rig("operator").await;
    let (status, body) = fetch(&rig, "GET", "/logs/default_web_uid-1/app/1.log").await;
    assert_eq!(status, "HTTP/1.1 200 OK");
    assert_eq!(body, "2024-01-01T00:00:00Z stdout F current\n");
    let (status, body) = fetch(&rig, "GET", "/logs/default_web_uid-1/app/").await;
    assert_eq!(status, "HTTP/1.1 200 OK");
    assert!(
        body.contains("<pre>\n<a href=\"0.log\">0.log</a>\n<a href=\"1.log\">1.log</a>\n</pre>"),
        "{body}"
    );
    assert_eq!(
        fetch(&rig, "GET", "/logs/default_web_uid-1/app").await.0,
        "HTTP/1.1 301 Moved Permanently"
    );
    for outside in [
        "/logs/default_web_uid-1/escape/0.log",
        "/logs/nothing",
        "/logs/default_web_uid-1/%2e%2e/%2e%2e/etc/passwd",
    ] {
        let (status, body) = fetch(&rig, "GET", outside).await;
        assert!(
            status == "HTTP/1.1 404 Not Found" || status == "HTTP/1.1 400 Bad Request",
            "{outside}: {status}"
        );
        assert!(!body.contains("secret"), "{outside}: {body}");
    }
}

#[test]
fn the_log_directory_is_not_served_unless_asked_for() {
    let settings = Settings::new(&crate::Config::new("node-a", Vec::new()));
    assert_eq!(settings.system_logs, None);
}

#[tokio::test]
async fn handler_that_panics_costs_its_request_and_nothing_else() {
    let rig = rig("apiserver").await;
    let before = crate::supervision::panics(super::server::REQUEST_TASK);
    rig.host.faulty.store(true, Ordering::Relaxed);
    let (status, _) = fetch(&rig, "GET", "/healthz").await;
    assert_eq!(status, "HTTP/1.1 500 Internal Server Error");
    assert_eq!(
        crate::supervision::panics(super::server::REQUEST_TASK),
        before + 1
    );

    // The next request on the same connection is served, and so are new connections.
    let mut stream = TcpStream::connect(rig.address).await.unwrap();
    for healthy in [false, true] {
        rig.host.faulty.store(!healthy, Ordering::Relaxed);
        stream
            .write_all(b"GET /healthz HTTP/1.1\r\nHost: node\r\n\r\n")
            .await
            .unwrap();
        let (status, headers) = read_head(&mut stream).await;
        let mut body = vec![0; headers["content-length"].parse().unwrap()];
        stream.read_exact(&mut body).await.unwrap();
        let expected = if healthy {
            "HTTP/1.1 200 OK"
        } else {
            "HTTP/1.1 500 Internal Server Error"
        };
        assert_eq!(status, expected);
    }
    assert_eq!(fetch(&rig, "GET", "/pods").await.0, "HTTP/1.1 200 OK");
}

#[tokio::test]
async fn connection_that_panics_gives_its_place_back() {
    let places = Arc::new(tokio::sync::Semaphore::new(1));
    let before = crate::supervision::panics(super::server::CONNECTION_TASK);
    let remote = "192.0.2.1:4000".parse().unwrap();
    let place = places.clone().try_acquire_owned().unwrap();
    super::server::connection_task(place, remote, async { panic!("a fault in the connection") })
        .await
        .unwrap();
    assert_eq!(places.available_permits(), 1);
    assert_eq!(
        crate::supervision::panics(super::server::CONNECTION_TASK),
        before + 1
    );
    let place = places.clone().try_acquire_owned().unwrap();
    super::server::connection_task(place, remote, async {})
        .await
        .unwrap();
    assert_eq!(places.available_permits(), 1);
}
