use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::{Instant, MissedTickBehavior, interval, timeout};

use super::frame::{
    Control, FLAG_FIN, FrameError, HEADER_LEN, Head, MAX_PAYLOAD, RST_CANCEL, RST_PROTOCOL_ERROR,
    RST_REFUSED_STREAM, encode_data_head, encode_goaway, encode_ping, encode_rst_stream,
    encode_syn_stream, encode_window_update, parse_control,
};
use super::headers::{Deflater, Inflater};

/// Data is handed to a stream's reader in pieces of at most this size.
const CHUNK: usize = 16 * 1024;
/// Chunks a stream holds before the connection stops being read.
const STREAM_CHUNKS: usize = 4;
/// Frames waiting for the writer, from all streams together.
const COMMANDS: usize = 8;
/// Answers to the peer (pings, resets, window updates) waiting for the writer.
const REPLIES: usize = 16;
/// Consumed bytes after which a window update is sent.
const WINDOW_UPDATE_AT: u32 = 32 * 1024;
/// How long a close may spend writing GOAWAY to a peer that does not read.
const CLOSE_GRACE: Duration = Duration::from_secs(2);

#[derive(Debug, Error)]
pub enum Error {
    #[error("SPDY connection: {0}")]
    Io(#[from] io::Error),
    #[error("SPDY connection: {0}")]
    Frame(#[from] FrameError),
    #[error("SPDY stream was reset by the peer with status {0}")]
    Reset(u32),
    #[error("SPDY connection is closed")]
    Closed,
    #[error("SPDY peer did not answer a ping")]
    PingTimeout,
    #[error("SPDY peer did not accept the stream in time")]
    OpenTimeout,
    #[error("SPDY connection already carries {0} streams")]
    TooManyStreams(usize),
}

#[derive(Debug, Clone)]
pub struct Config {
    /// How long the peer may take to answer SYN_STREAM.
    pub open_timeout: Duration,
    /// A ping is sent at this interval; the connection fails when the previous one is
    /// still unanswered after `ping_timeout`.
    pub ping_interval: Duration,
    pub ping_timeout: Duration,
    /// Streams open at the same time.
    pub max_streams: usize,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            open_timeout: Duration::from_secs(30),
            ping_interval: Duration::from_secs(5),
            ping_timeout: Duration::from_secs(30),
            max_streams: 8,
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum End {
    Fin,
    Reset(u32),
}

struct Entry {
    /// Gone once the peer finished or reset the stream, or the reader was dropped.
    inbound: Option<mpsc::Sender<Bytes>>,
    end: Arc<OnceLock<End>>,
    accepted: Option<oneshot::Sender<Result<u32, Error>>>,
    remote_done: bool,
    local_done: bool,
    /// Bytes consumed since the last window update.
    consumed: u32,
}

#[derive(Default)]
struct Shared {
    streams: Mutex<HashMap<u32, Entry>>,
    /// Id of the last ping of ours that the peer answered.
    pong: Mutex<u32>,
}

impl Shared {
    fn streams(&self) -> std::sync::MutexGuard<'_, HashMap<u32, Entry>> {
        self.streams.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn finish_remote(&self, stream: u32, end: End) {
        let mut streams = self.streams();
        let Some(entry) = streams.get_mut(&stream) else {
            return;
        };
        let _ = entry.end.set(end);
        entry.inbound = None;
        entry.remote_done = true;
        if let (End::Reset(status), Some(accepted)) = (end, entry.accepted.take()) {
            let _ = accepted.send(Err(Error::Reset(status)));
        }
        if entry.local_done || matches!(end, End::Reset(_)) {
            streams.remove(&stream);
        }
    }

    fn finish_local(&self, stream: u32) {
        let mut streams = self.streams();
        if let Some(entry) = streams.get_mut(&stream) {
            entry.local_done = true;
            if entry.remote_done {
                streams.remove(&stream);
            }
        }
    }
}

enum Command {
    Open {
        headers: Vec<(String, String)>,
        inbound: mpsc::Sender<Bytes>,
        end: Arc<OnceLock<End>>,
        accepted: oneshot::Sender<Result<u32, Error>>,
    },
    Data {
        stream: u32,
        data: Bytes,
        fin: bool,
    },
    Reset {
        stream: u32,
    },
}

/// The handle of a connection. Dropping it closes the connection and every stream.
#[derive(Debug)]
pub struct Connection {
    commands: mpsc::Sender<Command>,
    open_timeout: Duration,
    _open: watch::Sender<()>,
}

impl std::fmt::Debug for Command {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Command")
    }
}

impl Connection {
    /// Takes over `io`, which must already speak SPDY. The returned future drives the
    /// connection and resolves when it ends; nothing happens unless it is polled.
    pub fn start<IO>(io: IO, config: Config) -> (Self, impl Future<Output = Result<(), Error>>)
    where
        IO: AsyncRead + AsyncWrite + Send + 'static,
    {
        let (commands, command_queue) = mpsc::channel(COMMANDS);
        let (open, closed) = watch::channel(());
        let connection = Self {
            commands,
            open_timeout: config.open_timeout,
            _open: open,
        };
        (connection, drive(io, config, command_queue, closed))
    }

    /// Opens a stream and waits until the peer accepted it.
    pub async fn open(&self, headers: &[(&str, &str)]) -> Result<(SendStream, RecvStream), Error> {
        let (inbound, chunks) = mpsc::channel(STREAM_CHUNKS);
        let (accepted, reply) = oneshot::channel();
        let end = Arc::new(OnceLock::new());
        let command = Command::Open {
            headers: headers
                .iter()
                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                .collect(),
            inbound,
            end: end.clone(),
            accepted,
        };
        self.commands
            .send(command)
            .await
            .map_err(|_| Error::Closed)?;
        let stream = match timeout(self.open_timeout, reply).await {
            Ok(Ok(result)) => result?,
            Ok(Err(_)) => return Err(Error::Closed),
            Err(_) => return Err(Error::OpenTimeout),
        };
        let send = SendStream {
            stream,
            commands: self.commands.clone(),
        };
        Ok((send, RecvStream { chunks, end }))
    }
}

/// The sending half of a stream.
#[derive(Debug, Clone)]
pub struct SendStream {
    stream: u32,
    commands: mpsc::Sender<Command>,
}

impl SendStream {
    async fn send(&self, command: Command) -> Result<(), Error> {
        self.commands.send(command).await.map_err(|_| Error::Closed)
    }

    /// Queues `data`; waits while the connection is not writable.
    pub async fn write(&self, data: Bytes) -> Result<(), Error> {
        let stream = self.stream;
        self.send(Command::Data {
            stream,
            data,
            fin: false,
        })
        .await
    }

    /// Half-closes the stream: the peer reads end of input.
    pub async fn finish(&self) -> Result<(), Error> {
        let stream = self.stream;
        self.send(Command::Data {
            stream,
            data: Bytes::new(),
            fin: true,
        })
        .await
    }

    /// Abandons the stream in both directions.
    pub async fn reset(&self) -> Result<(), Error> {
        let stream = self.stream;
        self.send(Command::Reset { stream }).await
    }
}

/// The receiving half of a stream.
#[derive(Debug)]
pub struct RecvStream {
    chunks: mpsc::Receiver<Bytes>,
    end: Arc<OnceLock<End>>,
}

impl RecvStream {
    /// The next piece of data, or `None` when the peer finished the stream.
    pub async fn read(&mut self) -> Result<Option<Bytes>, Error> {
        match self.chunks.recv().await {
            Some(chunk) => Ok(Some(chunk)),
            None => match self.end.get() {
                Some(End::Fin) => Ok(None),
                Some(End::Reset(status)) => Err(Error::Reset(*status)),
                None => Err(Error::Closed),
            },
        }
    }
}

async fn drive<IO>(
    io: IO,
    config: Config,
    commands: mpsc::Receiver<Command>,
    closed: watch::Receiver<()>,
) -> Result<(), Error>
where
    IO: AsyncRead + AsyncWrite + Send + 'static,
{
    let (read, write) = tokio::io::split(io);
    let shared = Arc::new(Shared::default());
    let (replies, reply_queue) = mpsc::channel(REPLIES);
    let reader = Reader {
        io: read,
        shared: shared.clone(),
        replies,
        inflater: Inflater::default(),
        session_consumed: 0,
    };
    let writer = Writer {
        io: write,
        shared: shared.clone(),
        config,
        deflater: Deflater::default(),
        next_stream: 1,
        buffer: BytesMut::new(),
    };
    let mut grace = closed.clone();
    let result = tokio::select! {
        result = reader.run() => result,
        result = writer.run(commands, reply_queue, closed) => result,
        () = async {
            let _ = grace.changed().await;
            tokio::time::sleep(CLOSE_GRACE).await;
        } => Ok(()),
    };
    // Readers see the end of their channel, pending opens the dropped reply.
    shared.streams().clear();
    result
}

struct Reader<IO> {
    io: ReadHalf<IO>,
    shared: Arc<Shared>,
    replies: mpsc::Sender<Bytes>,
    inflater: Inflater,
    session_consumed: u32,
}

impl<IO: AsyncRead> Reader<IO> {
    async fn run(mut self) -> Result<(), Error> {
        loop {
            let mut head = [0; HEADER_LEN];
            match self.io.read_exact(&mut head).await {
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
                Err(e) => return Err(e.into()),
            }
            match Head::parse(head)? {
                Head::Control { kind, flags, len } => {
                    let mut payload = vec![0; len];
                    self.io.read_exact(&mut payload).await?;
                    let frame = parse_control(kind, flags, &payload, &mut self.inflater)?;
                    if !self.control(frame).await? {
                        return Ok(());
                    }
                }
                Head::Data { stream, flags, len } => {
                    self.data(stream, len).await?;
                    if flags & FLAG_FIN != 0 {
                        self.shared.finish_remote(stream, End::Fin);
                    }
                }
            }
        }
    }

    async fn reply(&self, encode: impl FnOnce(&mut BytesMut)) -> Result<(), Error> {
        let mut frame = BytesMut::with_capacity(16);
        encode(&mut frame);
        self.replies
            .send(frame.freeze())
            .await
            .map_err(|_| Error::Closed)
    }

    /// Returns whether the connection goes on.
    async fn control(&mut self, frame: Control) -> Result<bool, Error> {
        match frame {
            Control::SynReply { stream, fin, .. } => {
                let accepted = self
                    .shared
                    .streams()
                    .get_mut(&stream)
                    .and_then(|entry| entry.accepted.take());
                if let Some(accepted) = accepted {
                    let _ = accepted.send(Ok(stream));
                }
                if fin {
                    self.shared.finish_remote(stream, End::Fin);
                }
            }
            Control::Headers { stream, fin, .. } => {
                if fin {
                    self.shared.finish_remote(stream, End::Fin);
                }
            }
            Control::RstStream { stream, status } => {
                self.shared.finish_remote(stream, End::Reset(status));
            }
            // Only the peer that accepted the connection takes streams.
            Control::SynStream { stream, .. } => {
                self.reply(|out| encode_rst_stream(out, stream, RST_REFUSED_STREAM))
                    .await?;
            }
            Control::Ping(id) => {
                if id % 2 == 1 {
                    *self
                        .shared
                        .pong
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner) = id;
                } else {
                    self.reply(|out| encode_ping(out, id)).await?;
                }
            }
            Control::GoAway { .. } => return Ok(false),
            Control::Settings | Control::WindowUpdate { .. } | Control::Unknown => {}
        }
        Ok(true)
    }

    async fn data(&mut self, stream: u32, len: usize) -> Result<(), Error> {
        let mut inbound = self
            .shared
            .streams()
            .get(&stream)
            .map(|entry| entry.inbound.clone());
        if inbound.is_none() && len > 0 {
            self.reply(|out| encode_rst_stream(out, stream, RST_PROTOCOL_ERROR))
                .await?;
        }
        let mut remaining = len;
        while remaining > 0 {
            let size = remaining.min(CHUNK);
            let mut chunk = BytesMut::zeroed(size);
            self.io.read_exact(&mut chunk).await?;
            remaining -= size;
            if let Some(Some(sender)) = &inbound
                && sender.send(chunk.freeze()).await.is_err()
            {
                // The reader is gone: tell the peer once and drop what still arrives.
                inbound = Some(None);
                if let Some(entry) = self.shared.streams().get_mut(&stream) {
                    entry.inbound = None;
                }
                self.reply(|out| encode_rst_stream(out, stream, RST_CANCEL))
                    .await?;
            }
            self.consumed(stream, size as u32).await?;
        }
        Ok(())
    }

    async fn consumed(&mut self, stream: u32, size: u32) -> Result<(), Error> {
        self.session_consumed += size;
        if self.session_consumed >= WINDOW_UPDATE_AT {
            let delta = std::mem::take(&mut self.session_consumed);
            self.reply(|out| encode_window_update(out, 0, delta))
                .await?;
        }
        let delta = self.shared.streams().get_mut(&stream).and_then(|entry| {
            entry.consumed += size;
            (entry.consumed >= WINDOW_UPDATE_AT).then(|| std::mem::take(&mut entry.consumed))
        });
        if let Some(delta) = delta {
            self.reply(|out| encode_window_update(out, stream, delta))
                .await?;
        }
        Ok(())
    }
}

struct Writer<IO> {
    io: WriteHalf<IO>,
    shared: Arc<Shared>,
    config: Config,
    deflater: Deflater,
    next_stream: u32,
    buffer: BytesMut,
}

impl<IO: AsyncWrite> Writer<IO> {
    async fn run(
        mut self,
        mut commands: mpsc::Receiver<Command>,
        mut replies: mpsc::Receiver<Bytes>,
        mut closed: watch::Receiver<()>,
    ) -> Result<(), Error> {
        let mut pings = interval(self.config.ping_interval);
        pings.set_missed_tick_behavior(MissedTickBehavior::Delay);
        pings.tick().await;
        let mut ping_id = 1;
        let mut unanswered: Option<Instant> = None;
        loop {
            tokio::select! {
                biased;
                _ = closed.changed() => break,
                Some(frame) = replies.recv() => self.io.write_all(&frame).await?,
                command = commands.recv() => match command {
                    Some(command) => self.command(command).await?,
                    None => break,
                },
                now = pings.tick() => {
                    let answered = *self.shared.pong.lock().unwrap_or_else(PoisonError::into_inner);
                    match unanswered {
                        Some(_) if answered == ping_id => unanswered = None,
                        Some(sent) if now.duration_since(sent) >= self.config.ping_timeout => {
                            return Err(Error::PingTimeout);
                        }
                        Some(_) => continue,
                        None => {}
                    }
                    ping_id = if ping_id >= 0x7fff_fffd { 1 } else { ping_id + 2 };
                    self.buffer.clear();
                    encode_ping(&mut self.buffer, ping_id);
                    self.io.write_all(&self.buffer).await?;
                    unanswered = Some(now);
                }
            }
            self.io.flush().await?;
        }
        self.buffer.clear();
        encode_goaway(&mut self.buffer, 0);
        self.io.write_all(&self.buffer).await?;
        self.io.shutdown().await?;
        Ok(())
    }

    async fn command(&mut self, command: Command) -> Result<(), Error> {
        self.buffer.clear();
        match command {
            Command::Open {
                headers,
                inbound,
                end,
                accepted,
            } => {
                let stream = self.next_stream;
                {
                    let mut streams = self.shared.streams();
                    if streams.len() >= self.config.max_streams || stream > 0x7fff_ffff {
                        let _ = accepted.send(Err(Error::TooManyStreams(streams.len())));
                        return Ok(());
                    }
                    streams.insert(
                        stream,
                        Entry {
                            inbound: Some(inbound),
                            end,
                            accepted: Some(accepted),
                            remote_done: false,
                            local_done: false,
                            consumed: 0,
                        },
                    );
                }
                self.next_stream += 2;
                let headers: Vec<(&str, &str)> = headers
                    .iter()
                    .map(|(name, value)| (name.as_str(), value.as_str()))
                    .collect();
                encode_syn_stream(&mut self.buffer, &mut self.deflater, stream, &headers);
                self.io.write_all(&self.buffer).await?;
            }
            Command::Data { stream, data, fin } => {
                // Reset by the peer or already finished: nothing may follow on the stream.
                if !self.shared.streams().contains_key(&stream) {
                    return Ok(());
                }
                let mut pieces = data.chunks(MAX_PAYLOAD).peekable();
                if pieces.peek().is_none() {
                    encode_data_head(&mut self.buffer, stream, fin, 0);
                    self.io.write_all(&self.buffer).await?;
                }
                while let Some(piece) = pieces.next() {
                    self.buffer.clear();
                    let last = pieces.peek().is_none();
                    encode_data_head(&mut self.buffer, stream, fin && last, piece.len());
                    self.io.write_all(&self.buffer).await?;
                    self.io.write_all(piece).await?;
                }
                if fin {
                    self.shared.finish_local(stream);
                }
            }
            Command::Reset { stream } => {
                self.shared.streams().remove(&stream);
                encode_rst_stream(&mut self.buffer, stream, RST_CANCEL);
                self.io.write_all(&self.buffer).await?;
            }
        }
        Ok(())
    }
}
