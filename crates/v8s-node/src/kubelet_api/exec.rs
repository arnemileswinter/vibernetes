//! Remote command sessions for clients that speak WebSocket `v5.channel.k8s.io`: the
//! runtime's streaming server only speaks SPDY for what v5 offers, so the session is
//! translated here. A WebSocket message is a channel number and data; each channel is a
//! SPDY stream towards the runtime, named by its `streamtype` header.

use std::future::Future;
use std::pin::pin;
use std::time::Duration;

use bytes::{BufMut, Bytes, BytesMut};
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;

use super::splice::Activity;
use super::websocket::{self, Incoming};
use crate::spdy;

pub(crate) const PROTOCOL_V5: &str = "v5.channel.k8s.io";
/// The remote command protocol spoken to the runtime.
pub(crate) const SPDY_PROTOCOL_V4: &str = "v4.channel.k8s.io";

const STDIN: u8 = 0;
const STDOUT: u8 = 1;
const STDERR: u8 = 2;
const ERROR: u8 = 3;
const RESIZE: u8 = 4;
const CLOSE_CHANNEL: u8 = 255;

/// Frames waiting to be written to the client.
const OUTBOUND_FRAMES: usize = 4;
/// The status the runtime reports is a small JSON document.
const MAX_STATUS: usize = 64 * 1024;
/// Time the last frames get to reach a client that stopped reading.
const LINGER: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct Streams {
    pub stdin: bool,
    pub stdout: bool,
    pub stderr: bool,
    pub tty: bool,
}

fn success() -> Value {
    json!({"metadata": {}, "status": "Success"})
}

fn internal_error(cause: &str) -> Value {
    json!({
        "metadata": {},
        "status": "Failure",
        "message": format!("Internal error occurred: {cause}"),
        "reason": "InternalError",
        "details": {"causes": [{"message": cause}]},
        "code": 500,
    })
}

/// What the client is told on the error channel, given what the runtime wrote on its
/// error stream: success, the exit code of the command, or an internal error.
pub(crate) fn client_status(reported: &[u8]) -> Value {
    if reported.is_empty() {
        return success();
    }
    let Ok(status) = serde_json::from_slice::<Value>(reported) else {
        let text = String::from_utf8_lossy(reported);
        return internal_error(&format!(
            "error stream protocol error: invalid status {text:?}"
        ));
    };
    match status["status"].as_str() {
        Some("Success") => success(),
        Some("Failure") if status["reason"] == "NonZeroExitCode" => {
            let Some(causes) = status["details"]["causes"].as_array() else {
                return internal_error("error stream protocol error: details must be set");
            };
            let code = causes
                .iter()
                .find(|cause| cause["reason"] == "ExitCode")
                .map(|cause| cause["message"].as_str().unwrap_or_default());
            match code.map(|code| (code, code.parse::<u8>())) {
                Some((_, Ok(code))) => json!({
                    "metadata": {},
                    "status": "Failure",
                    "message": format!(
                        "command terminated with non-zero exit code: command terminated with exit code {code}"
                    ),
                    "reason": "NonZeroExitCode",
                    "details": {"causes": [{"reason": "ExitCode", "message": code.to_string()}]},
                }),
                Some((code, Err(_))) => internal_error(&format!(
                    "error stream protocol error: invalid exit code value {code:?}"
                )),
                None => internal_error("error stream protocol error: no ExitCode cause given"),
            }
        }
        Some("Failure") => internal_error(status["message"].as_str().unwrap_or_default()),
        _ => internal_error("error stream protocol error: unknown error"),
    }
}

fn message(channel: u8, data: &[u8]) -> Bytes {
    let mut frame = BytesMut::with_capacity(data.len() + 11);
    websocket::binary_head(&mut frame, data.len() + 1);
    frame.put_u8(channel);
    frame.put_slice(data);
    frame.freeze()
}

/// Copies a stream from the runtime to a channel of the client until either ends.
async fn pump(stream: Option<spdy::RecvStream>, channel: u8, frames: &mpsc::Sender<Bytes>) {
    let Some(mut stream) = stream else {
        return;
    };
    while let Ok(Some(chunk)) = stream.read().await {
        if frames.send(message(channel, &chunk)).await.is_err() {
            return;
        }
    }
}

async fn read_status(mut stream: spdy::RecvStream) -> Value {
    let mut reported = Vec::new();
    loop {
        match stream.read().await {
            Ok(Some(chunk)) if reported.len() + chunk.len() <= MAX_STATUS => {
                reported.extend_from_slice(&chunk);
            }
            Ok(Some(_)) => return internal_error("error stream protocol error: status too large"),
            // The runtime ends a session by resetting every stream and closing the
            // connection once it wrote the status; a reset is how its streams end, and
            // the outcome is what the error stream carried until then.
            Ok(None) | Err(spdy::Error::Reset(_)) => return client_status(&reported),
            Err(spdy::Error::Closed) if !reported.is_empty() => return client_status(&reported),
            Err(error) => return internal_error(&error.to_string()),
        }
    }
}

struct Inputs {
    stdin: Option<spdy::SendStream>,
    resize: Option<spdy::SendStream>,
}

/// Reads the client's messages until it closes or errs. Returns whether the client left.
async fn read_client<R: AsyncRead + Unpin>(
    mut reader: websocket::Reader<R>,
    mut inputs: Inputs,
    frames: &mpsc::Sender<Bytes>,
    activity: &Activity,
) {
    // Channel of the message being read; `None` until its first byte arrived.
    let mut channel = None;
    loop {
        let Ok(incoming) = reader.next().await else {
            return;
        };
        activity.touch();
        let (start, end, mut data) = match incoming {
            Incoming::Data {
                start, end, data, ..
            } => (start, end, data),
            Incoming::Ping(payload) => {
                let mut frame = BytesMut::new();
                websocket::pong(&mut frame, &payload);
                if frames.send(frame.freeze()).await.is_err() {
                    return;
                }
                continue;
            }
            Incoming::Pong => continue,
            Incoming::Close(_) => return,
        };
        if start {
            channel = None;
        }
        if channel.is_none() && !data.is_empty() {
            channel = Some(data.split_to(1)[0]);
        }
        match channel {
            Some(STDIN) if !data.is_empty() => {
                if let Some(stdin) = &inputs.stdin {
                    let _ = stdin.write(data).await;
                }
            }
            Some(RESIZE) if !data.is_empty() => {
                if let Some(resize) = &inputs.resize {
                    let _ = resize.write(data).await;
                }
            }
            Some(CLOSE_CHANNEL) => {
                // Exactly one byte follows: the channel the client is done writing to.
                match (&data[..], end) {
                    ([STDIN], true) => {
                        if let Some(stdin) = inputs.stdin.take() {
                            let _ = stdin.finish().await;
                        }
                    }
                    ([RESIZE], true) => {
                        if let Some(resize) = inputs.resize.take() {
                            let _ = resize.finish().await;
                        }
                    }
                    ([STDOUT | STDERR | ERROR], true) => {}
                    _ => return,
                }
            }
            _ => {}
        }
    }
}

async fn write_client<W: AsyncWrite + Unpin>(
    mut io: W,
    mut frames: mpsc::Receiver<Bytes>,
    activity: &Activity,
) {
    while let Some(frame) = frames.recv().await {
        if io.write_all(&frame).await.is_err() || io.flush().await.is_err() {
            return;
        }
        activity.touch();
    }
    let _ = io.shutdown().await;
}

async fn open(
    connection: &spdy::Connection,
    wanted: bool,
    kind: &str,
) -> Result<Option<(spdy::SendStream, spdy::RecvStream)>, spdy::Error> {
    if !wanted {
        return Ok(None);
    }
    connection.open(&[("streamtype", kind)]).await.map(Some)
}

/// Returns the status for the client once the command ended, or `None` when the client
/// left first.
async fn run<R: AsyncRead + Unpin>(
    connection: &spdy::Connection,
    reader: websocket::Reader<R>,
    streams: Streams,
    frames: &mpsc::Sender<Bytes>,
    activity: &Activity,
) -> Option<Value> {
    // The order the runtime's server expects of a v4 client.
    let opened = async {
        let error = connection.open(&[("streamtype", "error")]).await?;
        let stdin = open(connection, streams.stdin, "stdin").await?;
        let stdout = open(connection, streams.stdout, "stdout").await?;
        let stderr = open(connection, streams.stderr && !streams.tty, "stderr").await?;
        let resize = open(connection, streams.tty, "resize").await?;
        Ok::<_, spdy::Error>((error, stdin, stdout, stderr, resize))
    };
    let (error, stdin, stdout, stderr, resize) = match opened.await {
        Ok(opened) => opened,
        Err(error) => return Some(internal_error(&error.to_string())),
    };
    let (stdin, _stdin_end) = stdin.unzip();
    let (resize, _resize_end) = resize.unzip();
    let inputs = Inputs { stdin, resize };
    let outputs = async {
        let (status, (), ()) = tokio::join!(
            read_status(error.1),
            pump(stdout.map(|(_, recv)| recv), STDOUT, frames),
            pump(stderr.map(|(_, recv)| recv), STDERR, frames),
        );
        status
    };
    tokio::select! {
        status = outputs => Some(status),
        () = read_client(reader, inputs, frames, activity) => None,
    }
}

/// Runs one session on `client`, a connection that just completed the WebSocket
/// handshake for [`PROTOCOL_V5`]. `runtime` yields the connection to the runtime's
/// streaming server after its upgrade to SPDY with [`SPDY_PROTOCOL_V4`]. The session ends
/// when the command does, when the client leaves, or after `idle` without traffic.
pub(crate) async fn translate<C, S, E>(
    client: C,
    runtime: impl Future<Output = Result<S, E>>,
    streams: Streams,
    idle: Duration,
) where
    C: AsyncRead + AsyncWrite + Unpin,
    S: AsyncRead + AsyncWrite + Send + 'static,
    E: std::fmt::Display,
{
    let activity = &Activity::new();
    let (client_read, client_write) = tokio::io::split(client);
    let (frames, frame_queue) = mpsc::channel(OUTBOUND_FRAMES);
    let writer = write_client(client_write, frame_queue, activity);

    let session = async move {
        // An empty message on the lowest output channel tells the client the server is ready.
        let first = if streams.stdout {
            STDOUT
        } else if streams.stderr {
            STDERR
        } else {
            ERROR
        };
        if frames.send(message(first, &[])).await.is_err() {
            return;
        }
        let status = match runtime.await {
            Ok(io) => {
                let (connection, driver) = spdy::Connection::start(io, spdy::Config::default());
                let mut driver = pin!(driver);
                let reader = websocket::Reader::new(client_read);
                let mut session = pin!(run(&connection, reader, streams, &frames, activity));
                let mut driving = true;
                loop {
                    tokio::select! {
                        status = &mut session => break status,
                        _ = &mut driver, if driving => driving = false,
                    }
                }
            }
            Err(error) => Some(internal_error(&error.to_string())),
        };
        if let Some(status) = status {
            let _ = frames
                .send(message(ERROR, status.to_string().as_bytes()))
                .await;
        }
        let mut close = BytesMut::new();
        websocket::close(&mut close, websocket::CLOSE_NORMAL);
        let _ = frames.send(close.freeze()).await;
    };
    let finish = async {
        let mut writer = pin!(writer);
        tokio::select! {
            () = session => {}
            () = &mut writer => return,
        }
        let _ = tokio::time::timeout(LINGER, writer).await;
    };
    tokio::select! {
        () = finish => {}
        () = activity.idle(idle) => {}
    }
}
