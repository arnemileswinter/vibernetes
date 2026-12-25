//! A byte stream served over WebSocket: what a client that cannot read a streamed
//! response body, a browser for one, asks for instead. Every chunk is one message; the
//! client's own messages are ignored.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use bytes::{BufMut, Bytes, BytesMut};
use http::header::{
    CONNECTION, SEC_WEBSOCKET_ACCEPT, SEC_WEBSOCKET_KEY, SEC_WEBSOCKET_PROTOCOL, UPGRADE,
};
use http::request::Parts;
use http::{HeaderMap, HeaderValue, Response, StatusCode};
use http_body_util::BodyExt;
use hyper::body::Incoming;
use hyper::upgrade::OnUpgrade;
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;
use v8s_api::status::Status;
use v8s_crypto::digest::sha1;

use super::proxy::has_token;
use crate::registry::node_identity::Withdrawal;
use crate::serve::{Body, empty};

const GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const BINARY: &str = "binary.k8s.io";
const BASE64: &str = "base64.binary.k8s.io";

const OP_TEXT: u8 = 1;
const OP_BINARY: u8 = 2;
const OP_CLOSE: u8 = 8;
const OP_PING: u8 = 9;
const OP_PONG: u8 = 10;
const CLOSE_NORMAL: u16 = 1000;
/// The longest payload of a control frame.
const MAX_CONTROL: u64 = 125;
/// Frames waiting to be written to the client.
const OUTBOUND_FRAMES: usize = 4;

pub(super) fn is_request(headers: &HeaderMap) -> bool {
    has_token(headers, &CONNECTION, "upgrade") && has_token(headers, &UPGRADE, "websocket")
}

/// How the bytes travel, by the subprotocol the client offered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Encoding {
    Binary,
    Base64,
}

/// The subprotocol to answer with, if any, and its encoding. A client that offers
/// none gets binary messages.
pub(super) fn negotiate(headers: &HeaderMap) -> Result<(Option<&'static str>, Encoding), Status> {
    let mut offered = headers
        .get_all(SEC_WEBSOCKET_PROTOCOL)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .map(str::trim)
        .filter(|protocol| !protocol.is_empty())
        .peekable();
    if offered.peek().is_none() {
        return Ok((None, Encoding::Binary));
    }
    offered
        .find_map(|protocol| match protocol {
            BINARY => Some((Some(BINARY), Encoding::Binary)),
            BASE64 => Some((Some(BASE64), Encoding::Base64)),
            _ => None,
        })
        .ok_or_else(|| {
            Status::bad_request("none of the offered WebSocket subprotocols is supported")
        })
}

pub(super) fn accept_key(headers: &HeaderMap) -> Result<String, Status> {
    let key = headers
        .get(SEC_WEBSOCKET_KEY)
        .map(|key| key.as_bytes().trim_ascii())
        .filter(|key| STANDARD.decode(key).is_ok_and(|nonce| nonce.len() == 16))
        .ok_or_else(|| Status::bad_request("missing or malformed Sec-WebSocket-Key"))?;
    let mut input = Vec::with_capacity(key.len() + GUID.len());
    input.extend_from_slice(key);
    input.extend_from_slice(GUID);
    Ok(STANDARD.encode(sha1(&input)))
}

fn frame(opcode: u8, payload: &[u8]) -> Bytes {
    let mut out = BytesMut::with_capacity(payload.len() + 10);
    out.put_u8(0x80 | opcode);
    match payload.len() {
        len @ 0..126 => out.put_u8(len as u8),
        len @ 126..=0xffff => {
            out.put_u8(126);
            out.put_u16(len as u16);
        }
        len => {
            out.put_u8(127);
            out.put_u64(len as u64);
        }
    }
    out.put_slice(payload);
    out.freeze()
}

pub(super) fn message(encoding: Encoding, data: &[u8]) -> Bytes {
    match encoding {
        Encoding::Binary => frame(OP_BINARY, data),
        Encoding::Base64 => frame(OP_TEXT, STANDARD.encode(data).as_bytes()),
    }
}

/// Sends `source` as messages, then the closing frame.
async fn copy(source: Option<Incoming>, encoding: Encoding, frames: &mpsc::Sender<Bytes>) {
    // An empty message tells the client that the stream is open.
    if frames.send(message(encoding, &[])).await.is_err() {
        return;
    }
    if let Some(mut source) = source {
        while let Some(Ok(part)) = source.frame().await {
            let Ok(data) = part.into_data() else {
                continue;
            };
            if !data.is_empty() && frames.send(message(encoding, &data)).await.is_err() {
                return;
            }
        }
    }
    let _ = frames
        .send(frame(OP_CLOSE, &CLOSE_NORMAL.to_be_bytes()))
        .await;
}

/// Reads past what the client sends until it closes or errs, answering its pings.
async fn ignore<R: AsyncRead + Unpin>(mut client: R, frames: &mpsc::Sender<Bytes>) {
    let mut scratch = [0; 4096];
    loop {
        let mut head = [0; 2];
        if client.read_exact(&mut head).await.is_err() {
            return;
        }
        let opcode = head[0] & 0x0f;
        let masked = head[1] & 0x80 != 0;
        let length = match head[1] & 0x7f {
            126 => client.read_u16().await.map(u64::from),
            127 => client.read_u64().await,
            length => Ok(u64::from(length)),
        };
        let Ok(mut length) = length else {
            return;
        };
        let control = opcode >= OP_CLOSE;
        if !masked || (control && length > MAX_CONTROL) {
            return;
        }
        let mut mask = [0; 4];
        if client.read_exact(&mut mask).await.is_err() {
            return;
        }
        let mut payload = Vec::new();
        while length > 0 {
            let size = length.min(scratch.len() as u64) as usize;
            if client.read_exact(&mut scratch[..size]).await.is_err() {
                return;
            }
            if opcode == OP_PING {
                payload.extend_from_slice(&scratch[..size]);
            }
            length -= size as u64;
        }
        match opcode {
            OP_CLOSE => return,
            OP_PING => {
                for (index, byte) in payload.iter_mut().enumerate() {
                    *byte ^= mask[index % 4];
                }
                if frames.send(frame(OP_PONG, &payload)).await.is_err() {
                    return;
                }
            }
            _ => {}
        }
    }
}

/// Runs one stream on a connection that completed the handshake, until `source` ends
/// or the client leaves.
pub(super) async fn serve<C>(client: C, source: Option<Incoming>, encoding: Encoding)
where
    C: AsyncRead + AsyncWrite + Unpin,
{
    let (reader, mut writer) = tokio::io::split(client);
    let (frames, mut queue) = mpsc::channel(OUTBOUND_FRAMES);
    let session = async move {
        tokio::select! {
            () = copy(source, encoding, &frames) => {}
            () = ignore(reader, &frames) => {}
        }
    };
    let written = async {
        while let Some(frame) = queue.recv().await {
            if writer.write_all(&frame).await.is_err() || writer.flush().await.is_err() {
                // Nothing reaches the client any more: the session ends on its next frame.
                queue.close();
                return;
            }
        }
        let _ = writer.shutdown().await;
    };
    tokio::join!(session, written);
}

/// Answers a WebSocket request with the switch of protocols and serves `source` on the
/// connection once the client has the answer. `hold` is kept until the stream is over.
pub(super) fn answer(
    parts: &Parts,
    source: Option<Incoming>,
    hold: impl Send + 'static,
) -> Result<Response<Body>, Status> {
    let Some(client) = parts.extensions.get::<OnUpgrade>().cloned() else {
        return Err(Status::bad_request(
            "unable to upgrade: the connection does not support it",
        ));
    };
    let (protocol, encoding) = negotiate(&parts.headers)?;
    let accept = HeaderValue::from_str(&accept_key(&parts.headers)?)
        .map_err(|_| Status::bad_request("malformed Sec-WebSocket-Key"))?;
    let mut answer = Response::new(empty());
    *answer.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
    let headers = answer.headers_mut();
    headers.insert(UPGRADE, HeaderValue::from_static("websocket"));
    headers.insert(CONNECTION, HeaderValue::from_static("Upgrade"));
    headers.insert(SEC_WEBSOCKET_ACCEPT, accept);
    if let Some(protocol) = protocol {
        headers.insert(SEC_WEBSOCKET_PROTOCOL, HeaderValue::from_static(protocol));
    }
    let withdrawals = [parts.extensions.get::<Withdrawal>().cloned(), None];
    super::spawn_session(parts.uri.path(), withdrawals, async move {
        let _hold = hold;
        if let Ok(client) = client.await {
            serve(TokioIo::new(client), source, encoding).await;
        }
    });
    Ok(answer)
}
