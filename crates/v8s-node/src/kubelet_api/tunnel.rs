//! Port forwarding for clients that carry SPDY inside WebSocket
//! (`SPDY/3.1+portforward.k8s.io`): the payload of every binary message is a piece of the
//! SPDY byte stream, which goes to the runtime's streaming server as it is.

use std::pin::pin;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;

use super::splice::Activity;
use super::websocket::{self, Incoming};

pub(crate) const PROTOCOL_PREFIX: &str = "SPDY/3.1+";

/// Time the runtime gets to finish after the client closed.
const LINGER: Duration = Duration::from_secs(10);

/// The SPDY protocols a tunnelling client offers, without the prefix.
pub(crate) fn offered<'a>(protocols: impl Iterator<Item = &'a str>) -> Vec<&'a str> {
    protocols
        .filter(|protocol| protocol.ends_with(".k8s.io"))
        .filter_map(|protocol| protocol.strip_prefix(PROTOCOL_PREFIX))
        .collect()
}

/// Carries `client`, after its WebSocket handshake, to `runtime`, after its SPDY upgrade.
pub(crate) async fn tunnel<C, S>(client: C, runtime: S, idle: Duration)
where
    C: AsyncRead + AsyncWrite + Unpin,
    S: AsyncRead + AsyncWrite + Unpin,
{
    let activity = &Activity::new();
    let (client_read, mut client_write) = tokio::io::split(client);
    let (mut runtime_read, mut runtime_write) = tokio::io::split(runtime);
    let (frames, mut frame_queue) = mpsc::channel::<Bytes>(2);

    let inbound = async {
        let mut reader = websocket::Reader::new(client_read);
        loop {
            match reader.next().await {
                Ok(Incoming::Data {
                    binary: true, data, ..
                }) => {
                    if runtime_write.write_all(&data).await.is_err() {
                        break;
                    }
                    activity.touch();
                }
                Ok(Incoming::Ping(payload)) => {
                    let mut frame = BytesMut::new();
                    websocket::pong(&mut frame, &payload);
                    if frames.send(frame.freeze()).await.is_err() {
                        break;
                    }
                }
                Ok(Incoming::Pong) => {}
                // Text has no place in the tunnel.
                Ok(Incoming::Close(_) | Incoming::Data { .. }) | Err(_) => break,
            }
        }
        let _ = runtime_write.shutdown().await;
    };
    let outbound = async {
        let mut buffer = vec![0; websocket::BLOCK];
        let mut head = BytesMut::with_capacity(16);
        loop {
            let read = tokio::select! {
                read = runtime_read.read(&mut buffer) => read.unwrap_or(0),
                Some(frame) = frame_queue.recv() => {
                    if client_write.write_all(&frame).await.is_err() {
                        return;
                    }
                    continue;
                }
            };
            if read == 0 {
                break;
            }
            head.clear();
            websocket::binary_head(&mut head, read);
            let written = async {
                client_write.write_all(&head).await?;
                client_write.write_all(&buffer[..read]).await?;
                client_write.flush().await
            };
            if written.await.is_err() {
                return;
            }
            activity.touch();
        }
        head.clear();
        websocket::close(&mut head, websocket::CLOSE_NORMAL);
        let _ = client_write.write_all(&head).await;
        let _ = client_write.shutdown().await;
    };
    let both = async {
        let mut outbound = pin!(outbound);
        tokio::select! {
            () = inbound => {}
            () = &mut outbound => return,
        }
        let _ = tokio::time::timeout(LINGER, outbound).await;
    };
    tokio::select! {
        () = both => {}
        () = activity.idle(idle) => {}
    }
}
