//! Byte pass-through between two upgraded connections, with an idle limit.

use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::watch;
use tokio::time::Instant;

/// Bytes held per direction.
const BUFFER: usize = 16 * 1024;

async fn copy<R, W>(mut from: R, mut to: W, moved: &watch::Sender<Instant>) -> std::io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buffer = vec![0; BUFFER];
    loop {
        let read = from.read(&mut buffer).await?;
        if read == 0 {
            return to.shutdown().await;
        }
        to.write_all(&buffer[..read]).await?;
        to.flush().await?;
        moved.send_replace(Instant::now());
    }
}

/// Copies both ways until one side finished or failed, or `idle` passed without a byte
/// in either direction. Ending with the first side to finish is what clients of the
/// streaming protocols rely on to notice that the other end is gone.
pub(super) async fn splice<A, B>(a: A, b: B, idle: Duration)
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let (moved, mut last) = watch::channel(Instant::now());
    let (a_read, a_write) = tokio::io::split(a);
    let (b_read, b_write) = tokio::io::split(b);
    let quiet = async {
        loop {
            let deadline = *last.borrow_and_update() + idle;
            if Instant::now() >= deadline {
                return;
            }
            tokio::time::sleep_until(deadline).await;
        }
    };
    tokio::select! {
        _ = copy(a_read, b_write, &moved) => {}
        _ = copy(b_read, a_write, &moved) => {}
        () = quiet => {}
    }
}
