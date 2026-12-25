//! SPDY/3.1 client for the runtime's streaming server: multiplexed byte streams over one
//! connection that was upgraded from HTTP/1.1.
//!
//! Public surface: [`Connection::start`] takes the upgraded connection and returns the
//! handle and the future that drives it; [`Connection::open`] creates a stream and
//! returns its two halves, [`SendStream`] and [`RecvStream`].
//!
//! Flow control is by transport backpressure. The only peer, the CRI streaming server,
//! never sends WINDOW_UPDATE and reads a connection no faster than its slowest stream is
//! consumed; a sender that honoured the 64 KiB initial window would stall for good. This
//! side does the same when receiving: a stream buffers a fixed number of chunks and the
//! connection is not read while one of them is full. Window updates are still sent for
//! what was consumed, which a peer that does count needs.

mod connection;
mod dictionary;
mod frame;
mod headers;
#[cfg(test)]
pub(crate) mod tests;

pub use connection::{Config, Connection, Error, RecvStream, SendStream};
