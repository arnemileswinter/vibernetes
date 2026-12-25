//! Reads a container log file in the CRI format the runtime writes:
//! `<RFC 3339 time> <stdout|stderr> <P|F>[:tag…] <content>`, one record per line, where
//! `P` marks a piece of a line that continues in the next record.

use std::future::Future;
use std::io::{self, SeekFrom};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use bytes::{BufMut, Bytes, BytesMut};
use k8s_openapi::jiff::Timestamp;
use tokio::fs::File;
use tokio::io::{AsyncReadExt, AsyncSeekExt};
use tokio::sync::mpsc;
use tokio::time::Instant;

use crate::sys;

/// Bytes read from the file at a time, and the size at which output is handed on.
const BLOCK: usize = 16 * 1024;
/// A record longer than this is dropped; the runtime splits lines well below it.
const MAX_RECORD: usize = 256 * 1024;
/// How often a followed file is looked at for new content and rotation.
const POLL: Duration = Duration::from_millis(250);
/// How often a follower asks whether the container still runs.
const RUNNING_CHECK: Duration = Duration::from_secs(1);

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct Options {
    pub follow: bool,
    pub tail_lines: Option<u64>,
    /// Records older than this are left out.
    pub since: Option<Timestamp>,
    pub timestamps: bool,
    pub limit_bytes: Option<u64>,
}

struct Record<'a> {
    time: &'a str,
    /// Without the line end when the record is a piece of a longer line.
    content: &'a [u8],
}

fn parse(line: &[u8]) -> Option<(Record<'_>, Timestamp)> {
    let mut fields = line.splitn(4, |b| *b == b' ');
    let time = std::str::from_utf8(fields.next()?).ok()?;
    let timestamp: Timestamp = time.parse().ok()?;
    if !matches!(fields.next()?, b"stdout" | b"stderr") {
        return None;
    }
    let tags = fields.next()?;
    let mut content = fields.next()?;
    let partial = tags.split(|b| *b == b':').next() == Some(b"P");
    if partial && let Some(rest) = content.strip_suffix(b"\n") {
        content = rest;
    }
    let record = Record { time, content };
    Some((record, timestamp))
}

/// Writes `time` with nine fractional digits, as upstream prints log timestamps.
fn put_timestamp(time: &str, out: &mut BytesMut) {
    let (seconds, rest) = time.split_at(time.len().min(19));
    let zone_at = rest
        .find(|c: char| c != '.' && !c.is_ascii_digit())
        .unwrap_or(rest.len());
    let (fraction, zone) = rest.split_at(zone_at);
    let digits = fraction.strip_prefix('.').unwrap_or("");
    out.put_slice(seconds.as_bytes());
    out.put_u8(b'.');
    out.put_slice(digits.as_bytes());
    out.put_bytes(b'0', 9usize.saturating_sub(digits.len()));
    match zone {
        "z" | "+00:00" | "-00:00" => out.put_u8(b'Z'),
        zone => out.put_slice(zone.as_bytes()),
    }
    out.put_u8(b' ');
}

enum Written {
    /// The record was not in the log format.
    Unreadable,
    Record,
    /// The byte limit is reached.
    Limit,
}

struct Writer<'a> {
    options: &'a Options,
    out: &'a mpsc::Sender<Bytes>,
    pending: BytesMut,
    remain: u64,
    at_line_start: bool,
}

impl Writer<'_> {
    fn record(&mut self, line: &[u8]) -> Written {
        let Some((record, timestamp)) = parse(line) else {
            return Written::Unreadable;
        };
        if self.options.since.is_some_and(|since| timestamp < since) {
            return Written::Record;
        }
        let at_line_start = std::mem::replace(
            &mut self.at_line_start,
            record.content.last().is_none_or(|b| *b == b'\n'),
        );
        let before = self.pending.len();
        if self.options.timestamps && at_line_start {
            put_timestamp(record.time, &mut self.pending);
        }
        self.pending.put_slice(record.content);
        let written = (self.pending.len() - before) as u64;
        if written >= self.remain {
            self.pending.truncate(before + self.remain as usize);
            self.remain = 0;
            return Written::Limit;
        }
        self.remain -= written;
        Written::Record
    }

    /// Returns whether the receiver still listens.
    async fn flush(&mut self) -> bool {
        self.pending.is_empty() || self.out.send(self.pending.split().freeze()).await.is_ok()
    }
}

/// Where to start reading so that the last `lines` lines follow; a trailing piece
/// without a line end does not count.
async fn tail_start(file: &mut File, lines: Option<u64>) -> io::Result<u64> {
    let Some(lines) = lines else {
        return Ok(0);
    };
    let size = file.seek(SeekFrom::End(0)).await?;
    let mut block = vec![0; 4096];
    let mut right = size;
    let mut left = size;
    let mut count = 0u64;
    while right > 0 && count <= lines {
        left = right.saturating_sub(block.len() as u64);
        block.truncate((right - left) as usize);
        file.seek(SeekFrom::Start(left)).await?;
        file.read_exact(&mut block).await?;
        count += block.iter().filter(|b| **b == b'\n').count() as u64;
        right = left;
    }
    let mut position = 0;
    if count > lines {
        for _ in 0..count - lines {
            let line_end = block[position..].iter().position(|b| *b == b'\n');
            position += line_end.map_or(block.len() - position, |i| i + 1);
        }
    }
    Ok(left + position as u64)
}

/// Where the log of a container is.
pub(crate) struct LogPath {
    pub logs_dir: PathBuf,
    pub path: PathBuf,
}

impl LogPath {
    /// Opens the log after making sure that it lies below the log directory once every
    /// symbolic link is resolved.
    pub(crate) async fn open(&self) -> io::Result<File> {
        let (logs_dir, path) = (self.logs_dir.clone(), self.path.clone());
        tokio::task::spawn_blocking(move || sys::open_regular(&sys::pin_inside(&logs_dir, &path)?))
            .await
            .map_err(io::Error::other)?
            .map(File::from_std)
    }
}

async fn replaced(path: &Path, file: &File) -> bool {
    let (Ok(current), Ok(open)) = (tokio::fs::metadata(path).await, file.metadata().await) else {
        return false;
    };
    (current.dev(), current.ino()) != (open.dev(), open.ino())
}

/// Sends the log in `file`, opened from `log`, to `out` as `options` select it. With
/// `follow` it goes on, across rotation of the file, until `running` reports that the
/// container stopped or the receiver of `out` is dropped.
pub(crate) async fn read<F, Fut>(
    mut file: File,
    log: &LogPath,
    options: &Options,
    running: F,
    out: &mpsc::Sender<Bytes>,
) -> io::Result<()>
where
    F: Fn() -> Fut,
    Fut: Future<Output = bool>,
{
    let start = tail_start(&mut file, options.tail_lines).await?;
    file.seek(SeekFrom::Start(start)).await?;

    let mut writer = Writer {
        options,
        out,
        pending: BytesMut::new(),
        remain: options.limit_bytes.unwrap_or(u64::MAX),
        at_line_start: true,
    };
    // Without follow, a tail also bounds the number of records read from its start.
    let mut left = options.tail_lines.filter(|_| !options.follow);
    let mut buffer = BytesMut::with_capacity(BLOCK);
    let mut skipping = false;
    let mut container_runs = true;
    let mut checked: Option<Instant> = None;
    loop {
        while let Some(end) = buffer.iter().position(|b| *b == b'\n') {
            let line = buffer.split_to(end + 1);
            if std::mem::take(&mut skipping) {
                continue;
            }
            if left == Some(0) {
                break;
            }
            match writer.record(&line) {
                Written::Unreadable => {}
                Written::Record => left = left.map(|n| n - 1),
                Written::Limit => {
                    writer.flush().await;
                    return Ok(());
                }
            }
            if writer.pending.len() >= BLOCK && !writer.flush().await {
                return Ok(());
            }
        }
        if left == Some(0) {
            writer.flush().await;
            return Ok(());
        }
        if buffer.len() > MAX_RECORD {
            buffer.clear();
            skipping = true;
        }
        buffer.reserve(BLOCK);
        if file.read_buf(&mut buffer).await? > 0 {
            continue;
        }

        if !options.follow {
            if !buffer.is_empty() && !skipping {
                writer.record(&buffer);
            }
            writer.flush().await;
            return Ok(());
        }
        if !writer.flush().await || !container_runs {
            return Ok(());
        }
        if checked.is_none_or(|at| at.elapsed() >= RUNNING_CHECK) {
            checked = Some(Instant::now());
            if !running().await {
                // What the container wrote last is read before the end.
                container_runs = false;
                continue;
            }
        }
        if replaced(&log.path, &file).await
            && let Ok(next) = log.open().await
        {
            file = next;
            buffer.clear();
            skipping = false;
            continue;
        }
        tokio::select! {
            () = tokio::time::sleep(POLL) => {}
            () = out.closed() => return Ok(()),
        }
    }
}
