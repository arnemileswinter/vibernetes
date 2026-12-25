//! Keeps container logs bounded: a log that outgrew its size is moved aside, the runtime
//! opens a new one, and the older ones are compressed and counted.

use std::fs::OpenOptions;
use std::io::{self, Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use k8s_openapi::jiff::Timestamp;
use miniz_oxide::deflate::core::{CompressorOxide, create_comp_flags_from_zip_params};
use miniz_oxide::deflate::stream::deflate;
use miniz_oxide::{MZFlush, MZStatus};

use crate::cri::{Runtime, v1};
use crate::{Clock, Config, supervision, sys};

pub(crate) const PERIOD: Duration = Duration::from_secs(10);
const COMPRESSED_SUFFIX: &str = ".gz";
const TEMPORARY_SUFFIX: &str = ".tmp";
const CHUNK: usize = 64 * 1024;

const CRC_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut index = 0u32;
    while index < 256 {
        let mut value = index;
        let mut bit = 0;
        while bit < 8 {
            value = if value & 1 == 1 {
                0xEDB8_8320 ^ (value >> 1)
            } else {
                value >> 1
            };
            bit += 1;
        }
        table[index as usize] = value;
        index += 1;
    }
    table
};

fn crc32(state: u32, data: &[u8]) -> u32 {
    data.iter().fold(state, |crc, byte| {
        CRC_TABLE[usize::from(crc.to_le_bytes()[0] ^ byte)] ^ (crc >> 8)
    })
}

/// Writes `source` to the new file `target` as a gzip file, a chunk at a time. Neither may
/// be a symbolic link, which whoever can write to the log directory could put there.
fn gzip(source: &Path, target: &Path) -> io::Result<()> {
    let mut input = sys::open_regular(&sys::pin(source)?)?;
    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(input.metadata()?.permissions().mode())
        .open(target)?;
    // Magic, deflate, no flags, no time, no extra flags, unknown system.
    output.write_all(&[0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 255])?;
    let mut compressor = CompressorOxide::new(create_comp_flags_from_zip_params(6, -15, 0));
    let mut read = vec![0u8; CHUNK];
    let mut written = vec![0u8; CHUNK];
    let (mut crc, mut size) = (!0u32, 0u32);
    loop {
        let filled = input.read(&mut read)?;
        crc = crc32(crc, &read[..filled]);
        // Gzip stores the size modulo 2^32; a chunk always fits.
        size = size.wrapping_add(u32::try_from(filled).unwrap_or(0));
        let flush = if filled == 0 {
            MZFlush::Finish
        } else {
            MZFlush::None
        };
        let mut pending = &read[..filled];
        loop {
            let result = deflate(&mut compressor, pending, &mut written, flush);
            output.write_all(&written[..result.bytes_written])?;
            pending = &pending[result.bytes_consumed..];
            match result.status {
                Ok(MZStatus::StreamEnd) => {
                    output.write_all(&(!crc).to_le_bytes())?;
                    output.write_all(&size.to_le_bytes())?;
                    return output.sync_all();
                }
                Ok(_) if pending.is_empty() && flush == MZFlush::None => break,
                Ok(_) => {}
                Err(error) => return Err(io::Error::other(format!("deflate: {error:?}"))),
            }
        }
    }
}

/// The files next to `log` that are rotations of it, oldest first.
fn rotations(log: &Path) -> io::Result<Vec<PathBuf>> {
    let (Some(dir), Some(name)) = (log.parent(), log.file_name().and_then(|n| n.to_str())) else {
        return Ok(Vec::new());
    };
    let prefix = format!("{name}.");
    let mut found: Vec<PathBuf> = std::fs::read_dir(dir)?
        .flatten()
        .filter(|entry| entry.file_name().to_string_lossy().starts_with(&prefix))
        .map(|entry| entry.path())
        .collect();
    found.sort();
    Ok(found)
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

fn has_suffix(path: &Path, suffix: &str) -> bool {
    path.as_os_str().to_string_lossy().ends_with(suffix)
}

/// Clears leftovers of interrupted rotations, removes the oldest rotations beyond the
/// number kept and compresses the rest.
fn prepare(log: &Path, max_files: u32) -> io::Result<()> {
    let all = rotations(log)?;
    let mut kept = Vec::with_capacity(all.len());
    for rotation in &all {
        // A temporary file never got complete; a plain file whose compressed twin
        // exists was not removed after compressing.
        let unused = has_suffix(rotation, TEMPORARY_SUFFIX)
            || (!has_suffix(rotation, COMPRESSED_SUFFIX)
                && all.contains(&with_suffix(rotation, COMPRESSED_SUFFIX)));
        if unused {
            std::fs::remove_file(rotation)?;
        } else {
            kept.push(rotation.clone());
        }
    }
    // The current log and the one about to be rotated count as files too.
    let max_rotated = usize::try_from(max_files.saturating_sub(2)).unwrap_or(usize::MAX);
    let excess = kept.len().saturating_sub(max_rotated);
    for rotation in kept.drain(..excess) {
        std::fs::remove_file(rotation)?;
    }
    for rotation in kept {
        if has_suffix(&rotation, COMPRESSED_SUFFIX) {
            continue;
        }
        let temporary = with_suffix(&rotation, TEMPORARY_SUFFIX);
        let compressed = gzip(&rotation, &temporary)
            .and_then(|()| std::fs::rename(&temporary, with_suffix(&rotation, COMPRESSED_SUFFIX)));
        if let Err(error) = compressed {
            let _ = std::fs::remove_file(&temporary);
            return Err(error);
        }
        std::fs::remove_file(&rotation)?;
    }
    Ok(())
}

pub(crate) struct LogRotator<R> {
    runtime: Arc<R>,
    clock: Clock,
    logs_dir: PathBuf,
    max_size: u64,
    max_files: u32,
}

impl<R: Runtime> LogRotator<R> {
    pub(crate) fn new(runtime: Arc<R>, clock: Clock, config: &Config) -> Self {
        Self {
            runtime,
            clock,
            logs_dir: config.pod_logs_dir.clone(),
            max_size: config.container_log_max_size_bytes,
            max_files: config.container_log_max_files,
        }
    }

    /// `log` is a path through `dir`.
    async fn rotate(&self, id: &str, dir: &Arc<OwnedFd>, log: &Path) -> io::Result<()> {
        let (held, path, max_files) = (dir.clone(), log.to_owned(), self.max_files);
        tokio::task::spawn_blocking(move || {
            let prepared = prepare(&path, max_files);
            drop(held);
            prepared
        })
        .await
        .map_err(io::Error::other)??;
        let stamp = Timestamp::from_second(self.clock.unix_seconds())
            .unwrap_or(Timestamp::UNIX_EPOCH)
            .strftime("%Y%m%d-%H%M%S");
        let rotated = with_suffix(log, &format!(".{stamp}"));
        std::fs::rename(log, &rotated)?;
        if let Err(error) = self.runtime.reopen_container_log(id).await {
            // The runtime still writes to the file it has open: give it its name back.
            let _ = std::fs::rename(&rotated, log);
            return Err(io::Error::other(error.message));
        }
        Ok(())
    }

    async fn check(&self, container: &v1::Container) -> io::Result<()> {
        let status = self
            .runtime
            .container_status(&container.id)
            .await
            .map_err(|e| io::Error::other(e.message))?;
        if status.log_path.is_empty() {
            return Ok(());
        }
        let place = sys::Place::of(&self.logs_dir, Path::new(&status.log_path))?;
        // Held open: whoever can write to the log directory could put a link on the way.
        let look = || -> io::Result<(OwnedFd, PathBuf, u64)> {
            let (dir, log) = place.through_parent()?;
            let size = std::fs::symlink_metadata(&log)?.len();
            Ok((dir, log, size))
        };
        let (dir, log, size) = match look() {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                self.runtime
                    .reopen_container_log(&container.id)
                    .await
                    .map_err(|e| io::Error::other(e.message))?;
                look()?
            }
            found => found?,
        };
        if size < self.max_size {
            return Ok(());
        }
        self.rotate(&container.id, &Arc::new(dir), &log).await
    }

    /// One pass over the logs of the running containers.
    pub(crate) async fn rotate_all(&self) {
        let running = v1::ContainerFilter {
            state: Some(v1::ContainerStateValue {
                state: v1::ContainerState::ContainerRunning.into(),
            }),
            ..v1::ContainerFilter::default()
        };
        let Ok(containers) = self.runtime.list_containers(Some(running)).await else {
            return;
        };
        for container in containers {
            let checking = self.check(&container);
            let checked = supervision::contained("log rotation", &container.id, checking).await;
            if let Some(Err(error)) = checked {
                tracing::warn!(%error, container = %container.id, "log rotation failed");
            }
        }
    }

    pub(crate) async fn run(self) {
        loop {
            tokio::time::sleep(PERIOD).await;
            self.rotate_all().await;
        }
    }
}

#[cfg(test)]
mod tests;
