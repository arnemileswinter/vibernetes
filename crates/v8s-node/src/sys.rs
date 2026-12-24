//! The one place where the agent makes system calls that std does not offer.

use std::io;
use std::path::Path;

/// Total size in bytes of the filesystem holding `path`.
pub(crate) fn filesystem_capacity(path: &Path) -> io::Result<u64> {
    let stat = rustix::fs::statvfs(path)?;
    Ok(stat.f_blocks.saturating_mul(stat.f_frsize))
}
