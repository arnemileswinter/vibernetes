use std::os::unix::fs::MetadataExt;
use std::path::Path;

/// Space and inodes a directory tree holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct DirectoryUsage {
    pub bytes: u64,
    pub inodes: u64,
}

/// Measures the tree at `root` as `du` does: allocated blocks, symbolic links not
/// followed, other filesystems mounted inside left out. What cannot be read counts as
/// nothing.
pub(crate) fn usage(root: &Path) -> DirectoryUsage {
    let mut total = DirectoryUsage::default();
    let Ok(metadata) = std::fs::symlink_metadata(root) else {
        return total;
    };
    let device = metadata.dev();
    total.bytes = metadata.blocks() * 512;
    total.inodes = 1;
    let mut pending = vec![root.to_path_buf()];
    while let Some(dir) = pending.pop() {
        for entry in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
            let Ok(metadata) = entry.metadata() else {
                continue;
            };
            if metadata.dev() != device {
                continue;
            }
            total.bytes += metadata.blocks() * 512;
            total.inodes += 1;
            if metadata.is_dir() {
                pending.push(entry.path());
            }
        }
    }
    total
}
