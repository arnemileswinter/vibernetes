use std::collections::HashSet;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

/// How many files with several names are remembered while a tree is measured.
const MAX_LINKED: usize = 65_536;

/// Space and inodes a directory tree holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct DirectoryUsage {
    pub bytes: u64,
    pub inodes: u64,
}

/// The files met so far that have more than one name.
struct Linked {
    inodes: HashSet<u64>,
    room: usize,
}

impl Linked {
    /// Whether the file counts: at its first name only. Without room to remember it, it
    /// does not count at all, since too much would get a pod evicted.
    fn is_new(&mut self, metadata: &std::fs::Metadata) -> bool {
        if metadata.is_dir() || metadata.nlink() < 2 {
            return true;
        }
        self.inodes.len() < self.room && self.inodes.insert(metadata.ino())
    }
}

/// Measures the tree at `root` as `du` does: allocated blocks, a file with several names
/// once, symbolic links not followed, other filesystems mounted inside left out. What
/// cannot be read counts as nothing.
pub(crate) fn usage(root: &Path) -> DirectoryUsage {
    usage_while(root, |_| true)
}

/// As [`usage`], as long as `wanted` says so when it is told what was found so far.
pub(crate) fn usage_while(
    root: &Path,
    wanted: impl FnMut(DirectoryUsage) -> bool,
) -> DirectoryUsage {
    measure(root, MAX_LINKED, wanted)
}

fn measure(
    root: &Path,
    max_linked: usize,
    mut wanted: impl FnMut(DirectoryUsage) -> bool,
) -> DirectoryUsage {
    let mut total = DirectoryUsage::default();
    let Ok(metadata) = std::fs::symlink_metadata(root) else {
        return total;
    };
    let device = metadata.dev();
    total.bytes = metadata.blocks() * 512;
    total.inodes = 1;
    let mut linked = Linked {
        inodes: HashSet::new(),
        room: max_linked,
    };
    let mut pending = vec![root.to_path_buf()];
    while let Some(dir) = pending.pop() {
        if !wanted(total) {
            break;
        }
        for entry in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
            let Ok(metadata) = entry.metadata() else {
                continue;
            };
            if metadata.dev() != device || !linked.is_new(&metadata) {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_with_several_names_counts_once() {
        let root = std::env::temp_dir().join(format!("v8s-linked-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("store")).unwrap();
        std::fs::create_dir_all(root.join("copy")).unwrap();
        for name in ["a", "b", "c"] {
            std::fs::write(root.join("store").join(name), vec![1; 100_000]).unwrap();
        }
        let before = usage(&root);
        assert_eq!(before.inodes, 6);
        assert!(before.bytes >= 300_000);

        for name in ["a", "b"] {
            for link in ["1", "2", "3"] {
                let link = root.join("copy").join(format!("{name}{link}"));
                std::fs::hard_link(root.join("store").join(name), link).unwrap();
            }
        }
        assert_eq!(usage(&root).inodes, 6);
        assert!(usage(&root).bytes < before.bytes + 100_000);

        // Beyond what is remembered such a file is left out rather than counted again.
        assert_eq!(measure(&root, 1, |_| true).inodes, 5);
        assert_eq!(measure(&root, 0, |_| true).inodes, 4);
        std::fs::remove_dir_all(&root).unwrap();
    }
}
