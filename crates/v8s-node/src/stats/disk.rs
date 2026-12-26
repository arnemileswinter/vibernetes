use std::collections::HashSet;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// How many files with several names are remembered while a tree is measured.
const MAX_LINKED: usize = 65_536;
/// How many directories a walk has open, one per level. What is deeper is walked later.
const MAX_OPEN: usize = 64;
/// How much a walk remembers of what it is to do later.
const MAX_LATER_BYTES: usize = 2 * 1024 * 1024;
/// How often a walk tells what it has found.
const TELL_EVERY: u64 = 1024;

/// Space and inodes a directory tree holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct DirectoryUsage {
    pub bytes: u64,
    pub inodes: u64,
}

pub(super) fn sum(usages: impl Iterator<Item = DirectoryUsage>) -> DirectoryUsage {
    usages.fold(DirectoryUsage::default(), |sum, usage| DirectoryUsage {
        bytes: sum.bytes + usage.bytes,
        inodes: sum.inodes + usage.inodes,
    })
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
    usage_while(root, |_| true).0
}

/// As [`usage`], as long as `wanted` says so when it is told what was found so far. Also
/// whether that is all: not when it ended early or had to leave directories out.
pub(crate) fn usage_while(
    root: &Path,
    wanted: impl FnMut(DirectoryUsage) -> bool,
) -> (DirectoryUsage, bool) {
    measure(root, MAX_LINKED, MAX_LATER_BYTES, wanted)
}

fn measure(
    root: &Path,
    max_linked: usize,
    max_later: usize,
    mut wanted: impl FnMut(DirectoryUsage) -> bool,
) -> (DirectoryUsage, bool) {
    let mut total = DirectoryUsage::default();
    let Ok(metadata) = std::fs::symlink_metadata(root) else {
        return (total, true);
    };
    let device = metadata.dev();
    total.bytes = metadata.blocks() * 512;
    total.inodes = 1;
    let mut linked = Linked {
        inodes: HashSet::new(),
        room: max_linked,
    };
    let size = |path: &PathBuf| path.as_os_str().len() + size_of::<PathBuf>();
    let mut later = vec![root.to_path_buf()];
    let mut later_bytes = size(&later[0]);
    let mut whole = true;
    while let Some(dir) = later.pop() {
        later_bytes -= size(&dir);
        let mut open = Vec::from_iter(std::fs::read_dir(dir));
        while let Some(entries) = open.last_mut() {
            let Some(entry) = entries.next() else {
                open.pop();
                continue;
            };
            let Ok((metadata, entry)) = entry.and_then(|entry| Ok((entry.metadata()?, entry)))
            else {
                continue;
            };
            if metadata.dev() != device || !linked.is_new(&metadata) {
                continue;
            }
            total.bytes += metadata.blocks() * 512;
            total.inodes += 1;
            if total.inodes.is_multiple_of(TELL_EVERY) && !wanted(total) {
                return (total, false);
            }
            if !metadata.is_dir() {
                continue;
            }
            let path = entry.path();
            if open.len() < MAX_OPEN {
                open.extend(std::fs::read_dir(path));
            } else if later_bytes + size(&path) <= max_later {
                later_bytes += size(&path);
                later.push(path);
            } else {
                whole = false;
            }
        }
    }
    (total, whole)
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
        assert_eq!(measure(&root, 1, 0, |_| true).0.inodes, 5);
        assert_eq!(measure(&root, 0, 0, |_| true).0.inodes, 4);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn many_and_deep_directories_are_all_counted_in_bounded_memory() {
        let root = std::env::temp_dir().join(format!("v8s-deep-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for number in 0..3000 {
            std::fs::create_dir_all(root.join(format!("wide/{number}"))).unwrap();
        }
        let mut deep = root.join("deep");
        for _ in 1..MAX_OPEN * 2 {
            deep.push("d");
        }
        for name in ["a", "b", "c"] {
            std::fs::create_dir_all(deep.join(name)).unwrap();
        }
        let all = 1 + 3001 + 2 * MAX_OPEN as u64 + 3;
        let mut told = 0;
        let (total, whole) = usage_while(&root, |_| {
            told += 1;
            true
        });
        assert_eq!((total.inodes, whole, told), (all, true, 3));

        // Wide directories need no room; what is too deep is left out, and that is told.
        let (total, whole) = measure(&root, 0, 0, |_| true);
        assert_eq!((total.inodes, whole), (all - MAX_OPEN as u64 - 3, false));

        let (total, whole) = usage_while(&root, |_| false);
        assert_eq!((total.inodes, whole), (TELL_EVERY, false));
        std::fs::remove_dir_all(&root).unwrap();
    }
}
