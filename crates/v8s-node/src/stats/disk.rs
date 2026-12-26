use std::collections::HashSet;
use std::io::ErrorKind;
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

/// How much of a tree was measured. What was found is the least it holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub(crate) enum Extent {
    #[default]
    Whole,
    /// The walk ended early, or something could not be read.
    Part,
    /// It has more or deeper directories than a walk can follow.
    Unmeasurable,
}

impl Extent {
    fn after(error: &std::io::Error) -> Self {
        if error.kind() == ErrorKind::NotFound {
            Self::Whole
        } else if error.raw_os_error() == Some(rustix::io::Errno::NAMETOOLONG.raw_os_error()) {
            Self::Unmeasurable
        } else {
            Self::Part
        }
    }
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
    usage_while(root, |_, _| true).0
}

/// As [`usage`], as long as `wanted` says so when it is told what was found so far, and how
/// much of the tree that is.
pub(crate) fn usage_while(
    root: &Path,
    wanted: impl FnMut(DirectoryUsage, Extent) -> bool,
) -> (DirectoryUsage, Extent) {
    measure(root, MAX_LINKED, MAX_LATER_BYTES, wanted)
}

fn measure(
    root: &Path,
    max_linked: usize,
    max_later: usize,
    mut wanted: impl FnMut(DirectoryUsage, Extent) -> bool,
) -> (DirectoryUsage, Extent) {
    let mut total = DirectoryUsage::default();
    let metadata = match std::fs::symlink_metadata(root) {
        Ok(metadata) => metadata,
        Err(error) => return (total, Extent::after(&error)),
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
    let mut open: Vec<std::fs::ReadDir> = Vec::new();
    let mut extent = Extent::Whole;
    let (mut told, mut tell_at) = (extent, TELL_EVERY);
    loop {
        if extent > told || total.inodes >= tell_at {
            (told, tell_at) = (extent, total.inodes + TELL_EVERY);
            if !wanted(total, extent) {
                return (total, extent.max(Extent::Part));
            }
        }
        let dir = if let Some(entries) = open.last_mut() {
            let Some(entry) = entries.next() else {
                open.pop();
                continue;
            };
            let (metadata, entry) = match entry.and_then(|entry| Ok((entry.metadata()?, entry))) {
                Ok(found) => found,
                Err(error) => {
                    extent = extent.max(Extent::after(&error));
                    continue;
                }
            };
            if metadata.dev() != device || !linked.is_new(&metadata) {
                continue;
            }
            total.bytes += metadata.blocks() * 512;
            total.inodes += 1;
            if !metadata.is_dir() {
                continue;
            }
            entry.path()
        } else if let Some(dir) = later.pop() {
            later_bytes -= size(&dir);
            dir
        } else {
            return (total, extent);
        };
        if open.len() < MAX_OPEN {
            match std::fs::read_dir(dir) {
                Ok(entries) => open.push(entries),
                Err(error) => extent = extent.max(Extent::after(&error)),
            }
        } else if later_bytes + size(&dir) <= max_later {
            later_bytes += size(&dir);
            later.push(dir);
        } else {
            extent = Extent::Unmeasurable;
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use rustix::fs::{AtFlags, Mode, OFlags, mkdirat, openat, statat};

    use super::*;

    /// Makes directories in `root` whose path is too long to be opened.
    pub(crate) fn make_too_long(root: &Path) {
        std::fs::create_dir_all(root).unwrap();
        let mut dir = rustix::fs::open(root, OFlags::DIRECTORY, Mode::empty()).unwrap();
        let name = "n".repeat(255);
        for _ in 0..17 {
            mkdirat(&dir, &*name, Mode::RWXU).unwrap();
            dir = openat(&dir, &*name, OFlags::DIRECTORY, Mode::empty()).unwrap();
        }
        assert!(statat(&dir, ".", AtFlags::empty()).is_ok());
    }

    #[test]
    fn too_many_or_too_deep_directories_cannot_be_measured() {
        let root = std::env::temp_dir().join(format!("v8s-shape-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let mut deep = root.join("wide");
        for _ in 1..MAX_OPEN {
            deep.push("d");
        }
        for number in 0..6000 {
            let name = format!("{number:0200}");
            std::fs::create_dir_all(deep.join(name)).unwrap();
        }
        let (found, extent) = usage_while(&root.join("wide"), |_, _| true);
        assert_eq!(extent, Extent::Unmeasurable);
        assert!(found.inodes > 6000, "the least it holds");

        make_too_long(&root.join("long"));
        let extent = usage_while(&root.join("long"), |_, _| true).1;
        assert_eq!(extent, Extent::Unmeasurable);
        // Who asks learns it at once.
        let mut heard = Vec::new();
        usage_while(&root.join("long"), |_, extent| {
            heard.push(extent);
            false
        });
        assert_eq!(heard, [Extent::Unmeasurable]);

        let gone = usage_while(&root.join("gone"), |_, _| true);
        assert_eq!(gone, (DirectoryUsage::default(), Extent::Whole));
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_tree_of_packages_is_measured_in_full() {
        let root = std::env::temp_dir().join(format!("v8s-packages-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let mut package = root.clone();
        let mut made = 1;
        for level in 0..20 {
            package.push("node_modules");
            package.push(format!("package-{level}"));
            for part in 0..50 {
                let dir = package.join(format!("part-{part}"));
                std::fs::create_dir_all(&dir).unwrap();
                for file in 0..200 {
                    std::fs::File::create(dir.join(format!("{file}.js"))).unwrap();
                }
            }
            made += 2 + 50 * 201;
        }
        let (found, extent) = usage_while(&root, |_, _| true);
        std::fs::remove_dir_all(&root).unwrap();
        assert_eq!((found.inodes, extent), (made, Extent::Whole));
    }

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
        assert_eq!(measure(&root, 1, 0, |_, _| true).0.inodes, 5);
        assert_eq!(measure(&root, 0, 0, |_, _| true).0.inodes, 4);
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
        let (total, extent) = usage_while(&root, |_, _| {
            told += 1;
            true
        });
        assert_eq!((total.inodes, extent, told), (all, Extent::Whole, 3));

        // Wide directories need no room; what is too deep is left out, and that is told.
        let (total, extent) = measure(&root, 0, 0, |_, _| true);
        assert_eq!(
            (total.inodes, extent),
            (all - MAX_OPEN as u64 - 3, Extent::Unmeasurable)
        );

        let (total, extent) = usage_while(&root, |_, _| false);
        assert_eq!((total.inodes, extent), (TELL_EVERY, Extent::Part));
        std::fs::remove_dir_all(&root).unwrap();
    }
}
