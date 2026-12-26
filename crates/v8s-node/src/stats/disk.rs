use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use rustix::io::Errno;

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
    /// All but what lies in directories the agent may not read. They count as another
    /// filesystem, which a FUSE mount that answers nobody else is.
    Refused,
    /// The walk ended early, or something could not be read.
    Part,
    /// It has more or deeper directories than a walk can follow.
    Unmeasurable,
}

impl Extent {
    fn after(error: &std::io::Error) -> Self {
        match Errno::from_io_error(error) {
            // Gone, or a FUSE filesystem whose server is.
            Some(Errno::NOENT | Errno::NOTCONN) => Self::Whole,
            Some(Errno::ACCESS) => Self::Refused,
            Some(Errno::NAMETOOLONG) => Self::Unmeasurable,
            _ => Self::Part,
        }
    }
}

pub(super) fn sum(usages: impl Iterator<Item = DirectoryUsage>) -> DirectoryUsage {
    usages.fold(DirectoryUsage::default(), |sum, usage| DirectoryUsage {
        bytes: sum.bytes + usage.bytes,
        inodes: sum.inodes + usage.inodes,
    })
}

/// Sums up what the names in a tree hold. Each name of a file has an equal share of it, in
/// units of 1 / [`Shares::ONE`], so that all together make up the file.
#[derive(Default)]
struct Shares {
    bytes: u128,
    inodes: u128,
}

impl Shares {
    const ONE: u128 = 1 << 32;

    fn add(&mut self, metadata: &std::fs::Metadata) {
        let names = if metadata.is_dir() {
            1
        } else {
            u128::from(metadata.nlink().max(1))
        };
        self.bytes += u128::from(metadata.blocks()) * 512 * Self::ONE / names;
        self.inodes += Self::ONE / names;
    }

    fn total(&self) -> DirectoryUsage {
        let rounded = |sum: u128| u64::try_from((sum + Self::ONE / 2) / Self::ONE);
        DirectoryUsage {
            bytes: rounded(self.bytes).unwrap_or(u64::MAX),
            inodes: rounded(self.inodes).unwrap_or(u64::MAX),
        }
    }
}

/// Measures the tree at `root` as `du` does: allocated blocks, a file with several names
/// once, symbolic links not followed, other filesystems mounted inside left out. What
/// cannot be read counts as nothing. A file with names outside the tree counts in part. A
/// pod cannot link out of an emptyDir, which is a mount of its own, nor make links among
/// its logs; for the volumes that can have such files no limit goes by the size.
pub(crate) fn usage(root: &Path) -> DirectoryUsage {
    usage_while(root, |_, _| true).0
}

/// As [`usage`], as long as `wanted` says so when it is told what was found so far, and how
/// much of the tree that is.
pub(crate) fn usage_while(
    root: &Path,
    wanted: impl FnMut(DirectoryUsage, Extent) -> bool,
) -> (DirectoryUsage, Extent) {
    measure(root, MAX_LATER_BYTES, wanted)
}

fn measure(
    root: &Path,
    max_later: usize,
    mut wanted: impl FnMut(DirectoryUsage, Extent) -> bool,
) -> (DirectoryUsage, Extent) {
    let mut found = Shares::default();
    let metadata = match std::fs::symlink_metadata(root) {
        Ok(metadata) => metadata,
        Err(error) => return (found.total(), Extent::after(&error)),
    };
    let device = metadata.dev();
    found.add(&metadata);
    let size = |path: &PathBuf| path.as_os_str().len() + size_of::<PathBuf>();
    let mut later = vec![root.to_path_buf()];
    let mut later_bytes = size(&later[0]);
    let mut open: Vec<std::fs::ReadDir> = Vec::new();
    let mut extent = Extent::Whole;
    let (mut told, mut untold) = (extent, 1);
    loop {
        if extent > told || untold >= TELL_EVERY {
            (told, untold) = (extent, 0);
            if !wanted(found.total(), extent) {
                return (found.total(), extent.max(Extent::Part));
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
            if metadata.dev() != device {
                continue;
            }
            found.add(&metadata);
            untold += 1;
            if !metadata.is_dir() {
                continue;
            }
            entry.path()
        } else if let Some(dir) = later.pop() {
            later_bytes -= size(&dir);
            dir
        } else {
            return (found.total(), extent);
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

        for (name, links) in [("a", 2), ("b", 6), ("c", 2999)] {
            for link in 0..links {
                let link = root.join("copy").join(format!("{name}{link}"));
                std::fs::hard_link(root.join("store").join(name), link).unwrap();
            }
        }
        let of = |path: &str| std::fs::metadata(root.join(path)).unwrap().blocks() * 512;
        let paths = ["", "store", "copy", "store/a", "store/b", "store/c"];
        let all = DirectoryUsage {
            bytes: paths.into_iter().map(of).sum(),
            inodes: 6,
        };
        assert_eq!(usage(&root), all);
        // A part of the tree has its share: here 2/3, 6/7 and 2999/3000 of the files.
        assert_eq!(usage(&root.join("copy")).inodes, 4);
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
        let (total, extent) = measure(&root, 0, |_, _| true);
        assert_eq!(
            (total.inodes, extent),
            (all - MAX_OPEN as u64 - 3, Extent::Unmeasurable)
        );

        let (total, extent) = usage_while(&root, |_, _| false);
        assert_eq!((total.inodes, extent), (TELL_EVERY, Extent::Part));
        std::fs::remove_dir_all(&root).unwrap();
    }
}
