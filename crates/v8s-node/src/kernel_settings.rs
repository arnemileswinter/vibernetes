//! The kernel settings the upstream kubelet gives a node when it starts. Most of all a
//! container that reaches its own memory limit must not panic the machine, which it does
//! with `vm.panic_on_oom=2`.

use std::io;
use std::path::Path;

#[derive(Debug, Clone, Copy)]
enum Wanted {
    Exactly(i64),
    AtLeast(i64),
}

const SETTINGS: [(&str, Wanted); 6] = [
    ("vm/overcommit_memory", Wanted::Exactly(1)),
    ("vm/panic_on_oom", Wanted::Exactly(0)),
    // Seconds until the machine starts again.
    ("kernel/panic", Wanted::Exactly(10)),
    ("kernel/panic_on_oops", Wanted::Exactly(1)),
    // Each container takes a key of root's.
    ("kernel/keys/root_maxkeys", Wanted::AtLeast(1_000_000)),
    ("kernel/keys/root_maxbytes", Wanted::AtLeast(25_000_000)),
];

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[error(
    "the node is configured not to change kernel settings (protect-kernel-defaults), and \
     these are not as it needs them: {}. Set them, or drop that option",
    .0.join(", ")
)]
pub struct KernelSettingsError(Vec<String>);

/// Returns the value there is and the one there should be.
fn compare(path: &Path, wanted: Wanted) -> io::Result<(i64, i64)> {
    let text = std::fs::read_to_string(path)?;
    let is: i64 = text.trim().parse().map_err(io::Error::other)?;
    let value = match wanted {
        Wanted::Exactly(value) => value,
        Wanted::AtLeast(value) => value.max(is),
    };
    Ok((is, value))
}

/// Refuses a machine whose settings differ or cannot be read, and changes nothing.
///
/// # Errors
/// Names every such setting.
pub fn check() -> Result<(), KernelSettingsError> {
    check_below(Path::new("/proc/sys"))
}

fn check_below(root: &Path) -> Result<(), KernelSettingsError> {
    let differs = |(setting, wanted): (&str, Wanted)| {
        let name = setting.replace('/', ".");
        match compare(&root.join(setting), wanted) {
            Ok((is, value)) if is == value => None,
            Ok((is, value)) => Some(format!("{name} is {is} instead of {value}")),
            Err(error) => Some(format!("{name} cannot be read: {error}")),
        }
    };
    let differing: Vec<_> = SETTINGS.into_iter().filter_map(differs).collect();
    if differing.is_empty() {
        Ok(())
    } else {
        Err(KernelSettingsError(differing))
    }
}

/// Sets what differs. Where the agent may not, as on a read-only `/proc/sys`, the node
/// runs with the settings it has.
pub fn apply() {
    apply_below(Path::new("/proc/sys"));
}

fn apply_below(root: &Path) {
    for (setting, wanted) in SETTINGS {
        let path = root.join(setting);
        let changed = compare(&path, wanted).and_then(|(before, value)| {
            if before != value {
                std::fs::write(&path, format!("{value}\n"))?;
                tracing::info!(setting, before, value, "changed a kernel setting");
            }
            Ok(())
        });
        if let Err(error) = changed {
            tracing::warn!(setting, ?wanted, %error, "a kernel setting could not be set");
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::MetadataExt;

    use super::*;

    #[test]
    fn only_what_differs_is_written() {
        let root = std::env::temp_dir().join(format!("v8s-settings-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("vm")).unwrap();
        std::fs::create_dir_all(root.join("kernel/keys")).unwrap();
        let write = |setting: &str, value: &str| std::fs::write(root.join(setting), value).unwrap();
        let read = |setting: &str| std::fs::read_to_string(root.join(setting)).unwrap();
        write("vm/overcommit_memory", "1\n");
        write("vm/panic_on_oom", "2\n");
        write("kernel/panic", "-1\n");
        write("kernel/panic_on_oops", "unreadable\n");
        write("kernel/keys/root_maxkeys", "200\n");
        write("kernel/keys/root_maxbytes", "30000000\n");
        let written = |setting: &str| {
            let metadata = std::fs::metadata(root.join(setting)).unwrap();
            (metadata.mtime(), metadata.mtime_nsec())
        };
        let right = ["vm/overcommit_memory", "kernel/keys/root_maxbytes"];
        let before = right.map(written);

        let KernelSettingsError(differing) = check_below(&root).unwrap_err();
        assert_eq!(
            differing,
            [
                "vm.panic_on_oom is 2 instead of 0",
                "kernel.panic is -1 instead of 10",
                "kernel.panic_on_oops cannot be read: invalid digit found in string",
                "kernel.keys.root_maxkeys is 200 instead of 1000000",
            ]
        );
        assert_eq!(read("vm/panic_on_oom"), "2\n", "a check changes nothing");

        std::thread::sleep(std::time::Duration::from_millis(20));
        apply_below(&root);
        assert_eq!(right.map(written), before);
        assert_eq!(read("vm/panic_on_oom"), "0\n");
        assert_eq!(read("kernel/panic"), "10\n");
        assert_eq!(read("kernel/keys/root_maxkeys"), "1000000\n");
        assert_eq!(
            read("kernel/keys/root_maxbytes"),
            "30000000\n",
            "never lowered"
        );
        assert_eq!(read("kernel/panic_on_oops"), "unreadable\n");

        write("kernel/panic_on_oops", "1\n");
        assert_eq!(check_below(&root), Ok(()));

        // Without the files there is nothing to set, and none is made.
        std::fs::remove_dir_all(root.join("vm")).unwrap();
        std::fs::create_dir(root.join("vm")).unwrap();
        apply_below(&root);
        assert!(!root.join("vm/panic_on_oom").exists());
        std::fs::remove_dir_all(&root).unwrap();
    }
}
