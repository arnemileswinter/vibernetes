use std::os::unix::fs::{MetadataExt, symlink};
use std::sync::atomic::{AtomicBool, Ordering};

use super::super::{bind_mount, mount_tmpfs};
use super::*;

fn temp(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("v8s-place-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir.canonicalize().unwrap()
}

fn place(root: &Path, below: &str) -> Place {
    Place::new(root, below).unwrap()
}

/// Makes a directory with two files and one more below it.
fn fill(dir: &Path) {
    std::fs::create_dir_all(dir.join("inner")).unwrap();
    for file in ["one", "two", "inner/three"] {
        std::fs::write(dir.join(file), "x").unwrap();
    }
}

fn is_complete(dir: &Path) -> bool {
    let is_there = |file: &str| dir.join(file).is_file();
    is_there("one") && is_there("two") && is_there("inner/three")
}

/// Ends the other thread also when an assertion fails.
struct Done<'a>(&'a AtomicBool);

impl Drop for Done<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

/// Does `work` over and over while another thread keeps putting a link to `target` in the
/// place of `dir` and `dir` back again.
fn while_swapped(dir: &Path, target: &Path, mut work: impl FnMut()) {
    let away = dir.with_extension("away");
    let done = AtomicBool::new(false);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            while !done.load(Ordering::Relaxed) {
                if std::fs::rename(dir, &away).is_err() {
                    std::thread::yield_now();
                    continue;
                }
                let _ = symlink(target, dir);
                std::thread::yield_now();
                let _ = std::fs::remove_file(dir);
                // Somebody may have made a new one meanwhile.
                if std::fs::rename(&away, dir).is_err() {
                    let _ = std::fs::remove_dir_all(&away);
                }
            }
        });
        let _done = Done(&done);
        for _ in 0..300 {
            work();
        }
    });
}

#[test]
fn a_place_is_below_its_root() {
    for below in ["", ".", "..", "a/..", "a/../b", "../a", "/a"] {
        let error = Place::new("/root", below).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{below}");
    }
    Place::of(Path::new("/root"), Path::new("/rooted/a")).unwrap_err();
    Place::of(Path::new("/root"), Path::new("/root")).unwrap_err();
    let place = Place::of(Path::new("/root"), Path::new("/root/a/b")).unwrap();
    assert_eq!(place, Place::new("/root", "a").unwrap().join("b").unwrap());
    assert_eq!(place.path(), Path::new("/root/a/b"));
    place.join("..").unwrap_err();
    place.join("/etc").unwrap_err();
}

#[test]
fn directories_go_however_deep_they_nest() {
    let root = temp("deep");
    std::fs::create_dir_all(root.join("beside/below")).unwrap();
    let mut deepest = rustix::fs::open(&root, LISTED, Mode::empty()).unwrap();
    let name = "n".repeat(100);
    for _ in 0..LEVELS_KNOWN + 100 {
        rustix::fs::mkdirat(&deepest, &name, Mode::RWXU).unwrap();
        deepest = rustix::fs::openat(&deepest, &name, LISTED, Mode::empty()).unwrap();
    }
    // What is not empty stays, with those above it.
    std::fs::write(root.join("beside/file"), "").unwrap();
    remove_directories(&root).unwrap_err();
    assert!(root.join("beside/file").exists());
    std::fs::remove_file(root.join("beside/file")).unwrap();
    remove_directories(&root).unwrap();
    assert!(!root.exists());
    assert_eq!(
        remove_directories(&root).unwrap_err().kind(),
        io::ErrorKind::NotFound
    );
}

#[test]
fn a_tree_goes_however_deep_and_wide_with_little_of_it_known() {
    let root = temp("deep-and-wide");
    let top = root.join("top");
    let mut deepest = top.clone();
    for level in 0..60 {
        std::fs::create_dir_all(&deepest).unwrap();
        // Before and after the one that leads on, whatever the order of the listing.
        for beside in 0..20 {
            let beside = deepest.join(format!("{beside}-of-{level}"));
            std::fs::create_dir(&beside).unwrap();
            std::fs::write(beside.join("file"), "").unwrap();
        }
        deepest.push("on");
    }
    let wide = top.join("wide");
    for index in 0..3_000 {
        std::fs::create_dir_all(wide.join(format!("{index}/inner"))).unwrap();
        std::fs::write(wide.join(format!("file-{index}")), "").unwrap();
    }
    let opened = rustix::fs::open(&top, LISTED, Mode::empty()).unwrap();
    empty_knowing(3, &opened, true).unwrap();
    assert_eq!(std::fs::read_dir(&top).unwrap().count(), 0);
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn a_tree_goes_with_all_it_holds_and_nothing_it_points_to() {
    let base = temp("tree");
    let tree = base.join("tree");
    let outside = base.join("outside");
    fill(&outside);
    fill(&tree);
    symlink(&outside, tree.join("inner/link")).unwrap();
    symlink("nowhere", tree.join("dangling")).unwrap();
    place(&base, "tree").remove_tree().unwrap();
    assert!(!tree.exists());
    assert!(is_complete(&outside));
    let error = place(&base, "tree").remove_tree().unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::NotFound);
    let error = place(&base, "missing/tree").remove_tree().unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::NotFound);
    std::fs::remove_dir_all(base).unwrap();
}

#[test]
fn a_link_in_the_place_of_a_directory_is_itself_removed() {
    let base = temp("link");
    let outside = base.join("outside");
    fill(&outside);
    for target in [outside.as_path(), Path::new("outside"), Path::new("gone")] {
        symlink(target, base.join("pod")).unwrap();
        assert!(place(&base, "pod").is_taken().unwrap());
        place(&base, "pod").remove_tree().unwrap();
        assert!(!place(&base, "pod").is_taken().unwrap());
        assert!(is_complete(&outside));
    }
    std::fs::write(base.join("pod"), "x").unwrap();
    place(&base, "pod").remove_tree().unwrap();
    assert!(!base.join("pod").exists());
    std::fs::remove_dir_all(base).unwrap();
}

#[test]
fn a_link_on_the_way_is_refused_by_everything() {
    let base = temp("way");
    let outside = base.join("outside");
    fill(&outside);
    std::fs::create_dir(outside.join("empty")).unwrap();
    symlink("outside", base.join("pods")).unwrap();
    let inner = place(&base, "pods/inner");
    inner.remove_tree().unwrap_err();
    inner.remove_dir().unwrap_err();
    inner.unmount_below().unwrap_err();
    inner.is_mount_point().unwrap_err();
    inner.is_taken().unwrap_err();
    inner.open_dir().unwrap_err();
    inner.clear().unwrap_err();
    place(&base, "pods/empty").remove_dir().unwrap_err();
    place(&base, "pods/one").remove_file().unwrap_err();
    place(&base, "pods/one").through_parent().unwrap_err();
    place(&base, "pods/one").write(b"y", 0o600).unwrap_err();
    place(&base, "pods/new").create_dirs().unwrap_err();
    place(&base, "pods/new").mount_point(false).unwrap_err();
    // The same with the link as the name itself.
    place(&base, "pods").open_dir().unwrap_err();
    place(&base, "pods").create_dirs().unwrap_err();
    place(&base, "pods").remove_dir().unwrap_err();
    assert!(is_complete(&outside));
    assert!(outside.join("empty").is_dir() && !outside.join("new").exists());
    assert_eq!(std::fs::read(outside.join("one")).unwrap(), b"x");
    std::fs::remove_dir_all(base).unwrap();
}

#[test]
fn a_swap_during_the_removal_leads_nowhere() {
    let base = temp("swap");
    let outside = base.join("outside");
    fill(&outside);
    // The directory itself, one on the way to it, and one in it.
    for swapped in ["pods/pod", "pods", "pods/pod/inner"] {
        let dir = base.join(swapped);
        while_swapped(&dir, &outside, || {
            let _ = std::fs::create_dir_all(base.join("pods/pod/inner/deeper"));
            let _ = std::fs::write(base.join("pods/pod/inner/deeper/file"), "x");
            let _ = place(&base, "pods/pod").remove_tree();
            assert!(is_complete(&outside), "{swapped}");
        });
        let _ = std::fs::remove_dir_all(base.join("pods"));
    }
    std::fs::remove_dir_all(base).unwrap();
}

#[test]
fn a_directory_that_is_open_is_emptied_whatever_takes_its_name() {
    let base = temp("held");
    let outside = base.join("outside");
    fill(&outside);
    fill(&base.join("pod"));
    let top = place(&base, "pod").open_dir().unwrap();
    let top = enter(&top, c".").unwrap();
    std::fs::rename(base.join("pod"), base.join("moved")).unwrap();
    symlink(&outside, base.join("pod")).unwrap();
    empty(&top, true).unwrap();
    assert!(is_complete(&outside));
    assert_eq!(std::fs::read_dir(base.join("moved")).unwrap().count(), 0);
    std::fs::remove_dir_all(base).unwrap();
}

#[test]
fn a_root_may_be_a_link() {
    let base = temp("root");
    let disk = base.join("disk");
    fill(&disk);
    symlink(&disk, base.join("data")).unwrap();
    place(&base.join("data"), "inner").remove_tree().unwrap();
    assert!(!disk.join("inner").exists() && disk.join("one").exists());
    remove_root(&base.join("data")).unwrap();
    assert!(!disk.exists());
    let error = remove_root(&base.join("data")).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::NotFound);
    std::fs::remove_dir_all(base).unwrap();
}

fn allow(dir: &Path, mode: u32) {
    std::fs::set_permissions(dir, PermissionsExt::from_mode(mode)).unwrap();
}

#[test]
fn links_that_were_there_at_the_start_are_followed() {
    let base = temp("start");
    let (kubelet, logs, disk) = (base.join("kubelet"), base.join("logs"), base.join("disk"));
    for dir in [&kubelet, &disk.join("pods/u"), &disk.join("logs")] {
        std::fs::create_dir_all(dir).unwrap();
    }
    for dir in ["pods", "logs"] {
        allow(&disk.join(dir), 0o755);
    }
    symlink(disk.join("pods"), kubelet.join("pods")).unwrap();
    symlink("disk/logs", &logs).unwrap();
    note_roots(&kubelet, &logs);
    assert!(is_behind_link(&kubelet.join("pods")) && !is_behind_link(&kubelet));

    fill(&disk.join("pods/u"));
    place(&kubelet, "pods/u").remove_tree().unwrap();
    assert!(!disk.join("pods/u").exists());
    place(&kubelet, "pods/v/volumes").create_dirs().unwrap();
    assert!(disk.join("pods/v/volumes").is_dir());
    place(&logs, "ns_p_u").create_dirs().unwrap();
    assert!(disk.join("logs/ns_p_u").is_dir());
    pin_inside(&logs, &logs.join("ns_p_u")).unwrap();

    // One further down is refused as ever, and so is one that is made later.
    fill(&disk.join("other"));
    symlink(disk.join("other"), disk.join("pods/w")).unwrap();
    place(&kubelet, "pods/w/inner").remove_tree().unwrap_err();
    symlink(disk.join("other"), kubelet.join("plugins")).unwrap();
    place(&kubelet, "plugins/inner").remove_tree().unwrap_err();
    for dir in [kubelet.join("pods"), logs.clone()] {
        std::fs::remove_file(&dir).unwrap();
        symlink(disk.join("other"), &dir).unwrap();
    }
    place(&kubelet, "pods/inner").remove_tree().unwrap_err();
    place(&logs, "inner").remove_tree().unwrap_err();
    pin_inside(&logs, &logs.join("one")).unwrap_err();
    assert!(is_complete(&disk.join("other")));
    std::fs::remove_dir_all(base).unwrap();
}

#[test]
fn a_plain_directory_does_not_become_a_link() {
    let base = temp("start-plain");
    let (kubelet, logs) = (base.join("kubelet"), base.join("logs"));
    // Not there yet, which is made when it is needed, also again.
    note_roots(&kubelet, &logs);
    place(&logs, "a/b").create_dirs().unwrap();
    std::fs::remove_dir_all(&logs).unwrap();
    place(&logs, "a/b").create_dirs().unwrap();

    std::fs::remove_dir_all(&logs).unwrap();
    fill(&base.join("other"));
    symlink("other", &logs).unwrap();
    place(&logs, "inner").remove_tree().unwrap_err();
    place(&logs, "a").create_dirs().unwrap_err();
    assert!(is_complete(&base.join("other")));
    std::fs::remove_dir_all(base).unwrap();
}

#[test]
fn a_link_to_what_others_can_write_is_refused() {
    let base = temp("start-open");
    let kubelet = base.join("kubelet");
    fill(&base.join("disk/u"));
    std::fs::create_dir(&kubelet).unwrap();
    symlink("../disk", kubelet.join("pods")).unwrap();
    symlink("nowhere", kubelet.join("plugins")).unwrap();
    for (mode, is_allowed) in [(0o775, false), (0o757, false), (0o750, true)] {
        allow(&base.join("disk"), mode);
        note_roots(&kubelet, &base.join("logs"));
        let opened = place(&kubelet, "pods/u").open_dir();
        assert_eq!(opened.is_ok(), is_allowed, "{mode:o}");
    }
    place(&kubelet, "plugins/x").create_dirs().unwrap_err();
    assert!(is_complete(&base.join("disk/u")));
    std::fs::remove_dir_all(base).unwrap();
}

#[test]
fn a_filesystem_that_was_there_at_the_start_is_used() {
    with_own_mounts(
        "a_filesystem_that_was_there_at_the_start_is_used",
        use_a_mounted_directory,
    );
}

fn use_a_mounted_directory() {
    let base = temp("start-mount");
    let pods = place(&base, "pods");
    mount_tmpfs(&descriptor_path(&pods.create_dirs().unwrap()), None).unwrap();
    allow(&pods.path(), 0o755);
    let volume = place(&base, "pods/u/volumes/v");
    volume.create_dirs().unwrap_err();
    note_roots(&base, &base.join("logs"));
    assert!(!is_behind_link(&pods.path()));
    mount_tmpfs(&descriptor_path(&volume.create_dirs().unwrap()), None).unwrap();
    assert!(volume.is_mount_point().unwrap());
    let pod = place(&base, "pods/u");
    pod.remove_tree().unwrap_err();
    pod.unmount_below().unwrap();
    pod.remove_tree().unwrap();
    assert!(pods.is_mount_point().unwrap());

    // Without the disk nothing is written to what is below it.
    pods.unmount().unwrap();
    volume.create_dirs().unwrap_err();
    assert_eq!(std::fs::read_dir(pods.path()).unwrap().count(), 0);
    std::fs::remove_dir_all(base).unwrap();
}

#[test]
fn a_file_is_written_in_place_and_not_through_a_link() {
    let base = temp("write");
    let file = place(&base, "pods/u/etc-hosts");
    file.write(b"first content", 0o644).unwrap();
    let before = std::fs::metadata(file.path()).unwrap();
    assert_eq!(before.mode() & 0o7777, 0o644);
    file.write(b"second", 0o644).unwrap();
    assert_eq!(std::fs::read(file.path()).unwrap(), b"second");
    // Containers have the file itself mounted.
    let after = std::fs::metadata(file.path()).unwrap();
    assert_eq!(before.ino(), after.ino());

    std::fs::write(base.join("outside"), "x").unwrap();
    file.remove_file().unwrap();
    symlink(base.join("outside"), file.path()).unwrap();
    file.write(b"y", 0o666).unwrap_err();
    assert_eq!(std::fs::read(base.join("outside")).unwrap(), b"x");
    std::fs::remove_dir_all(base).unwrap();
}

#[test]
fn a_file_is_replaced_whole_and_through_no_link() {
    let base = temp("replace");
    let file = place(&base, "pods/u/record");
    let dir = base.join("pods/u");
    let outside = base.join("outside");
    std::fs::write(&outside, "x").unwrap();
    file.replace(b"first").unwrap();
    for name in ["record", "record.tmp"] {
        let _ = std::fs::remove_file(dir.join(name));
        symlink(&outside, dir.join(name)).unwrap();
        file.replace(b"second").unwrap();
        let replaced = std::fs::symlink_metadata(file.path()).unwrap();
        assert!(replaced.is_file() && replaced.mode() & 0o7777 == 0o600);
        assert_eq!(std::fs::read(file.path()).unwrap(), b"second");
        assert!(!dir.join("record.tmp").exists());
    }
    assert_eq!(std::fs::read(&outside).unwrap(), b"x");

    replace_file(&base.join("state"), b"s").unwrap();
    assert_eq!(std::fs::read(base.join("state")).unwrap(), b"s");

    std::fs::rename(&dir, base.join("moved")).unwrap();
    symlink(base.join("moved"), &dir).unwrap();
    file.replace(b"third").unwrap_err();
    file.link_to(&outside).unwrap_err();
    assert_eq!(std::fs::read(base.join("moved/record")).unwrap(), b"second");
    std::fs::remove_dir_all(base).unwrap();
}

#[test]
fn a_link_is_made_in_the_place_of_another() {
    let base = temp("link-to");
    let link = place(&base, "devices/pv");
    for target in ["/dev/one", "/dev/two", "/dev/two"] {
        link.link_to(Path::new(target)).unwrap();
        assert_eq!(std::fs::read_link(link.path()).unwrap(), Path::new(target));
    }
    std::fs::remove_dir_all(base).unwrap();
}

#[test]
fn mount_points_are_made_as_wanted() {
    let base = temp("made");
    let target = place(&base, "volume-subpaths/v/c/0");
    target.mount_point(true).unwrap();
    assert!(target.path().is_dir());
    target.mount_point(false).unwrap();
    assert!(target.path().is_file());
    target.mount_point(false).unwrap();
    assert!(target.path().is_file());
    target.mount_point(true).unwrap();
    assert!(target.path().is_dir());
    std::fs::remove_dir_all(base).unwrap();
}

#[test]
fn what_a_path_leads_to_is_opened_only_inside_the_root() {
    let base = temp("inside");
    let logs = base.join("logs");
    fill(&logs);
    std::fs::write(base.join("secret"), "x").unwrap();
    symlink("one", logs.join("link")).unwrap();
    symlink(logs.join("inner"), logs.join("absolute")).unwrap();
    symlink("../secret", logs.join("out")).unwrap();
    let is_opened = |path: &str| pin_inside(&logs, &logs.join(path)).is_ok();
    assert!(is_opened("one") && is_opened("link") && is_opened("absolute/three"));
    assert!(is_opened(""));
    assert!(!is_opened("out") && !is_opened("../secret") && !is_opened("missing"));
    std::fs::remove_dir_all(base).unwrap();
}

#[test]
fn a_mount_point_is_not_entered() {
    let root = rustix::fs::open("/", LISTED, Mode::empty()).unwrap();
    assert_eq!(enter(&root, c"proc").unwrap_err(), Errno::XDEV);
    let error = place(Path::new("/"), "proc/self").open_dir().unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::CrossesDevices, "{error}");
}

#[test]
fn mount_points_are_told_from_directories() {
    let base = temp("mount-point");
    std::fs::create_dir(base.join("plain")).unwrap();
    assert!(!place(&base, "plain").is_mount_point().unwrap());
    assert!(!place(&base, "missing/plain").is_mount_point().unwrap());
    assert!(place(Path::new("/"), "proc").is_mount_point().unwrap());
    // A link to a mount point is none.
    symlink("/proc", base.join("link")).unwrap();
    assert!(!place(&base, "link").is_mount_point().unwrap());
    std::fs::remove_dir_all(base).unwrap();
}

/// Runs `work`, which is all the test `name` does, as root of a mount namespace of its own.
/// Does nothing where the kernel gives none.
fn with_own_mounts(name: &str, work: fn()) {
    const INSIDE: &str = "V8S_TEST_OWN_MOUNTS";
    if std::env::var_os(INSIDE).is_some() {
        return work();
    }
    let unshare = |program: &OsStr| {
        let mut command = std::process::Command::new("unshare");
        command.args(["--user", "--map-root-user", "--mount"]);
        command.arg(program);
        command
    };
    let mut attempt = unshare("true".as_ref());
    if !attempt.output().is_ok_and(|output| output.status.success()) {
        eprintln!("no mount namespace to be had: {name} did not run");
        return;
    }
    let test = std::env::current_exe().unwrap();
    let output = unshare(test.as_os_str())
        .args(["--exact", &format!("sys::place::tests::{name}")])
        .env(INSIDE, "1")
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{said}");
    assert!(said.contains("1 passed"), "{said}");
}

#[test]
fn what_is_mounted_in_a_tree_is_never_deleted() {
    with_own_mounts(
        "what_is_mounted_in_a_tree_is_never_deleted",
        delete_around_mounts,
    );
}

fn delete_around_mounts() {
    let base = temp("mounted");
    let (share, root) = (base.join("share"), base.join("root"));
    std::fs::create_dir_all(&share).unwrap();
    std::fs::write(share.join("data"), "x").unwrap();
    symlink(&root, base.join("link")).unwrap();
    let open = |path: &Path| OwnedFd::from(std::fs::File::open(path).unwrap());
    let same_filesystem = |target: &Path| {
        std::fs::create_dir(target).unwrap();
        bind_mount(&open(&share), target).unwrap();
    };
    let file = |target: &Path| {
        std::fs::write(target, "").unwrap();
        bind_mount(&open(&share.join("data")), target).unwrap();
    };
    let other_filesystem = |target: &Path| {
        std::fs::create_dir(target).unwrap();
        mount_tmpfs(target, None).unwrap();
        std::fs::write(target.join("data"), "x").unwrap();
    };
    type Mount<'a> = &'a dyn Fn(&Path);
    let cases: [(&str, Mount<'_>); 3] = [
        ("same-filesystem", &same_filesystem),
        ("file", &file),
        ("other-filesystem", &other_filesystem),
    ];
    for (case, mount) in cases {
        let dir = root.join(case);
        std::fs::create_dir_all(dir.join("volumes")).unwrap();
        std::fs::write(dir.join("own"), "x").unwrap();
        let target = dir.join("volumes/v");
        mount(&target);

        let pod = place(&base.join("link"), case);
        let volume = pod.join("volumes/v").unwrap();
        assert!(volume.is_mount_point().unwrap(), "{case}");
        let error = pod.remove_tree().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ResourceBusy, "{case}: {error}");
        assert!(dir.join("own").exists(), "{case}");
        volume.remove_tree().unwrap_err();

        // As if it had been mounted after the look at the mount table.
        let top = rustix::fs::open(&dir, LISTED, Mode::empty()).unwrap();
        empty(&top, true).unwrap_err();
        assert!(volume.is_mount_point().unwrap(), "{case}");
        assert!(target.is_file() || target.join("data").exists(), "{case}");

        pod.unmount_below().unwrap();
        pod.remove_tree().unwrap();
        assert!(!dir.exists(), "{case}");
        assert_eq!(std::fs::read(share.join("data")).unwrap(), b"x", "{case}");
    }
    std::fs::remove_dir_all(base).unwrap();
}

#[test]
fn unmounting_never_goes_through_a_link() {
    with_own_mounts("unmounting_never_goes_through_a_link", unmount_around_links);
}

fn unmount_around_links() {
    let base = temp("unmount");
    let mount_at = |below: &str| {
        let place = place(&base, below);
        let dir = place.create_dirs().unwrap();
        mount_tmpfs(&descriptor_path(&dir), None).unwrap();
        std::fs::write(base.join(below).join("data"), "x").unwrap();
        place
    };
    let other = mount_at("other/volumes/v");
    let is_intact =
        || other.is_mount_point().unwrap() && base.join("other/volumes/v/data").exists();

    // The link as the directory itself, then on the way.
    symlink("other", base.join("pod")).unwrap();
    place(&base, "pod").unmount_below().unwrap();
    place(&base, "pod").unmount().unwrap();
    assert!(is_intact());
    place(&base, "pod/volumes").unmount_below().unwrap_err();
    place(&base, "pod/volumes/v").unmount().unwrap_err();
    assert!(is_intact());
    symlink("volumes/v", base.join("other/direct")).unwrap();
    place(&base, "other/direct").unmount().unwrap();
    place(&base, "other/direct").unmount_below().unwrap();
    assert!(is_intact());
    std::fs::remove_file(base.join("pod")).unwrap();

    // Swapped while the mounts are looked up and taken away.
    let own = place(&base, "pods/pod/volumes/v");
    own.create_dirs().unwrap();
    for swapped in ["pods/pod/volumes", "pods/pod"] {
        let target = base.join("other").join(if swapped.ends_with("volumes") {
            "volumes"
        } else {
            ""
        });
        while_swapped(&base.join(swapped), &target, || {
            if let Ok(dir) = own.open_dir() {
                let _ = mount_tmpfs(&descriptor_path(&dir), None);
            }
            let _ = place(&base, "pods/pod").unmount_below();
            let _ = own.unmount();
            assert!(is_intact(), "{swapped}");
        });
        place(&base, "pods").unmount_below().unwrap();
        assert!(!own.is_mount_point().unwrap());
    }

    place(&base, "other").unmount_below().unwrap();
    assert!(!other.is_mount_point().unwrap());
    std::fs::remove_dir_all(base).unwrap();
}

#[test]
fn a_root_that_is_a_filesystem_stays_mounted() {
    with_own_mounts(
        "a_root_that_is_a_filesystem_stays_mounted",
        empty_a_mounted_root,
    );
}

fn empty_a_mounted_root() {
    let base = temp("mounted-root");
    let root = place(&base, "kubelet");
    mount_tmpfs(&descriptor_path(&root.create_dirs().unwrap()), None).unwrap();
    let below = place(&root.path(), "pods/u/volumes/v");
    mount_tmpfs(&descriptor_path(&below.create_dirs().unwrap()), None).unwrap();
    // One mounted inside another goes first.
    let nested = place(&below.path(), "nested");
    mount_tmpfs(&descriptor_path(&nested.create_dirs().unwrap()), None).unwrap();

    let error = remove_root(&root.path()).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::ResourceBusy, "{error}");
    unmount_below_root(&root.path()).unwrap();
    assert!(root.is_mount_point().unwrap() && !below.is_mount_point().unwrap());
    remove_root(&root.path()).unwrap();
    assert!(root.is_mount_point().unwrap());
    assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 0);
    root.unmount().unwrap();
    std::fs::remove_dir_all(base).unwrap();
}
