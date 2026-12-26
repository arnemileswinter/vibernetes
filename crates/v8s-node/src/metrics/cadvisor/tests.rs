use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use v8s_metrics::Format;

use super::machine::MachineFacts;
use super::scan::{Files, OpenFiles, Owner};
use super::{Cgroups, Scanner};
use crate::cri::fake::FakeRuntime;
use crate::cri::{Runtime, v1};
use crate::metrics::tests::{find, pod, samples};
use crate::node::Machine;
use crate::pod::resources::pod_cgroup_path;
use crate::stats::RUNTIME_CGROUP;
use crate::{Clock, Config};

const TIME_MS: i64 = 1_767_323_045_000;
const LIMITED: &str = "container_cpu_cfs_periods_total";

/// The files of a machine with one pod, below a directory of its own.
struct Tree {
    root: PathBuf,
}

impl Drop for Tree {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// Where the OCI runtime leaves the processes of a container.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Layout {
    /// In the scope systemd made.
    Runc,
    /// In a cgroup below it.
    Crun,
}

impl Tree {
    fn new() -> Self {
        Self::of(Layout::Runc)
    }

    fn of(layout: Layout) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let name = format!(
            "v8s-cadvisor-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        let tree = Self {
            root: std::env::temp_dir().join(name),
        };
        let _ = std::fs::remove_dir_all(&tree.root);
        tree.write("cgroup/cpu.stat", "usage_usec 9000000\n");
        tree.write(
            "cgroup/memory.stat",
            "anon 100\nfile 50\ninactive_file 20\n",
        );
        tree.write("cgroup/cgroup.procs", "1\n2\n");
        tree.write("proc/meminfo", "SwapTotal: 8 kB\nSwapFree: 5 kB\n");
        tree.write("proc/stat", "cpu 1 2 3\nbtime 1000\n");
        tree.write("proc/self/cgroup", "0::/system.slice/agent.service\n");
        tree.write(
            "cgroup/system.slice/agent.service/cpu.stat",
            "usage_usec 7\n",
        );
        tree.write("cgroup/system.slice/agent.service/cgroup.procs", "3\n");
        tree.write(
            "cgroup/system.slice/other.service/cpu.stat",
            "usage_usec 7\n",
        );
        tree.write(
            "proc/self/mountinfo",
            &format!(
                "1 0 8:1 / {root} rw - ext4 /dev/sda1 rw\n\
                 2 1 8:1 / {root}/proc rw - ext4 /dev/sda1 rw\n\
                 3 1 0:9 / {root}/state/pods/x rw - tmpfs tmpfs rw\n\
                 4 1 0:8 / {root}/cgroup rw - tmpfs tmpfs rw\n\
                 5 1 0:7 / {root}/nfs rw - nfs4 server:/x rw\n",
                root = tree.root.display()
            ),
        );
        tree.write(
            "proc/diskstats",
            "8 0 sda 10 1 2 3000 4 5 6 7000 0 8000 9000\n\
             8 1 sda1 11 1 2 3000 4 5 6 7000 2 8000 9000 0 0 0 0\n",
        );
        let network = |name: &str| {
            format!(
                "Inter-| Receive | Transmit\n face |bytes packets| bytes\n\
                 lo: 1 1 0 0 0 0 0 0 1 1 0 0 0 0 0 0\n\
                 {name}: 10 2 1 3 0 0 0 0 20 4 5 6 0 0 0 0\n\
                 veth12: 7 7 0 0 0 0 0 0 7 7 0 0 0 0 0 0\n"
            )
        };
        tree.write("proc/1/net/dev", &network("  ens3"));
        tree.write("proc/1/limits", "Max open files 1024 4096 files\n");
        tree.write("proc/70/net/dev", &network("  eth0"));

        let pod = tree.pod();
        tree.write(&format!("{pod}/cpu.stat"), "usage_usec 3000000\n");
        tree.write(&format!("{pod}/pids.current"), "5\n");
        let sandbox = format!("{pod}/cri-containerd-box.scope");
        let inner = match layout {
            Layout::Runc => "",
            Layout::Crun => "container/",
        };
        for scope in [&sandbox, &format!("{pod}/cri-containerd-abc.scope")] {
            tree.write(&format!("{scope}/cgroup.procs"), "");
        }
        tree.write(&format!("{sandbox}/{inner}cgroup.procs"), "70\n");
        let app = format!("{pod}/cri-containerd-abc.scope");
        for (file, content) in [
            (
                "cpu.stat",
                "usage_usec 2500000\nuser_usec 2000000\nsystem_usec 500000\n\
                 nr_periods 10\nnr_throttled 4\nthrottled_usec 1500000\n",
            ),
            ("cpu.max", "50000 100000\n"),
            ("cpu.weight", "20\n"),
            (
                "cpu.pressure",
                "some avg10=0 avg60=0 avg300=0 total=250000\n",
            ),
            ("memory.pressure", "some avg10=0 avg60=0 avg300=0 total=1\n"),
            (
                "io.pressure",
                "full avg10=0 avg60=0 avg300=0 total=2000000\n",
            ),
            (
                "memory.stat",
                "anon 50\nfile 90\ninactive_file 40\npgfault 6\npgmajfault 1\n",
            ),
            ("memory.current", "250\n"),
            ("memory.max", "1000\n"),
            ("memory.swap.max", "max\n"),
            ("memory.swap.current", "12\n"),
            ("memory.events", "max 3\noom_kill 1\n"),
            ("io.stat", "8:0 rbytes=100 wbytes=200 rios=3 wios=4\n"),
            ("pids.current", "9\n"),
            ("pids.max", "64\n"),
        ] {
            tree.write(&format!("{app}/{file}"), content);
        }
        tree.write(&format!("{app}/{inner}cgroup.procs"), "71\n72\n");
        tree.write(&format!("{app}/{inner}memory.events.local"), "oom_kill 1\n");
        if layout == Layout::Crun {
            // The kernel throttles where the processes are; systemd has the quota rounded.
            tree.write(
                &format!("{app}/cpu.stat"),
                "usage_usec 2500000\nuser_usec 2000000\nsystem_usec 500000\n\
                 nr_periods 9\nnr_throttled 0\nthrottled_usec 0\n",
            );
            tree.write(
                &format!("{app}/{inner}cpu.stat"),
                "usage_usec 2500000\nnr_periods 10\nnr_throttled 4\nthrottled_usec 1500000\n",
            );
            tree.write(&format!("{app}/cpu.max"), "60000 100000\n");
            tree.write(&format!("{app}/{inner}cpu.max"), "50000 100000\n");
        }
        tree.write(
            "proc/71/limits",
            "Limit Soft Hard\nMax open files unlimited 1 files\n",
        );
        tree.link("proc/71/fd/0", "/dev/null");
        tree.link("proc/71/fd/1", "socket:[1]");
        tree
    }

    fn link(&self, path: &str, target: &str) {
        let path = self.root.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(target, path).unwrap();
    }

    fn write(&self, path: &str, content: &str) {
        let path = self.root.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, content).unwrap();
    }

    fn pod(&self) -> String {
        format!("cgroup/{}", pod_cgroup_path(&pod()).display())
    }

    fn files(&self) -> Files {
        Files {
            cgroup_root: self.root.join("cgroup"),
            proc: self.root.join("proc"),
            root_dir: self.root.join("state"),
            machine: Arc::new(MachineFacts::read(&machine(), &self.root)),
            sized_tables: false,
        }
    }

    fn read(&self, owners: Option<&HashMap<String, Owner>>) -> Cgroups {
        self.files().read(owners, TIME_MS, || true).unwrap()
    }
}

fn machine() -> Machine {
    Machine {
        cpus: 4,
        memory_bytes: 4096,
        ephemeral_storage_bytes: 0,
        machine_id: "m".to_owned(),
        system_uuid: "s".to_owned(),
        boot_id: "b".to_owned(),
        kernel_version: "6.12".to_owned(),
        os_image: "Linux".to_owned(),
        hugepages: Vec::new(),
        swap_bytes: 8192,
    }
}

fn owners() -> HashMap<String, Owner> {
    let owner = |container: &str, id: &str| Owner {
        namespace: "default".to_owned(),
        pod: "web".to_owned(),
        container: container.to_owned(),
        image: "sha256:1".to_owned(),
        id: id.to_owned(),
        created_nanos: 1_767_322_800_000_000_000,
        sandbox: container.is_empty(),
    };
    HashMap::from([
        ("abc".to_owned(), owner("app", "abc")),
        ("box".to_owned(), owner("", "box")),
    ])
}

/// What a scrape of a machine that runs the pod of the other tests finds.
pub(in crate::metrics) fn cgroups() -> Cgroups {
    Tree::new().read(Some(&owners()))
}

fn document(cgroups: Cgroups) -> String {
    cgroups.write(&[pod()], Format::Text)
}

fn scrape(layout: Layout) -> String {
    document(Tree::of(layout).read(Some(&owners())))
}

#[test]
fn a_container_has_every_figure_of_its_cgroup() {
    has_every_figure(&scrape(Layout::Runc));
}

#[test]
fn a_container_of_crun_has_every_figure_of_its_cgroup() {
    has_every_figure(&scrape(Layout::Crun));
}

fn has_every_figure(text: &str) {
    let samples = samples(text);
    let id = format!(
        "/{}/cri-containerd-abc.scope",
        pod_cgroup_path(&pod()).display()
    );
    let app = [
        ("container", "app"),
        ("id", &*id),
        ("image", "docker.io/library/nginx:1"),
        ("name", "abc"),
        ("namespace", "default"),
        ("pod", "web"),
    ];
    for (name, value) in [
        ("container_cpu_usage_seconds_total", 2.5),
        ("container_cpu_user_seconds_total", 2.0),
        ("container_cpu_system_seconds_total", 0.5),
        ("container_cpu_cfs_periods_total", 10.0),
        ("container_cpu_cfs_throttled_periods_total", 4.0),
        ("container_cpu_cfs_throttled_seconds_total", 1.5),
        ("container_memory_cache", 90.0),
        ("container_memory_rss", 50.0),
        ("container_memory_swap", 12.0),
        ("container_memory_usage_bytes", 250.0),
        ("container_memory_working_set_bytes", 210.0),
        ("container_memory_events_max_total", 3.0),
        ("container_oom_events_total", 1.0),
        ("container_pressure_cpu_waiting_seconds_total", 0.25),
        ("container_pressure_io_stalled_seconds_total", 2.0),
        ("container_processes", 2.0),
        ("container_file_descriptors", 2.0),
        ("container_sockets", 1.0),
        ("container_threads", 9.0),
        ("container_threads_max", 64.0),
        ("container_ulimits_soft", -1.0),
    ] {
        let sample = find(&samples, name, &app);
        assert_eq!(
            (sample.value, sample.timestamp_ms),
            (value, Some(TIME_MS)),
            "{name}"
        );
    }
    for (name, value) in [
        ("container_creation_time_seconds", 1_767_322_800.0),
        ("container_spec_cpu_quota", 50_000.0),
        ("container_spec_cpu_period", 100_000.0),
        ("container_spec_cpu_shares", 500.0),
        ("container_spec_memory_limit_bytes", 1000.0),
        ("container_spec_memory_swap_limit_bytes", 0.0),
    ] {
        let sample = find(&samples, name, &app);
        assert_eq!((sample.value, sample.timestamp_ms), (value, None), "{name}");
    }
    let fault = [
        ("failure_type", "pgmajfault"),
        ("scope", "container"),
        app[0],
    ];
    assert_eq!(
        find(&samples, "container_memory_failures_total", &fault).value,
        1.0
    );
    let disk = [("device", "/dev/sda"), app[0]];
    assert_eq!(
        find(&samples, "container_fs_writes_bytes_total", &disk).value,
        200.0
    );
    let written = [
        ("operation", "Write"),
        ("major", "8"),
        ("minor", "0"),
        app[0],
    ];
    assert_eq!(
        find(&samples, "container_blkio_device_usage_total", &written).value,
        200.0
    );
    assert_eq!(
        samples.iter().filter(|s| s.name == LIMITED).count(),
        1,
        "only cgroups with a quota are throttled"
    );
    assert!(!text.contains("io_cost"), "no family without a sample");
}

#[test]
fn a_pod_is_named_by_its_cgroup_and_its_sandbox_has_the_network() {
    is_named_and_has_the_network(&scrape(Layout::Runc));
}

#[test]
fn a_pod_of_crun_is_named_by_its_cgroup_and_its_sandbox_has_the_network() {
    is_named_and_has_the_network(&scrape(Layout::Crun));
}

fn is_named_and_has_the_network(text: &str) {
    let samples = samples(text);
    let id = format!("/{}", pod_cgroup_path(&pod()).display());
    let whole = [
        ("container", ""),
        ("id", &*id),
        ("namespace", "default"),
        ("pod", "web"),
    ];
    assert_eq!(
        find(&samples, "container_cpu_usage_seconds_total", &whole).value,
        3.0
    );
    assert_eq!(find(&samples, "container_threads", &whole).value, 5.0);
    let eth0 = [
        ("container", ""),
        ("interface", "eth0"),
        ("name", "box"),
        ("namespace", "default"),
        ("pod", "web"),
    ];
    for (name, value) in [
        ("container_network_receive_bytes_total", 10.0),
        ("container_network_receive_packets_total", 2.0),
        ("container_network_receive_errors_total", 1.0),
        ("container_network_receive_packets_dropped_total", 3.0),
        ("container_network_transmit_bytes_total", 20.0),
        ("container_network_transmit_packets_total", 4.0),
        ("container_network_transmit_errors_total", 5.0),
        ("container_network_transmit_packets_dropped_total", 6.0),
    ] {
        assert_eq!(find(&samples, name, &eth0).value, value, "{name}");
    }
    let received = "container_network_receive_bytes_total";
    let interfaces: Vec<_> = samples
        .iter()
        .filter(|s| s.name == received)
        .filter_map(|s| s.label("interface"))
        .collect();
    assert_eq!(
        interfaces,
        ["ens3", "eth0"],
        "neither loopback nor host ends"
    );
}

/// The processes, file descriptors and sockets reported of the container.
fn counted(tree: &Tree) -> [Option<f64>; 3] {
    let text = document(tree.read(Some(&owners())));
    let samples = samples(&text);
    [
        "container_processes",
        "container_file_descriptors",
        "container_sockets",
    ]
    .map(|name| {
        let mut of_app = samples
            .iter()
            .filter(|s| s.name == name && s.label("container") == Some("app"));
        of_app.next().map(|s| s.value)
    })
}

#[test]
fn what_cannot_be_read_of_one_process_is_not_reported_too_low() {
    // The second process of the container has ended since it was listed.
    let tree = Tree::new();
    assert_eq!(counted(&tree), [Some(2.0), Some(2.0), Some(1.0)]);

    tree.link("proc/72/fd/0", "socket:[2]");
    assert_eq!(counted(&tree), [Some(2.0), Some(3.0), Some(2.0)]);

    // Reading what is no link fails, as reading the link of a process that may not be
    // traced does.
    tree.write("proc/72/fd/1", "");
    assert_eq!(counted(&tree), [Some(2.0), Some(4.0), None]);

    std::fs::remove_dir_all(tree.root.join("proc/72/fd")).unwrap();
    tree.write("proc/72/fd", "not to be listed");
    assert_eq!(counted(&tree), [Some(2.0), None, None]);

    let procs = format!("{}/cri-containerd-abc.scope/cgroup.procs", tree.pod());
    std::fs::remove_file(tree.root.join(procs)).unwrap();
    assert_eq!(counted(&tree), [None, None, None]);
}

#[test]
fn what_takes_too_long_to_count_is_left_out() {
    // Processes that share a table have all of it each.
    let sharing = |tree: &Tree, others: u32| {
        for number in 0..510 {
            tree.link(&format!("proc/71/fd/more-{number}"), "/dev/null");
        }
        let mut pids = "71\n".to_owned();
        for pid in 1000..1000 + others {
            tree.link(&format!("proc/{pid}/fd"), "../71/fd");
            pids.push_str(&format!("{pid}\n"));
        }
        let scope = format!("{}/cri-containerd-abc.scope", tree.pod());
        tree.write(&format!("{scope}/cgroup.procs"), &pids);
    };
    let tree = Tree::new();
    sharing(&tree, 31);
    assert_eq!(counted(&tree), [Some(32.0), Some(16_384.0), Some(32.0)]);
    let tree = Tree::new();
    sharing(&tree, 32);
    assert_eq!(counted(&tree), [Some(33.0), None, None]);

    let pids: String = (0..4097).map(|n| format!("{}\n", 5000 + n)).collect();
    let scope = format!("{}/cri-containerd-abc.scope", tree.pod());
    tree.write(&format!("{scope}/cgroup.procs"), &pids);
    assert_eq!(counted(&tree), [Some(4097.0), None, None]);
}

#[test]
fn the_kernel_tells_how_many_descriptors_there_are() {
    let own = std::process::id();
    let files = Files {
        proc: "/proc".into(),
        sized_tables: true,
        ..Tree::new().files()
    };
    if std::fs::metadata("/proc/self/fd").unwrap().len() == 0 {
        return;
    }
    let _open: Vec<_> = (0..64)
        .map(|_| std::net::UdpSocket::bind("127.0.0.1:0").unwrap())
        .collect();
    let open = files.open_files(&[own]);
    assert!(open.descriptors >= Some(64), "{open:?}");
    assert!(open.sockets >= Some(64), "{open:?}");
    let many = files.open_files(&[own; 300]);
    assert!(many.descriptors >= Some(300 * 64), "{many:?}");
    assert_eq!(many.sockets, None);
    assert_eq!(files.open_files(&[own; 4097]), OpenFiles::default());
}

#[tokio::test]
async fn scrapes_at_the_same_time_share_one_scan() {
    let tree = Tree::new();
    let clock = Clock::starting_at(1_000);
    let runtime = FakeRuntime::new(clock);
    let mut config = Config::new("n1", Vec::new());
    config.cgroup_root = tree.root.join("cgroup");
    let scanner = Scanner::new(&config, &machine(), clock);
    let scans = || {
        let calls = runtime.calls();
        calls.iter().filter(|c| *c == "ListPodSandbox").count()
    };
    let (one, two) = tokio::join!(scanner.scan(&runtime), scanner.scan(&runtime));
    assert!(Arc::ptr_eq(&one, &two));
    assert_eq!(scans(), 1);

    // Whoever began the scan may go; the others still get it.
    let mut first = Box::pin(scanner.scan(&runtime));
    assert!(still_waits(&mut first).await);
    let mut second = Box::pin(scanner.scan(&runtime));
    assert!(still_waits(&mut second).await);
    drop(first);
    assert!(!second.await.incomplete);
    assert_eq!(scans(), 2);

    // One nobody waits for any more ends, and the next scrape does not get stuck on it.
    let mut alone = Box::pin(scanner.scan(&runtime));
    assert!(still_waits(&mut alone).await);
    drop(alone);
    assert!(!scanner.scan(&runtime).await.incomplete);
    let files = tree.files();
    assert!(files.read(None, TIME_MS, || false).is_none());
}

/// Whether the future still waits after it was polled once.
async fn still_waits<F: Future + Unpin>(future: &mut F) -> bool {
    std::future::poll_fn(|context| {
        let polled = std::pin::Pin::new(&mut *future).poll(context);
        std::task::Poll::Ready(polled.is_pending())
    })
    .await
}

#[test]
fn cgroups_a_container_makes_are_counted_as_its_own() {
    let tree = Tree::of(Layout::Crun);
    let inner = format!("{}/cri-containerd-abc.scope/container", tree.pod());
    tree.write(&format!("{inner}/cgroup.procs"), "");
    tree.write(&format!("{inner}/init.scope/cgroup.procs"), "71\n");
    tree.write(
        &format!("{inner}/system.slice/a.service/cgroup.procs"),
        "72\n",
    );
    // This one moved while the list was made.
    tree.write(
        &format!("{inner}/system.slice/b.service/cgroup.procs"),
        "72\n73\n",
    );
    assert_eq!(counted(&tree), [Some(3.0), Some(2.0), Some(1.0)]);
    let text = document(tree.read(Some(&owners())));
    let samples = samples(&text);
    let app = [("container", "app")];
    assert_eq!(find(&samples, "container_ulimits_soft", &app).value, -1.0);
    assert!(
        !text.contains(".scope/container"),
        "what is below a scope is no cgroup of its own"
    );
    let processes = |id: &str| {
        let of = |s: &&v8s_metrics::Sample<'_>| s.name == "container_processes";
        let row = samples
            .iter()
            .filter(of)
            .find(|s| s.label("id") == Some(id));
        row.map(|s| s.value)
    };
    let pod = format!("/{}", pod_cgroup_path(&pod()).display());
    assert_eq!(
        processes(&format!("{pod}/cri-containerd-box.scope")),
        Some(1.0),
        "not those of the pod's other containers"
    );
}

#[test]
fn the_machine_is_the_root_cgroup() {
    let tree = Tree::new();
    let text = document(tree.read(Some(&owners())));
    let samples = samples(&text);
    let root = [("id", "/"), ("container", ""), ("pod", "")];
    for (name, value) in [
        ("container_cpu_usage_seconds_total", 9.0),
        ("container_memory_usage_bytes", 150.0),
        ("container_memory_working_set_bytes", 130.0),
        ("container_memory_swap", 3.0 * 1024.0),
        ("container_spec_memory_limit_bytes", 4096.0),
        ("container_threads", 2.0),
        ("container_ulimits_soft", 1024.0),
    ] {
        assert_eq!(find(&samples, name, &root).value, value, "{name}");
    }
    let disk = [("id", "/"), ("device", "/dev/sda1")];
    assert_eq!(
        find(&samples, "container_fs_reads_total", &disk).value,
        11.0
    );
    assert_eq!(
        find(&samples, "container_fs_read_seconds_total", &disk).value,
        3.0
    );
    assert!(find(&samples, "container_fs_limit_bytes", &disk).value > 0.0);
    let mut devices: Vec<_> = samples
        .iter()
        .filter(|s| s.name == "container_fs_limit_bytes")
        .filter_map(|s| s.label("device"))
        .collect();
    devices.sort_unstable();
    let own = tree.root.join("cgroup");
    let mut expected = ["/dev/sda1", own.to_str().unwrap()];
    expected.sort_unstable();
    assert_eq!(devices, expected);

    let labels = [("boot_id", "b"), ("machine_id", "m"), ("system_uuid", "s")];
    assert_eq!(find(&samples, "machine_cpu_cores", &labels).value, 4.0);
    assert_eq!(
        find(&samples, "machine_memory_bytes", &labels).value,
        4096.0
    );
    let version = [("kernelVersion", "6.12"), ("osVersion", "Linux")];
    assert_eq!(find(&samples, "cadvisor_version_info", &version).value, 1.0);

    let units: Vec<_> = samples
        .iter()
        .filter(|s| s.name == "container_processes")
        .filter_map(|s| s.label("id"))
        .filter(|id| id.starts_with("/system.slice"))
        .collect();
    assert_eq!(units, ["/system.slice/agent.service"]);
}

#[test]
fn containers_nobody_can_name_are_left_out() {
    let text = document(Tree::new().read(None));
    let samples = samples(&text);
    assert_eq!(find(&samples, "container_scrape_error", &[]).value, 1.0);
    assert!(!text.contains(".scope"));
    let text = document(cgroups());
    assert!(text.contains("container_scrape_error 0"));
}

#[tokio::test]
async fn the_runtime_names_containers_and_the_image_of_sandboxes() {
    let tree = Tree::new();
    let clock = Clock::starting_at(1_000);
    let runtime = FakeRuntime::new(clock);
    let mut config = Config::new("n1", Vec::new());
    config.cgroup_root = tree.root.join("cgroup");
    let scanner = Scanner::new(&config, &machine(), clock);
    let scan = async || Arc::unwrap_or_clone(scanner.scan(&runtime).await);
    let labels = HashMap::from([
        ("io.kubernetes.pod.name".to_owned(), "web".to_owned()),
        (
            "io.kubernetes.pod.namespace".to_owned(),
            "default".to_owned(),
        ),
    ]);
    let sandbox = v1::PodSandboxConfig {
        labels,
        ..v1::PodSandboxConfig::default()
    };
    let id = runtime
        .run_pod_sandbox(sandbox, String::new())
        .await
        .unwrap();
    runtime.set_image(
        "pause",
        v1::Image {
            repo_tags: vec!["registry.k8s.io/pause:3.10".to_owned()],
            pinned: true,
            ..v1::Image::default()
        },
    );
    tree.write(
        &format!("{}/cri-containerd-{id}.scope/cpu.stat", tree.pod()),
        "usage_usec 5\n",
    );
    tree.write(
        &format!("cgroup/{RUNTIME_CGROUP}/cpu.stat"),
        "usage_usec 5\n",
    );
    tree.write(&format!("cgroup/{RUNTIME_CGROUP}/cgroup.procs"), "4\n");
    let text = document(scan().await);
    let samples = samples(&text);
    let labels = [
        ("image", "registry.k8s.io/pause:3.10"),
        ("name", &*id),
        ("namespace", "default"),
        ("pod", "web"),
    ];
    find(&samples, "container_cpu_usage_seconds_total", &labels);
    let unit = format!("/{RUNTIME_CGROUP}");
    find(&samples, "container_processes", &[("id", &*unit)]);
}

#[test]
fn a_missing_cgroup_directory_is_an_empty_document() {
    let mut files = Tree::new().files();
    files.cgroup_root = Path::new("/nonexistent").to_path_buf();
    let text = document(files.read(Some(&HashMap::new()), TIME_MS, || true).unwrap());
    assert!(!text.contains("container_cpu_usage_seconds_total"));
}
