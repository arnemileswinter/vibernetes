//! Against a host made of files: programs that write down how they were called, and the
//! parts of `/sys` and `/dev` that a disk of a storage network shows up in.

use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::{AtomicU32, Ordering};

use bytes::Bytes;
use k8s_openapi::api::core::v1::FCVolumeSource;
use serde_json::{Value, json};
use v8s_api::client::WriteOptions;
use v8s_api::ident::ResourceScope;

use super::*;
use crate::Clock;
use crate::pod::tests::Api;

static NEXT_DIR: AtomicU32 = AtomicU32::new(0);

const NODE: &str = "node-1";
const IQN: &str = "iqn.2024-01.example:disks";
const PORTAL: &str = "192.0.2.7:3260";
const LINK: &str = "ip-192.0.2.7:3260-iscsi-iqn.2024-01.example:disks-lun-1";

const ISCSIADM: &str = r#"
case "$*" in
  *"-m iface"*"-o show")
    echo 'iface.iscsi_ifacename = default'
    echo 'iface.transport_name = tcp'
    echo 'iface.initiatorname = <empty>'
    echo 'iface.mtu = 0' ;;
  *"-m discoverydb"*"-o new")
    mkdir -p etc/iscsi/send_targets/192.0.2.7,3260
    cat > etc/iscsi/send_targets/192.0.2.7,3260/st_config <<'RECORD'
# BEGIN RECORD 2.1.13
discovery.startup = manual
discovery.sendtargets.address = 192.0.2.7
discovery.sendtargets.port = 3260
# END RECORD
RECORD
    ;;
  *"-m discoverydb"*"-o show")
    sed 's/\(auth.password.* = \).*/\1********/' etc/iscsi/send_targets/*/st_config ;;
  *--discover)
    mkdir -p etc/iscsi/nodes/iqn.2024-01.example:disks/192.0.2.7,3260,1
    cat > etc/iscsi/nodes/iqn.2024-01.example:disks/192.0.2.7,3260,1/default <<'RECORD'
# BEGIN RECORD 2.1.13
node.name = iqn.2024-01.example:disks
node.tpgt = 1
node.session.auth.password = older
iface.iscsi_ifacename = default
node.conn[0].address = 192.0.2.7
node.conn[0].port = 3260
# END RECORD
RECORD
    ;;
  *"-m node"*"-o show")
    sed 's/\(auth.password.* = \).*/\1********/' etc/iscsi/nodes/*/*/default ;;
  *--login*) mv offline sys/class/iscsi_host ;;
  *--logout*) mv sys/class/iscsi_host offline ;;
esac
"#;

fn digest(data: &[u8]) -> [u8; 32] {
    let mut out = [0; 32];
    for (i, byte) in data.iter().enumerate() {
        out[i % 32] = u8::wrapping_mul(out[i % 32], 31).wrapping_add(*byte);
    }
    out
}

struct Machine {
    dir: PathBuf,
}

impl Drop for Machine {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Machine {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!(
            "v8s-san-{}-{}",
            std::process::id(),
            NEXT_DIR.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("bin")).unwrap();
        let machine = Self { dir };
        std::fs::create_dir_all(machine.dir.join("sys/class")).unwrap();
        for program in ["multipath", "blockdev", "fsck", "mkfs.ext4", "mkfs.xfs"] {
            machine.program(program, "");
        }
        machine.program("blkid", "exit 2");
        machine.program("iscsiadm", ISCSIADM);
        machine
    }

    fn write(&self, path: &str, content: &str) {
        let path = self.dir.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, content).unwrap();
    }

    fn read(&self, path: &str) -> String {
        std::fs::read_to_string(self.dir.join(path)).unwrap()
    }

    fn program(&self, name: &str, script: &str) {
        let path = self.dir.join("bin").join(name);
        let dir = self.dir.display();
        let script = format!("#!/bin/sh\ncd '{dir}'\necho \"{name} $*\" >> log\n{script}\n");
        std::fs::write(&path, script).unwrap();
        std::fs::set_permissions(&path, PermissionsExt::from_mode(0o755)).unwrap();
    }

    fn host(&self) -> Host {
        Host {
            root: self.dir.clone(),
            programs: Some(self.dir.join("bin")),
        }
    }

    /// The programs that ran since the last call.
    fn ran(&self) -> Vec<String> {
        let log = std::fs::read_to_string(self.dir.join("log")).unwrap_or_default();
        let _ = std::fs::remove_file(self.dir.join("log"));
        let dir = format!("{}/", self.dir.display());
        log.lines().map(|line| line.replace(&dir, "/")).collect()
    }

    fn disk(&self, name: &str, link: &str) {
        self.write(&format!("dev/{name}"), &"\0".repeat(128 * 1024));
        self.write(&format!("sys/block/{name}/device/delete"), "");
        let link = self.dir.join("dev/disk").join(link);
        std::fs::create_dir_all(link.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(self.dir.join("dev").join(name), link).unwrap();
    }

    /// LUN 1 of the target as `sda`, there for as long as the host is logged in.
    fn iscsi_disk(&self) {
        self.disk("sda", &format!("by-path/{LINK}"));
        self.write("sys/class/scsi_host/host3/scan", "");
        let session = "offline/host3/device/session1";
        self.write(
            &format!("{session}/iscsi_session/session1/targetname"),
            &format!("{IQN}\n"),
        );
        let connection = format!("{session}/connection1:0/iscsi_connection/connection1:0");
        for (file, content) in [
            ("address", "192.0.2.7\n"),
            ("port", "3260\n"),
            ("persistent_address", "192.0.2.7\n"),
            ("persistent_port", "3260\n"),
        ] {
            self.write(&format!("{connection}/{file}"), content);
        }
        self.write(&format!("{session}/target3:0:0/3:0:0:1/block/sda/dev"), "");
    }

    fn multipath(&self, device: &str, disks: &[&str]) {
        self.write(&format!("dev/{device}"), "");
        self.write(&format!("sys/block/{device}/dm/uuid"), "mpath-3600\n");
        for disk in disks {
            self.write(&format!("sys/block/{device}/slaves/{disk}/dev"), "");
        }
    }
}

fn target(more: Value) -> Result<iscsi::Target, SanError> {
    let mut source = json!({"targetPortal": "192.0.2.7", "iqn": IQN, "lun": 1});
    let Value::Object(more) = more else {
        panic!("{more}");
    };
    for (key, value) in more {
        source[key] = value;
    }
    iscsi::Target::new(&serde_json::from_value(source).unwrap(), "pv")
}

#[tokio::test]
async fn an_iscsi_disk_comes_with_a_login_and_goes_with_a_logout() {
    let machine = Machine::new();
    machine.iscsi_disk();
    let host = machine.host();
    let target = target(json!({})).unwrap();

    let device = iscsi::attach(&host, &target, &Chap::new()).await.unwrap();
    assert_eq!(device, machine.dir.join("dev/sda"));
    assert_eq!(machine.read("sys/class/scsi_host/host3/scan"), "0 0 1");
    let discovery = format!("iscsiadm -m discoverydb -t sendtargets -p {PORTAL} -I default");
    let node = format!("iscsiadm -m node -p {PORTAL} -T {IQN}");
    assert_eq!(
        machine.ran(),
        [
            "iscsiadm -m iface -I default -o show".to_owned(),
            format!("{discovery} -o new"),
            format!("{discovery} --discover"),
            format!("{node} -I default -o update -n node.session.scan -v manual"),
            format!("{node} -I default --login"),
            format!("{node} -o update -n node.startup -v manual"),
        ]
    );

    // With a session there is nothing to log in to.
    iscsi::attach(&host, &target, &Chap::new()).await.unwrap();
    assert_eq!(machine.ran(), ["iscsiadm -m iface -I default -o show"]);

    iscsi::detach(&host, &target, true).await.unwrap();
    assert_eq!(machine.read("sys/block/sda/device/delete"), "1");
    assert_eq!(machine.ran(), [] as [&str; 0]);
    iscsi::detach(&host, &target, false).await.unwrap();
    assert_eq!(
        machine.ran(),
        [
            format!("{node} --logout -I default"),
            format!("{node} -o delete -I default"),
        ]
    );

    // Nothing is left to log out from, as after a reboot.
    machine.program("iscsiadm", "exit 21");
    iscsi::detach(&host, &target, false).await.unwrap();
    machine.program("iscsiadm", "exit 1");
    assert!(iscsi::detach(&host, &target, false).await.is_err());
}

#[tokio::test]
async fn chap_passwords_reach_iscsiadm_in_its_records_only() {
    const PORTAL_RECORD: &str = "etc/iscsi/send_targets/192.0.2.7,3260/st_config";
    const NODE_RECORD: &str = "etc/iscsi/nodes/iqn.2024-01.example:disks/192.0.2.7,3260,1/default";
    let machine = Machine::new();
    machine.iscsi_disk();
    // Of an earlier build that kept its records elsewhere.
    let left = "var/lib/iscsi/send_targets/192.0.2.7,3260/st_config";
    machine.write(left, "discovery.sendtargets.address = 192.0.2.7\n");
    std::fs::File::options()
        .write(true)
        .open(machine.dir.join(left))
        .unwrap()
        .set_modified(std::time::UNIX_EPOCH)
        .unwrap();
    let host = machine.host();
    let target = target(json!({"chapAuthDiscovery": true, "chapAuthSession": true})).unwrap();
    let mut chap = Chap::from([
        (
            "discovery.sendtargets.auth.password".to_owned(),
            b"first".to_vec(),
        ),
        ("node.session.auth.username".to_owned(), b"me".to_vec()),
        (
            "node.session.auth.password".to_owned(),
            b"second = #2\n".to_vec(),
        ),
        ("unrelated".to_owned(), b"third".to_vec()),
    ]);
    iscsi::attach(&host, &target, &chap).await.unwrap();
    let ran = machine.ran().join("\n");
    for setting in [
        "-n discovery.sendtargets.auth.authmethod -v CHAP",
        "-n node.session.auth.authmethod -v CHAP",
    ] {
        assert!(ran.contains(setting), "{setting}: {ran}");
    }
    for secret in ["first", "second", "third", "username"] {
        assert!(!ran.contains(secret), "{secret}: {ran}");
    }
    assert_eq!(
        machine.read(PORTAL_RECORD),
        "# BEGIN RECORD 2.1.13\n\
         discovery.startup = manual\n\
         discovery.sendtargets.address = 192.0.2.7\n\
         discovery.sendtargets.port = 3260\n\
         # END RECORD\n\
         discovery.sendtargets.auth.password = first\n"
    );
    let node = machine.read(NODE_RECORD);
    assert!(node.contains("\nnode.tpgt = 1\n"), "{node}");
    assert!(
        node.ends_with(
            "\nnode.session.auth.username = me\nnode.session.auth.password = second = #2\n"
        ),
        "{node}"
    );
    assert!(!node.contains("older"), "{node}");
    for record in [PORTAL_RECORD, NODE_RECORD] {
        let mode = std::fs::metadata(machine.dir.join(record))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600, "{record}");
    }
    assert!(!machine.read(left).contains("first"));
    assert!(!machine.dir.join("etc/iscsi/.vibernetes.new").exists());

    // What would add settings of its own to the record is not a password.
    iscsi::detach(&host, &target, false).await.unwrap();
    chap.insert(
        "discovery.sendtargets.auth.password".to_owned(),
        b"first\nnode.startup = automatic".to_vec(),
    );
    let error = iscsi::attach(&host, &target, &chap).await.unwrap_err();
    assert_eq!(
        error.to_string(),
        "the Secret's discovery.sendtargets.auth.password is not one line of at most 255 bytes"
    );
}

#[tokio::test]
async fn a_record_cannot_lead_out_of_the_database() {
    let machine = Machine::new();
    machine.write("etc/iscsi/nodes/a/b,3260,1/default", "");
    let settings = || vec![("node.session.auth.password", "secret".to_owned())];
    for (address, error) in [
        (
            "../../../b",
            "iscsiadm shows no record that CHAP could be set in",
        ),
        (
            "192.0.2.9",
            "writing the CHAP settings for iscsiadm: neither in /var/lib/iscsi nor in /etc/iscsi",
        ),
    ] {
        let shown = format!(
            "# BEGIN RECORD 2.1.13\nnode.name = a\nnode.tpgt = 1\n\
             iface.iscsi_ifacename = default\nnode.conn[0].address = {address}\n\
             node.conn[0].port = 3260\n# END RECORD\n"
        );
        let refused = records::set(&machine.host(), &shown, settings()).await;
        assert_eq!(refused.unwrap_err().to_string(), error);
    }
    assert_eq!(machine.read("etc/iscsi/nodes/a/b,3260,1/default"), "");
}

#[tokio::test]
async fn an_initiator_name_gets_an_interface_of_its_own() {
    let machine = Machine::new();
    machine.iscsi_disk();
    let host = machine.host();
    let target = target(json!({"initiatorName": "iqn.2024-01.example:me"})).unwrap();
    iscsi::attach(&host, &target, &Chap::new()).await.unwrap();
    let interface = format!("iscsiadm -m iface -I {PORTAL}:pv");
    let ran = machine.ran();
    assert_eq!(
        ran[1..5],
        [
            format!("{interface} -o new"),
            format!("{interface} -o update -n iface.initiatorname -v iqn.2024-01.example:me"),
            format!("{interface} -o update -n iface.mtu -v 0"),
            format!("{interface} -o update -n iface.transport_name -v tcp"),
        ]
    );
    iscsi::detach(&host, &target, false).await.unwrap();
    assert_eq!(
        *machine.ran().last().unwrap(),
        format!("{interface} -o delete")
    );
}

#[tokio::test]
async fn a_multipath_device_goes_before_its_paths() {
    let machine = Machine::new();
    machine.iscsi_disk();
    machine.multipath("dm-1", &["sda"]);
    // A logical volume on the disk is not the disk.
    machine.write("sys/block/dm-0/slaves/sda/dev", "");
    machine.write("sys/block/dm-0/dm/uuid", "LVM-abc\n");
    let host = machine.host();
    let target = target(json!({})).unwrap();
    let device = iscsi::attach(&host, &target, &Chap::new()).await.unwrap();
    assert_eq!(device, machine.dir.join("dev/dm-1"));
    machine.ran();
    iscsi::detach(&host, &target, true).await.unwrap();
    assert_eq!(machine.ran(), ["multipath -f /dev/dm-1"]);
}

#[test]
fn iscsi_names_cannot_leave_their_directory() {
    for more in [
        json!({"targetPortal": "../x"}),
        json!({"portals": ["a/b"]}),
        json!({"iscsiInterface": "../../passwd"}),
        json!({"iscsiInterface": "--login"}),
    ] {
        assert!(target(more.clone()).is_err(), "{more}");
    }
    let target = target(json!({"portals": ["192.0.2.7:3260", "192.0.2.8"]})).unwrap();
    assert_eq!(target.unique_name(), format!("192.0.2.7:{IQN}:1"));
}

#[tokio::test]
async fn fibre_channel_disks_are_found_by_port_or_by_name() {
    let source = |body: Value| serde_json::from_value::<FCVolumeSource>(body).unwrap();
    let by_port = fc::Target::new(&source(json!({"targetWWNs": ["50060e80"], "lun": 2}))).unwrap();
    let by_name = fc::Target::new(&source(json!({"wwids": ["3600 508b"]}))).unwrap();
    assert_eq!(by_port.unique_name(), "[50060e80]:2");
    assert!(fc::Target::new(&source(json!({"targetWWNs": ["50060e80"]}))).is_err());

    let machine = Machine::new();
    let host = machine.host();
    machine.write("sys/class/scsi_host/host0/scan", "");
    machine.disk("sdx", "by-path/pci-0000:01-fc-0x50060e80-lun-21");
    assert!(fc::attach(&host, &by_port).await.is_err());
    assert_eq!(machine.read("sys/class/scsi_host/host0/scan"), "- - -");

    machine.disk("sdb", "by-path/pci-0000:01-fc-0x50060e80-lun-2");
    machine.disk("sdc", "by-path/pci-0000:02-fc-0x50060e80-lun-2");
    machine.disk("sdd", "by-id/scsi-3600_508b");
    let device = |name: &str| machine.dir.join("dev").join(name);
    assert_eq!(fc::attach(&host, &by_port).await.unwrap(), device("sdb"));
    assert_eq!(fc::attach(&host, &by_name).await.unwrap(), device("sdd"));

    machine.multipath("dm-0", &["sdb", "sdc"]);
    assert_eq!(fc::attach(&host, &by_port).await.unwrap(), device("dm-0"));
    fc::detach(&host, &by_port).await.unwrap();
    assert_eq!(
        machine.ran(),
        [
            "multipath -f /dev/dm-0",
            "blockdev --flushbufs /dev/sdb",
            "blockdev --flushbufs /dev/sdc",
        ]
    );
    for (disk, deleted) in [("sdb", "1"), ("sdc", "1"), ("sdd", ""), ("sdx", "")] {
        let file = format!("sys/block/{disk}/device/delete");
        assert_eq!(machine.read(&file), deleted, "{disk}");
    }
}

#[tokio::test]
async fn only_a_blank_disk_is_formatted() {
    let machine = Machine::new();
    let host = machine.host();
    machine.disk("sda", "by-id/a");
    machine.write("dev/short", "x");
    let pod = Pod::default();
    let wants = |type_: Option<&str>, read_only| {
        Filesystem::new(&pod, type_, read_only, &[], None).unwrap()
    };
    let sda = machine.dir.join("dev/sda");
    let blkid = "blkid -p -s TYPE -s PTTYPE -o export /dev/sda";
    let formatted = "echo DEVNAME=/dev/sda; echo TYPE=ext4";
    // (what blkid does, wanted type, read-only, what else runs, whether it works and the
    // disk then holds the wanted filesystem)
    for (found, type_, read_only, runs, works) in [
        (
            "exit 2",
            None,
            false,
            Some("mkfs.ext4 -F -m0 /dev/sda"),
            Some(true),
        ),
        (
            "exit 2",
            Some("xfs"),
            false,
            Some("mkfs.xfs -f /dev/sda"),
            Some(true),
        ),
        ("exit 2", None, true, None, None),
        (formatted, None, false, Some("fsck -a /dev/sda"), Some(true)),
        (
            formatted,
            Some("xfs"),
            false,
            Some("fsck -a /dev/sda"),
            Some(false),
        ),
        (formatted, None, true, None, Some(true)),
        ("echo PTTYPE=gpt", None, true, None, Some(false)),
        ("exit 4", None, false, None, None),
        ("echo LABEL=x", None, false, None, None),
    ] {
        machine.program("blkid", found);
        let prepared = wants(type_, read_only).prepare(&host, &sda).await;
        assert_eq!(prepared.ok(), works, "{found}");
        let ran = machine.ran();
        assert_eq!(ran[0], blkid);
        assert_eq!(ran.get(1).map(String::as_str), runs, "{found}");
    }

    machine.program("blkid", "exit 2");
    let short = machine.dir.join("dev/short");
    assert!(wants(None, false).prepare(&host, &short).await.is_err());
    assert_eq!(machine.ran().len(), 1);

    machine.program("blkid", formatted);
    for (code, works) in [(1, true), (4, false), (8, true)] {
        machine.program("fsck", &format!("exit {code}"));
        let prepared = wants(None, false).prepare(&host, &sda).await;
        assert_eq!(prepared.is_ok(), works, "{code}");
    }
    assert!(Filesystem::new(&pod, Some("x/../sh"), false, &[], None).is_err());
}

struct Agent {
    api: Arc<Api>,
    machine: Machine,
    san: San,
    in_use: Arc<VolumesInUse>,
}

impl Agent {
    /// On a node that has the volumes attached.
    async fn new(attached: &[String]) -> Self {
        let api = Arc::new(Api::new(Clock::starting_at(1_700_000_000)));
        let volumes: Vec<Value> = attached
            .iter()
            .map(|name| json!({"name": name, "devicePath": ""}))
            .collect();
        let node = json!({"apiVersion": "v1", "kind": "Node", "metadata": {"name": NODE},
            "status": {"volumesInUse": attached, "volumesAttached": volumes}});
        api.create(
            &ResourceScope::all(NODES),
            Bytes::from(node.to_string()),
            &WriteOptions::default(),
        )
        .await
        .unwrap();
        let machine = Machine::new();
        machine.iscsi_disk();
        let (san, in_use) = Self::start(&api, &machine);
        Self {
            api,
            machine,
            san,
            in_use,
        }
    }

    fn start(api: &Arc<Api>, machine: &Machine) -> (San, Arc<VolumesInUse>) {
        let in_use = Arc::new(VolumesInUse::default());
        let root = machine.dir.join("kubelet");
        let mut san = San::new(api.clone(), NODE, root, Some(digest), in_use.clone());
        san.host = Arc::new(machine.host());
        (san, in_use)
    }

    async fn use_disk(&self, pod: &str, more: Value, exclusive: bool) -> Result<PathBuf, SanError> {
        let pod: Pod = serde_json::from_value(json!({"metadata": {"uid": pod}})).unwrap();
        let wanted = Wanted {
            pod: &pod,
            volume: "pv",
            disk: Disk::Iscsi(target(more).unwrap()),
            chap: Chap::new(),
            filesystem: None,
            exclusive,
        };
        self.san.set_up(wanted).await
    }
}

fn unique_name(lun: i32) -> String {
    format!("kubernetes.io/iscsi/192.0.2.7:{IQN}:{lun}")
}

#[tokio::test]
async fn a_disk_stays_until_its_last_pod_is_gone() {
    let mut agent = Agent::new(&[unique_name(1)]).await;
    let device = agent.machine.dir.join("dev/sda");
    for pod in ["first", "second"] {
        assert_eq!(agent.use_disk(pod, json!({}), false).await.unwrap(), device);
    }
    assert!(matches!(
        agent.use_disk("third", json!({}), true).await,
        Err(SanError::InUseByOtherPod)
    ));
    agent.machine.ran();

    // What an earlier agent brought in, a later one gives back.
    let (san, in_use) = Agent::start(&agent.api, &agent.machine);
    (agent.san, agent.in_use) = (san, in_use);
    assert_eq!(agent.in_use.names(), [unique_name(1)]);
    agent.san.tear_down_pod("first").await.unwrap();
    assert_eq!(agent.machine.ran(), [] as [&str; 0]);
    agent.san.tear_down_pod("second").await.unwrap();
    assert!(agent.machine.ran()[0].contains("--logout"));
    assert_eq!(agent.san.disk_dirs(), [] as [PathBuf; 0]);
    agent.san.tear_down_pod("second").await.unwrap();
}

#[tokio::test]
async fn a_failed_logout_is_tried_again() {
    let agent = Agent::new(&[unique_name(1)]).await;
    agent.use_disk("pod", json!({}), false).await.unwrap();
    agent.machine.program("iscsiadm", "exit 9");
    assert!(agent.san.tear_down_pod("pod").await.is_err());
    agent.machine.program("iscsiadm", ISCSIADM);
    agent.machine.ran();
    agent.san.tear_down_pod("pod").await.unwrap();
    assert!(agent.machine.ran()[0].contains("--logout"));
}

#[tokio::test]
async fn another_disk_of_the_target_keeps_the_session() {
    let agent = Agent::new(&[unique_name(1), unique_name(2)]).await;
    agent
        .machine
        .disk("sdb", &format!("by-path/{}2", LINK.trim_end_matches('1')));
    agent.use_disk("first", json!({}), false).await.unwrap();
    let second = agent.use_disk("second", json!({"lun": 2}), false).await;
    assert_eq!(second.unwrap(), agent.machine.dir.join("dev/sdb"));
    agent.machine.ran();
    agent.san.tear_down_pod("first").await.unwrap();
    assert_eq!(agent.machine.ran(), [] as [&str; 0]);
    agent.san.tear_down_pod("second").await.unwrap();
    assert!(agent.machine.ran()[0].contains("--logout"));
}

#[tokio::test(start_paused = true)]
async fn a_disk_waits_until_the_node_is_granted_it() {
    let agent = Agent::new(&[]).await;
    let error = agent.use_disk("pod", json!({}), false).await.unwrap_err();
    assert!(matches!(error, SanError::NotAttached(_)), "{error}");
    assert_eq!(agent.machine.ran(), [] as [&str; 0]);
    assert_eq!(agent.in_use.names(), [unique_name(1)]);
}
