//! SELinux labels of volumes. A container reads only files that carry its label. A
//! volume gets it in one of two ways: the filesystem is mounted with the label for all of
//! its files (`-o context=`), where the driver can and the pod agrees, or the runtime
//! relabels file by file when it creates the container. On a host without SELinux
//! nothing here does anything.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use k8s_openapi::api::core::v1::{Pod, SELinuxOptions, SecurityContext, VolumeMount};

/// The label under which containers may use the sockets that plugins put into the agent's
/// directories.
const PLUGIN_DIR_LABEL: &str = "system_u:object_r:container_file_t:s0";

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[error("multiple SELinux labels found: {}", .0.join(","))]
pub(crate) struct MultipleLabels(Vec<String>);

/// The label the policy gives files of containers.
#[derive(Debug, PartialEq, Eq)]
struct Policy {
    user: String,
    role: String,
    type_: String,
}

/// SELinux as this host has it.
#[derive(Debug, Default)]
pub(crate) struct SeLinux {
    enabled: bool,
    policy: Option<Policy>,
}

/// The settings of a file of `key = value` lines.
fn settings(path: &Path) -> Option<BTreeMap<String, String>> {
    let text = std::fs::read_to_string(path).ok()?;
    let pairs = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.starts_with(['#', ';']))
        .filter_map(|line| line.split_once('='))
        .map(|(key, value)| {
            let value = value.trim().trim_matches('"');
            (key.trim().to_owned(), value.to_owned())
        });
    Some(pairs.collect())
}

/// The fields of a line of `/proc/self/mountinfo`: mount point, mount options, type of
/// filesystem and options of the filesystem.
fn mount_fields(line: &str) -> Option<(&str, &str, &str, &str)> {
    let (mount, filesystem) = line.split_once(" - ")?;
    let mut mount = mount.split(' ').skip(4);
    let mut filesystem = filesystem.split(' ');
    Some((
        mount.next()?,
        mount.next()?,
        filesystem.next()?,
        filesystem.nth(1)?,
    ))
}

fn has_option(options: &str, wanted: &str) -> bool {
    options.split(',').any(|option| option == wanted)
}

/// Whether the filesystem that holds `path` keeps a label per file. One mounted with one
/// label for all files does not say so.
fn labels_files(mount_table: &str, path: &Path) -> bool {
    mount_table
        .lines()
        .filter_map(mount_fields)
        .map(|(point, mount, _, filesystem)| {
            (crate::sys::unescape_mount_path(point), mount, filesystem)
        })
        .filter(|(point, ..)| path.starts_with(point))
        // The deepest mount point; of several on one point, the last covers the others.
        .max_by_key(|(point, ..)| point.components().count())
        .is_some_and(|(_, mount, filesystem)| {
            has_option(mount, "seclabel") || has_option(filesystem, "seclabel")
        })
}

impl Policy {
    fn read(root: &Path) -> Option<Self> {
        let own = root.join("usr/share/containers/selinux/contexts");
        let contexts = settings(&own).or_else(|| {
            let config = settings(&root.join("etc/selinux/config"))?;
            let of_type = root.join("etc/selinux").join(config.get("SELINUXTYPE")?);
            settings(&of_type.join("contexts/lxc_contexts"))
        })?;
        contexts.get("process").filter(|label| !label.is_empty())?;
        let mut file = contexts.get("file")?.splitn(4, ':').map(str::to_owned);
        Some(Self {
            user: file.next()?,
            role: file.next()?,
            type_: file.next()?,
        })
    }
}

impl SeLinux {
    /// SELinux on this machine. Whether it is on does not change without a reboot.
    pub(crate) fn host() -> &'static Self {
        static HOST: OnceLock<SeLinux> = OnceLock::new();
        HOST.get_or_init(|| Self::read(Path::new("/")))
    }

    fn read(root: &Path) -> Self {
        let mounted =
            std::fs::read_to_string(root.join("proc/self/mountinfo")).is_ok_and(|table| {
                table
                    .lines()
                    .filter_map(mount_fields)
                    .any(|(_, mount, type_, filesystem)| {
                        type_ == "selinuxfs"
                            && has_option(mount, "rw")
                            && has_option(filesystem, "rw")
                    })
            });
        // Without a policy everything runs as the kernel does.
        let labelled = std::fs::read_to_string(root.join("proc/self/attr/current"))
            .is_ok_and(|label| label.trim_end_matches(['\0', '\n']) != "kernel");
        let enabled = mounted && labelled;
        Self {
            enabled,
            policy: enabled.then(|| Policy::read(root)).flatten(),
        }
    }

    pub(crate) fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// The label of the files of a container with these options. Without a level the
    /// runtime picks one for the container, which is not known here.
    fn file_label(&self, options: &SELinuxOptions) -> Option<String> {
        let policy = self.policy.as_ref()?;
        let given = |option: &Option<String>| option.clone().filter(|option| !option.is_empty());
        let level = given(&options.level)?;
        let user = given(&options.user).unwrap_or_else(|| policy.user.clone());
        Some(format!("{user}:{}:{}:{level}", policy.role, policy.type_))
    }

    /// The label to mount a persistent volume of the pod with; `None` leaves the files to
    /// the runtime.
    ///
    /// # Errors
    /// When containers with different labels use the volume: only one of them could.
    pub(crate) fn mount_label(
        &self,
        pod: &Pod,
        volume: &str,
    ) -> Result<Option<String>, MultipleLabels> {
        let Some(spec) = pod.spec.as_ref().filter(|_| self.enabled) else {
            return Ok(None);
        };
        let of_pod = spec.security_context.as_ref();
        let label = |context: &Option<SecurityContext>, mounts: &Option<Vec<VolumeMount>>| {
            let used = mounts.iter().flatten().any(|mount| mount.name == volume);
            let options = context
                .as_ref()
                .and_then(|context| context.se_linux_options.as_ref())
                .or_else(|| of_pod?.se_linux_options.as_ref())
                .filter(|_| used)?;
            self.file_label(options)
        };
        let containers = spec
            .init_containers
            .iter()
            .flatten()
            .chain(&spec.containers)
            .filter_map(|c| label(&c.security_context, &c.volume_mounts));
        let ephemeral = spec
            .ephemeral_containers
            .iter()
            .flatten()
            .filter_map(|c| label(&c.security_context, &c.volume_mounts));
        let mut labels: BTreeSet<String> = containers.chain(ephemeral).collect();
        if labels.len() > 1 {
            return Err(MultipleLabels(labels.into_iter().collect()));
        }
        let recursive = of_pod.and_then(|context| context.se_linux_change_policy.as_deref())
            == Some("Recursive");
        Ok(labels.pop_first().filter(|_| !recursive))
    }

    /// Whether the runtime can relabel the files of the filesystem mounted at `path`.
    pub(crate) fn can_relabel(&self, path: &Path) -> std::io::Result<bool> {
        if !self.enabled {
            return Ok(false);
        }
        let table = std::fs::read_to_string("/proc/self/mountinfo")?;
        Ok(labels_files(&table, path))
    }

    /// Lets containers without privileges put their sockets into the directories.
    pub(crate) fn open_plugin_dirs(&self, dirs: &[PathBuf]) {
        if !self.enabled {
            return;
        }
        for dir in dirs {
            let labelled = std::fs::create_dir_all(dir).and_then(|()| {
                let flags = rustix::fs::XattrFlags::empty();
                let label = PLUGIN_DIR_LABEL.as_bytes();
                Ok(rustix::fs::setxattr(dir, "security.selinux", label, flags)?)
            });
            if let Err(error) = labelled {
                tracing::warn!(%error, dir = %dir.display(), "containerized plugins without privileges might not work: labelling their directory failed");
            }
        }
    }
}

/// The option that mounts a filesystem with one label for all of its files.
pub(crate) fn mount_option(label: &str) -> String {
    // The level holds commas, which would end the option.
    format!("context=\"{label}\"")
}

#[cfg(test)]
pub(super) mod tests {
    use serde_json::{Value, json};

    use super::*;

    /// A host with SELinux on and the policy of Fedora.
    pub(crate) fn enforcing() -> SeLinux {
        SeLinux {
            enabled: true,
            policy: Some(Policy {
                user: "system_u".to_owned(),
                role: "object_r".to_owned(),
                type_: "container_file_t".to_owned(),
            }),
        }
    }

    const SELINUXFS: &str =
        "31 23 0:20 / /sys/fs/selinux rw,relatime shared:9 - selinuxfs selinuxfs rw\n";

    #[test]
    fn the_host_tells_whether_selinux_is_on_and_how_files_are_labelled() {
        let root = std::env::temp_dir().join(format!("v8s-node-selinux-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let write = |path: &str, content: &str| {
            let path = root.join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, content).unwrap();
        };
        assert!(!SeLinux::read(&root).is_enabled());
        write("proc/self/mountinfo", SELINUXFS);
        write("proc/self/attr/current", "kernel\0");
        assert!(!SeLinux::read(&root).is_enabled());
        write(
            "proc/self/attr/current",
            "system_u:system_r:unconfined_service_t:s0\0",
        );
        let host = SeLinux::read(&root);
        assert!(host.is_enabled());
        assert_eq!(host.policy, None);

        write(
            "etc/selinux/config",
            "# comment\nSELINUX=enforcing\nSELINUXTYPE=targeted\n",
        );
        let contexts = "process = \"system_u:system_r:container_t:s0\"\n\
                        file = \"system_u:object_r:container_file_t:s0\"\n";
        write("etc/selinux/targeted/contexts/lxc_contexts", contexts);
        assert_eq!(SeLinux::read(&root).policy, enforcing().policy);
        write(
            "usr/share/containers/selinux/contexts",
            &contexts.replace("container_file_t", "own_file_t"),
        );
        assert_eq!(SeLinux::read(&root).policy.unwrap().type_, "own_file_t");

        write("proc/self/mountinfo", &SELINUXFS.replace(" rw", " ro"));
        assert!(!SeLinux::read(&root).is_enabled());
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_volume_is_mounted_with_the_label_its_containers_share() {
        let pod = |context: Value, containers: Value| -> Pod {
            serde_json::from_value(json!({"spec": {
                "securityContext": context, "containers": containers}}))
            .unwrap()
        };
        let container = |level: Option<&str>, volume: &str| {
            let options = level.map(|level| json!({"level": level, "type": "container_t"}));
            json!({"name": "c", "securityContext": {"seLinuxOptions": options},
                "volumeMounts": [{"name": volume, "mountPath": "/v"}]})
        };
        let of_pod = json!({"seLinuxOptions": {"level": "s0:c1,c2"}});
        let label = "system_u:object_r:container_file_t:s0:c1,c2".to_owned();
        let other = "system_u:object_r:container_file_t:s0:c3,c4".to_owned();
        let one = json!([container(None, "data")]);
        let host = enforcing();
        for (case, pod, want) in [
            ("no options", pod(json!({}), one.clone()), Ok(None)),
            (
                "the pod's",
                pod(of_pod.clone(), one.clone()),
                Ok(Some(label.clone())),
            ),
            (
                "no level",
                pod(
                    json!({"seLinuxOptions": {"type": "container_t"}}),
                    one.clone(),
                ),
                Ok(None),
            ),
            (
                "the container's own",
                pod(of_pod.clone(), json!([container(Some("s0:c3,c4"), "data")])),
                Ok(Some(other.clone())),
            ),
            (
                "a container that does not use the volume",
                pod(
                    of_pod.clone(),
                    json!([container(None, "data"), container(Some("s0:c3,c4"), "logs")]),
                ),
                Ok(Some(label.clone())),
            ),
            (
                "two that do",
                pod(
                    of_pod.clone(),
                    json!([container(None, "data"), container(Some("s0:c3,c4"), "data")]),
                ),
                Err(MultipleLabels(vec![label, other])),
            ),
            (
                "the pod wants its files relabelled",
                pod(
                    json!({"seLinuxOptions": {"level": "s0:c1,c2"},
                        "seLinuxChangePolicy": "Recursive"}),
                    one.clone(),
                ),
                Ok(None),
            ),
        ] {
            assert_eq!(host.mount_label(&pod, "data"), want, "{case}");
            assert_eq!(SeLinux::default().mount_label(&pod, "data"), Ok(None));
        }
        let user = SELinuxOptions {
            user: Some("me_u".to_owned()),
            level: Some("s0".to_owned()),
            ..SELinuxOptions::default()
        };
        assert_eq!(
            host.file_label(&user).unwrap(),
            "me_u:object_r:container_file_t:s0"
        );
    }

    #[test]
    fn the_mount_a_path_is_on_tells_whether_files_have_labels() {
        let table = "\
22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw,seclabel
40 22 8:2 / /data\\040one rw,relatime shared:2 - xfs /dev/sdb rw,context=\"system_u:object_r:container_file_t:s0:c1,c2\"
41 22 0:50 / /nfs rw,relatime - nfs4 server:/ rw,vers=4.2
42 41 8:3 / /nfs/disk rw,seclabel - ext4 /dev/sdc rw
43 42 8:4 / /nfs/disk rw - ext4 /dev/sdd rw
";
        for (path, want) in [
            ("/var/lib", true),
            ("/data one/x", false),
            ("/nfs", false),
            ("/nfs/disk/x", false),
        ] {
            assert_eq!(labels_files(table, Path::new(path)), want, "{path}");
        }
        assert_eq!(mount_option("a:b:c:s0:c1,c2"), "context=\"a:b:c:s0:c1,c2\"");
    }
}
