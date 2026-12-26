//! Taking a node off a machine: its pods, their mounts and the pod network. For a
//! machine whose agent is stopped; the cluster is not told. Every step is tried
//! whatever became of the others, and a second run finds less to do, not an error.

use std::path::Path;

use crate::Config;
use crate::cri::{GrpcRuntime, Runtime};
use crate::network::NetworkConfig;
use crate::pod::runtime_pod::{is_generated_uid, is_pod_uid};
use crate::slices::Slices;
use crate::sys::{self, Place};

/// What a teardown did and what it could not do.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct TeardownReport {
    pub sandboxes_removed: usize,
    pub containers_removed: usize,
    /// One line for each step that failed; empty when the machine is clean.
    pub failures: Vec<String>,
}

/// Stops and removes every sandbox and container of the runtime.
async fn remove_pods<R: Runtime>(runtime: &R, report: &mut TeardownReport) {
    match runtime.list_pod_sandbox(None).await {
        Ok(sandboxes) => {
            for sandbox in sandboxes {
                let removed = async {
                    runtime.stop_pod_sandbox(&sandbox.id).await?;
                    runtime.remove_pod_sandbox(&sandbox.id).await
                };
                match removed.await {
                    Ok(()) => report.sandboxes_removed += 1,
                    Err(error) => report
                        .failures
                        .push(format!("removing the pod sandbox {}: {error}", sandbox.id)),
                }
            }
        }
        Err(error) => report
            .failures
            .push(format!("listing the pod sandboxes: {error}")),
    }
    // Containers whose sandbox is gone without them.
    match runtime.list_containers(None).await {
        Ok(containers) => {
            for container in containers {
                match runtime.remove_container(&container.id).await {
                    Ok(()) => report.containers_removed += 1,
                    Err(error) => report
                        .failures
                        .push(format!("removing the container {}: {error}", container.id)),
                }
            }
        }
        Err(error) => report
            .failures
            .push(format!("listing the containers: {error}")),
    }
}

/// What tells the uid of a pod from other names in `dir`. What a link leads to may hold the
/// files of others too, and there only a uid that was made as one counts.
fn uids_in(dir: &Path) -> fn(&str) -> bool {
    if std::fs::symlink_metadata(dir).is_ok_and(|metadata| metadata.is_symlink()) {
        is_generated_uid
    } else {
        is_pod_uid
    }
}

/// Whether the entry of the log directory is what the node made for a pod.
fn holds_pod_logs(name: &str, is_uid: fn(&str) -> bool) -> bool {
    let parts: Vec<&str> = name.split('_').collect();
    matches!(parts[..], [_, _, uid] if is_uid(uid))
}

/// Removes the logs of the pods, and their directory when nothing else is in it. A log
/// collector may be able to write there, and a link in the place of the directory must not
/// have the node empty what it leads to: only what is named like the logs of a pod goes.
fn remove_pod_logs(logs_dir: &Path, report: &mut TeardownReport) {
    let entries = match std::fs::read_dir(logs_dir) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return,
        Err(error) => {
            let failure = format!("listing {}: {error}", logs_dir.display());
            report.failures.push(failure);
            return;
        }
        Ok(entries) => entries,
    };
    let is_uid = uids_in(logs_dir);
    for entry in entries.flatten() {
        let name = entry.file_name();
        let is_pods = name
            .to_str()
            .is_some_and(|name| holds_pod_logs(name, is_uid));
        if !is_pods {
            continue;
        }
        if let Err(error) = Place::new(logs_dir, &name).and_then(|logs| logs.remove_tree()) {
            let failure = format!("removing {}: {error}", entry.path().display());
            report.failures.push(failure);
        }
    }
    let _ = std::fs::remove_dir(logs_dir);
}

/// Unmounts the volumes of pods and plugins by the names the node gives them: the
/// directories they are in may be links, and then not all that is there is the node's.
fn unmount_volumes(root_dir: &Path) -> std::io::Result<()> {
    let pods_dir = root_dir.join("pods");
    let is_uid = uids_in(&pods_dir);
    let pods = match std::fs::read_dir(&pods_dir) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        pods => Some(pods?),
    };
    for pod in pods.into_iter().flatten() {
        let pod = pod?;
        let name = pod.file_name();
        if pod.file_type()?.is_dir() && name.to_str().is_some_and(is_uid) {
            let pod = Place::new(root_dir, "pods")?.join(name)?;
            for volumes in ["volume-subpaths", "volumes"] {
                pod.join(volumes)?.unmount_below()?;
            }
        }
    }
    Place::new(root_dir, "plugins/kubernetes.io")?.unmount_below()
}

/// Unmounts what is mounted below the kubelet directory; with `remove_data` the
/// directory and the pod logs go too, but never while something is still mounted
/// there: a volume's content is not the node's to delete.
fn remove_mounts(config: &Config, remove_data: bool, report: &mut TeardownReport) {
    let unmounted = if config.root_dir.exists() {
        sys::note_roots(&config.root_dir, &config.pod_logs_dir);
        unmount_volumes(&config.root_dir).and_then(|()| sys::unmount_below_root(&config.root_dir))
    } else {
        Ok(())
    };
    if let Err(error) = &unmounted {
        report.failures.push(format!(
            "unmounting below {}: {error}",
            config.root_dir.display()
        ));
    }
    if !remove_data {
        return;
    }
    if unmounted.is_ok()
        && let Err(error) = sys::remove_root(&config.root_dir)
        && error.kind() != std::io::ErrorKind::NotFound
    {
        let failure = format!("removing {}: {error}", config.root_dir.display());
        report.failures.push(failure);
    }
    remove_pod_logs(&config.pod_logs_dir, report);
}

/// Removes from this machine what the node agent with these settings put there: the
/// pods of the runtime at `cri_endpoint`, their slices, the mounts below the kubelet directory, the
/// tables, interface and files of the pod network and the service proxy. With
/// `remove_data` also the kubelet directory and the pod logs. To be run with the
/// agent stopped.
pub async fn teardown(
    cri_endpoint: &str,
    config: &Config,
    network: &NetworkConfig,
    remove_data: bool,
) -> TeardownReport {
    let mut report = TeardownReport::default();
    match GrpcRuntime::connect(cri_endpoint) {
        Ok(runtime) => remove_pods(&runtime, &mut report).await,
        Err(error) => report
            .failures
            .push(format!("reaching the container runtime: {error}")),
    }
    let slices = Slices::new(config.cgroup_root.clone());
    report.failures.extend(slices.remove_all().await);
    remove_mounts(config, remove_data, &mut report);
    report
        .failures
        .extend(crate::network::teardown(network).await);
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Clock;
    use crate::cri::fake::FakeRuntime;
    use crate::cri::v1;

    #[tokio::test]
    async fn pods_are_removed_and_a_second_run_finds_none() {
        let runtime = FakeRuntime::new(Clock::starting_at(1_000));
        let config: v1::PodSandboxConfig = v1::PodSandboxConfig {
            metadata: Some(v1::PodSandboxMetadata {
                name: "p".to_owned(),
                uid: "u".to_owned(),
                namespace: "ns".to_owned(),
                attempt: 0,
            }),
            ..Default::default()
        };
        runtime
            .run_pod_sandbox(config, String::new())
            .await
            .unwrap();
        let mut report = TeardownReport::default();
        remove_pods(&*runtime, &mut report).await;
        assert_eq!(
            (report.sandboxes_removed, &report.failures),
            (1, &Vec::new())
        );
        assert!(runtime.list_pod_sandbox(None).await.unwrap().is_empty());

        let mut again = TeardownReport::default();
        remove_pods(&*runtime, &mut again).await;
        assert_eq!(again, TeardownReport::default());

        let (sandbox, _) = runtime.add_running("u", "left");
        runtime.forget_sandbox(&sandbox);
        remove_pods(&*runtime, &mut again).await;
        assert_eq!(
            (again.containers_removed, &again.failures),
            (1, &Vec::new())
        );
        let calls = runtime.calls();
        assert!(!calls.iter().any(|call| call.starts_with("StopContainer")));
    }

    #[test]
    fn only_the_logs_of_pods_go() {
        let base = std::env::temp_dir().join(format!("v8s-teardown-logs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let elsewhere = base.join("elsewhere");
        let web = "ns_web_067798be-454e-4be4-9047-1aa06aea63f7";
        std::fs::create_dir_all(elsewhere.join(web).join("c")).unwrap();
        std::fs::create_dir_all(elsewhere.join("customer_db_backup")).unwrap();
        std::fs::create_dir_all(elsewhere.join("conf")).unwrap();
        std::fs::write(elsewhere.join("conf/file"), "x").unwrap();
        std::fs::write(elsewhere.join("some_file"), "x").unwrap();
        std::os::unix::fs::symlink(
            "conf",
            elsewhere.join("ns_static_4cf8db2d06c07d701a51e59b25b2c16c"),
        )
        .unwrap();
        // What a container can put in the place of the directory.
        let logs = base.join("logs");
        std::os::unix::fs::symlink(&elsewhere, &logs).unwrap();

        let mut report = TeardownReport::default();
        remove_pod_logs(&logs, &mut report);
        assert_eq!(report, TeardownReport::default());
        let mut left: Vec<_> = std::fs::read_dir(&elsewhere)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        left.sort();
        assert_eq!(left, ["conf", "customer_db_backup", "some_file"]);
        assert!(elsewhere.join("conf/file").exists());

        // The node's own directory: a manifest may give its pod another uid.
        let own = base.join("own");
        std::fs::create_dir_all(own.join("ns_static_fixed")).unwrap();
        remove_pod_logs(&own, &mut report);
        assert_eq!(report, TeardownReport::default());
        assert!(!own.exists());
        std::fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn what_a_link_in_the_kubelet_directory_leads_to_stays() {
        let root = std::env::temp_dir().join(format!("v8s-teardown-link-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let mut config = Config::new("n1", Vec::new());
        config.root_dir = root.join("kubelet");
        config.pod_logs_dir = root.join("logs");
        std::fs::create_dir_all(root.join("disk/u/volumes")).unwrap();
        std::fs::create_dir_all(&config.root_dir).unwrap();
        let mode = std::os::unix::fs::PermissionsExt::from_mode(0o755);
        std::fs::set_permissions(root.join("disk"), mode).unwrap();
        std::os::unix::fs::symlink("../disk", config.root_dir.join("pods")).unwrap();

        let mut report = TeardownReport::default();
        remove_mounts(&config, true, &mut report);
        assert_eq!(report, TeardownReport::default());
        assert!(!config.root_dir.exists() && root.join("disk/u/volumes").exists());
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn data_is_removed_only_when_asked() {
        let root = std::env::temp_dir().join(format!("v8s-teardown-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let mut config = Config::new("n1", Vec::new());
        config.root_dir = root.join("kubelet");
        config.pod_logs_dir = root.join("logs");
        std::fs::create_dir_all(config.root_dir.join("pods/u")).unwrap();
        std::fs::create_dir_all(&config.pod_logs_dir).unwrap();

        let mut report = TeardownReport::default();
        remove_mounts(&config, false, &mut report);
        assert!(config.root_dir.join("pods/u").exists());
        remove_mounts(&config, true, &mut report);
        assert!(!config.root_dir.exists() && !config.pod_logs_dir.exists());
        remove_mounts(&config, true, &mut report);
        assert_eq!(report, TeardownReport::default());
        std::fs::remove_dir_all(root).unwrap();
    }
}
