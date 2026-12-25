//! Taking a node off a machine: its pods, their mounts and the pod network. For a
//! machine whose agent is stopped; the cluster is not told. Every step is tried
//! whatever became of the others, and a second run finds less to do, not an error.

use std::path::Path;
use std::time::Duration;

use crate::Config;
use crate::cri::{GrpcRuntime, Runtime};
use crate::network::NetworkConfig;
use crate::slices::Slices;
use crate::sys;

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
                let removed = async {
                    runtime
                        .stop_container(&container.id, Duration::ZERO)
                        .await?;
                    runtime.remove_container(&container.id).await
                };
                match removed.await {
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

/// Unmounts what is mounted below the kubelet directory; with `remove_data` the
/// directory and the pod logs go too, but never while something is still mounted
/// there: a volume's content is not the node's to delete.
fn remove_mounts(config: &Config, remove_data: bool, report: &mut TeardownReport) {
    let unmounted = if config.root_dir.exists() {
        sys::unmount_below(&config.root_dir)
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
    let mut remove = |dir: &Path| match std::fs::remove_dir_all(dir) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => report
            .failures
            .push(format!("removing {}: {error}", dir.display())),
        _ => {}
    };
    if unmounted.is_ok() {
        remove(&config.root_dir);
    }
    remove(&config.pod_logs_dir);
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
