//! The pods of this node as the kubelet API sees them: what the workers last learned
//! from the API and from the runtime.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};

use bytes::Bytes;
use k8s_openapi::api::core::v1::Pod;
use serde_json::json;

use super::generate::pod_log_dir;
use super::runtime_pod::{RuntimePod, State, ephemeral_containers, name, namespace, uid};
use crate::cri::v1::PodSandboxState;
use crate::kubelet_api::{ContainerInstances, LookupError, PodHost};
use crate::pods_api::PodFeed;

struct Entry {
    pod: Arc<Pod>,
    runtime: RuntimePod,
}

/// See the [module documentation](self).
pub struct PodView {
    pods: Mutex<HashMap<String, Entry>>,
    logs_dir: PathBuf,
    feed: Arc<PodFeed>,
}

impl PodView {
    pub(crate) fn new(logs_dir: PathBuf) -> Self {
        Self {
            pods: Mutex::default(),
            logs_dir,
            feed: Arc::default(),
        }
    }

    /// The pods as the pods API shows them.
    pub(crate) fn feed(&self) -> &Arc<PodFeed> {
        &self.feed
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, Entry>> {
        self.pods.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Records the pod and what the runtime holds for it.
    pub(crate) fn observe(&self, pod: &Arc<Pod>, runtime: &RuntimePod) {
        let entry = Entry {
            pod: pod.clone(),
            runtime: runtime.clone(),
        };
        self.lock().insert(uid(pod).to_owned(), entry);
    }

    pub(crate) fn forget(&self, pod_uid: &str) {
        self.lock().remove(pod_uid);
        self.feed.forget(pod_uid);
    }

    fn find<T>(
        &self,
        pod_namespace: &str,
        pod_name: &str,
        read: impl Fn(&Entry) -> T,
    ) -> Option<T> {
        self.lock()
            .values()
            .find(|entry| namespace(&entry.pod) == pod_namespace && name(&entry.pod) == pod_name)
            .map(read)
    }
}

fn has_container(pod: &Pod, container: &str) -> bool {
    let Some(spec) = &pod.spec else { return false };
    spec.containers
        .iter()
        .chain(spec.init_containers.iter().flatten())
        .any(|c| c.name == container)
        || ephemeral_containers(pod)
            .iter()
            .any(|(c, _)| c.name == container)
}

impl PodHost for PodView {
    fn pods(&self) -> Vec<Bytes> {
        let pods = self.feed.list();
        pods.iter().filter_map(|pod| pod.as_read().ok()).collect()
    }

    fn running_pods(&self) -> Vec<Bytes> {
        let ready = i32::from(PodSandboxState::SandboxReady);
        self.lock()
            .values()
            .filter_map(|entry| {
                let containers: Vec<_> = entry
                    .runtime
                    .containers
                    .iter()
                    .filter(|record| record.state == State::Running)
                    .map(|record| json!({"name": record.name, "image": record.image}))
                    .collect();
                let sandbox = entry.runtime.sandboxes.iter().any(|s| s.state == ready);
                (sandbox || !containers.is_empty()).then(|| {
                    json!({
                        "metadata": {
                            "name": name(&entry.pod),
                            "namespace": namespace(&entry.pod),
                            "uid": uid(&entry.pod),
                        },
                        "spec": {"containers": containers},
                        "status": {},
                    })
                })
            })
            .map(|pod| Bytes::from(pod.to_string()))
            .collect()
    }

    fn pod_uid(&self, namespace: &str, pod: &str) -> Option<String> {
        self.find(namespace, pod, |entry| uid(&entry.pod).to_owned())
    }

    fn container(
        &self,
        namespace: &str,
        pod: &str,
        container: &str,
    ) -> Result<ContainerInstances, LookupError> {
        let found = self.find(namespace, pod, |entry| {
            if !has_container(&entry.pod, container) {
                return Err(LookupError::NoSuchContainer);
            }
            let logs = pod_log_dir(&self.logs_dir, &entry.pod).join(container);
            // Newest first.
            let mut instances = entry
                .runtime
                .containers
                .iter()
                .filter(|record| record.name == container)
                .map(|record| {
                    let log = logs.join(format!("{}.log", record.restart_count));
                    (record.id.clone(), log)
                });
            let current = instances.next();
            Ok(ContainerInstances {
                id: current.as_ref().map(|(id, _)| id.clone()),
                log_path: current.map(|(_, log)| log),
                previous: instances.next(),
            })
        });
        found.unwrap_or(Err(LookupError::NoSuchPod))
    }

    fn sandbox(&self, namespace: &str, pod: &str) -> Option<String> {
        let ready = i32::from(PodSandboxState::SandboxReady);
        self.find(namespace, pod, |entry| {
            let newest = entry.runtime.sandboxes.first()?;
            (newest.state == ready).then(|| newest.id.clone())
        })
        .flatten()
    }

    fn health(&self) -> Result<(), String> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use k8s_openapi::api::core::v1::PodStatus;
    use serde_json::Value;

    use super::*;
    use crate::cri::v1;
    use crate::pod::every_field;
    use crate::pod::runtime_pod::ContainerRecord;

    fn record(id: &str, name: &str, restart_count: i32) -> ContainerRecord {
        ContainerRecord {
            id: id.to_owned(),
            name: name.to_owned(),
            sandbox_id: "s1".to_owned(),
            state: State::Running,
            created_at: 0,
            started_at: 0,
            finished_at: 0,
            exit_code: 0,
            image: String::new(),
            image_ref: String::new(),
            reason: String::new(),
            message: String::new(),
            hash: 0,
            restart_count,
            resources: None,
            user: None,
            stop_signal: None,
        }
    }

    fn listed(view: &PodView) -> Vec<Value> {
        let pods = view.pods();
        pods.iter()
            .map(|pod| serde_json::from_slice(pod).unwrap())
            .collect()
    }

    /// Makes the pod known to the view, which then hears that it runs.
    fn run(view: &PodView, object: &Value) {
        let pod: Arc<Pod> = Arc::new(serde_json::from_value(object.clone()).unwrap());
        view.feed().know(&pod, object.to_string().as_bytes());
        let ran = PodStatus {
            phase: Some("Running".to_owned()),
            ..PodStatus::default()
        };
        view.feed().generated(&pod, &ran, false);
    }

    #[test]
    fn no_field_of_a_listed_pod_is_lost() {
        let view = PodView::new(PathBuf::from("/var/log/pods"));
        let given = every_field::pod();
        run(&view, &given);
        assert_eq!(listed(&view), [given]);
    }

    #[test]
    fn a_static_pod_is_listed_with_the_status_the_agent_gives_it() {
        let view = PodView::new(PathBuf::from("/var/log/pods"));
        let object = json!({
            "metadata": {"name": "web", "uid": "u1", "annotations": {
                "kubernetes.io/config.source": "file",
            }},
            "spec": {"containers": [{"name": "app"}], "podNetwork": "Default"},
        });
        run(&view, &object);
        let listed = listed(&view);
        assert_eq!(listed[0]["status"]["phase"], "Running");
        assert_eq!(listed[0]["spec"], object["spec"]);
    }

    #[test]
    fn pods_are_found_by_name_with_their_instances_and_logs() {
        let view = PodView::new(PathBuf::from("/var/log/pods"));
        let object = json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {"name": "web", "namespace": "ns", "uid": "u1"},
            "spec": {
                "containers": [{"name": "app"}, {"name": "idle"}],
                "initContainers": [{"name": "init"}],
            },
        });
        let pod: Arc<Pod> = Arc::new(serde_json::from_value(object.clone()).unwrap());
        let runtime = RuntimePod {
            ips: Vec::new(),
            sandboxes: vec![v1::PodSandboxStatus {
                id: "s1".to_owned(),
                state: i32::from(PodSandboxState::SandboxReady),
                ..v1::PodSandboxStatus::default()
            }],
            containers: vec![record("c2", "app", 1), record("c1", "app", 0)],
        };
        view.feed().know(&pod, object.to_string().as_bytes());
        view.observe(&pod, &runtime);

        assert_eq!(view.pod_uid("ns", "web").as_deref(), Some("u1"));
        let running: Vec<serde_json::Value> = view
            .running_pods()
            .iter()
            .map(|pod| serde_json::from_slice(pod).unwrap())
            .collect();
        assert_eq!(
            running,
            [json!({
                "metadata": {"name": "web", "namespace": "ns", "uid": "u1"},
                "spec": {"containers": [{"name": "app", "image": ""}, {"name": "app", "image": ""}]},
                "status": {},
            })]
        );
        assert_eq!(view.pod_uid("other", "web"), None);
        assert_eq!(view.sandbox("ns", "web").as_deref(), Some("s1"));
        let logs = PathBuf::from("/var/log/pods/ns_web_u1/app");
        assert_eq!(
            view.container("ns", "web", "app"),
            Ok(ContainerInstances {
                id: Some("c2".to_owned()),
                log_path: Some(logs.join("1.log")),
                previous: Some(("c1".to_owned(), logs.join("0.log"))),
            })
        );
        assert_eq!(
            view.container("ns", "web", "idle"),
            Ok(ContainerInstances::default())
        );
        assert_eq!(
            view.container("ns", "web", "init"),
            Ok(ContainerInstances::default())
        );
        assert_eq!(
            view.container("ns", "web", "nope"),
            Err(LookupError::NoSuchContainer)
        );
        assert_eq!(
            view.container("ns", "gone", "app"),
            Err(LookupError::NoSuchPod)
        );
        assert_eq!(listed(&view), [object]);

        view.forget("u1");
        assert!(view.pods().is_empty());
        assert_eq!(view.sandbox("ns", "web"), None);
    }
}
