//! The resources each pod has been granted on this node, and those its containers and
//! cgroup actually run with.
//!
//! A pod runs with the resources it was admitted with until a change of its spec has been
//! granted as a whole; what is granted is written to disk first, so a restart of the
//! agent neither loses a grant nor takes an ungranted change for granted.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use k8s_openapi::api::core::v1::{Container, Pod, ResourceRequirements};
use k8s_openapi::apimachinery::pkg::api::resource::Quantity as QuantityText;
use serde::{Deserialize, Serialize};

use super::resources::PodCgroup;
use super::runtime_pod::uid;

const STATE_FILE: &str = "allocated_pods_state";

/// The resources of a pod and of each of its init and regular containers.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub(crate) struct Granted {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pod: Option<ResourceRequirements>,
    #[serde(default)]
    pub containers: BTreeMap<String, ResourceRequirements>,
    /// The size limit of each memory-backed emptyDir, `None` for one without.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub volumes: BTreeMap<String, Option<String>>,
}

fn memory_volume_limits(pod: &Pod) -> BTreeMap<String, Option<String>> {
    pod.spec
        .iter()
        .flat_map(|spec| spec.volumes.iter().flatten())
        .filter_map(|volume| {
            let empty_dir = volume.empty_dir.as_ref()?;
            (empty_dir.medium.as_deref() == Some("Memory")).then(|| {
                let limit = empty_dir.size_limit.as_ref().map(|limit| limit.0.clone());
                (volume.name.clone(), limit)
            })
        })
        .collect()
}

fn containers(pod: &Pod) -> impl Iterator<Item = &Container> {
    pod.spec
        .iter()
        .flat_map(|s| s.init_containers.iter().flatten().chain(&s.containers))
}

impl Granted {
    pub(crate) fn of(pod: &Pod) -> Self {
        Self {
            pod: pod.spec.as_ref().and_then(|s| s.resources.clone()),
            containers: containers(pod)
                .map(|c| (c.name.clone(), c.resources.clone().unwrap_or_default()))
                .collect(),
            volumes: memory_volume_limits(pod),
        }
    }
}

/// The CPU in millicores and the memory in bytes a running container was created with
/// or last updated to; zero where it has none.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Amounts {
    pub memory_limit: i64,
    pub memory_request: i64,
    pub cpu_limit: i64,
    pub cpu_request: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
struct Entry {
    /// The generation of the pod whose resources were granted; zero when unknown.
    #[serde(default)]
    generation: i64,
    allocated: Granted,
    #[serde(default)]
    actuated: BTreeMap<String, Amounts>,
    /// What the pod's cgroup was last set to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cgroup: Option<PodCgroup>,
}

/// Why a change of a pod's resources is not granted yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Pending {
    /// `Deferred` or `Infeasible`.
    pub reason: &'static str,
    pub message: String,
    /// The generation of the pod that asks for the change.
    pub generation: i64,
    /// Unix nanoseconds at which the change was first not granted.
    pub since: i64,
}

#[derive(Default)]
struct State {
    pods: BTreeMap<String, Entry>,
    pending: HashMap<String, Pending>,
    /// Pods whose grant is not in force yet, with the error of the last attempt.
    in_progress: HashMap<String, String>,
    /// Pods whose change found no room although the scheduler says there is some, until
    /// the API no longer says so.
    refuted: HashSet<String>,
}

pub(crate) struct Allocations {
    file: PathBuf,
    state: Mutex<State>,
}

impl Allocations {
    /// Reads the grants a previous run left in `root_dir`. Without a readable state
    /// file every pod is granted anew what it asks for, as far as the node has room.
    pub(crate) fn load(root_dir: &Path) -> Self {
        let file = root_dir.join(STATE_FILE);
        let pods = match std::fs::read(&file) {
            Ok(data) => serde_json::from_slice(&data).unwrap_or_else(|error| {
                tracing::error!(%error, file = %file.display(), "unreadable allocations");
                BTreeMap::new()
            }),
            Err(error) => {
                if error.kind() != io::ErrorKind::NotFound {
                    tracing::error!(%error, file = %file.display(), "unreadable allocations");
                }
                BTreeMap::new()
            }
        };
        Self {
            file,
            state: Mutex::new(State {
                pods,
                ..State::default()
            }),
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Replaces the state file: written beside it, flushed to disk, renamed over it.
    fn persist(&self, state: &State) -> io::Result<()> {
        let data = serde_json::to_vec(&state.pods)?;
        let dir = self.file.parent().unwrap_or_else(|| Path::new("."));
        std::fs::create_dir_all(dir)?;
        let temporary = self.file.with_extension("tmp");
        let mut file = std::fs::File::create(&temporary)?;
        file.write_all(&data)?;
        file.sync_all()?;
        std::fs::rename(&temporary, &self.file)?;
        std::fs::File::open(dir)?.sync_all()
    }

    fn change(&self, change: impl FnOnce(&mut State) -> bool) -> io::Result<()> {
        let mut state = self.lock();
        if change(&mut state) {
            self.persist(&state)
        } else {
            Ok(())
        }
    }

    pub(crate) fn has(&self, pod_uid: &str) -> bool {
        self.lock().pods.contains_key(pod_uid)
    }

    /// The pod with the resources it has been granted in place of those it asks for.
    /// The very same pod when the two agree or nothing was granted yet.
    pub(crate) fn allocated_pod(&self, pod: &Arc<Pod>) -> Arc<Pod> {
        let state = self.lock();
        let Some(entry) = state.pods.get(uid(pod)) else {
            return pod.clone();
        };
        if entry.allocated == Granted::of(pod) {
            return pod.clone();
        }
        let mut allocated = Pod::clone(pod);
        if let Some(spec) = allocated.spec.as_mut() {
            spec.resources.clone_from(&entry.allocated.pod);
            let all = spec
                .init_containers
                .iter_mut()
                .flatten()
                .chain(&mut spec.containers);
            for container in all {
                if let Some(granted) = entry.allocated.containers.get(&container.name) {
                    container.resources =
                        Some(granted.clone()).filter(|r| *r != ResourceRequirements::default());
                }
            }
            for volume in spec.volumes.iter_mut().flatten() {
                let granted = entry.allocated.volumes.get(&volume.name);
                if let (Some(granted), Some(empty_dir)) = (granted, volume.empty_dir.as_mut()) {
                    empty_dir.size_limit = granted.clone().map(QuantityText);
                }
            }
        }
        Arc::new(allocated)
    }

    /// The generation of the pod whose resources are granted.
    pub(crate) fn generation(&self, pod: &Pod) -> Option<i64> {
        let state = self.lock();
        match state.pods.get(uid(pod)) {
            Some(entry) if entry.generation != 0 => Some(entry.generation),
            Some(_) => None,
            None => pod.metadata.generation,
        }
    }

    /// Grants the pod what it asks for.
    pub(crate) fn grant(&self, pod: &Pod) -> io::Result<()> {
        self.change(|state| {
            let entry = state.pods.entry(uid(pod).to_owned()).or_default();
            let granted = Granted::of(pod);
            let generation = pod.metadata.generation.unwrap_or(0);
            let changed = entry.allocated != granted || entry.generation != generation;
            entry.allocated = granted;
            entry.generation = generation;
            changed
        })
    }

    /// Records the grant of a pod that was admitted, unless a previous run did.
    pub(crate) fn grant_admitted(&self, pod: &Pod) -> io::Result<()> {
        if self.has(uid(pod)) {
            return Ok(());
        }
        self.grant(pod)
    }

    pub(crate) fn actuated(&self, pod_uid: &str, container: &str) -> Option<Amounts> {
        self.lock()
            .pods
            .get(pod_uid)?
            .actuated
            .get(container)
            .copied()
    }

    pub(crate) fn set_actuated(
        &self,
        pod_uid: &str,
        container: &str,
        amounts: Amounts,
    ) -> io::Result<()> {
        self.change(|state| {
            let entry = state.pods.entry(pod_uid.to_owned()).or_default();
            entry.actuated.insert(container.to_owned(), amounts) != Some(amounts)
        })
    }

    pub(crate) fn cgroup(&self, pod_uid: &str) -> Option<PodCgroup> {
        self.lock().pods.get(pod_uid)?.cgroup.clone()
    }

    pub(crate) fn set_cgroup(&self, pod_uid: &str, cgroup: PodCgroup) -> io::Result<()> {
        self.change(|state| {
            let entry = state.pods.entry(pod_uid.to_owned()).or_default();
            entry.cgroup.replace(cgroup.clone()) != Some(cgroup)
        })
    }

    /// The cgroup that was set is gone with its sandbox.
    pub(crate) fn forget_cgroup(&self, pod_uid: &str) -> io::Result<()> {
        self.change(|state| {
            let entry = state.pods.get_mut(pod_uid);
            entry.is_some_and(|entry| entry.cgroup.take().is_some())
        })
    }

    pub(crate) fn pending(&self, pod_uid: &str) -> Option<Pending> {
        self.lock().pending.get(pod_uid).cloned()
    }

    /// Returns whether this is news: a first refusal, another reason or generation, or
    /// the end of the wait.
    pub(crate) fn set_pending(&self, pod_uid: &str, pending: Option<Pending>) -> bool {
        let mut state = self.lock();
        let Some(mut pending) = pending else {
            return state.pending.remove(pod_uid).is_some();
        };
        let previous = state.pending.get(pod_uid);
        let news = previous.is_none_or(|previous| {
            previous.reason != pending.reason || previous.generation != pending.generation
        });
        if let Some(previous) = previous {
            pending.since = previous.since;
        }
        state.pending.insert(pod_uid.to_owned(), pending);
        news
    }

    /// The scheduler is to look anew whether there is room for the pod's change.
    pub(crate) fn refute_evaluation(&self, pod_uid: &str) {
        self.lock().refuted.insert(pod_uid.to_owned());
    }

    pub(crate) fn is_evaluation_refuted(&self, pod_uid: &str) -> bool {
        self.lock().refuted.contains(pod_uid)
    }

    pub(crate) fn evaluation_withdrawn(&self, pod_uid: &str) {
        self.lock().refuted.remove(pod_uid);
    }

    /// The error of the last attempt to put the pod's grant in force, empty when there
    /// was none; `None` when the grant is in force.
    pub(crate) fn in_progress(&self, pod_uid: &str) -> Option<String> {
        self.lock().in_progress.get(pod_uid).cloned()
    }

    /// Returns whether the pod was not in progress before.
    pub(crate) fn start(&self, pod_uid: &str) -> bool {
        let mut state = self.lock();
        if state.in_progress.contains_key(pod_uid) {
            return false;
        }
        state.in_progress.insert(pod_uid.to_owned(), String::new());
        true
    }

    /// Returns whether the error is news.
    pub(crate) fn fail(&self, pod_uid: &str, error: &str) -> bool {
        self.lock()
            .in_progress
            .insert(pod_uid.to_owned(), error.to_owned())
            .is_none_or(|previous| previous != error)
    }

    /// Returns whether the pod was in progress.
    pub(crate) fn complete(&self, pod_uid: &str) -> bool {
        self.lock().in_progress.remove(pod_uid).is_some()
    }

    /// The pods with a change waiting to be granted.
    pub(crate) fn pending_pods(&self) -> Vec<String> {
        self.lock().pending.keys().cloned().collect()
    }

    pub(crate) fn remove(&self, pod_uid: &str) {
        let removed = self.change(|state| {
            state.pending.remove(pod_uid);
            state.refuted.remove(pod_uid);
            state.pods.remove(pod_uid).is_some()
        });
        if let Err(error) = removed {
            tracing::warn!(pod = pod_uid, %error, "the pod's allocation was not removed from disk");
        }
    }

    /// Forgets every pod for which `known` does not hold.
    pub(crate) fn retain(&self, known: impl Fn(&str) -> bool) {
        let retained = self.change(|state| {
            let before = state.pods.len();
            state.pods.retain(|pod_uid, _| known(pod_uid));
            state.pending.retain(|pod_uid, _| known(pod_uid));
            state.refuted.retain(|pod_uid| known(pod_uid));
            state.in_progress.retain(|pod_uid, _| known(pod_uid));
            state.pods.len() != before
        });
        if let Err(error) = retained {
            tracing::warn!(%error, "stale allocations were not removed from disk");
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn temp(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("v8s-node-alloc-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    fn pod(generation: i64, cpu: &str, pod_level: Option<&str>) -> Arc<Pod> {
        let mut value = json!({"metadata": {"uid": "u1", "name": "p", "generation": generation},
            "spec": {
                "initContainers": [{"name": "init", "resources": {"requests": {"cpu": "10m"}}}],
                "containers": [
                    {"name": "a", "resources": {"requests": {"cpu": cpu}, "limits": {"cpu": cpu}}},
                    {"name": "b"}]}});
        if let Some(cpu) = pod_level {
            value["spec"]["resources"] = json!({"limits": {"cpu": cpu}});
        }
        Arc::new(serde_json::from_value(value).unwrap())
    }

    #[test]
    fn a_pod_keeps_its_grant_until_a_change_is_granted() {
        let dir = temp("grant");
        let allocations = Allocations::load(&dir);
        let first = pod(1, "100m", None);
        assert!(Arc::ptr_eq(&allocations.allocated_pod(&first), &first));
        assert_eq!(allocations.generation(&first), Some(1));
        allocations.grant_admitted(&first).unwrap();
        assert!(allocations.has("u1"));
        assert!(Arc::ptr_eq(&allocations.allocated_pod(&first), &first));

        let wanted = pod(2, "200m", Some("1"));
        let allocated = allocations.allocated_pod(&wanted);
        assert_eq!(allocated.spec, first.spec);
        assert_eq!(allocated.metadata.generation, Some(2));
        assert_eq!(allocations.generation(&wanted), Some(1));
        // Admitting again, as after a restart, does not grant the change.
        allocations.grant_admitted(&wanted).unwrap();
        assert_eq!(allocations.allocated_pod(&wanted).spec, first.spec);

        allocations.grant(&wanted).unwrap();
        assert!(Arc::ptr_eq(&allocations.allocated_pod(&wanted), &wanted));
        assert_eq!(allocations.generation(&wanted), Some(2));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn the_size_of_a_memory_volume_is_granted_with_the_pod() {
        let dir = temp("volume");
        let with = |generation: i64, limit: Option<&str>| -> Arc<Pod> {
            let mut value = json!({"metadata": {"uid": "u1", "name": "p", "generation": generation},
                "spec": {"containers": [{"name": "a"}], "volumes": [
                    {"name": "m", "emptyDir": {"medium": "Memory"}},
                    {"name": "d", "emptyDir": {"sizeLimit": "1Gi"}}]}});
            if let Some(limit) = limit {
                value["spec"]["volumes"][0]["emptyDir"]["sizeLimit"] = json!(limit);
            }
            Arc::new(serde_json::from_value(value).unwrap())
        };
        let (first, wanted) = (with(1, Some("64Mi")), with(2, Some("128Mi")));
        let limit_of = |pod: &Pod| {
            let volume = &pod.spec.as_ref().unwrap().volumes.as_ref().unwrap()[0];
            let limit = volume.empty_dir.as_ref().unwrap().size_limit.as_ref();
            limit.map(|limit| limit.0.clone())
        };
        {
            let allocations = Allocations::load(&dir);
            allocations.grant(&first).unwrap();
            assert_eq!(
                limit_of(&allocations.allocated_pod(&wanted)).as_deref(),
                Some("64Mi")
            );
        }
        // The grant is read back, and holds until the change is granted.
        let allocations = Allocations::load(&dir);
        let allocated = allocations.allocated_pod(&wanted);
        assert_eq!(limit_of(&allocated).as_deref(), Some("64Mi"));
        assert_eq!(allocated.spec, first.spec);
        // Dropping the limit is a change like any other.
        assert_eq!(
            limit_of(&allocations.allocated_pod(&with(3, None))).as_deref(),
            Some("64Mi")
        );
        allocations.grant(&wanted).unwrap();
        assert!(Arc::ptr_eq(&allocations.allocated_pod(&wanted), &wanted));
        allocations.grant(&with(3, None)).unwrap();
        assert_eq!(limit_of(&allocations.allocated_pod(&with(3, None))), None);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn grants_and_actuations_survive_a_restart() {
        let dir = temp("restart");
        let wanted = pod(2, "200m", None);
        let first = pod(1, "100m", None);
        let actuated = Amounts {
            cpu_limit: 100,
            ..Amounts::default()
        };
        let cgroup = PodCgroup {
            cpu_weight: Some(4),
            cpu_max: Some((10_000, 100_000)),
            memory_max: None,
            swap_max: Some(1 << 30),
            pids_max: None,
            huge_pages: BTreeMap::from([(2 << 20, 4 << 20)]),
        };
        {
            let allocations = Allocations::load(&dir);
            allocations.grant(&first).unwrap();
            allocations.set_actuated("u1", "a", actuated).unwrap();
            allocations.set_cgroup("u1", cgroup.clone()).unwrap();
            assert!(allocations.set_pending(
                "u1",
                Some(Pending {
                    reason: "Deferred",
                    message: "later".to_owned(),
                    generation: 2,
                    since: 0,
                })
            ));
        }
        let allocations = Allocations::load(&dir);
        assert_eq!(allocations.allocated_pod(&wanted).spec, first.spec);
        assert_eq!(allocations.actuated("u1", "a"), Some(actuated));
        assert_eq!(allocations.actuated("u1", "b"), None);
        assert_eq!(allocations.cgroup("u1"), Some(cgroup));
        assert_eq!(
            allocations.pending("u1"),
            None,
            "conditions are not persisted"
        );
        assert!(!dir.join("allocated_pods_state.tmp").exists());

        allocations.retain(|uid| uid == "u1");
        assert!(allocations.has("u1"));
        allocations.retain(|_| false);
        assert!(!allocations.has("u1"));
        assert!(!Allocations::load(&dir).has("u1"));
        allocations.grant(&first).unwrap();
        allocations.remove("u1");
        assert!(!Allocations::load(&dir).has("u1"));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn an_unreadable_state_file_starts_empty() {
        let dir = temp("broken");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(STATE_FILE), b"{not json").unwrap();
        let allocations = Allocations::load(&dir);
        assert!(!allocations.has("u1"));
        allocations.grant(&pod(1, "100m", None)).unwrap();
        assert!(Allocations::load(&dir).has("u1"));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn pending_changes_are_reported_once() {
        let allocations = Allocations::load(&temp("pending"));
        let deferred = Pending {
            reason: "Deferred",
            message: "no room".to_owned(),
            generation: 2,
            since: 7,
        };
        assert!(allocations.set_pending("u1", Some(deferred.clone())));
        let again = Pending {
            message: "still no room".to_owned(),
            since: 9,
            ..deferred.clone()
        };
        assert!(!allocations.set_pending("u1", Some(again)));
        let waiting = allocations.pending("u1").unwrap();
        assert_eq!(
            (waiting.since, waiting.message.as_str()),
            (7, "still no room")
        );
        let newer = Pending {
            generation: 3,
            ..deferred
        };
        assert!(allocations.set_pending("u1", Some(newer)));
        assert_eq!(allocations.pending_pods(), ["u1"]);
        assert!(allocations.set_pending("u1", None));
        assert!(!allocations.set_pending("u1", None));

        assert_eq!(allocations.in_progress("u1"), None);
        assert!(allocations.start("u1"));
        assert!(!allocations.start("u1"));
        assert!(allocations.fail("u1", "busy"));
        assert!(!allocations.fail("u1", "busy"));
        assert!(!allocations.start("u1"));
        assert_eq!(allocations.in_progress("u1").as_deref(), Some("busy"));
        assert!(allocations.complete("u1"));
        assert!(!allocations.complete("u1"));
    }
}
