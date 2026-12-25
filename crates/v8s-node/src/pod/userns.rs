//! User namespaces of pods with `hostUsers: false`. Each such pod gets a block of host
//! ids of its own, so that root in the pod is nobody on the node. The block is recorded
//! in the pod's directory: a restarted agent maps the pod as before.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use k8s_openapi::api::core::v1::Pod;
use serde::{Deserialize, Serialize};

use crate::cri::v1;

/// The ids of one pod: 0 to 65535 inside it.
const IDS_PER_POD: u32 = 65536;
/// Block 0 holds the ids of the node itself.
const FIRST_BLOCK: u32 = 1;
const LAST_BLOCK: u32 = u32::MAX / IDS_PER_POD - 1;
/// The file in a pod's directory that holds its mapping.
const RECORD: &str = "userns";

#[derive(Debug, thiserror::Error)]
pub(crate) enum UsernsError {
    #[error("no host ids are left for another user namespace: all {0} ranges are in use")]
    Exhausted(u32),
    #[error("{context} {path}: {source}")]
    Io {
        context: &'static str,
        path: PathBuf,
        source: std::io::Error,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct IdMapping {
    host_id: u32,
    container_id: u32,
    length: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Record {
    uid_mappings: Vec<IdMapping>,
    gid_mappings: Vec<IdMapping>,
}

impl Record {
    fn of(block: u32) -> Self {
        let mapping = vec![IdMapping {
            host_id: block * IDS_PER_POD,
            container_id: 0,
            length: IDS_PER_POD,
        }];
        Self {
            uid_mappings: mapping.clone(),
            gid_mappings: mapping,
        }
    }

    /// The block this record maps, when it is one this agent could have written.
    fn block(&self) -> Option<u32> {
        let [mapping] = self.uid_mappings.as_slice() else {
            return None;
        };
        let block = mapping.host_id / IDS_PER_POD;
        (*self == Self::of(block) && (FIRST_BLOCK..=LAST_BLOCK).contains(&block)).then_some(block)
    }
}

#[derive(Default)]
struct State {
    /// Whether the records of the pods on disk have been read.
    loaded: bool,
    blocks: BTreeMap<String, u32>,
}

pub(crate) struct UserNamespaces {
    pods_dir: PathBuf,
    /// How many pods can have a user namespace at a time.
    blocks: u32,
    state: Mutex<State>,
}

/// Whether the pod asks for a user namespace of its own.
pub(crate) fn wanted(pod: &Pod) -> bool {
    pod.spec.as_ref().and_then(|spec| spec.host_users) == Some(false)
}

/// Whether the runtime's `handler` runs pods in user namespaces, by what the runtime
/// reported about its handlers. A handler it did not report supports nothing.
pub(crate) fn supported(handlers: &[v1::RuntimeHandler], handler: &str) -> bool {
    handlers
        .iter()
        .find(|known| known.name == handler)
        .and_then(|known| known.features.as_ref())
        .is_some_and(|features| features.user_namespaces)
}

/// Puts the sandbox into the user namespace.
pub(crate) fn apply_to_sandbox(config: &mut v1::PodSandboxConfig, userns: &v1::UserNamespace) {
    config
        .linux
        .get_or_insert_default()
        .security_context
        .get_or_insert_default()
        .namespace_options
        .get_or_insert_default()
        .userns_options = Some(userns.clone());
}

/// Puts the container into the user namespace of its sandbox. Its mounts are mapped the
/// same way, so that files on a volume belong to the ids the container sees.
pub(crate) fn apply_to_container(config: &mut v1::ContainerConfig, userns: &v1::UserNamespace) {
    config
        .linux
        .get_or_insert_default()
        .security_context
        .get_or_insert_default()
        .namespace_options
        .get_or_insert_default()
        .userns_options = Some(userns.clone());
    for mount in &mut config.mounts {
        mount.uid_mappings.clone_from(&userns.uids);
        mount.gid_mappings.clone_from(&userns.gids);
    }
}

impl UserNamespaces {
    /// `max_pods` bounds how many ranges of host ids are handed out.
    pub(crate) fn new(root_dir: &Path, max_pods: u32) -> Self {
        Self {
            pods_dir: root_dir.join("pods"),
            blocks: max_pods.min(LAST_BLOCK),
            state: Mutex::new(State::default()),
        }
    }

    fn record_path(&self, pod_uid: &str) -> PathBuf {
        self.pods_dir.join(pod_uid).join(RECORD)
    }

    /// Reads the mappings of the pods that have a directory, once.
    fn load(&self, state: &mut State) -> Result<(), UsernsError> {
        if state.loaded {
            return Ok(());
        }
        let entries = match std::fs::read_dir(&self.pods_dir) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                state.loaded = true;
                return Ok(());
            }
            Err(source) => {
                return Err(UsernsError::Io {
                    context: "listing",
                    path: self.pods_dir.clone(),
                    source,
                });
            }
        };
        let mut taken = BTreeSet::new();
        for entry in entries.flatten() {
            let pod_uid = entry.file_name().to_string_lossy().into_owned();
            let Ok(data) = std::fs::read(entry.path().join(RECORD)) else {
                continue;
            };
            let block = serde_json::from_slice::<Record>(&data)
                .ok()
                .and_then(|record| record.block());
            match block {
                Some(block) if taken.insert(block) => {
                    state.blocks.insert(pod_uid, block);
                }
                _ => tracing::warn!(pod = pod_uid, "unusable user namespace record ignored"),
            }
        }
        state.loaded = true;
        Ok(())
    }

    fn write(&self, pod_uid: &str, block: u32) -> Result<(), UsernsError> {
        let path = self.record_path(pod_uid);
        let io = |context: &'static str, path: &Path| {
            let path = path.to_path_buf();
            move |source| UsernsError::Io {
                context,
                path,
                source,
            }
        };
        let dir = self.pods_dir.join(pod_uid);
        std::fs::create_dir_all(&dir).map_err(io("creating", &dir))?;
        let data = serde_json::to_vec(&Record::of(block))
            .map_err(|error| io("encoding", &path)(std::io::Error::other(error)))?;
        // Written beside and renamed: a record is whole or absent.
        let beside = dir.join(format!("{RECORD}.tmp"));
        std::fs::File::create(&beside)
            .and_then(|mut file| {
                file.write_all(&data)?;
                file.sync_all()
            })
            .map_err(io("writing", &beside))?;
        std::fs::rename(&beside, &path).map_err(io("writing", &path))
    }

    /// The user namespace of the pod: the one recorded for it, or a new one over host ids
    /// that no other pod on this node has.
    pub(crate) fn mapping(&self, pod_uid: &str) -> Result<v1::UserNamespace, UsernsError> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        self.load(&mut state)?;
        let block = match state.blocks.get(pod_uid) {
            Some(block) => *block,
            None => {
                let taken: BTreeSet<u32> = state.blocks.values().copied().collect();
                let last = FIRST_BLOCK + self.blocks - 1;
                let block = (FIRST_BLOCK..=last)
                    .find(|block| !taken.contains(block))
                    .ok_or(UsernsError::Exhausted(self.blocks))?;
                self.write(pod_uid, block)?;
                state.blocks.insert(pod_uid.to_owned(), block);
                block
            }
        };
        let record = Record::of(block);
        let mappings = |list: &[IdMapping]| {
            list.iter()
                .map(|mapping| v1::IdMapping {
                    host_id: mapping.host_id,
                    container_id: mapping.container_id,
                    length: mapping.length,
                })
                .collect()
        };
        Ok(v1::UserNamespace {
            mode: v1::NamespaceMode::Pod.into(),
            uids: mappings(&record.uid_mappings),
            gids: mappings(&record.gid_mappings),
        })
    }

    /// Whether the pod has a user namespace on record. A sandbox of a pod without one
    /// was not created in a user namespace.
    pub(crate) fn recorded(&self, pod_uid: &str) -> Result<bool, UsernsError> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        self.load(&mut state)?;
        Ok(state.blocks.contains_key(pod_uid))
    }

    /// Frees the host ids of a pod whose sandboxes are gone.
    pub(crate) fn release(&self, pod_uid: &str) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let _ = std::fs::remove_file(self.record_path(pod_uid));
        state.blocks.remove(pod_uid);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("v8s-node-userns-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn first_host_id(userns: &v1::UserNamespace) -> u32 {
        assert_eq!(userns.mode, i32::from(v1::NamespaceMode::Pod));
        assert_eq!(userns.uids, userns.gids);
        let [mapping] = userns.uids.as_slice() else {
            panic!("{userns:?}");
        };
        assert_eq!((mapping.container_id, mapping.length), (0, 65536));
        mapping.host_id
    }

    #[test]
    fn pods_get_ranges_of_their_own_that_survive_a_restart() {
        let root = temp("ranges");
        let namespaces = UserNamespaces::new(&root, 2);
        assert!(!namespaces.recorded("a").unwrap());
        let a = first_host_id(&namespaces.mapping("a").unwrap());
        let b = first_host_id(&namespaces.mapping("b").unwrap());
        assert_eq!((a, b), (65536, 131_072));
        assert!(namespaces.recorded("a").unwrap());
        assert_eq!(first_host_id(&namespaces.mapping("a").unwrap()), a);
        assert!(matches!(
            namespaces.mapping("c"),
            Err(UsernsError::Exhausted(2))
        ));
        assert_eq!(
            std::fs::read_to_string(root.join("pods/a/userns")).unwrap(),
            r#"{"uidMappings":[{"hostId":65536,"containerId":0,"length":65536}],"gidMappings":[{"hostId":65536,"containerId":0,"length":65536}]}"#
        );

        let restarted = UserNamespaces::new(&root, 2);
        assert_eq!(first_host_id(&restarted.mapping("b").unwrap()), b);
        restarted.release("a");
        assert!(!root.join("pods/a/userns").exists());
        assert_eq!(first_host_id(&restarted.mapping("c").unwrap()), a);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_record_nobody_could_have_written_claims_no_range() {
        let root = temp("record");
        std::fs::create_dir_all(root.join("pods/x")).unwrap();
        std::fs::write(
            root.join("pods/x/userns"),
            r#"{"uidMappings":[{"hostId":0,"containerId":0,"length":65536}],"gidMappings":[{"hostId":0,"containerId":0,"length":65536}]}"#,
        )
        .unwrap();
        let namespaces = UserNamespaces::new(&root, 4);
        assert_eq!(first_host_id(&namespaces.mapping("x").unwrap()), 65536);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn support_is_what_the_runtime_reports_for_the_handler() {
        let handler = |name: &str, user_namespaces: bool| v1::RuntimeHandler {
            name: name.to_owned(),
            features: Some(v1::RuntimeHandlerFeatures {
                user_namespaces,
                ..Default::default()
            }),
        };
        let handlers = [handler("", true), handler("kata", false)];
        assert!(supported(&handlers, ""));
        assert!(!supported(&handlers, "kata"));
        assert!(!supported(&handlers, "unknown"));
        assert!(!supported(&[], ""));
    }

    #[test]
    fn containers_and_their_mounts_are_mapped() {
        let userns = UserNamespaces::new(&temp("apply"), 1).mapping("a").unwrap();
        let mut sandbox = v1::PodSandboxConfig::default();
        apply_to_sandbox(&mut sandbox, &userns);
        let options = sandbox.linux.unwrap().security_context.unwrap();
        assert_eq!(
            options.namespace_options.unwrap().userns_options,
            Some(userns.clone())
        );
        let mut container = v1::ContainerConfig {
            mounts: vec![v1::Mount::default()],
            ..Default::default()
        };
        apply_to_container(&mut container, &userns);
        assert_eq!(container.mounts[0].uid_mappings, userns.uids);
        assert_eq!(container.mounts[0].gid_mappings, userns.gids);
        let options = container.linux.unwrap().security_context.unwrap();
        assert_eq!(
            options.namespace_options.unwrap().userns_options,
            Some(userns)
        );
    }
}
