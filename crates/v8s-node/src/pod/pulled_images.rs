//! Remembers with whose credentials the node pulled each image, so that a pod can use an
//! image that is already on the node only if it could have pulled it itself. Images the
//! node did not pull, those put there ahead of time, are open to every pod.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use std::time::SystemTime;

use serde::{Deserialize, Serialize};

use crate::sys::Place;

/// Whose credentials a pull used, or a pod offers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Source {
    /// Credentials of the node itself: every pod of the node may use what they pull.
    Node,
    Secret {
        namespace: String,
        name: String,
        uid: String,
        /// Digest of the credentials, which another secret may hold as well.
        credential_hash: String,
    },
    ServiceAccount {
        namespace: String,
        name: String,
        uid: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SecretAccess {
    namespace: String,
    name: String,
    uid: String,
    credential_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ServiceAccountAccess {
    namespace: String,
    name: String,
    uid: String,
}

/// Who may use one repository of an image.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Access {
    #[serde(default)]
    node_pods_accessible: bool,
    #[serde(default)]
    secrets: Vec<SecretAccess>,
    #[serde(default)]
    service_accounts: Vec<ServiceAccountAccess>,
}

impl Access {
    fn add(&mut self, source: Option<&Source>) {
        match source {
            None | Some(Source::Node) => {
                *self = Self {
                    node_pods_accessible: true,
                    ..Self::default()
                };
            }
            Some(_) if self.node_pods_accessible => {}
            Some(Source::Secret {
                namespace,
                name,
                uid,
                credential_hash,
            }) => {
                let access = SecretAccess {
                    namespace: namespace.clone(),
                    name: name.clone(),
                    uid: uid.clone(),
                    credential_hash: credential_hash.clone(),
                };
                self.secrets
                    .retain(|known| (&known.namespace, &known.name) != (namespace, name));
                self.secrets.push(access);
            }
            Some(Source::ServiceAccount {
                namespace,
                name,
                uid,
            }) => {
                let access = ServiceAccountAccess {
                    namespace: namespace.clone(),
                    name: name.clone(),
                    uid: uid.clone(),
                };
                if !self.service_accounts.contains(&access) {
                    self.service_accounts.push(access);
                }
            }
        }
    }

    /// The source among `offered` that may use the repository, if one may. A secret
    /// that holds the credentials of a recorded one counts as well.
    fn admits<'a>(&self, offered: &'a [Source]) -> Option<&'a Source> {
        offered.iter().find(|source| match source {
            Source::Node => false,
            Source::Secret {
                namespace,
                name,
                uid,
                credential_hash,
            } => self.secrets.iter().any(|known| {
                (&known.namespace, &known.name, &known.uid) == (namespace, name, uid)
                    || known.credential_hash == *credential_hash
            }),
            Source::ServiceAccount {
                namespace,
                name,
                uid,
            } => self
                .service_accounts
                .iter()
                .any(|known| (&known.namespace, &known.name, &known.uid) == (namespace, name, uid)),
        })
    }
}

/// What is known of one image the node pulled, by the reference the runtime gave it.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Record {
    image_ref: String,
    /// By repository, the image name without tag and digest.
    credential_mapping: BTreeMap<String, Access>,
}

/// What a pod has to do before it uses an image that is on the node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// Nothing: the image is open to the pods of the node.
    Open,
    /// Show credentials that [`PulledImages::admits`] accepts.
    Credentials,
    /// Pull it again: nothing recorded lets the pod in.
    Pull,
}

/// The records, each in a file of its own below the agent's directory so that they
/// outlive the agent.
pub(crate) struct PulledImages {
    root: PathBuf,
    dir: PathBuf,
    digest: fn(&[u8]) -> [u8; 32],
    /// Records read or written since the start, by image reference; one per image of
    /// the node.
    records: Mutex<HashMap<String, Option<Record>>>,
}

impl PulledImages {
    /// Keeps the records below `root`, in file names made with `digest`.
    pub(crate) fn new(root: PathBuf, digest: fn(&[u8]) -> [u8; 32]) -> Self {
        Self {
            dir: root.join("image_manager"),
            root,
            digest,
            records: Mutex::new(HashMap::new()),
        }
    }

    fn file(&self, kind: &str, key: &str) -> PathBuf {
        let digest = (self.digest)(key.as_bytes());
        let name: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
        self.dir.join(kind).join(name)
    }

    fn write(&self, path: &Path, content: &[u8]) -> io::Result<()> {
        Place::of(&self.root, path)?.replace(content)
    }

    fn record(&self, image_ref: &str) -> Option<Record> {
        let mut records = self.records.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(known) = records.get(image_ref) {
            return known.clone();
        }
        let read = std::fs::read(self.file("pulled", image_ref))
            .ok()
            .and_then(|content| serde_json::from_slice::<Record>(&content).ok())
            .filter(|record| record.image_ref == image_ref);
        records.insert(image_ref.to_owned(), read.clone());
        read
    }

    fn store(&self, record: Record) {
        let path = self.file("pulled", &record.image_ref);
        let written = serde_json::to_vec(&record)
            .map_err(io::Error::other)
            .and_then(|content| self.write(&path, &content));
        if let Err(error) = written {
            tracing::warn!(image = %record.image_ref, %error, "image pull record not written");
        }
        self.records
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(record.image_ref.clone(), Some(record));
    }

    /// Drops the record of an image that left the node.
    pub(crate) fn forget(&self, image_ref: &str) {
        let _ = std::fs::remove_file(self.file("pulled", image_ref));
        self.records
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(image_ref);
    }

    /// Drops the records of images that are not among `present`, the images of the
    /// node as listed at `listed`. Records written since then stay: their images may be
    /// newer than the list.
    pub(crate) fn prune(&self, present: &HashSet<&str>, listed: SystemTime) {
        let Ok(files) = std::fs::read_dir(self.dir.join("pulled")) else {
            return;
        };
        for file in files.flatten() {
            let path = file.path();
            let older = file
                .metadata()
                .and_then(|metadata| metadata.modified())
                .is_ok_and(|modified| modified < listed);
            if !older {
                continue;
            }
            let record = std::fs::read(&path)
                .ok()
                .and_then(|content| serde_json::from_slice::<Record>(&content).ok());
            match record {
                Some(record) if present.contains(record.image_ref.as_str()) => {}
                Some(record) => self.forget(&record.image_ref),
                // Nothing reads a file that is no record.
                None => {
                    let _ = std::fs::remove_file(&path);
                }
            }
        }
        self.records
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|image_ref, record| record.is_some() || present.contains(image_ref.as_str()));
    }

    /// Notes that a pull of `image` starts. Until it has ended one way or the other the
    /// image counts as pulled by the node, also across a restart of the agent.
    pub(crate) fn begin(&self, image: &str) {
        if let Err(error) = self.write(&self.file("pulling", image), image.as_bytes()) {
            tracing::warn!(image, %error, "image pull intent not written");
        }
    }

    /// Notes that the pull of `image` failed.
    pub(crate) fn failed(&self, image: &str) {
        let _ = std::fs::remove_file(self.file("pulling", image));
    }

    /// Notes that `image` was pulled with the credentials of `source`, without any when
    /// `None`, and is now on the node as `image_ref`.
    pub(crate) fn pulled(
        &self,
        image: &str,
        image_ref: &str,
        repository: &str,
        source: Option<&Source>,
    ) {
        let mut record = self.record(image_ref).unwrap_or_else(|| Record {
            image_ref: image_ref.to_owned(),
            credential_mapping: BTreeMap::new(),
        });
        record
            .credential_mapping
            .entry(repository.to_owned())
            .or_default()
            .add(source);
        self.store(record);
        let _ = std::fs::remove_file(self.file("pulling", image));
    }

    /// What a pod has to do to use `image`, present on the node as `image_ref`.
    pub(crate) fn verdict(&self, image: &str, image_ref: &str, repository: &str) -> Verdict {
        let Some(record) = self.record(image_ref) else {
            // No record: put on the node by someone else, unless a pull was cut short.
            return if self.file("pulling", image).exists() {
                Verdict::Pull
            } else {
                Verdict::Open
            };
        };
        match record.credential_mapping.get(repository) {
            Some(access) if access.node_pods_accessible => Verdict::Open,
            Some(access) if access.secrets.is_empty() && access.service_accounts.is_empty() => {
                Verdict::Pull
            }
            Some(_) => Verdict::Credentials,
            None => Verdict::Pull,
        }
    }

    /// Whether one of the credentials a pod `offered` lets it use the image. A secret
    /// admitted for holding the credentials of another is recorded under its own name.
    pub(crate) fn admits(&self, image_ref: &str, repository: &str, offered: &[Source]) -> bool {
        let Some(mut record) = self.record(image_ref) else {
            return false;
        };
        let Some(access) = record.credential_mapping.get_mut(repository) else {
            return false;
        };
        let Some(admitted) = access.admits(offered) else {
            return false;
        };
        let before = access.clone();
        access.add(Some(admitted));
        if *access != before {
            self.store(record);
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn digest(data: &[u8]) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (index, byte) in data.iter().enumerate() {
            out[index % 32] = out[index % 32].wrapping_mul(31).wrapping_add(*byte);
        }
        out
    }

    fn scratch(test: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("v8s-pulled-{test}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    fn secret(name: &str, uid: &str, hash: &str) -> Source {
        Source::Secret {
            namespace: "ns".to_owned(),
            name: name.to_owned(),
            uid: uid.to_owned(),
            credential_hash: hash.to_owned(),
        }
    }

    #[test]
    fn images_the_node_did_not_pull_are_open() {
        let dir = scratch("open");
        let images = PulledImages::new(dir.clone(), digest);
        let verdict = || images.verdict("r.io/a:1", "sha256:a", "r.io/a");
        assert_eq!(verdict(), Verdict::Open);
        // A pull that never ended leaves the image as one the node pulled.
        images.begin("r.io/a:1");
        assert_eq!(verdict(), Verdict::Pull);
        images.failed("r.io/a:1");
        assert_eq!(verdict(), Verdict::Open);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn pulls_without_credentials_or_with_the_nodes_are_open() {
        let dir = scratch("anonymous");
        let images = PulledImages::new(dir.clone(), digest);
        images.begin("r.io/a:1");
        images.pulled("r.io/a:1", "sha256:a", "r.io/a", None);
        assert_eq!(
            images.verdict("r.io/a:1", "sha256:a", "r.io/a"),
            Verdict::Open
        );
        images.pulled("r.io/b:1", "sha256:b", "r.io/b", Some(&Source::Node));
        assert_eq!(
            images.verdict("r.io/b:1", "sha256:b", "r.io/b"),
            Verdict::Open
        );
        // The same image under a name nobody pulled it by is not.
        assert_eq!(
            images.verdict("r.io/c:1", "sha256:b", "r.io/c"),
            Verdict::Pull
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn pulls_with_a_secret_are_open_to_those_who_hold_it() {
        let dir = scratch("secret");
        let images = PulledImages::new(dir.clone(), digest);
        images.begin("r.io/a:1");
        let first = secret("one", "u1", "h1");
        images.pulled("r.io/a:1", "sha256:a", "r.io/a", Some(&first));
        assert_eq!(
            images.verdict("r.io/a:1", "sha256:a", "r.io/a"),
            Verdict::Credentials
        );
        let admits = |images: &PulledImages, offered: &[Source]| {
            images.admits("sha256:a", "r.io/a", offered)
        };
        assert!(!admits(&images, &[secret("two", "u2", "h2")]));
        assert!(!admits(&images, &[Source::Node]));
        assert!(!admits(&images, &[]));
        // The same credentials in another secret count, and are remembered by its name.
        assert!(admits(&images, &[secret("copy", "u3", "h1")]));
        assert!(admits(&images, &[secret("copy", "u3", "changed")]));
        // The secret that pulled counts whatever it holds by now, and what it held
        // before no longer speaks for it.
        assert!(admits(&images, &[secret("one", "u1", "other")]));
        assert!(!admits(&images, &[secret("three", "u4", "h1")]));

        // The records outlive the agent.
        let again = PulledImages::new(dir.clone(), digest);
        assert_eq!(
            again.verdict("r.io/a:1", "sha256:a", "r.io/a"),
            Verdict::Credentials
        );
        assert!(admits(&again, &[secret("copy", "u3", "x")]));
        // A later pull without credentials opens the image to all.
        again.pulled("r.io/a:1", "sha256:a", "r.io/a", None);
        assert_eq!(
            again.verdict("r.io/a:1", "sha256:a", "r.io/a"),
            Verdict::Open
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn records_go_with_their_images() {
        let dir = scratch("prune");
        let images = PulledImages::new(dir.clone(), digest);
        let source = secret("one", "u1", "h1");
        for (image, image_ref) in [("r.io/a:1", "sha256:a"), ("r.io/b:1", "sha256:b")] {
            images.begin(image);
            images.pulled(
                image,
                image_ref,
                image.trim_end_matches(":1"),
                Some(&source),
            );
        }
        let later = SystemTime::now() + std::time::Duration::from_secs(60);
        let earlier = SystemTime::UNIX_EPOCH;

        // A list older than the records says nothing about them.
        images.prune(&HashSet::new(), earlier);
        assert_eq!(
            images.verdict("r.io/a:1", "sha256:a", "r.io/a"),
            Verdict::Credentials
        );
        images.prune(&HashSet::from(["sha256:b"]), later);
        assert_eq!(
            images.verdict("r.io/a:1", "sha256:a", "r.io/a"),
            Verdict::Open
        );
        assert_eq!(
            images.verdict("r.io/b:1", "sha256:b", "r.io/b"),
            Verdict::Credentials
        );
        images.forget("sha256:b");
        let again = PulledImages::new(dir.clone(), digest);
        assert_eq!(
            again.verdict("r.io/b:1", "sha256:b", "r.io/b"),
            Verdict::Open
        );
        assert_eq!(
            std::fs::read_dir(dir.join("image_manager/pulled"))
                .unwrap()
                .count(),
            0
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn pulls_with_a_service_account_are_open_to_its_pods() {
        let dir = scratch("account");
        let images = PulledImages::new(dir.clone(), digest);
        let account = |uid: &str| Source::ServiceAccount {
            namespace: "ns".to_owned(),
            name: "builder".to_owned(),
            uid: uid.to_owned(),
        };
        images.pulled("r.io/a:1", "sha256:a", "r.io/a", Some(&account("u1")));
        assert!(images.admits("sha256:a", "r.io/a", &[account("u1")]));
        assert!(!images.admits("sha256:a", "r.io/a", &[account("recreated")]));
        std::fs::remove_dir_all(dir).unwrap();
    }
}
