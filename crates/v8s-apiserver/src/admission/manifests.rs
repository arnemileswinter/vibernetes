//! Webhook configurations and admission policies the operator keeps in files. They hold
//! from the first request on, cannot be changed through the API, and unlike those of the
//! API also see writes of webhook configurations and policies.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, PoisonError, RwLock, Weak};
use std::time::Duration;

use tracing::{error, info};
use v8s_api::ident::GroupVersionResource;
use v8s_api::patch::yaml;
use v8s_api::value::Value;
use v8s_crypto::secret;

use crate::registry::Registry;
use crate::registry::strategy::admissionregistration::MANIFEST_SUFFIX;

/// How often the files are looked at for changes.
const RELOAD: Duration = Duration::from_secs(10);
const EXTENSIONS: [&str; 3] = ["yaml", "yml", "json"];

/// The objects of one resource, in name order.
pub(super) type Objects = Vec<Value>;
type Build<T> = Box<dyn Fn(&[Objects]) -> Result<T, String> + Send + Sync>;
type Digest = [u8; 32];

/// Where manifests are, and what knows their resources.
pub(super) struct Directory {
    path: PathBuf,
    pub(super) registry: Registry,
}

impl Directory {
    /// The directory a `staticManifestsDir` names; `None` for an empty one.
    ///
    /// # Errors
    /// When the path is relative or does not name a directory.
    pub(super) fn open(path: &Path, registry: &Registry) -> Result<Option<Self>, String> {
        if path.as_os_str().is_empty() {
            return Ok(None);
        }
        let invalid = |reason: &str| {
            Err(format!(
                "staticManifestsDir: Invalid value: {path:?}: {reason}"
            ))
        };
        if !path.is_absolute() {
            return invalid("must be an absolute file path");
        }
        match std::fs::metadata(path) {
            Err(e) => invalid(&format!("unable to read: {e}")),
            Ok(metadata) if !metadata.is_dir() => invalid("must be a directory"),
            Ok(_) => Ok(Some(Self {
                path: path.to_owned(),
                registry: registry.clone(),
            })),
        }
    }

    /// The files with manifests, by name.
    fn files(&self) -> Result<Vec<(PathBuf, Vec<u8>)>, String> {
        let failed =
            |e: std::io::Error| format!("failed to read manifest directory {:?}: {e}", self.path);
        let mut paths = Vec::new();
        for entry in std::fs::read_dir(&self.path).map_err(failed)? {
            let entry = entry.map_err(failed)?;
            let path = entry.path();
            let is_manifest = path.extension().is_some_and(|extension| {
                EXTENSIONS
                    .iter()
                    .any(|known| extension.eq_ignore_ascii_case(known))
            });
            if is_manifest && !entry.file_type().map_err(failed)?.is_dir() {
                paths.push(path);
            }
        }
        paths.sort_unstable();
        paths
            .into_iter()
            .map(|path| match secret::read_trusted(&path) {
                Ok(content) => Ok((path, content)),
                Err(e) => Err(format!("failed to read file {e}")),
            })
            .collect()
    }
}

fn digest(files: &[(PathBuf, Vec<u8>)]) -> Digest {
    let mut contents = Vec::new();
    for (_, content) in files {
        contents.extend_from_slice(content);
        contents.push(0);
    }
    v8s_crypto::digest::sha256(&contents)
}

/// The documents of a YAML stream.
fn documents(content: &[u8]) -> Result<Vec<String>, String> {
    let text = std::str::from_utf8(content).map_err(|e| e.to_string())?;
    let mut documents = vec![String::new()];
    for line in text.split_inclusive('\n') {
        if let Some(rest) = line.strip_prefix("---") {
            let rest = rest.trim();
            if !rest.is_empty() && !rest.starts_with('#') {
                return Err(format!("invalid Yaml document separator: {rest}"));
            }
            documents.push(String::new());
        } else if let Some(document) = documents.last_mut() {
            document.push_str(line);
        }
    }
    documents.retain(|document| !document.trim().is_empty());
    Ok(documents)
}

/// What a set of files holds, by resource and name, with the file each object is from.
struct Reader<'a> {
    registry: &'a Registry,
    resources: &'a [GroupVersionResource],
    found: Vec<BTreeMap<String, (Value, &'a Path)>>,
}

impl<'a> Reader<'a> {
    fn read(&mut self, file: &'a Path, content: &[u8]) -> Result<(), String> {
        for document in documents(content)? {
            let duplicates = yaml::duplicate_keys(document.as_bytes());
            if !duplicates.is_empty() {
                return Err(duplicates.join(", "));
            }
            let value = yaml::to_value(document.as_bytes()).map_err(|e| e.to_string())?;
            self.accept(&value, file)?;
        }
        Ok(())
    }

    fn accept(&mut self, value: &Value, file: &'a Path) -> Result<(), String> {
        let text = |key: &str| value.get(key).and_then(Value::as_str).unwrap_or_default();
        let (api_version, kind) = (text("apiVersion"), text("kind"));
        let items = || {
            value
                .get("items")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
        };
        if (api_version, kind) == ("v1", "List") {
            return items().try_for_each(|item| self.accept(item, file));
        }
        for index in 0..self.resources.len() {
            let info = self
                .registry
                .resource(&self.resources[index])
                .map_err(|status| status.message)?;
            if api_version != info.gvk.api_version() {
                continue;
            }
            let own = info.gvk.kind.as_str();
            if kind == own {
                return self.add(index, value, file);
            }
            if kind.strip_suffix("List") == Some(own) {
                return items().try_for_each(|item| self.add(index, item, file));
            }
        }
        Err(format!(
            "unsupported resource type {kind:?} of {api_version:?}"
        ))
    }

    fn add(&mut self, index: usize, value: &Value, file: &'a Path) -> Result<(), String> {
        let object = self
            .registry
            .complete_manifest(&self.resources[index], value.to_string().as_bytes())
            .map_err(|status| status.message)?;
        let name = name(&object).to_owned();
        if !name.ends_with(MANIFEST_SUFFIX) {
            return Err(format!(
                "{name:?} in file {file:?} must have a name ending with {MANIFEST_SUFFIX:?}"
            ));
        }
        if let Some((_, previous)) = self.found[index].get(&name) {
            return Err(format!(
                "duplicate name {name:?} found in file {file:?} (previously seen in {previous:?})"
            ));
        }
        self.found[index].insert(name, (object, file));
        Ok(())
    }
}

pub(super) fn name(object: &Value) -> &str {
    object
        .pointer("/metadata/name")
        .and_then(Value::as_str)
        .unwrap_or_default()
}

struct Current<T> {
    digest: Digest,
    made: Arc<T>,
}

struct State<T> {
    directory: Directory,
    resources: Vec<GroupVersionResource>,
    build: Build<T>,
    current: RwLock<Current<T>>,
}

/// What `build` makes of the manifests in a directory, made anew when they change.
pub(super) struct Manifests<T>(Arc<State<T>>);

fn make<T>(
    directory: &Directory,
    resources: &[GroupVersionResource],
    files: &[(PathBuf, Vec<u8>)],
    build: &Build<T>,
) -> Result<T, String> {
    let mut reader = Reader {
        registry: &directory.registry,
        resources,
        found: resources.iter().map(|_| BTreeMap::new()).collect(),
    };
    for (path, content) in files {
        reader
            .read(path, content)
            .map_err(|e| format!("error loading {}: {e}", path.display()))?;
    }
    let objects: Vec<Objects> = reader
        .found
        .into_iter()
        .map(|by_name| by_name.into_values().map(|(object, _)| object).collect())
        .collect();
    build(&objects)
}

impl<T: Send + Sync + 'static> Manifests<T> {
    /// `build` is given the objects of each of `resources`, in their order.
    ///
    /// # Errors
    /// When a file cannot be read or holds anything but valid objects of `resources`, or
    /// `build` refuses them. Later such a change is logged and what was there stays.
    pub(super) fn load(
        directory: Directory,
        resources: Vec<GroupVersionResource>,
        build: impl Fn(&[Objects]) -> Result<T, String> + Send + Sync + 'static,
    ) -> Result<Self, String> {
        let build: Build<T> = Box::new(build);
        let files = directory.files()?;
        let made = make(&directory, &resources, &files, &build)?;
        let digest = digest(&files);
        let state = Arc::new(State {
            directory,
            resources,
            build,
            current: RwLock::new(Current {
                digest,
                made: Arc::new(made),
            }),
        });
        tokio::spawn(follow(Arc::downgrade(&state), digest));
        Ok(Self(state))
    }

    pub(super) fn current(&self) -> Arc<T> {
        let current = self.0.current.read();
        Arc::clone(&current.unwrap_or_else(PoisonError::into_inner).made)
    }
}

impl<T> State<T> {
    /// Takes over what changed since `seen`, the content looked at last.
    fn reload(&self, seen: &mut Option<Digest>) -> Result<(), String> {
        let files = self.directory.files().inspect_err(|_| *seen = None)?;
        let digest = digest(&files);
        if seen.replace(digest) == Some(digest) {
            return Ok(());
        }
        let is_current = {
            let current = self.current.read().unwrap_or_else(PoisonError::into_inner);
            current.digest == digest
        };
        if !is_current {
            let made = make(&self.directory, &self.resources, &files, &self.build)?;
            *self.current.write().unwrap_or_else(PoisonError::into_inner) = Current {
                digest,
                made: Arc::new(made),
            };
        }
        info!(directory = %self.directory.path.display(), "reloaded admission manifests");
        Ok(())
    }
}

async fn follow<T>(state: Weak<State<T>>, loaded: Digest) {
    let mut seen = Some(loaded);
    loop {
        tokio::time::sleep(RELOAD).await;
        let Some(state) = state.upgrade() else {
            return;
        };
        if let Err(reason) = state.reload(&mut seen) {
            error!(
                directory = %state.directory.path.display(),
                reason,
                "keeping the previous admission manifests"
            );
        }
    }
}

#[cfg(test)]
pub(super) mod tests {
    use v8s_store::{Config, Memory, Store};

    use super::*;

    const POLICIES: GroupVersionResource = GroupVersionResource::from_static(
        "admissionregistration.k8s.io",
        "v1",
        "validatingadmissionpolicies",
    );
    const BINDINGS: GroupVersionResource = GroupVersionResource::from_static(
        "admissionregistration.k8s.io",
        "v1",
        "validatingadmissionpolicybindings",
    );

    fn policy(name: &str) -> String {
        format!(
            "apiVersion: admissionregistration.k8s.io/v1\n\
             kind: ValidatingAdmissionPolicy\n\
             metadata: {{name: {name}}}\n\
             spec:\n\
             \x20 matchConstraints:\n\
             \x20   resourceRules:\n\
             \x20   - {{apiGroups: [''], apiVersions: [v1], operations: [CREATE], resources: [pods]}}\n\
             \x20 validations: [{{expression: 'true'}}]\n"
        )
    }

    /// A directory with `files` that goes with the value.
    pub(in crate::admission) struct Files(pub(in crate::admission) PathBuf);

    impl Files {
        pub(in crate::admission) fn new(test: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "vibernetes-manifests-{test}-{}",
                std::process::id()
            ));
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }

        pub(in crate::admission) fn write(&self, name: &str, content: &str) {
            std::fs::write(self.0.join(name), content).unwrap();
        }

        pub(in crate::admission) fn open(&self) -> Directory {
            let config = Registry::store_config(Config::default());
            let registry = Registry::new(Store::open(Box::new(Memory::new()), config).unwrap());
            Directory::open(&self.0, &registry).unwrap().unwrap()
        }

        /// The names found, by resource.
        fn names(&self) -> Result<Vec<Vec<String>>, String> {
            let directory = self.open();
            let files = directory.files()?;
            make(&directory, &[POLICIES, BINDINGS], &files, &names_of())
        }
    }

    fn names_of() -> Build<Vec<Vec<String>>> {
        Box::new(|objects| {
            let names = |list: &Objects| list.iter().map(|o| name(o).to_owned()).collect();
            Ok(objects.iter().map(names).collect())
        })
    }

    impl Drop for Files {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn a_stream_has_documents() {
        let read = |text: &str| documents(text.as_bytes());
        assert_eq!(
            read("---\na: 1\n--- # next\nb: 2\n---\n\n---\nc: 3").unwrap(),
            ["a: 1\n", "b: 2\n", "c: 3"]
        );
        assert_eq!(read("").unwrap(), Vec::<String>::new());
        assert_eq!(
            read("a: 1\n--- b\n").unwrap_err(),
            "invalid Yaml document separator: b"
        );
    }

    #[test]
    fn objects_are_read_from_documents_and_lists() {
        let files = Files::new("lists");
        files.write(
            "b.yaml",
            &format!(
                "{}---\n{}",
                policy("d.static.k8s.io"),
                policy("a.static.k8s.io")
            ),
        );
        let list = |api_version: &str, kind: &str, items: &str| {
            let items: String = items.lines().map(|line| format!("  {line}\n")).collect();
            format!(
                "apiVersion: {api_version}\nkind: {kind}\nitems:\n-{}",
                items.get(1..).unwrap()
            )
        };
        files.write("c.YML", &list("v1", "List", &policy("c.static.k8s.io")));
        files.write(
            "e.yaml",
            &list(
                "admissionregistration.k8s.io/v1",
                "ValidatingAdmissionPolicyList",
                &policy("b.static.k8s.io"),
            ),
        );
        files.write("ignored.txt", "nothing: [");
        let names = files.names().unwrap();
        assert_eq!(
            names[0],
            [
                "a.static.k8s.io",
                "b.static.k8s.io",
                "c.static.k8s.io",
                "d.static.k8s.io"
            ]
        );
        assert!(names[1].is_empty());
    }

    #[test]
    fn what_is_not_a_valid_manifest_is_refused() {
        for (content, expected) in [
            (policy("a"), "must have a name ending with"),
            (policy("''"), "name"),
            (
                format!("{0}---\n{0}", policy("a.static.k8s.io")),
                "duplicate name",
            ),
            (
                "{apiVersion: v1, kind: ConfigMap}".to_owned(),
                "unsupported resource type \"ConfigMap\"",
            ),
            (
                policy("a.static.k8s.io").replace("/v1\n", "/v1beta1\n"),
                "unsupported resource type",
            ),
            (
                policy("a.static.k8s.io").replace("spec:\n", "spec:\n  other: 1\n"),
                "unknown field",
            ),
            (
                policy("a.static.k8s.io").replace("validations:", "variables:"),
                "",
            ),
            ("a: [".to_owned(), ""),
        ] {
            let files = Files::new("refused");
            files.write("a.yaml", &content);
            let refused = files.names().unwrap_err();
            assert!(refused.contains("a.yaml"), "{refused}");
            assert!(refused.contains(expected), "{refused}");
        }
    }

    #[test]
    fn only_a_directory_is_opened() {
        let files = Files::new("open");
        files.write("a.yaml", "");
        let registry = files.open().registry;
        let open = |path: &Path| Directory::open(path, &registry);
        assert!(open(Path::new("")).unwrap().is_none());
        for (path, expected) in [
            (PathBuf::from("relative"), "must be an absolute file path"),
            (files.0.join("a.yaml"), "must be a directory"),
            (files.0.join("absent"), "unable to read"),
        ] {
            let refused = open(&path).err().unwrap();
            assert!(refused.contains(expected), "{refused}");
        }
    }

    #[tokio::test]
    async fn a_change_is_taken_over_when_it_is_valid() {
        let files = Files::new("reload");
        files.write("a.yaml", &policy("a.static.k8s.io"));
        let manifests = Manifests::load(files.open(), vec![POLICIES], names_of()).unwrap();
        let names = || manifests.current()[0].clone();
        assert_eq!(names(), ["a.static.k8s.io"]);

        let mut seen = None;
        files.write("a.yaml", &policy("wrong"));
        assert!(manifests.0.reload(&mut seen).is_err());
        assert!(manifests.0.reload(&mut seen).is_ok());
        assert_eq!(names(), ["a.static.k8s.io"]);

        files.write("a.yaml", &policy("b.static.k8s.io"));
        manifests.0.reload(&mut seen).unwrap();
        assert_eq!(names(), ["b.static.k8s.io"]);
        std::fs::remove_file(files.0.join("a.yaml")).unwrap();
        manifests.0.reload(&mut seen).unwrap();
        assert!(names().is_empty());
    }
}
