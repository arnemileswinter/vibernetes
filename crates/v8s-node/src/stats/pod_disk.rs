//! What pods hold on the node's filesystem in logs and volumes. The directories are
//! walked in the background: who asks waits for a while and else takes what is known.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::Duration;

use tokio::sync::{Semaphore, watch};
use tokio::time::Instant;

use super::disk::{self, DirectoryUsage, Extent};

/// Sizes are measured again once they are this old.
pub(super) const MAX_AGE: Duration = Duration::from_secs(60);
/// How many pods are measured at a time.
const WALKS: usize = 8;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What one pod holds on the node's filesystem.
#[derive(Debug, Clone, Default)]
pub(super) struct PodDisk {
    /// By container name.
    pub logs: Vec<Part>,
    /// By volume name.
    pub volumes: Vec<Part>,
}

/// A directory of the pod.
#[derive(Debug, Clone)]
pub(super) struct Part {
    pub name: String,
    pub usage: DirectoryUsage,
    pub extent: Extent,
}

impl PodDisk {
    fn parts(&self) -> impl Iterator<Item = &Part> {
        self.logs.iter().chain(&self.volumes)
    }

    fn total(&self) -> DirectoryUsage {
        disk::sum(self.parts().map(|part| part.usage))
    }

    /// The volumes with directories the agent may not read.
    fn refused(&self) -> impl Iterator<Item = &str> {
        let volumes = self.volumes.iter();
        volumes
            .filter(|volume| volume.extent == Extent::Refused)
            .map(|volume| volume.name.as_str())
    }
}

/// Where the pod's data is.
#[derive(Debug, Clone)]
pub(super) struct Directories {
    /// Has a directory for each container.
    pub logs: PathBuf,
    pub volumes: PathBuf,
    /// The volumes that are on disk.
    pub names: Vec<String>,
}

/// Sizes of the pod's directories.
#[derive(Debug, Clone)]
pub(super) struct Sizes {
    pub disk: Arc<PodDisk>,
    /// Everything was looked at that can be; else the pod holds at least that much.
    pub whole: bool,
}

#[derive(Debug, Clone, Copy)]
struct Ended {
    at: Instant,
    whole: bool,
}

/// A measurement under way. It ends early once nobody holds it.
#[derive(Debug)]
struct Walk {
    began: Instant,
    so_far: Mutex<PodDisk>,
    ended: watch::Sender<Option<Ended>>,
}

impl Walk {
    fn begin(turns: Arc<Semaphore>, directories: Directories) -> Arc<Self> {
        let walk = Arc::new(Self {
            began: Instant::now(),
            so_far: Mutex::default(),
            ended: watch::Sender::new(None),
        });
        let weak = Arc::downgrade(&walk);
        tokio::spawn(async move {
            let Ok(_turn) = turns.acquire_owned().await else {
                return;
            };
            let walked = weak.clone();
            let whole = tokio::task::spawn_blocking(move || Self::walk(&walked, &directories));
            let whole = whole.await.unwrap_or(false);
            if let Some(walk) = weak.upgrade() {
                let at = Instant::now();
                walk.ended.send_replace(Some(Ended { at, whole }));
            }
        });
        walk
    }

    /// Measures one directory and keeps the entry it has among `of` up to date meanwhile.
    fn measure(
        walk: &Weak<Self>,
        name: &str,
        directory: &std::path::Path,
        of: fn(&mut PodDisk) -> &mut Vec<Part>,
    ) -> bool {
        let record = |usage, extent| {
            let Some(walk) = walk.upgrade() else {
                return false;
            };
            let mut so_far = lock(&walk.so_far);
            let entries = of(&mut so_far);
            match entries.last_mut() {
                Some(part) if part.name == name => (part.usage, part.extent) = (usage, extent),
                _ => entries.push(Part {
                    name: name.to_owned(),
                    usage,
                    extent,
                }),
            }
            true
        };
        // What cannot be measured is judged by that alone.
        let (usage, extent) = disk::usage_while(directory, |usage, extent| {
            record(usage, extent) && extent != Extent::Unmeasurable
        });
        record(usage, extent)
    }

    /// Whether it was wanted to the end.
    fn walk(walk: &Weak<Self>, directories: &Directories) -> bool {
        let logs = std::fs::read_dir(&directories.logs);
        for entry in logs.into_iter().flatten().flatten() {
            let Ok(container) = entry.file_name().into_string() else {
                continue;
            };
            if !Self::measure(walk, &container, &entry.path(), |disk| &mut disk.logs) {
                return false;
            }
        }
        directories.names.iter().all(|name| {
            let directory = directories.volumes.join(name);
            Self::measure(walk, name, &directory, |disk| &mut disk.volumes)
        })
    }

    fn so_far(&self) -> Sizes {
        Sizes {
            disk: Arc::new(lock(&self.so_far).clone()),
            whole: false,
        }
    }
}

#[derive(Debug, Clone)]
struct Measured {
    began: Instant,
    ended: Instant,
    disk: Arc<PodDisk>,
}

#[derive(Debug, Default)]
struct Entry {
    last: Option<Measured>,
    running: Option<Arc<Walk>>,
}

impl Entry {
    /// Returns the volumes of which it is new that the agent may not read all of them.
    fn take_result(&mut self) -> Vec<String> {
        let ended = self.running.as_ref().and_then(|walk| *walk.ended.borrow());
        if let Some(ended) = ended
            && let Some(walk) = self.running.take()
            && ended.whole
        {
            let disk = walk.so_far().disk;
            let last = self.last.replace(Measured {
                began: walk.began,
                ended: ended.at,
                disk: disk.clone(),
            });
            let known = |name: &str| {
                let last = last.as_ref();
                last.is_some_and(|last| last.disk.refused().any(|known| known == name))
            };
            let new = disk.refused().filter(|name| !known(name));
            return new.map(str::to_owned).collect();
        }
        Vec::new()
    }
}

#[derive(Debug)]
pub(super) struct PodDisks {
    /// By pod uid.
    pods: Mutex<HashMap<String, Entry>>,
    turns: Arc<Semaphore>,
}

impl Default for PodDisks {
    fn default() -> Self {
        Self {
            pods: Mutex::default(),
            turns: Arc::new(Semaphore::new(WALKS)),
        }
    }
}

impl PodDisks {
    /// Sizes that are `fresh`, or what is found of them by `deadline`.
    async fn measure(
        &self,
        uid: &str,
        directories: &Directories,
        fresh: impl Fn(&Measured) -> bool,
        deadline: Instant,
    ) -> Sizes {
        loop {
            let walk = {
                let mut pods = lock(&self.pods);
                let entry = pods.entry(uid.to_owned()).or_default();
                for volume in entry.take_result() {
                    tracing::warn!(
                        pod = uid,
                        volume,
                        "the agent may not read a directory in this volume: what lies there \
                         does not count for the pod's storage limits"
                    );
                }
                if let Some(last) = entry.last.as_ref().filter(|last| fresh(last)) {
                    return Sizes {
                        disk: last.disk.clone(),
                        whole: last.disk.parts().all(|part| part.extent != Extent::Part),
                    };
                }
                let begin = || Walk::begin(self.turns.clone(), directories.clone());
                entry.running.get_or_insert_with(begin).clone()
            };
            let mut ended = walk.ended.subscribe();
            let ended = ended.wait_for(Option::is_some);
            let whole = match tokio::time::timeout_at(deadline, ended).await {
                Ok(Ok(ended)) => ended.is_some_and(|ended| ended.whole),
                _ => false,
            };
            if !whole {
                return walk.so_far();
            }
        }
    }

    /// The last sizes measured, unless newer ones than [`MAX_AGE`] are there by
    /// `deadline`, or it already holds more than it did then.
    pub(super) async fn recent(
        &self,
        uid: &str,
        directories: &Directories,
        deadline: Instant,
    ) -> Sizes {
        let fresh = |last: &Measured| last.ended.elapsed() < MAX_AGE;
        let sizes = self.measure(uid, directories, fresh, deadline).await;
        if sizes.whole {
            return sizes;
        }
        let pods = lock(&self.pods);
        let now = sizes.disk.total();
        let last = pods.get(uid).and_then(|entry| entry.last.as_ref());
        let last = last.filter(|last| {
            let then = last.disk.total();
            now.bytes <= then.bytes && now.inodes <= then.inodes
        });
        last.map_or(sizes, |last| Sizes {
            disk: last.disk.clone(),
            whole: true,
        })
    }

    /// Sizes of which nothing was measured before `since`, as far as they are known by
    /// `deadline`.
    pub(super) async fn since(
        &self,
        uid: &str,
        directories: &Directories,
        since: Instant,
        deadline: Instant,
    ) -> Sizes {
        let fresh = |last: &Measured| last.began >= since;
        self.measure(uid, directories, fresh, deadline).await
    }

    /// Forgets all but these pods and stops measuring them.
    pub(super) fn retain(&self, wanted: impl Fn(&str) -> bool) {
        lock(&self.pods).retain(|uid, _| wanted(uid));
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    struct Tree {
        root: PathBuf,
        directories: Directories,
    }

    impl Drop for Tree {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    impl Tree {
        fn new(name: &str) -> Self {
            let root =
                std::env::temp_dir().join(format!("v8s-pod-disk-{}-{name}", std::process::id()));
            let _ = std::fs::remove_dir_all(&root);
            let directories = Directories {
                logs: root.join("logs"),
                volumes: root.join("volumes"),
                names: vec!["data".to_owned(), "absent".to_owned()],
            };
            std::fs::create_dir_all(directories.logs.join("app")).unwrap();
            std::fs::create_dir_all(directories.volumes.join("data")).unwrap();
            Self { root, directories }
        }

        fn write(&self, file: &str, bytes: usize) {
            std::fs::write(self.root.join(file), vec![1; bytes]).unwrap();
        }
    }

    fn data(sizes: &Sizes) -> u64 {
        assert_eq!(sizes.disk.volumes[0].name, "data");
        sizes.disk.volumes[0].usage.bytes
    }

    fn soon() -> Instant {
        Instant::now() + Duration::from_secs(5)
    }

    #[tokio::test(start_paused = true)]
    async fn sizes_from_before_a_moment_are_measured_again() {
        let tree = Tree::new("since");
        let disks = PodDisks::default();
        let first = disks.recent("u", &tree.directories, soon()).await;
        assert!(first.whole);
        assert_eq!(first.disk.logs[0].name, "app");
        assert_eq!(first.disk.volumes[1].usage, DirectoryUsage::default());

        tree.write("volumes/data/more", 100_000);
        tokio::time::sleep(Duration::from_secs(5)).await;
        let known = disks.recent("u", &tree.directories, soon()).await;
        assert_eq!(data(&known), data(&first));
        let now = Instant::now();
        let anew = disks.since("u", &tree.directories, now, soon()).await;
        assert!(anew.whole);
        assert!(data(&anew) >= data(&first) + 100_000);

        // They then do for everybody, and as long as they are not older than asked for.
        tree.write("volumes/data/still-more", 100_000);
        let known = disks.recent("u", &tree.directories, soon()).await;
        assert_eq!(data(&known), data(&anew));
        let same = disks.since("u", &tree.directories, now, soon()).await;
        assert_eq!(data(&same), data(&anew));
    }

    #[tokio::test(start_paused = true)]
    async fn a_refused_directory_is_told_once() {
        let tree = Tree::new("refused");
        let refused = tree.directories.volumes.join("data/refused");
        std::fs::create_dir(&refused).unwrap();
        let set_mode = |mode| {
            std::fs::set_permissions(&refused, PermissionsExt::from_mode(mode)).unwrap();
        };
        set_mode(0o000);
        // Root may read it all the same.
        if std::fs::read_dir(&refused).is_ok() {
            return;
        }
        let mut entry = Entry::default();
        let mut measure = async || {
            let walk = Walk::begin(Arc::new(Semaphore::new(1)), tree.directories.clone());
            let mut ended = walk.ended.subscribe();
            entry.running = Some(walk);
            ended.wait_for(Option::is_some).await.unwrap();
            entry.take_result()
        };
        assert_eq!(measure().await, ["data"]);
        assert!(measure().await.is_empty());

        // It leaves nothing uncertain.
        let disks = PodDisks::default();
        let sizes = disks.recent("u", &tree.directories, soon()).await;
        assert!(sizes.whole);
        assert_eq!(sizes.disk.volumes[0].usage.inodes, 2);
        set_mode(0o700);
        assert!(measure().await.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn who_asks_does_not_wait_for_ever() {
        let tree = Tree::new("slow");
        let disks = PodDisks::default();
        let first = disks.recent("u", &tree.directories, soon()).await;
        tree.write("volumes/data/more", 100_000);
        tokio::time::sleep(MAX_AGE).await;

        let turns = u32::try_from(WALKS).unwrap();
        let busy = disks.turns.acquire_many(turns).await.unwrap();
        let since = Instant::now();
        let known = disks.recent("u", &tree.directories, soon()).await;
        assert_eq!(since.elapsed(), Duration::from_secs(5));
        assert!(known.whole);
        assert_eq!(data(&known), data(&first), "the last sizes are still there");
        let anew = disks.since("u", &tree.directories, since, soon()).await;
        assert!(!anew.whole);
        assert!(anew.disk.volumes.is_empty(), "nothing old among it");

        // Once it is found to hold more, the last sizes do not count any more.
        let walk = lock(&disks.pods)["u"].running.clone().unwrap();
        let more = DirectoryUsage {
            bytes: 1_000_000,
            inodes: 1,
        };
        lock(&walk.so_far).volumes.push(Part {
            name: "data".to_owned(),
            usage: more,
            extent: Extent::Whole,
        });
        let known = disks.recent("u", &tree.directories, soon()).await;
        assert_eq!((data(&known), known.whole), (1_000_000, false));
        lock(&walk.so_far).volumes.clear();
        drop(walk);

        // What was begun goes on for the next one who asks.
        drop(busy);
        let anew = disks.since("u", &tree.directories, since, soon()).await;
        assert!(anew.whole);
        assert!(data(&anew) >= 100_000);
    }

    #[tokio::test(start_paused = true)]
    async fn a_pod_that_has_gone_is_not_measured_any_further() {
        let tree = Tree::new("gone");
        let disks = PodDisks::default();
        let turns = u32::try_from(WALKS).unwrap();
        let busy = disks.turns.acquire_many(turns).await.unwrap();
        disks.recent("u", &tree.directories, soon()).await;
        let walk = {
            let pods = lock(&disks.pods);
            Arc::downgrade(pods["u"].running.as_ref().unwrap())
        };
        disks.retain(|uid| uid != "u");
        drop(busy);
        assert!(walk.upgrade().is_none());
        assert!(!Walk::walk(&walk, &tree.directories));
    }
}
