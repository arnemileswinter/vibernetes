//! How full the volumes of the node's pods are. Measured in the background, so that a
//! driver or a file server that does not answer holds up its own figures and no others.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use v8s_metrics::{Encoder, HistogramVec};

use super::VolumeManager;
use super::csi::Csi;
use crate::{Clock, stats, sys};

/// How often every volume is measured.
const PERIOD: Duration = Duration::from_secs(60);
/// How long the other volumes wait for the figures of one.
const PATIENCE: Duration = Duration::from_secs(5);

static MEASURE_DURATION: HistogramVec<1> = HistogramVec::new(
    "kubelet_volume_metric_collection_duration_seconds",
    "Duration in seconds to calculate volume stats",
    ["metric_source"],
    // The drivers a node takes, and the agent's own ways of measuring.
    67,
    &[
        0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0,
    ],
);

/// Writes the metrics of volumes that are not about one of them.
pub(crate) fn collect_metrics(out: &mut Encoder) {
    out.collect(&MEASURE_DURATION);
}

/// Size and use of a volume. What its source does not tell is zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct Figures {
    pub available_bytes: u64,
    pub capacity_bytes: u64,
    pub used_bytes: u64,
    pub inodes_free: u64,
    pub inodes: u64,
    pub inodes_used: u64,
}

/// What measures a volume.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Meter {
    /// The volume is the whole filesystem at the path.
    Filesystem(PathBuf),
    /// The volume is the files below the path.
    Directory(PathBuf),
    /// The volume is a block device, of which only the size is known.
    Device(PathBuf),
    /// The driver of the volume knows.
    Csi {
        driver: String,
        volume_handle: String,
        path: PathBuf,
    },
}

/// A volume of a pod with what measures it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Metered {
    /// The persistent volume claim behind the volume.
    pub claim: Option<String>,
    pub meter: Meter,
}

/// The figures of one volume of a pod.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Measured {
    pub claim: Option<String>,
    pub unix_nanos: i64,
    pub figures: Figures,
}

/// The latest figures of the volumes of the node's pods.
#[derive(Default)]
pub(crate) struct VolumeUsage {
    /// By pod uid and volume name.
    by_pod: Mutex<HashMap<String, BTreeMap<String, Measured>>>,
    /// Measurements that have not come back yet, by pod uid and volume name.
    under_way: Mutex<HashSet<(String, String)>>,
}

impl VolumeUsage {
    /// The measured volumes of the pod by name.
    pub(crate) fn of_pod(&self, pod_uid: &str) -> BTreeMap<String, Measured> {
        self.by_pod
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(pod_uid)
            .cloned()
            .unwrap_or_default()
    }

    /// Records what a measurement brought; a volume that could not be measured has no
    /// figures rather than old ones.
    pub(crate) fn record(&self, pod_uid: &str, volume: &str, measured: Option<Measured>) {
        let mut by_pod = self.by_pod.lock().unwrap_or_else(PoisonError::into_inner);
        match measured {
            Some(measured) => {
                by_pod
                    .entry(pod_uid.to_owned())
                    .or_default()
                    .insert(volume.to_owned(), measured);
            }
            None => {
                if let Some(volumes) = by_pod.get_mut(pod_uid) {
                    volumes.remove(volume);
                }
            }
        }
    }

    fn keep_only(&self, metered: &HashMap<String, BTreeMap<String, Metered>>) {
        self.by_pod
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|pod_uid, volumes| {
                let Some(present) = metered.get(pod_uid) else {
                    return false;
                };
                volumes.retain(|name, _| present.contains_key(name));
                true
            });
    }

    /// Measures each volume once. A measurement that takes long goes on by itself and is
    /// not begun a second time.
    async fn refresh(
        self: &Arc<Self>,
        metered: HashMap<String, BTreeMap<String, Metered>>,
        csi: &Arc<Csi>,
        clock: Clock,
    ) {
        self.keep_only(&metered);
        for (pod_uid, volumes) in metered {
            for (name, Metered { claim, meter }) in volumes {
                let key = (pod_uid.clone(), name);
                let begun = self
                    .under_way
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .insert(key.clone());
                if !begun {
                    continue;
                }
                let (usage, csi) = (self.clone(), csi.clone());
                let measurement = tokio::spawn(async move {
                    let figures = measure(meter, &csi).await;
                    let (pod_uid, name) = &key;
                    let measured = match figures {
                        Ok(figures) => figures.map(|figures| Measured {
                            claim,
                            unix_nanos: clock.unix_nanos(),
                            figures,
                        }),
                        Err(error) => {
                            tracing::debug!(%error, pod = %pod_uid, volume = %name, "measuring the volume failed");
                            None
                        }
                    };
                    usage.record(pod_uid, name, measured);
                    usage
                        .under_way
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .remove(&key);
                });
                let _ = tokio::time::timeout(PATIENCE, measurement).await;
            }
        }
    }
}

/// The figures of a volume, `None` when its driver does not tell any.
async fn measure(meter: Meter, csi: &Csi) -> Result<Option<Figures>, String> {
    let started = Instant::now();
    let (source, figures) = match meter {
        Meter::Csi {
            driver,
            volume_handle,
            path,
        } => {
            let figures = csi.usage(&driver, &volume_handle, &path).await;
            (driver, figures.map_err(|error| error.to_string()))
        }
        Meter::Filesystem(path) => ("statfs".to_owned(), off_runtime(path, filesystem).await),
        Meter::Directory(path) => ("du".to_owned(), off_runtime(path, directory).await),
        Meter::Device(path) => ("block".to_owned(), off_runtime(path, device).await),
    };
    MEASURE_DURATION
        .with(&[&source])
        .observe(started.elapsed().as_secs_f64());
    figures
}

async fn off_runtime(
    path: PathBuf,
    measure: fn(&Path) -> std::io::Result<Figures>,
) -> Result<Option<Figures>, String> {
    tokio::task::spawn_blocking(move || measure(&path))
        .await
        .map_err(|error| error.to_string())?
        .map(Some)
        .map_err(|error| error.to_string())
}

fn filesystem(path: &Path) -> std::io::Result<Figures> {
    let fs = sys::filesystem(path)?;
    Ok(Figures {
        available_bytes: fs.available_bytes,
        capacity_bytes: fs.capacity_bytes,
        used_bytes: fs.capacity_bytes.saturating_sub(fs.free_bytes),
        inodes_free: fs.inodes_free,
        inodes: fs.inodes,
        inodes_used: fs.inodes.saturating_sub(fs.inodes_free),
    })
}

fn directory(path: &Path) -> std::io::Result<Figures> {
    let held = stats::disk::usage(path);
    Ok(Figures {
        used_bytes: held.bytes,
        inodes_used: held.inodes,
        ..filesystem(path)?
    })
}

fn device(path: &Path) -> std::io::Result<Figures> {
    Ok(Figures {
        capacity_bytes: std::fs::File::open(path)?.seek(SeekFrom::End(0))?,
        ..Figures::default()
    })
}

impl VolumeManager {
    /// Keeps `usage` filled with the figures of the volumes that are set up, until
    /// dropped.
    pub(crate) async fn measure(&self, usage: &Arc<VolumeUsage>) {
        loop {
            let metered = self
                .ready
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .iter()
                .map(|(pod_uid, volumes)| {
                    let metered = volumes
                        .iter()
                        .filter_map(|(name, ready)| Some((name.clone(), ready.metered.clone()?)))
                        .collect();
                    (pod_uid.clone(), metered)
                })
                .collect();
            usage.refresh(metered, &self.csi, self.clock).await;
            tokio::time::sleep(PERIOD).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_volume_is_measured_by_what_it_is() {
        let dir = std::env::temp_dir().join(format!("v8s-node-usage-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("file"), vec![1; 8192]).unwrap();

        let whole = filesystem(&dir).unwrap();
        assert!(whole.capacity_bytes >= whole.available_bytes);
        assert!(whole.capacity_bytes >= whole.used_bytes);
        let files = directory(&dir).unwrap();
        assert_eq!(files.inodes_used, 2);
        assert!(files.used_bytes >= 8192, "{}", files.used_bytes);
        assert_eq!(files.capacity_bytes, whole.capacity_bytes);
        // The end of a file stands in for that of a device.
        assert_eq!(
            device(&dir.join("file")).unwrap(),
            Figures {
                capacity_bytes: 8192,
                ..Figures::default()
            }
        );
        assert!(filesystem(&dir.join("missing")).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn figures_go_with_their_volume() {
        let usage = VolumeUsage::default();
        let measured = Measured {
            claim: Some("data".to_owned()),
            unix_nanos: 1,
            figures: Figures::default(),
        };
        usage.record("pod-1", "a", Some(measured.clone()));
        usage.record("pod-1", "b", Some(measured.clone()));
        usage.record("pod-2", "a", Some(measured.clone()));
        let metered = Metered {
            claim: None,
            meter: Meter::Filesystem(PathBuf::from("/")),
        };
        usage.keep_only(&HashMap::from([(
            "pod-1".to_owned(),
            BTreeMap::from([("a".to_owned(), metered)]),
        )]));
        assert_eq!(
            usage.of_pod("pod-1"),
            BTreeMap::from([("a".to_owned(), measured)])
        );
        assert!(usage.of_pod("pod-2").is_empty());
        usage.record("pod-1", "a", None);
        assert!(usage.of_pod("pod-1").is_empty());
    }
}
