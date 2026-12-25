//! Removes images no container uses when the image filesystem fills up, least recently
//! used first.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use tokio::time::Instant;

use crate::Config;
use crate::cri::{Runtime, v1};
use crate::events::{EventRecorder, WARNING, node_reference};
use crate::pod::pulled_images::PulledImages;
use crate::stats::StatsProvider;

pub(crate) const PERIOD: Duration = Duration::from_secs(300);

#[derive(Debug, Clone, Copy)]
struct Record {
    /// `None` for the images that were there when the agent first looked.
    first_detected: Option<Instant>,
    /// `None` until a container was seen using the image.
    last_used: Option<Instant>,
    size: u64,
    pinned: bool,
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum ImageGcError {
    #[error("{0}")]
    Runtime(#[from] crate::cri::RuntimeError),
    #[error("the image filesystem is unknown")]
    NoImageFs,
    #[error("invalid capacity 0 on image filesystem")]
    InvalidCapacity,
    #[error("{0}")]
    NotEnoughFreed(String),
    #[error(
        "wanted to free {wanted} bytes, but freed {freed} bytes space with errors in image deletion: {errors}"
    )]
    Deletion {
        wanted: u64,
        freed: u64,
        errors: String,
    },
}

pub(crate) struct ImageGc<R> {
    runtime: Arc<R>,
    stats: Arc<StatsProvider<R>>,
    events: EventRecorder,
    node_name: String,
    high_percent: u64,
    low_percent: u64,
    min_age: Duration,
    max_age: Option<Duration>,
    started: Instant,
    /// By image id; holds exactly the images the runtime listed last.
    records: Mutex<HashMap<String, Record>>,
    looked_before: AtomicBool,
    /// With whose credentials images were pulled; kept only for images on the node.
    pull_records: Option<Arc<PulledImages>>,
}

fn format_size(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    #[expect(clippy::cast_precision_loss, reason = "a size for people to read")]
    let size = bytes as f64;
    if size < KIB {
        format!("{bytes} B")
    } else if size < KIB * KIB {
        format!("{:.1} KiB", size / KIB)
    } else if size < KIB * KIB * KIB {
        format!("{:.1} MiB", size / (KIB * KIB))
    } else if size < KIB * KIB * KIB * KIB {
        format!("{:.1} GiB", size / (KIB * KIB * KIB))
    } else {
        format!("{:.1} TiB", size / (KIB * KIB * KIB * KIB))
    }
}

impl<R: Runtime> ImageGc<R> {
    pub(crate) fn new(
        runtime: Arc<R>,
        stats: Arc<StatsProvider<R>>,
        events: EventRecorder,
        config: &Config,
    ) -> Self {
        Self {
            runtime,
            stats,
            events,
            node_name: config.node_name.clone(),
            high_percent: u64::from(config.image_gc_high_percent.min(100)),
            low_percent: u64::from(
                config
                    .image_gc_low_percent
                    .min(config.image_gc_high_percent),
            ),
            min_age: config.image_minimum_gc_age,
            max_age: config.image_maximum_gc_age,
            started: Instant::now(),
            records: Mutex::new(HashMap::new()),
            looked_before: AtomicBool::new(false),
            pull_records: None,
        }
    }

    pub(crate) fn with_pull_records(mut self, records: Arc<PulledImages>) -> Self {
        self.pull_records = Some(records);
        self
    }

    /// Brings the records in line with the runtime's images and returns the ids of the
    /// images in use: those of containers and those mounted as volumes.
    async fn detect(&self, now: Instant) -> Result<HashSet<String>, ImageGcError> {
        let listed_at = SystemTime::now();
        let images = self.runtime.list_images().await?;
        let containers = self.runtime.list_containers(None).await?;
        let mut in_use = HashSet::new();
        for container in containers {
            if let Ok(status) = self.runtime.container_status(&container.id).await {
                in_use.extend(
                    status
                        .mounts
                        .into_iter()
                        .filter_map(|mount| Some(mount.image?.image)),
                );
            }
            in_use.insert(container.image_ref);
            in_use.insert(container.image_id);
        }
        let first_detected = self
            .looked_before
            .swap(true, Ordering::Relaxed)
            .then_some(now);
        let mut records = self.records.lock().unwrap_or_else(PoisonError::into_inner);
        let listed: HashSet<&str> = images.iter().map(|i| i.id.as_str()).collect();
        records.retain(|id, _| listed.contains(id.as_str()));
        if let Some(pull_records) = &self.pull_records {
            pull_records.prune(&listed, listed_at);
        }
        for image in &images {
            let record = records.entry(image.id.clone()).or_insert(Record {
                first_detected,
                last_used: None,
                size: 0,
                pinned: false,
            });
            if in_use.contains(&image.id) {
                record.last_used = Some(now);
            }
            record.size = image.size;
            record.pinned = image.pinned;
        }
        Ok(in_use)
    }

    /// The images that may go, the one unused for longest first.
    async fn candidates(&self, now: Instant) -> Result<Vec<(String, Record)>, ImageGcError> {
        let in_use = self.detect(now).await?;
        let records = self.records.lock().unwrap_or_else(PoisonError::into_inner);
        let mut candidates: Vec<(String, Record)> = records
            .iter()
            .filter(|(id, record)| !in_use.contains(*id) && !record.pinned)
            .map(|(id, record)| (id.clone(), *record))
            .collect();
        candidates.sort_by_key(|(_, record)| (record.last_used, record.first_detected));
        Ok(candidates)
    }

    async fn remove(&self, id: &str) -> Result<(), crate::cri::RuntimeError> {
        self.runtime
            .remove_image(v1::ImageSpec {
                image: id.to_owned(),
                ..v1::ImageSpec::default()
            })
            .await?;
        self.records
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(id);
        if let Some(pull_records) = &self.pull_records {
            pull_records.forget(id);
        }
        Ok(())
    }

    /// Removes candidates until `wanted` bytes are free. Returns the bytes freed.
    async fn free(
        &self,
        wanted: u64,
        now: Instant,
        candidates: Vec<(String, Record)>,
    ) -> Result<u64, ImageGcError> {
        let mut freed = 0;
        let mut errors = Vec::new();
        for (id, record) in candidates {
            let young = record
                .first_detected
                .is_some_and(|at| now.saturating_duration_since(at) < self.min_age);
            if young {
                continue;
            }
            match self.remove(&id).await {
                Ok(()) => {
                    tracing::info!(image = %id, size = record.size, "removed unused image");
                    freed += record.size;
                }
                Err(error) => errors.push(error.message),
            }
            if freed >= wanted {
                break;
            }
        }
        if errors.is_empty() {
            Ok(freed)
        } else {
            Err(ImageGcError::Deletion {
                wanted,
                freed,
                errors: errors.join(", "),
            })
        }
    }

    /// One pass: images unused for longer than the maximum age go, and when the image
    /// filesystem is fuller than the high threshold, as many more as bring it to the low
    /// one.
    pub(crate) async fn collect(&self) -> Result<(), ImageGcError> {
        let fs = self.stats.image_fs().await.ok_or(ImageGcError::NoImageFs)?;
        self.collect_on(
            fs.capacity_bytes.unwrap_or(0),
            fs.available_bytes.unwrap_or(0),
        )
        .await
    }

    async fn collect_on(&self, capacity: u64, available: u64) -> Result<(), ImageGcError> {
        let now = Instant::now();
        let mut candidates = self.candidates(now).await?;
        if let Some(max_age) = self.max_age
            && now.saturating_duration_since(self.started) > max_age
        {
            let mut remaining = Vec::with_capacity(candidates.len());
            for (id, record) in candidates {
                let unused_since = record.last_used.unwrap_or(self.started);
                if now.saturating_duration_since(unused_since) > max_age
                    && self.remove(&id).await.is_ok()
                {
                    tracing::info!(image = %id, "removed image unused for too long");
                } else {
                    remaining.push((id, record));
                }
            }
            candidates = remaining;
        }

        let node = node_reference(&self.node_name);
        let available = available.min(capacity);
        if capacity == 0 {
            let error = ImageGcError::InvalidCapacity;
            self.events
                .record(&node, WARNING, "InvalidDiskCapacity", error.to_string());
            return Err(error);
        }
        let used_percent =
            100 - u64::try_from(u128::from(available) * 100 / u128::from(capacity)).unwrap_or(100);
        if used_percent < self.high_percent {
            return Ok(());
        }
        let wanted = (capacity * (100 - self.low_percent) / 100).saturating_sub(available);
        tracing::info!(used_percent, wanted, "image filesystem over its threshold");
        let freed = self.free(wanted, now, candidates).await?;
        if freed < wanted {
            let message = format!(
                "Insufficient free disk space on the node's image filesystem ({used_percent}% of {} used). Failed to free sufficient space by deleting unused images (freed {freed} bytes). Investigate disk usage, as it could be used by active images, logs, volumes, or other data.",
                format_size(capacity)
            );
            self.events
                .record(&node, WARNING, "FreeDiskSpaceFailed", &*message);
            return Err(ImageGcError::NotEnoughFreed(message));
        }
        Ok(())
    }

    /// Removes every image nothing uses.
    pub(crate) async fn delete_unused(&self) -> Result<(), ImageGcError> {
        let now = Instant::now();
        let candidates = self.candidates(now).await?;
        self.free(u64::MAX, now, candidates).await?;
        Ok(())
    }

    pub(crate) async fn run(self: Arc<Self>) {
        // What is on the node now is old enough to go at the first pass.
        if let Err(error) = self.detect(Instant::now()).await {
            tracing::warn!(%error, "listing images failed");
        }
        // Without a threshold and a maximum age nothing goes on its own; only what uses
        // the images is kept up to date, for when the eviction manager asks.
        let enabled = self.high_percent < 100 || self.max_age.is_some();
        let mut failed_before = false;
        loop {
            tokio::time::sleep(PERIOD).await;
            let passed = if enabled {
                self.collect().await
            } else {
                self.detect(Instant::now()).await.map(drop)
            };
            let Err(error) = passed else {
                failed_before = false;
                continue;
            };
            tracing::warn!(%error, "image garbage collection failed");
            // The first pass may come before the filesystem's numbers do.
            if enabled && failed_before {
                self.events.record(
                    &node_reference(&self.node_name),
                    WARNING,
                    "ImageGCFailed",
                    error.to_string(),
                );
            }
            failed_before = true;
        }
    }
}

#[cfg(test)]
mod tests;
