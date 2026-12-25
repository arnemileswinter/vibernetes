//! CronJob: creates a Job from `spec.jobTemplate` at every time the schedule names, within
//! the concurrency policy and the starting deadline, and keeps a bounded history of
//! finished Jobs.

pub mod metrics;
mod schedule;
mod zone;

use std::collections::BTreeSet;
use std::sync::{Arc, Weak};
use std::time::Duration;

use bytes::Bytes;
use k8s_openapi::api::core::v1::ObjectReference;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::Time;
use k8s_openapi::jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use v8s_api::client::cache::{Change, ObjectKey};
use v8s_api::client::queue::WorkQueue;
use v8s_api::client::{BoxFuture, Client, DeleteOptions, Object, PropagationPolicy, WriteOptions};
use v8s_api::ident::{ResourceRef, ResourceScope};
use v8s_api::meta::ObjectMeta;

use self::schedule::Schedule;
use self::zone::{Zones, rfc1123z};
use crate::framework::resource::{CRON_JOBS, JOBS};
use crate::framework::{
    Clock, Context, Error, EventRecorder, EventType, Informer, Owner, Reconciler, is_controlled_by,
    update_status,
};

const SCHEDULED_TIMESTAMP_ANNOTATION: &str = "batch.kubernetes.io/cronjob-scheduled-timestamp";
const NAMESPACE_TERMINATING_CAUSE: &str = "NamespaceTerminating";
/// Added to the wait for the next activation, so that a clock slightly behind does not wake
/// the controller before the time has come.
const NEXT_SCHEDULE_DELTA: SignedDuration = SignedDuration::from_millis(100);
/// More missed activations than this are reported as a likely clock problem.
const MANY_MISSED: i64 = 100;

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Spec {
    #[serde(default)]
    schedule: String,
    #[serde(default)]
    time_zone: Option<String>,
    #[serde(default)]
    starting_deadline_seconds: Option<i64>,
    #[serde(default)]
    concurrency_policy: String,
    #[serde(default)]
    suspend: Option<bool>,
    #[serde(default)]
    job_template: Value,
    #[serde(default)]
    successful_jobs_history_limit: Option<i32>,
    #[serde(default)]
    failed_jobs_history_limit: Option<i32>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Status {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    active: Vec<ObjectReference>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_schedule_time: Option<Time>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_successful_time: Option<Time>,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct View {
    #[serde(default)]
    spec: Spec,
    #[serde(default)]
    status: Status,
}

#[derive(Debug, Clone)]
struct CronJob {
    object: Object,
    spec: Spec,
    status: Status,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct JobCondition {
    #[serde(rename = "type", default)]
    type_: String,
    #[serde(default)]
    status: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct JobStatus {
    #[serde(default)]
    conditions: Vec<JobCondition>,
    #[serde(default)]
    start_time: Option<Time>,
    #[serde(default)]
    completion_time: Option<Time>,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct JobView {
    #[serde(default)]
    status: JobStatus,
}

#[derive(Debug, Clone)]
struct Job {
    object: Object,
    status: JobStatus,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Event {
    event_type: EventType,
    reason: &'static str,
    message: String,
}

fn warning(reason: &'static str, message: String) -> Event {
    Event {
        event_type: EventType::Warning,
        reason,
        message,
    }
}

fn normal(reason: &'static str, message: String) -> Event {
    Event {
        event_type: EventType::Normal,
        reason,
        message,
    }
}

impl CronJob {
    fn of(object: Object) -> Result<Self, Error> {
        let view: View = object.decode()?;
        Ok(Self {
            object,
            spec: view.spec,
            status: view.status,
        })
    }

    fn meta(&self) -> &ObjectMeta {
        &self.object.meta
    }

    fn owner(&self) -> Owner<'_> {
        Owner {
            resource: &CRON_JOBS,
            api_version: "batch/v1",
            kind: "CronJob",
            meta: self.meta(),
        }
    }

    fn created(&self) -> Timestamp {
        self.meta()
            .creation_timestamp
            .and_then(|time| Timestamp::from_second(time.unix()).ok())
            .unwrap_or(Timestamp::UNIX_EPOCH)
    }

    fn in_active_list(&self, uid: &str) -> bool {
        self.status
            .active
            .iter()
            .any(|job| job.uid.as_deref() == Some(uid))
    }

    fn in_active_list_by_name(&self, name: &str) -> bool {
        self.status.active.iter().any(|job| {
            job.name.as_deref() == Some(name)
                && job.namespace.as_deref() == Some(&*self.meta().namespace)
        })
    }

    fn remove_active(&mut self, uid: &str) {
        self.status
            .active
            .retain(|job| job.uid.as_deref() != Some(uid));
    }

    /// The schedule with the zone of `spec.timeZone` in front. A schedule that names a zone
    /// itself is passed on as it is, with a warning.
    fn schedule_text(&self, zones: &Zones, events: Option<&mut Vec<Event>>) -> String {
        let schedule = &self.spec.schedule;
        if schedule.contains("TZ") {
            if let Some(events) = events {
                events.push(warning(
                    "UnsupportedSchedule",
                    format!(
                        "CRON_TZ or TZ used in schedule {schedule:?} is not officially supported, see https://kubernetes.io/docs/concepts/workloads/controllers/cron-jobs/ for more details"
                    ),
                ));
            }
            return schedule.clone();
        }
        match &self.spec.time_zone {
            Some(zone) if zones.load(zone).is_ok() => format!("TZ={zone} {schedule}"),
            _ => schedule.clone(),
        }
    }
}

impl Job {
    fn of(object: Object) -> Result<Self, Error> {
        let view: JobView = object.decode()?;
        Ok(Self {
            object,
            status: view.status,
        })
    }

    fn name(&self) -> &str {
        &self.object.meta.name
    }

    /// The type of the condition that ended the job: `Complete` or `Failed`.
    fn finished(&self) -> Option<&str> {
        self.status
            .conditions
            .iter()
            .find(|c| matches!(&*c.type_, "Complete" | "Failed") && c.status == "True")
            .map(|c| &*c.type_)
    }

    fn succeeded(&self) -> bool {
        self.status
            .conditions
            .iter()
            .any(|c| c.type_ == "Complete" && c.status == "True")
    }

    fn reference(&self) -> ObjectReference {
        let meta = &self.object.meta;
        ObjectReference {
            api_version: Some("batch/v1".into()),
            kind: Some("Job".into()),
            name: Some(meta.name.to_string()),
            namespace: Some(meta.namespace.to_string()),
            uid: Some(meta.uid.to_string()),
            resource_version: Some(meta.resource_version.to_string()),
            field_path: None,
        }
    }
}

/// Oldest start first; jobs that have not started come last, and the name breaks ties.
fn by_start_time(a: &Job, b: &Job) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    match (&a.status.start_time, &b.status.start_time) {
        (None, Some(_)) => Ordering::Greater,
        (Some(_), None) => Ordering::Less,
        (a_start, b_start) => a_start
            .as_ref()
            .map(|t| t.0)
            .cmp(&b_start.as_ref().map(|t| t.0))
            .then_with(|| a.name().cmp(b.name())),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Missed {
    None,
    Few,
    Many,
}

struct MostRecent {
    /// Where the search started: the last scheduled time, the creation, or the deadline.
    earliest: Timestamp,
    /// The latest activation that is not after now.
    time: Option<Timestamp>,
    missed: Missed,
}

/// Finds the latest activation between the last scheduled one and now.
///
/// # Errors
/// When the schedule parses but can never fire, such as on February 31.
fn most_recent_schedule_time(
    cron_job: &CronJob,
    now: Timestamp,
    schedule: &Schedule,
    include_starting_deadline: bool,
) -> Result<MostRecent, String> {
    let mut earliest = cron_job
        .status
        .last_schedule_time
        .as_ref()
        .map_or_else(|| cron_job.created(), |time| time.0);
    if include_starting_deadline && let Some(deadline) = cron_job.spec.starting_deadline_seconds {
        // Nothing before this point is going to be started.
        let scheduling_deadline = now
            .checked_sub(SignedDuration::from_secs(deadline))
            .unwrap_or(earliest);
        if scheduling_deadline > earliest {
            earliest = scheduling_deadline;
        }
    }

    let first = schedule.next(earliest);
    let second = schedule.next(first);
    let none = |time| MostRecent {
        earliest,
        time,
        missed: Missed::None,
    };
    if now < first {
        return Ok(none(None));
    }
    if now < second {
        return Ok(none(Some(first)));
    }

    let interval = round_to_second(second.duration_since(first));
    if interval < 1 {
        return Err("time difference between two schedules is less than 1 second".into());
    }
    // An estimate: how many intervals of the first two activations fit between the first
    // and now. It is exact for regular schedules.
    let elapsed = now.duration_since(first).as_secs();
    let missed = elapsed / interval + 1;

    // Start one interval short of the estimate and let the schedule find the activations
    // from there; that keeps `@every` on its grid and copes with irregular schedules.
    let potential_earliest = first
        .checked_add(SignedDuration::from_secs(
            (missed - 2).saturating_mul(interval),
        ))
        .unwrap_or(first);
    let mut most_recent = None;
    let mut time = schedule.next(potential_earliest);
    while time <= now {
        most_recent = Some(time);
        let next = schedule.next(time);
        if next <= time {
            break;
        }
        time = next;
    }

    Ok(MostRecent {
        earliest,
        time: most_recent,
        missed: if missed > MANY_MISSED {
            Missed::Many
        } else if missed > 0 {
            Missed::Few
        } else {
            Missed::None
        },
    })
}

/// Whole seconds, halves away from zero.
fn round_to_second(duration: SignedDuration) -> i64 {
    let nanos = duration.subsec_nanos();
    duration.as_secs() + i64::from(nanos >= 500_000_000) - i64::from(nanos <= -500_000_000)
}

/// How long to wait until the activation after the most recent one.
fn next_schedule_time_duration(
    cron_job: &CronJob,
    now: Timestamp,
    schedule: &Schedule,
) -> SignedDuration {
    let from = match most_recent_schedule_time(cron_job, now, schedule, false) {
        // Still a time to wake up at: the next slot from now.
        Err(_) => now,
        Ok(MostRecent {
            time: Some(time), ..
        }) => time,
        Ok(MostRecent {
            earliest,
            missed: Missed::None,
            ..
        }) => earliest,
        Ok(_) => now,
    };
    schedule
        .next(from)
        .checked_add(NEXT_SCHEDULE_DELTA)
        .map_or(SignedDuration::ZERO, |next| next.duration_since(now))
}

/// The activation to start a job for now, if one is due.
fn next_schedule_time(
    cron_job: &CronJob,
    now: Timestamp,
    schedule: &Schedule,
    events: &mut Vec<Event>,
) -> Result<Option<Timestamp>, String> {
    let recent = most_recent_schedule_time(cron_job, now, schedule, true)?;
    let Some(time) = recent.time.filter(|time| *time <= now) else {
        return Ok(None);
    };
    if recent.missed == Missed::Many {
        events.push(warning(
            "TooManyMissedTimes",
            "too many missed start times. Set or decrease .spec.startingDeadlineSeconds or check clock skew".into(),
        ));
    }
    Ok(Some(time))
}

/// One job per minute at most, so the minute names it.
fn job_name(cron_job: &CronJob, scheduled: Timestamp) -> String {
    format!("{}-{}", cron_job.meta().name, scheduled.as_second() / 60)
}

fn job_from_template(
    cron_job: &CronJob,
    scheduled: Timestamp,
    zones: &Zones,
) -> Result<Value, Error> {
    let template = &cron_job.spec.job_template;
    let map = |pointer: &str| match template.pointer(pointer) {
        Some(Value::Object(map)) => map.clone(),
        _ => serde_json::Map::new(),
    };
    let zone = zones
        .load(cron_job.spec.time_zone.as_deref().unwrap_or_default())
        .map_err(|error| Error::Invalid(error.to_string()))?;
    let mut annotations = map("/metadata/annotations");
    annotations.insert(
        SCHEDULED_TIMESTAMP_ANNOTATION.into(),
        zone.rfc3339(scheduled.as_second()).into(),
    );
    Ok(json!({
        "apiVersion": "batch/v1",
        "kind": "Job",
        "metadata": {
            "name": job_name(cron_job, scheduled),
            "namespace": &*cron_job.meta().namespace,
            "labels": map("/metadata/labels"),
            "annotations": annotations,
            "ownerReferences": [cron_job.owner().controller_reference()],
        },
        "spec": template.get("spec").cloned().unwrap_or_else(|| json!({})),
    }))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Wake {
    Now,
    After(SignedDuration),
    Unparseable,
}

/// When to look at a CronJob that changed. A new schedule or zone takes effect at its own
/// next activation.
fn wake_on_update(old: &CronJob, new: &CronJob, zones: &Zones, now: Timestamp) -> Wake {
    if old.spec.schedule == new.spec.schedule && old.spec.time_zone == new.spec.time_zone {
        return Wake::Now;
    }
    match Schedule::parse(&new.schedule_text(zones, None), zones) {
        Ok(schedule) => Wake::After(next_schedule_time_duration(new, now, &schedule)),
        Err(_) => Wake::Unparseable,
    }
}

/// The API calls a sync makes.
trait Control: Sync {
    async fn get_cron_job(&self, namespace: &str, name: &str) -> Result<CronJob, Error>;
    async fn get_job(&self, namespace: &str, name: &str) -> Result<Job, Error>;
    async fn create_job(&self, namespace: &str, job: &Value) -> Result<Job, Error>;
    async fn delete_job(&self, namespace: &str, name: &str) -> Result<(), Error>;
}

struct Api<'a>(&'a dyn Client);

impl Control for Api<'_> {
    async fn get_cron_job(&self, namespace: &str, name: &str) -> Result<CronJob, Error> {
        let target = ResourceRef::namespaced(CRON_JOBS.clone(), namespace, name);
        CronJob::of(self.0.get(&target).await?)
    }

    async fn get_job(&self, namespace: &str, name: &str) -> Result<Job, Error> {
        let target = ResourceRef::namespaced(JOBS.clone(), namespace, name);
        Job::of(self.0.get(&target).await?)
    }

    async fn create_job(&self, namespace: &str, job: &Value) -> Result<Job, Error> {
        let scope = ResourceScope::namespaced(JOBS.clone(), namespace);
        let body = Bytes::from(job.to_string());
        Job::of(
            self.0
                .create(&scope, body, &WriteOptions::default())
                .await?,
        )
    }

    async fn delete_job(&self, namespace: &str, name: &str) -> Result<(), Error> {
        let target = ResourceRef::namespaced(JOBS.clone(), namespace, name);
        let options = DeleteOptions {
            propagation_policy: Some(PropagationPolicy::Background),
            ..DeleteOptions::default()
        };
        self.0.delete(&target, &options).await?;
        Ok(())
    }
}

fn is_not_found(error: &Error) -> bool {
    matches!(error, Error::Api(status) if status.is_not_found())
}

/// One pass over a CronJob and the Jobs it controls. Changes go into the CronJob's status
/// in memory; `update_status` tells whether they have to be written.
struct Pass<'a, C> {
    control: &'a C,
    zones: &'a Zones,
    now: Timestamp,
    events: Vec<Event>,
    update_status: bool,
}

impl<C: Control> Pass<'_, C> {
    async fn delete_job(&mut self, cron_job: &mut CronJob, job: &Job) -> bool {
        let meta = &job.object.meta;
        if let Err(error) = self.control.delete_job(&meta.namespace, &meta.name).await {
            self.events
                .push(warning("FailedDelete", format!("Deleted job: {error}")));
            return false;
        }
        cron_job.remove_active(&meta.uid);
        self.events.push(normal(
            "SuccessfulDelete",
            format!("Deleted job {}", meta.name),
        ));
        true
    }

    async fn remove_oldest_jobs(&mut self, cron_job: &mut CronJob, mut jobs: Vec<&Job>, max: i32) {
        let excess = jobs.len().saturating_sub(usize::try_from(max).unwrap_or(0));
        jobs.sort_by(|a, b| by_start_time(a, b));
        for job in jobs.into_iter().take(excess) {
            if self.delete_job(cron_job, job).await {
                self.update_status = true;
            }
        }
    }

    /// Deletes the finished jobs beyond the history limits, oldest first.
    async fn cleanup_finished_jobs(&mut self, cron_job: &mut CronJob, jobs: &[Job]) {
        let finished = |kind: &str| {
            jobs.iter()
                .filter(|job| job.finished() == Some(kind))
                .collect::<Vec<_>>()
        };
        if let Some(limit) = cron_job.spec.successful_jobs_history_limit {
            self.remove_oldest_jobs(cron_job, finished("Complete"), limit)
                .await;
        }
        if let Some(limit) = cron_job.spec.failed_jobs_history_limit {
            self.remove_oldest_jobs(cron_job, finished("Failed"), limit)
                .await;
        }
    }

    /// Brings `status.active` in line with the jobs that exist and starts the job that is
    /// due. Returns how long to wait before looking again, if the schedule says.
    async fn sync_cron_job(
        &mut self,
        cron_job: &mut CronJob,
        jobs: &[Job],
    ) -> Result<Option<SignedDuration>, Error> {
        let now = self.now;
        let mut children = BTreeSet::new();
        for job in jobs {
            let uid = &*job.object.meta.uid;
            children.insert(uid);
            let found = cron_job.in_active_list(uid);
            match job.finished() {
                None if !found => {
                    // The cache may be behind a status this controller wrote itself.
                    let meta = cron_job.meta();
                    let fresh = self
                        .control
                        .get_cron_job(&meta.namespace, &meta.name)
                        .await?;
                    if fresh.in_active_list(uid) {
                        *cron_job = fresh;
                        continue;
                    }
                    self.events.push(warning(
                        "UnexpectedJob",
                        format!(
                            "Saw a job that the controller did not create or forgot: {}",
                            job.name()
                        ),
                    ));
                }
                None => {}
                Some(condition) => {
                    if found {
                        cron_job.remove_active(uid);
                        self.events.push(normal(
                            "SawCompletedJob",
                            format!("Saw completed job: {}, condition: {condition}", job.name()),
                        ));
                        self.update_status = true;
                    }
                    if job.succeeded() {
                        let completed = job.status.completion_time.as_ref().map(|time| time.0);
                        let last = cron_job.status.last_successful_time.as_ref().map(|t| t.0);
                        if last.is_none() {
                            self.update_status = true;
                        }
                        if last.is_none() || completed.zip(last).is_some_and(|(c, l)| c > l) {
                            cron_job.status.last_successful_time = completed.map(Time);
                            self.update_status |= completed.is_some();
                        }
                    }
                }
            }
        }

        // Jobs listed as active that are gone, or no longer this CronJob's.
        for reference in cron_job.status.active.clone() {
            let uid = reference.uid.as_deref().unwrap_or_default();
            if children.contains(uid) {
                continue;
            }
            let name = reference.name.as_deref().unwrap_or_default();
            let namespace = reference.namespace.as_deref().unwrap_or_default();
            match self.control.get_job(namespace, name).await {
                Ok(_) => {}
                Err(error) if is_not_found(&error) => {
                    self.events.push(normal(
                        "MissingJob",
                        format!("Active job went missing: {name}"),
                    ));
                    cron_job.remove_active(uid);
                    self.update_status = true;
                }
                Err(error) => return Err(error),
            }
        }

        if cron_job.meta().is_deleting() {
            return Ok(None);
        }
        if let Some(time_zone) = &cron_job.spec.time_zone
            && let Err(error) = self.zones.load(time_zone)
        {
            self.events.push(warning(
                "UnknownTimeZone",
                format!("invalid timeZone: {time_zone:?}: {error}"),
            ));
            return Ok(None);
        }
        if cron_job.spec.suspend == Some(true) {
            return Ok(None);
        }

        let text = cron_job.schedule_text(self.zones, Some(&mut self.events));
        let schedule = match Schedule::parse(&text, self.zones) {
            Ok(schedule) => schedule,
            Err(error) => {
                self.events.push(warning(
                    "UnparseableSchedule",
                    format!(
                        "unparseable schedule: {:?} : {error}",
                        cron_job.spec.schedule
                    ),
                ));
                return Ok(None);
            }
        };
        let scheduled = match next_schedule_time(cron_job, now, &schedule, &mut self.events) {
            Ok(scheduled) => scheduled,
            Err(error) => {
                self.events.push(warning(
                    "InvalidSchedule",
                    format!("invalid schedule: {} : {error}", cron_job.spec.schedule),
                ));
                return Ok(None);
            }
        };
        let wait = |cron_job: &CronJob| Some(next_schedule_time_duration(cron_job, now, &schedule));
        let Some(scheduled) = scheduled else {
            return Ok(wait(cron_job));
        };

        let too_late = cron_job
            .spec
            .starting_deadline_seconds
            .and_then(|deadline| {
                scheduled
                    .checked_add(SignedDuration::from_secs(deadline))
                    .ok()
            })
            .is_some_and(|latest| latest < now);
        if too_late {
            self.events.push(warning(
                "MissSchedule",
                format!(
                    "Missed scheduled time to start a job: {}",
                    rfc1123z(scheduled.as_second())
                ),
            ));
            return Ok(wait(cron_job));
        }
        let already_processed = cron_job.in_active_list_by_name(&job_name(cron_job, scheduled))
            || cron_job
                .status
                .last_schedule_time
                .as_ref()
                .is_some_and(|last| last.0 == scheduled);
        if already_processed {
            return Ok(wait(cron_job));
        }
        if cron_job.spec.concurrency_policy == "Forbid" && !cron_job.status.active.is_empty() {
            self.events.push(normal(
                "JobAlreadyActive",
                "Not starting job because prior execution is running and concurrency policy is Forbid".into(),
            ));
            return Ok(wait(cron_job));
        }
        if cron_job.spec.concurrency_policy == "Replace" {
            for reference in cron_job.status.active.clone() {
                let name = reference.name.as_deref().unwrap_or_default();
                let namespace = reference.namespace.as_deref().unwrap_or_default();
                let job = match self.control.get_job(namespace, name).await {
                    Ok(job) => job,
                    Err(error) => {
                        self.events
                            .push(warning("FailedGet", format!("Get job: {error}")));
                        return Err(error);
                    }
                };
                if !self.delete_job(cron_job, &job).await {
                    return Err(Error::Invalid(format!(
                        "could not replace job {namespace}/{name}"
                    )));
                }
                self.update_status = true;
            }
        }

        let request = job_from_template(cron_job, scheduled, self.zones)?;
        let namespace = &*cron_job.meta().namespace;
        let job = match self.control.create_job(namespace, &request).await {
            Ok(job) => {
                if let Some(created) = job.object.meta.creation_timestamp {
                    metrics::job_created(SignedDuration::from_secs(
                        created.unix() - scheduled.as_second(),
                    ));
                }
                self.events.push(normal(
                    "SuccessfulCreate",
                    format!("Created job {}", job.name()),
                ));
                job
            }
            Err(Error::Api(status)) if status.cause(NAMESPACE_TERMINATING_CAUSE).is_some() => {
                return Err(Error::Api(status));
            }
            Err(Error::Api(status)) if status.is_already_exists() => {
                // Created by an earlier pass whose status write was lost, or by someone
                // else under the same name.
                let name = job_name(cron_job, scheduled);
                let job = self.control.get_job(namespace, &name).await?;
                if !is_controlled_by(&job.object.meta, &cron_job.meta().uid)
                    || cron_job.in_active_list(&job.object.meta.uid)
                {
                    return Ok(None);
                }
                job
            }
            Err(error) => {
                self.events.push(warning(
                    "FailedCreate",
                    format!("Error creating job: {error}"),
                ));
                return Err(error);
            }
        };

        cron_job.status.active.push(job.reference());
        cron_job.status.last_schedule_time = Some(Time(scheduled));
        self.update_status = true;
        Ok(wait(cron_job))
    }
}

pub struct CronJobController {
    client: Arc<dyn Client>,
    clock: Arc<dyn Clock>,
    cron_jobs: Arc<Informer>,
    jobs: Arc<Informer>,
    queue: WorkQueue<ObjectKey>,
    recorder: EventRecorder,
    zones: Zones,
}

fn non_negative(duration: SignedDuration) -> Duration {
    Duration::try_from(duration).unwrap_or(Duration::ZERO)
}

impl CronJobController {
    /// Schedules without `spec.timeZone` run on this machine's local time.
    #[must_use]
    pub fn new(ctx: &Context) -> Arc<Self> {
        Self::with_zones(ctx, Zones::system())
    }

    fn with_zones(ctx: &Context, zones: Zones) -> Arc<Self> {
        let controller = Arc::new(Self {
            client: ctx.client_for("cronjob-controller"),
            clock: ctx.clock.clone(),
            cron_jobs: ctx.informers.informer(&CRON_JOBS),
            jobs: ctx.informers.informer(&JOBS),
            queue: WorkQueue::default(),
            recorder: ctx.recorder("cronjob-controller"),
            zones,
        });
        let weak: Weak<Self> = Arc::downgrade(&controller);
        controller.cron_jobs.on_change(move |change| {
            if let Some(controller) = weak.upgrade() {
                controller.on_cron_job_change(change);
            }
        });
        let weak = Arc::downgrade(&controller);
        controller.jobs.on_change(move |change| {
            if let Some(controller) = weak.upgrade() {
                controller.on_job_change(change);
            }
        });
        controller
    }

    fn record(&self, cron_job: &CronJob, events: Vec<Event>) {
        for event in events {
            self.recorder.event(
                &cron_job.owner(),
                event.event_type,
                event.reason,
                event.message,
            );
        }
    }

    fn on_cron_job_change(&self, change: &Change<ObjectKey>) {
        let Change::Updated { key, old, new } = change else {
            self.queue.add(change.key().clone());
            return;
        };
        let (Ok(old), Ok(new)) = (CronJob::of(old.clone()), CronJob::of(new.clone())) else {
            return;
        };
        match wake_on_update(&old, &new, &self.zones, self.clock.now()) {
            Wake::Now => self.queue.add(key.clone()),
            Wake::After(wait) => self.queue.add_after(key.clone(), non_negative(wait)),
            Wake::Unparseable => {
                let message = format!("unparseable schedule for cronjob: {}", new.spec.schedule);
                self.record(&new, vec![warning("UnParseableCronJobSchedule", message)]);
            }
        }
    }

    /// Wakes the CronJob a controller reference points at, if it still is that object.
    fn enqueue_controller_of(&self, job: &ObjectMeta) {
        let Some(reference) = job.controller() else {
            return;
        };
        if &*reference.kind != "CronJob" {
            return;
        }
        if let Some(cron_job) = self
            .cron_jobs
            .get(&job.namespace, &reference.name)
            .filter(|cron_job| cron_job.meta.uid == reference.uid)
        {
            self.queue.add(ObjectKey::of(&cron_job));
        }
    }

    fn on_job_change(&self, change: &Change<ObjectKey>) {
        match change {
            Change::Added { new, .. } => self.enqueue_controller_of(&new.meta),
            Change::Updated { old, new, .. } => {
                if old.meta.controller() != new.meta.controller() {
                    self.enqueue_controller_of(&old.meta);
                }
                self.enqueue_controller_of(&new.meta);
            }
            Change::Deleted { old, .. } => self.enqueue_controller_of(&old.meta),
        }
    }

    async fn sync_key(&self, key: &ObjectKey) -> Result<(), Error> {
        let Some(object) = self.cron_jobs.get_key(key) else {
            return Ok(());
        };
        let jobs = self
            .jobs
            .controlled_by(&object.meta.uid)
            .into_iter()
            .map(Job::of)
            .collect::<Result<Vec<_>, _>>()?;
        let mut cron_job = CronJob::of(object)?;
        let mut pass = Pass {
            control: &Api(&*self.client),
            zones: &self.zones,
            now: self.clock.now(),
            events: Vec::new(),
            update_status: false,
        };
        pass.cleanup_finished_jobs(&mut cron_job, &jobs).await;
        let synced = pass.sync_cron_job(&mut cron_job, &jobs).await;
        self.record(&cron_job, pass.events);
        if pass.update_status {
            update_status(
                &*self.client,
                &CRON_JOBS,
                &cron_job.object,
                &cron_job.status,
            )
            .await?;
        }
        if let Some(wait) = synced? {
            self.queue.add_after(key.clone(), non_negative(wait));
        }
        Ok(())
    }
}

impl Reconciler for CronJobController {
    fn name(&self) -> &'static str {
        "cronjob-controller"
    }

    fn queue(&self) -> &WorkQueue<ObjectKey> {
        &self.queue
    }

    fn objects(&self) -> Vec<&Arc<Informer>> {
        vec![&self.cron_jobs]
    }

    fn sync<'a>(&'a self, key: &'a ObjectKey) -> BoxFuture<'a, Result<(), Error>> {
        Box::pin(self.sync_key(key))
    }
}

#[cfg(test)]
mod tests;
