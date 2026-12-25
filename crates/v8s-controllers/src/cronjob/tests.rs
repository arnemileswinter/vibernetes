use std::sync::Mutex;

use serde_json::json;
use v8s_api::ident::GroupResource;
use v8s_api::status::{Status as ApiStatus, StatusCause, StatusDetails};

use super::zone::tests::utc_zones;
use super::*;
use crate::framework::testing::{Harness, metric};

const SHORT_DEAD: i64 = 10;
const MEDIUM_DEAD: i64 = 2 * 60 * 60;
const LONG_DEAD: i64 = 1_000_000;
const NO_DEAD: i64 = -12345;
const ERROR_SCHEDULE: &str = "obvious error schedule";
const ON_THE_HOUR: &str = "0 * * * ?";
const EVERY_HOUR: &str = "@every 1h";
const ERROR_TIME_ZONE: &str = "bad timezone";
const NEW_YORK: &str = "America/New_York";

fn at(time: &str) -> Timestamp {
    time.parse().unwrap()
}

fn ms(n: i64) -> SignedDuration {
    SignedDuration::from_millis(n)
}

fn secs(n: i64) -> SignedDuration {
    SignedDuration::from_secs(n)
}

fn mins(n: i64) -> SignedDuration {
    SignedDuration::from_mins(n)
}

fn hours(n: i64) -> SignedDuration {
    SignedDuration::from_hours(n)
}

fn just_after_the_prior_hour() -> Timestamp {
    at("2016-05-19T09:01:00Z")
}

fn just_before_the_prior_hour() -> Timestamp {
    at("2016-05-19T08:59:00Z")
}

fn just_before_the_hour() -> Timestamp {
    at("2016-05-19T09:59:00Z")
}

fn top_of_the_hour() -> Timestamp {
    at("2016-05-19T10:00:00Z")
}

fn just_after_the_hour() -> Timestamp {
    at("2016-05-19T10:01:00Z")
}

fn just_before_the_next_hour() -> Timestamp {
    at("2016-05-19T10:59:00Z")
}

fn week_after_the_hour() -> Timestamp {
    at("2016-05-26T10:00:00Z")
}

fn whole(time: Timestamp) -> Timestamp {
    Timestamp::from_second(time.as_second()).unwrap()
}

fn job_spec() -> Value {
    json!({
        "parallelism": 1,
        "completions": 1,
        "template": {
            "metadata": {"labels": {"foo": "bar"}},
            "spec": {"containers": [{"image": "foo/bar"}]},
        },
    })
}

fn cron_job_json() -> Value {
    json!({
        "apiVersion": "batch/v1",
        "kind": "CronJob",
        "metadata": {
            "name": "mycronjob",
            "namespace": "snazzycats",
            "uid": "1a2b3c",
            "resourceVersion": "1",
            "creationTimestamp": Time(just_before_the_hour()),
        },
        "spec": {
            "schedule": "* * * * ?",
            "concurrencyPolicy": "Allow",
            "jobTemplate": {
                "metadata": {"labels": {"a": "b"}, "annotations": {"x": "y"}},
                "spec": job_spec(),
            },
        },
    })
}

fn cron_job_of(value: &Value) -> CronJob {
    CronJob::of(Object::from_bytes(Bytes::from(value.to_string())).unwrap()).unwrap()
}

fn job_of(value: &Value) -> Job {
    Job::of(Object::from_bytes(Bytes::from(value.to_string())).unwrap()).unwrap()
}

/// A CronJob with nothing but what schedule arithmetic reads.
fn scheduled(
    schedule: &str,
    created: Timestamp,
    last: Option<Timestamp>,
    deadline: Option<i64>,
) -> CronJob {
    let mut value = cron_job_json();
    value["metadata"]["creationTimestamp"] = json!(Time(created));
    value["spec"]["schedule"] = json!(schedule);
    value["spec"]["startingDeadlineSeconds"] = json!(deadline);
    value["status"] = json!({"lastScheduleTime": last.map(Time)});
    cron_job_of(&value)
}

fn parse(schedule: &str) -> Schedule {
    Schedule::parse(schedule, &utc_zones()).unwrap()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CreateError {
    AlreadyExists,
    NamespaceTerminating,
    Internal,
}

#[derive(Default)]
struct FakeControl {
    job: Option<Job>,
    cron_job: Option<CronJob>,
    create_error: Option<CreateError>,
    get_error: bool,
    created: Mutex<Vec<Value>>,
    deleted: Mutex<Vec<String>>,
    job_gets: Mutex<Vec<String>>,
}

impl FakeControl {
    fn failure(&self) -> Result<(), Error> {
        if self.get_error {
            return Err(ApiStatus::bad_request("request is invalid").into());
        }
        Ok(())
    }
}

impl Control for FakeControl {
    async fn get_cron_job(&self, _: &str, _: &str) -> Result<CronJob, Error> {
        Ok(self.cron_job.clone().unwrap())
    }

    async fn get_job(&self, namespace: &str, name: &str) -> Result<Job, Error> {
        self.failure()?;
        self.job_gets.lock().unwrap().push(namespace.to_owned());
        let jobs = GroupResource::from_static("batch", "jobs");
        self.job
            .clone()
            .ok_or_else(|| ApiStatus::not_found(&jobs, name).into())
    }

    async fn create_job(&self, _: &str, job: &Value) -> Result<Job, Error> {
        let jobs = GroupResource::from_static("batch", "jobs");
        match self.create_error {
            Some(CreateError::AlreadyExists) => {
                return Err(ApiStatus::already_exists(&jobs, "").into());
            }
            Some(CreateError::NamespaceTerminating) => {
                let mut status = ApiStatus::forbidden(&jobs, "", "namespace is terminating");
                status.details = Some(Box::new(StatusDetails {
                    causes: vec![StatusCause {
                        cause_type: NAMESPACE_TERMINATING_CAUSE.into(),
                        message: "namespace default is being terminated".into(),
                        field: "metadata.namespace".into(),
                    }],
                    ..StatusDetails::default()
                }));
                return Err(status.into());
            }
            Some(CreateError::Internal) => {
                return Err(ApiStatus::internal_error("quota for # of jobs reached").into());
            }
            None => {}
        }
        self.created.lock().unwrap().push(job.clone());
        let mut job = job.clone();
        job["metadata"]["uid"] = json!("test-uid");
        Ok(job_of(&job))
    }

    async fn delete_job(&self, _: &str, name: &str) -> Result<(), Error> {
        self.failure()?;
        self.deleted.lock().unwrap().push(name.to_owned());
        Ok(())
    }
}

fn pass<'a>(control: &'a FakeControl, zones: &'a Zones, now: Timestamp) -> Pass<'a, FakeControl> {
    Pass {
        control,
        zones,
        now,
        events: Vec::new(),
        update_status: false,
    }
}

#[derive(Default)]
struct Case {
    name: &'static str,
    policy: &'static str,
    suspend: bool,
    schedule: &'static str,
    time_zone: Option<&'static str>,
    deadline: i64,
    successful_limit: Option<i32>,

    ran_previously: bool,
    still_active: bool,

    cronjob_created: Option<Timestamp>,
    job_created: Timestamp,
    last_schedule: Option<Timestamp>,
    now: Timestamp,
    create_error: Option<CreateError>,
    get_error: bool,

    expect_create: bool,
    expect_delete: bool,
    expect_completed: bool,
    warnings: usize,
    expect_err: bool,
    expect_requeue: Option<SignedDuration>,
    expect_update_status: bool,
    job_not_in_lister: bool,
    job_in_active: bool,
}

fn sync_cases() -> Vec<Case> {
    vec![
        Case {
            name: "never ran, not valid schedule, A",
            policy: "Allow",
            schedule: ERROR_SCHEDULE,
            deadline: NO_DEAD,
            job_created: just_after_the_prior_hour(),
            now: just_before_the_hour(),
            warnings: 1,
            job_in_active: true,
            ..Case::default()
        },
        Case {
            name: "never ran, not valid schedule, F",
            policy: "Forbid",
            schedule: ERROR_SCHEDULE,
            deadline: NO_DEAD,
            job_created: just_after_the_prior_hour(),
            now: just_before_the_hour(),
            warnings: 1,
            job_in_active: true,
            ..Case::default()
        },
        Case {
            name: "never ran, not valid schedule, R",
            policy: "Forbid",
            schedule: ERROR_SCHEDULE,
            deadline: NO_DEAD,
            job_created: just_after_the_prior_hour(),
            now: just_before_the_hour(),
            warnings: 1,
            job_in_active: true,
            ..Case::default()
        },
        Case {
            name: "never ran, not valid time zone",
            policy: "Allow",
            schedule: ON_THE_HOUR,
            time_zone: Some(ERROR_TIME_ZONE),
            deadline: NO_DEAD,
            job_created: just_after_the_prior_hour(),
            now: just_before_the_hour(),
            warnings: 1,
            job_in_active: true,
            ..Case::default()
        },
        Case {
            name: "never ran, not time, F",
            policy: "Forbid",
            schedule: ON_THE_HOUR,
            deadline: NO_DEAD,
            job_created: just_after_the_prior_hour(),
            now: just_before_the_hour(),
            expect_requeue: Some(mins(1) + NEXT_SCHEDULE_DELTA),
            job_in_active: true,
            ..Case::default()
        },
        Case {
            name: "never ran, not time, R",
            policy: "Replace",
            schedule: ON_THE_HOUR,
            deadline: NO_DEAD,
            job_created: just_after_the_prior_hour(),
            now: just_before_the_hour(),
            expect_requeue: Some(mins(1) + NEXT_SCHEDULE_DELTA),
            job_in_active: true,
            ..Case::default()
        },
        Case {
            name: "never ran, not time in zone",
            policy: "Allow",
            schedule: ON_THE_HOUR,
            time_zone: Some(NEW_YORK),
            deadline: NO_DEAD,
            job_created: just_after_the_prior_hour(),
            now: just_before_the_hour(),
            expect_requeue: Some(mins(1) + NEXT_SCHEDULE_DELTA),
            job_in_active: true,
            ..Case::default()
        },
        Case {
            name: "never ran, is time, A",
            policy: "Allow",
            schedule: ON_THE_HOUR,
            deadline: NO_DEAD,
            job_created: just_after_the_prior_hour(),
            now: just_after_the_hour(),
            expect_create: true,
            expect_requeue: Some(hours(1) - mins(1) + NEXT_SCHEDULE_DELTA),
            expect_update_status: true,
            job_in_active: true,
            ..Case::default()
        },
        Case {
            name: "never ran, is time, F",
            policy: "Forbid",
            schedule: ON_THE_HOUR,
            deadline: NO_DEAD,
            job_created: just_after_the_prior_hour(),
            now: just_after_the_hour(),
            expect_create: true,
            expect_requeue: Some(hours(1) - mins(1) + NEXT_SCHEDULE_DELTA),
            expect_update_status: true,
            job_in_active: true,
            ..Case::default()
        },
        Case {
            name: "never ran, is time, R",
            policy: "Replace",
            schedule: ON_THE_HOUR,
            deadline: NO_DEAD,
            job_created: just_after_the_prior_hour(),
            now: just_after_the_hour(),
            expect_create: true,
            expect_requeue: Some(hours(1) - mins(1) + NEXT_SCHEDULE_DELTA),
            expect_update_status: true,
            job_in_active: true,
            ..Case::default()
        },
        Case {
            name: "never ran, is time in zone, but time zone disabled",
            policy: "Allow",
            schedule: ON_THE_HOUR,
            time_zone: Some(NEW_YORK),
            deadline: NO_DEAD,
            job_created: just_after_the_prior_hour(),
            now: just_after_the_hour(),
            expect_create: true,
            expect_requeue: Some(hours(1) - mins(1) + NEXT_SCHEDULE_DELTA),
            expect_update_status: true,
            job_in_active: true,
            ..Case::default()
        },
        Case {
            name: "never ran, is time in zone",
            policy: "Allow",
            schedule: ON_THE_HOUR,
            time_zone: Some(NEW_YORK),
            deadline: NO_DEAD,
            job_created: just_after_the_prior_hour(),
            now: just_after_the_hour(),
            expect_create: true,
            expect_requeue: Some(hours(1) - mins(1) + NEXT_SCHEDULE_DELTA),
            expect_update_status: true,
            job_in_active: true,
            ..Case::default()
        },
        Case {
            name: "never ran, is time in zone, but TZ is also set in schedule",
            policy: "Allow",
            schedule: "TZ=UTC 0 * * * ?",
            time_zone: Some(NEW_YORK),
            deadline: NO_DEAD,
            job_created: just_after_the_prior_hour(),
            now: just_after_the_hour(),
            expect_create: true,
            warnings: 1,
            expect_requeue: Some(hours(1) - mins(1) + NEXT_SCHEDULE_DELTA),
            expect_update_status: true,
            job_in_active: true,
            ..Case::default()
        },
        Case {
            name: "never ran, is time, suspended",
            policy: "Allow",
            suspend: true,
            schedule: ON_THE_HOUR,
            deadline: NO_DEAD,
            job_created: just_after_the_prior_hour(),
            now: just_after_the_hour(),
            job_in_active: true,
            ..Case::default()
        },
        Case {
            name: "never ran, is time, past deadline",
            policy: "Allow",
            schedule: ON_THE_HOUR,
            deadline: SHORT_DEAD,
            job_created: just_after_the_prior_hour(),
            now: just_after_the_hour() + mins(SHORT_DEAD + 1),
            expect_requeue: Some(hours(1) - mins(1) - mins(SHORT_DEAD + 1) + NEXT_SCHEDULE_DELTA),
            job_in_active: true,
            ..Case::default()
        },
        Case {
            name: "never ran, is time, not past deadline",
            policy: "Allow",
            schedule: ON_THE_HOUR,
            deadline: LONG_DEAD,
            job_created: just_after_the_prior_hour(),
            now: just_after_the_hour(),
            expect_create: true,
            expect_requeue: Some(hours(1) - mins(1) + NEXT_SCHEDULE_DELTA),
            expect_update_status: true,
            job_in_active: true,
            ..Case::default()
        },
        Case {
            name: "prev ran but done, not time, A",
            policy: "Allow",
            schedule: ON_THE_HOUR,
            deadline: NO_DEAD,
            ran_previously: true,
            job_created: just_after_the_prior_hour(),
            now: just_before_the_hour(),
            expect_requeue: Some(mins(1) + NEXT_SCHEDULE_DELTA),
            expect_update_status: true,
            job_in_active: true,
            expect_completed: true,
            ..Case::default()
        },
        Case {
            name: "prev ran but done, not time, F",
            policy: "Forbid",
            schedule: ON_THE_HOUR,
            deadline: NO_DEAD,
            ran_previously: true,
            job_created: just_after_the_prior_hour(),
            now: just_before_the_hour(),
            expect_requeue: Some(mins(1) + NEXT_SCHEDULE_DELTA),
            expect_update_status: true,
            job_in_active: true,
            expect_completed: true,
            ..Case::default()
        },
        Case {
            name: "prev ran but done, not time, R",
            policy: "Replace",
            schedule: ON_THE_HOUR,
            deadline: NO_DEAD,
            ran_previously: true,
            job_created: just_after_the_prior_hour(),
            now: just_before_the_hour(),
            expect_requeue: Some(mins(1) + NEXT_SCHEDULE_DELTA),
            expect_update_status: true,
            job_in_active: true,
            expect_completed: true,
            ..Case::default()
        },
        Case {
            name: "prev ran but done, is time, A",
            policy: "Allow",
            schedule: ON_THE_HOUR,
            deadline: NO_DEAD,
            ran_previously: true,
            job_created: just_after_the_prior_hour(),
            now: just_after_the_hour(),
            expect_create: true,
            expect_requeue: Some(hours(1) - mins(1) + NEXT_SCHEDULE_DELTA),
            expect_update_status: true,
            job_in_active: true,
            expect_completed: true,
            ..Case::default()
        },
        Case {
            name: "prev ran but done, is time, create job failed, A",
            policy: "Allow",
            schedule: ON_THE_HOUR,
            deadline: NO_DEAD,
            ran_previously: true,
            job_created: just_after_the_prior_hour(),
            now: just_after_the_hour(),
            create_error: Some(CreateError::AlreadyExists),
            expect_err: false,
            expect_update_status: true,
            job_in_active: true,
            expect_completed: true,
            ..Case::default()
        },
        Case {
            name: "prev ran but done, is time, job not present in CJ active status, create job failed, A",
            policy: "Allow",
            schedule: ON_THE_HOUR,
            deadline: NO_DEAD,
            ran_previously: true,
            job_created: just_after_the_prior_hour(),
            now: just_after_the_hour(),
            create_error: Some(CreateError::AlreadyExists),
            expect_err: false,
            expect_update_status: true,
            job_in_active: false,
            ..Case::default()
        },
        Case {
            name: "prev ran but done, is time, F",
            policy: "Forbid",
            schedule: ON_THE_HOUR,
            deadline: NO_DEAD,
            ran_previously: true,
            job_created: just_after_the_prior_hour(),
            now: just_after_the_hour(),
            expect_create: true,
            expect_requeue: Some(hours(1) - mins(1) + NEXT_SCHEDULE_DELTA),
            expect_update_status: true,
            job_in_active: true,
            expect_completed: true,
            ..Case::default()
        },
        Case {
            name: "prev ran but done, is time, R",
            policy: "Replace",
            schedule: ON_THE_HOUR,
            deadline: NO_DEAD,
            ran_previously: true,
            job_created: just_after_the_prior_hour(),
            now: just_after_the_hour(),
            expect_create: true,
            expect_requeue: Some(hours(1) - mins(1) + NEXT_SCHEDULE_DELTA),
            expect_update_status: true,
            job_in_active: true,
            expect_completed: true,
            ..Case::default()
        },
        Case {
            name: "prev ran but done, is time, suspended",
            policy: "Allow",
            suspend: true,
            schedule: ON_THE_HOUR,
            deadline: NO_DEAD,
            ran_previously: true,
            job_created: just_after_the_prior_hour(),
            now: just_after_the_hour(),
            expect_update_status: true,
            job_in_active: true,
            expect_completed: true,
            ..Case::default()
        },
        Case {
            name: "prev ran but done, is time, past deadline",
            policy: "Allow",
            schedule: ON_THE_HOUR,
            deadline: SHORT_DEAD,
            ran_previously: true,
            job_created: just_after_the_prior_hour(),
            now: just_after_the_hour(),
            expect_requeue: Some(hours(1) - mins(1) + NEXT_SCHEDULE_DELTA),
            expect_update_status: true,
            job_in_active: true,
            expect_completed: true,
            ..Case::default()
        },
        Case {
            name: "prev ran but done, is time, not past deadline",
            policy: "Allow",
            schedule: ON_THE_HOUR,
            deadline: LONG_DEAD,
            ran_previously: true,
            job_created: just_after_the_prior_hour(),
            now: just_after_the_hour(),
            expect_create: true,
            expect_requeue: Some(hours(1) - mins(1) + NEXT_SCHEDULE_DELTA),
            expect_update_status: true,
            job_in_active: true,
            expect_completed: true,
            ..Case::default()
        },
        Case {
            name: "still active, not time, A",
            policy: "Allow",
            schedule: ON_THE_HOUR,
            deadline: NO_DEAD,
            ran_previously: true,
            still_active: true,
            job_created: just_after_the_prior_hour(),
            now: just_before_the_hour(),
            expect_requeue: Some(mins(1) + NEXT_SCHEDULE_DELTA),
            job_in_active: true,
            ..Case::default()
        },
        Case {
            name: "still active, not time, F",
            policy: "Forbid",
            schedule: ON_THE_HOUR,
            deadline: NO_DEAD,
            ran_previously: true,
            still_active: true,
            job_created: just_after_the_prior_hour(),
            now: just_before_the_hour(),
            expect_requeue: Some(mins(1) + NEXT_SCHEDULE_DELTA),
            job_in_active: true,
            ..Case::default()
        },
        Case {
            name: "still active, not time, R",
            policy: "Replace",
            schedule: ON_THE_HOUR,
            deadline: NO_DEAD,
            ran_previously: true,
            still_active: true,
            job_created: just_after_the_prior_hour(),
            now: just_before_the_hour(),
            expect_requeue: Some(mins(1) + NEXT_SCHEDULE_DELTA),
            job_in_active: true,
            ..Case::default()
        },
        Case {
            name: "still active, is time, A",
            policy: "Allow",
            schedule: ON_THE_HOUR,
            deadline: NO_DEAD,
            ran_previously: true,
            still_active: true,
            job_created: just_after_the_prior_hour(),
            now: just_after_the_hour(),
            expect_create: true,
            expect_requeue: Some(hours(1) - mins(1) + NEXT_SCHEDULE_DELTA),
            expect_update_status: true,
            job_in_active: true,
            ..Case::default()
        },
        Case {
            name: "still active, is time, F",
            policy: "Forbid",
            schedule: ON_THE_HOUR,
            deadline: NO_DEAD,
            ran_previously: true,
            still_active: true,
            job_created: just_after_the_prior_hour(),
            now: just_after_the_hour(),
            expect_requeue: Some(hours(1) - mins(1) + NEXT_SCHEDULE_DELTA),
            job_in_active: true,
            ..Case::default()
        },
        Case {
            name: "still active, is time, R",
            policy: "Replace",
            schedule: ON_THE_HOUR,
            deadline: NO_DEAD,
            ran_previously: true,
            still_active: true,
            job_created: just_after_the_prior_hour(),
            now: just_after_the_hour(),
            expect_create: true,
            expect_delete: true,
            expect_requeue: Some(hours(1) - mins(1) + NEXT_SCHEDULE_DELTA),
            expect_update_status: true,
            job_in_active: true,
            ..Case::default()
        },
        Case {
            name: "still active, is time, get job failed, R",
            policy: "Replace",
            schedule: ON_THE_HOUR,
            deadline: NO_DEAD,
            ran_previously: true,
            still_active: true,
            job_created: just_after_the_prior_hour(),
            now: just_after_the_hour(),
            get_error: true,
            warnings: 1,
            job_in_active: true,
            ..Case::default()
        },
        Case {
            name: "still active, is time, suspended",
            policy: "Allow",
            suspend: true,
            schedule: ON_THE_HOUR,
            deadline: NO_DEAD,
            ran_previously: true,
            still_active: true,
            job_created: just_after_the_prior_hour(),
            now: just_after_the_hour(),
            job_in_active: true,
            ..Case::default()
        },
        Case {
            name: "still active, is time, past deadline",
            policy: "Allow",
            schedule: ON_THE_HOUR,
            deadline: SHORT_DEAD,
            ran_previously: true,
            still_active: true,
            job_created: just_after_the_prior_hour(),
            now: just_after_the_hour(),
            expect_requeue: Some(hours(1) - mins(1) + NEXT_SCHEDULE_DELTA),
            job_in_active: true,
            ..Case::default()
        },
        Case {
            name: "still active, is time, not past deadline",
            policy: "Allow",
            schedule: ON_THE_HOUR,
            deadline: LONG_DEAD,
            ran_previously: true,
            still_active: true,
            job_created: just_after_the_prior_hour(),
            now: just_after_the_hour(),
            expect_create: true,
            expect_requeue: Some(hours(1) - mins(1) + NEXT_SCHEDULE_DELTA),
            expect_update_status: true,
            job_in_active: true,
            ..Case::default()
        },
        Case {
            name: "prev ran but done, long overdue, not past deadline, A",
            policy: "Allow",
            schedule: ON_THE_HOUR,
            deadline: LONG_DEAD,
            ran_previously: true,
            job_created: just_after_the_prior_hour(),
            now: week_after_the_hour(),
            expect_create: true,
            warnings: 1,
            expect_requeue: Some(hours(1) + NEXT_SCHEDULE_DELTA),
            expect_update_status: true,
            job_in_active: true,
            expect_completed: true,
            ..Case::default()
        },
        Case {
            name: "prev ran but done, long overdue, not past deadline, R",
            policy: "Replace",
            schedule: ON_THE_HOUR,
            deadline: LONG_DEAD,
            ran_previously: true,
            job_created: just_after_the_prior_hour(),
            now: week_after_the_hour(),
            expect_create: true,
            warnings: 1,
            expect_requeue: Some(hours(1) + NEXT_SCHEDULE_DELTA),
            expect_update_status: true,
            job_in_active: true,
            expect_completed: true,
            ..Case::default()
        },
        Case {
            name: "prev ran but done, long overdue, not past deadline, F",
            policy: "Forbid",
            schedule: ON_THE_HOUR,
            deadline: LONG_DEAD,
            ran_previously: true,
            job_created: just_after_the_prior_hour(),
            now: week_after_the_hour(),
            expect_create: true,
            warnings: 1,
            expect_requeue: Some(hours(1) + NEXT_SCHEDULE_DELTA),
            expect_update_status: true,
            job_in_active: true,
            expect_completed: true,
            ..Case::default()
        },
        Case {
            name: "prev ran but done, long overdue, no deadline, A",
            policy: "Allow",
            schedule: ON_THE_HOUR,
            deadline: NO_DEAD,
            ran_previously: true,
            job_created: just_after_the_prior_hour(),
            now: week_after_the_hour(),
            expect_create: true,
            warnings: 1,
            expect_requeue: Some(hours(1) + NEXT_SCHEDULE_DELTA),
            expect_update_status: true,
            job_in_active: true,
            expect_completed: true,
            ..Case::default()
        },
        Case {
            name: "prev ran but done, long overdue, no deadline, R",
            policy: "Replace",
            schedule: ON_THE_HOUR,
            deadline: NO_DEAD,
            ran_previously: true,
            job_created: just_after_the_prior_hour(),
            now: week_after_the_hour(),
            expect_create: true,
            warnings: 1,
            expect_requeue: Some(hours(1) + NEXT_SCHEDULE_DELTA),
            expect_update_status: true,
            job_in_active: true,
            expect_completed: true,
            ..Case::default()
        },
        Case {
            name: "prev ran but done, long overdue, no deadline, F",
            policy: "Forbid",
            schedule: ON_THE_HOUR,
            deadline: NO_DEAD,
            ran_previously: true,
            job_created: just_after_the_prior_hour(),
            now: week_after_the_hour(),
            expect_create: true,
            warnings: 1,
            expect_requeue: Some(hours(1) + NEXT_SCHEDULE_DELTA),
            expect_update_status: true,
            job_in_active: true,
            expect_completed: true,
            ..Case::default()
        },
        Case {
            name: "prev ran but done, long overdue, past medium deadline, A",
            policy: "Allow",
            schedule: ON_THE_HOUR,
            deadline: MEDIUM_DEAD,
            ran_previously: true,
            job_created: just_after_the_prior_hour(),
            now: week_after_the_hour(),
            expect_create: true,
            expect_requeue: Some(hours(1) + NEXT_SCHEDULE_DELTA),
            expect_update_status: true,
            job_in_active: true,
            expect_completed: true,
            ..Case::default()
        },
        Case {
            name: "prev ran but done, long overdue, past short deadline, A",
            policy: "Allow",
            schedule: ON_THE_HOUR,
            deadline: SHORT_DEAD,
            ran_previously: true,
            job_created: just_after_the_prior_hour(),
            now: week_after_the_hour(),
            expect_create: true,
            expect_requeue: Some(hours(1) + NEXT_SCHEDULE_DELTA),
            expect_update_status: true,
            job_in_active: true,
            expect_completed: true,
            ..Case::default()
        },
        Case {
            name: "prev ran but done, long overdue, past medium deadline, R",
            policy: "Replace",
            schedule: ON_THE_HOUR,
            deadline: MEDIUM_DEAD,
            ran_previously: true,
            job_created: just_after_the_prior_hour(),
            now: week_after_the_hour(),
            expect_create: true,
            expect_requeue: Some(hours(1) + NEXT_SCHEDULE_DELTA),
            expect_update_status: true,
            job_in_active: true,
            expect_completed: true,
            ..Case::default()
        },
        Case {
            name: "prev ran but done, long overdue, past short deadline, R",
            policy: "Replace",
            schedule: ON_THE_HOUR,
            deadline: SHORT_DEAD,
            ran_previously: true,
            job_created: just_after_the_prior_hour(),
            now: week_after_the_hour(),
            expect_create: true,
            expect_requeue: Some(hours(1) + NEXT_SCHEDULE_DELTA),
            expect_update_status: true,
            job_in_active: true,
            expect_completed: true,
            ..Case::default()
        },
        Case {
            name: "prev ran but done, long overdue, past medium deadline, F",
            policy: "Forbid",
            schedule: ON_THE_HOUR,
            deadline: MEDIUM_DEAD,
            ran_previously: true,
            job_created: just_after_the_prior_hour(),
            now: week_after_the_hour(),
            expect_create: true,
            expect_requeue: Some(hours(1) + NEXT_SCHEDULE_DELTA),
            expect_update_status: true,
            job_in_active: true,
            expect_completed: true,
            ..Case::default()
        },
        Case {
            name: "prev ran but done, long overdue, past short deadline, F",
            policy: "Forbid",
            schedule: ON_THE_HOUR,
            deadline: SHORT_DEAD,
            ran_previously: true,
            job_created: just_after_the_prior_hour(),
            now: week_after_the_hour(),
            expect_create: true,
            expect_requeue: Some(hours(1) + NEXT_SCHEDULE_DELTA),
            expect_update_status: true,
            job_in_active: true,
            expect_completed: true,
            ..Case::default()
        },
        Case {
            name: "this ran but done, time drifted back, F",
            policy: "Forbid",
            schedule: ON_THE_HOUR,
            deadline: NO_DEAD,
            ran_previously: true,
            job_created: just_after_the_hour(),
            now: just_before_the_hour(),
            create_error: Some(CreateError::AlreadyExists),
            expect_requeue: Some(mins(1) + NEXT_SCHEDULE_DELTA),
            expect_update_status: true,
            ..Case::default()
        },
        Case {
            name: "this started but went missing, not past deadline, A",
            policy: "Allow",
            schedule: ON_THE_HOUR,
            deadline: LONG_DEAD,
            ran_previously: true,
            still_active: true,
            job_created: top_of_the_hour() + ms(100),
            now: just_after_the_hour() + ms(100),
            expect_requeue: Some(hours(1) - mins(1) - ms(100) + NEXT_SCHEDULE_DELTA),
            job_not_in_lister: true,
            job_in_active: true,
            ..Case::default()
        },
        Case {
            name: "this started but went missing, not past deadline, f",
            policy: "Forbid",
            schedule: ON_THE_HOUR,
            deadline: LONG_DEAD,
            ran_previously: true,
            still_active: true,
            job_created: top_of_the_hour() + ms(100),
            now: just_after_the_hour() + ms(100),
            expect_requeue: Some(hours(1) - mins(1) - ms(100) + NEXT_SCHEDULE_DELTA),
            job_not_in_lister: true,
            job_in_active: true,
            ..Case::default()
        },
        Case {
            name: "this started but went missing, not past deadline, R",
            policy: "Replace",
            schedule: ON_THE_HOUR,
            deadline: LONG_DEAD,
            ran_previously: true,
            still_active: true,
            job_created: top_of_the_hour() + ms(100),
            now: just_after_the_hour() + ms(100),
            expect_requeue: Some(hours(1) - mins(1) - ms(100) + NEXT_SCHEDULE_DELTA),
            job_not_in_lister: true,
            job_in_active: true,
            ..Case::default()
        },
        Case {
            name: "this started but is not present in cronjob active list, not past deadline, A",
            policy: "Allow",
            schedule: ON_THE_HOUR,
            deadline: LONG_DEAD,
            ran_previously: true,
            still_active: true,
            job_created: top_of_the_hour() + ms(100),
            now: just_after_the_hour() + ms(100),
            expect_requeue: Some(hours(1) - mins(1) - ms(100) + NEXT_SCHEDULE_DELTA),
            ..Case::default()
        },
        Case {
            name: "this started but is not present in cronjob active list, not past deadline, f",
            policy: "Forbid",
            schedule: ON_THE_HOUR,
            deadline: LONG_DEAD,
            ran_previously: true,
            still_active: true,
            job_created: top_of_the_hour() + ms(100),
            now: just_after_the_hour() + ms(100),
            expect_requeue: Some(hours(1) - mins(1) - ms(100) + NEXT_SCHEDULE_DELTA),
            ..Case::default()
        },
        Case {
            name: "this started but is not present in cronjob active list, not past deadline, R",
            policy: "Replace",
            schedule: ON_THE_HOUR,
            deadline: LONG_DEAD,
            ran_previously: true,
            still_active: true,
            job_created: top_of_the_hour() + ms(100),
            now: just_after_the_hour() + ms(100),
            expect_requeue: Some(hours(1) - mins(1) - ms(100) + NEXT_SCHEDULE_DELTA),
            ..Case::default()
        },
        Case {
            name: "with @every schedule, never ran, not time",
            policy: "Allow",
            schedule: EVERY_HOUR,
            deadline: NO_DEAD,
            cronjob_created: Some(just_before_the_hour()),
            job_created: just_before_the_hour(),
            now: top_of_the_hour(),
            expect_requeue: Some(hours(1) - mins(1) + NEXT_SCHEDULE_DELTA),
            job_in_active: true,
            ..Case::default()
        },
        Case {
            name: "with @every schedule, never ran, is time",
            policy: "Allow",
            schedule: EVERY_HOUR,
            deadline: NO_DEAD,
            cronjob_created: Some(just_before_the_prior_hour()),
            job_created: just_before_the_prior_hour(),
            now: just_before_the_hour(),
            expect_requeue: Some(hours(1) + NEXT_SCHEDULE_DELTA),
            job_in_active: true,
            expect_create: true,
            expect_update_status: true,
            ..Case::default()
        },
        Case {
            name: "with @every schedule, never ran, is time, past deadline",
            policy: "Allow",
            schedule: EVERY_HOUR,
            deadline: SHORT_DEAD,
            cronjob_created: Some(just_before_the_prior_hour()),
            job_created: just_before_the_prior_hour(),
            now: just_before_the_hour() + secs(SHORT_DEAD + 1),
            expect_requeue: Some(hours(1) - secs(SHORT_DEAD + 1) + NEXT_SCHEDULE_DELTA),
            job_in_active: true,
            ..Case::default()
        },
        Case {
            name: "with @every schedule, never ran, is time, not past deadline",
            policy: "Allow",
            schedule: EVERY_HOUR,
            deadline: LONG_DEAD,
            cronjob_created: Some(just_before_the_prior_hour()),
            job_created: just_before_the_prior_hour(),
            now: just_before_the_hour() + secs(SHORT_DEAD - 1),
            expect_create: true,
            expect_requeue: Some(hours(1) - secs(SHORT_DEAD - 1) + NEXT_SCHEDULE_DELTA),
            expect_update_status: true,
            job_in_active: true,
            ..Case::default()
        },
        Case {
            name: "with @every schedule, prev ran but done, not time",
            policy: "Allow",
            schedule: EVERY_HOUR,
            deadline: NO_DEAD,
            ran_previously: true,
            cronjob_created: Some(just_before_the_prior_hour()),
            job_created: just_before_the_prior_hour(),
            last_schedule: Some(just_before_the_hour()),
            now: top_of_the_hour(),
            expect_requeue: Some(hours(1) - mins(1) + NEXT_SCHEDULE_DELTA),
            expect_update_status: true,
            job_in_active: true,
            expect_completed: true,
            ..Case::default()
        },
        Case {
            name: "with @every schedule, prev ran but done, is time",
            policy: "Allow",
            schedule: EVERY_HOUR,
            deadline: NO_DEAD,
            ran_previously: true,
            cronjob_created: Some(just_before_the_prior_hour()),
            job_created: just_before_the_prior_hour(),
            last_schedule: Some(just_before_the_hour()),
            now: top_of_the_hour() + hours(1),
            expect_create: true,
            expect_requeue: Some(hours(1) - mins(1) + NEXT_SCHEDULE_DELTA),
            expect_update_status: true,
            job_in_active: true,
            expect_completed: true,
            ..Case::default()
        },
        Case {
            name: "with @every schedule, prev ran but done, is time, past deadline",
            policy: "Allow",
            schedule: EVERY_HOUR,
            deadline: SHORT_DEAD,
            ran_previously: true,
            cronjob_created: Some(just_before_the_prior_hour()),
            job_created: just_before_the_prior_hour(),
            last_schedule: Some(just_before_the_hour()),
            now: just_before_the_next_hour() + secs(SHORT_DEAD + 1),
            expect_requeue: Some(hours(1) - secs(SHORT_DEAD + 1) + NEXT_SCHEDULE_DELTA),
            expect_update_status: true,
            job_in_active: true,
            expect_completed: true,
            ..Case::default()
        },
        Case {
            name: "with @every schedule, still active, not time",
            policy: "Allow",
            schedule: EVERY_HOUR,
            deadline: NO_DEAD,
            ran_previously: true,
            still_active: true,
            cronjob_created: Some(just_before_the_prior_hour()),
            job_created: just_before_the_hour(),
            last_schedule: Some(just_before_the_hour()),
            now: top_of_the_hour(),
            expect_requeue: Some(hours(1) - mins(1) + NEXT_SCHEDULE_DELTA),
            job_in_active: true,
            ..Case::default()
        },
        Case {
            name: "with @every schedule, still active, is time",
            policy: "Allow",
            schedule: EVERY_HOUR,
            deadline: NO_DEAD,
            ran_previously: true,
            still_active: true,
            cronjob_created: Some(just_before_the_prior_hour()),
            job_created: just_before_the_prior_hour(),
            last_schedule: Some(just_before_the_prior_hour()),
            now: just_after_the_hour(),
            expect_create: true,
            expect_requeue: Some(hours(1) - mins(2) + NEXT_SCHEDULE_DELTA),
            expect_update_status: true,
            job_in_active: true,
            ..Case::default()
        },
        Case {
            name: "with @every schedule, still active, is time, past deadline",
            policy: "Allow",
            schedule: EVERY_HOUR,
            deadline: SHORT_DEAD,
            ran_previously: true,
            still_active: true,
            cronjob_created: Some(just_before_the_prior_hour()),
            job_created: just_before_the_hour(),
            last_schedule: Some(just_before_the_hour()),
            now: just_before_the_next_hour() + secs(SHORT_DEAD + 1),
            expect_requeue: Some(hours(1) - secs(SHORT_DEAD + 1) + NEXT_SCHEDULE_DELTA),
            job_in_active: true,
            ..Case::default()
        },
        Case {
            name: "with @every schedule, still active, is time, not past deadline",
            policy: "Allow",
            schedule: EVERY_HOUR,
            deadline: LONG_DEAD,
            ran_previously: true,
            still_active: true,
            cronjob_created: Some(just_before_the_prior_hour()),
            job_created: just_before_the_hour(),
            last_schedule: Some(just_before_the_hour()),
            now: just_before_the_next_hour() + secs(SHORT_DEAD - 1),
            expect_create: true,
            expect_requeue: Some(hours(1) - secs(SHORT_DEAD - 1) + NEXT_SCHEDULE_DELTA),
            expect_update_status: true,
            job_in_active: true,
            ..Case::default()
        },
        Case {
            name: "with @every schedule, prev ran but done, long overdue, no deadline",
            policy: "Allow",
            schedule: EVERY_HOUR,
            deadline: NO_DEAD,
            ran_previously: true,
            cronjob_created: Some(just_after_the_prior_hour()),
            last_schedule: Some(just_after_the_hour()),
            job_created: just_after_the_prior_hour(),
            now: week_after_the_hour(),
            expect_create: true,
            warnings: 1,
            expect_requeue: Some(mins(1) + NEXT_SCHEDULE_DELTA),
            expect_update_status: true,
            job_in_active: true,
            expect_completed: true,
            ..Case::default()
        },
        Case {
            name: "with @every schedule, prev ran but done, long overdue, past deadline",
            policy: "Allow",
            schedule: EVERY_HOUR,
            deadline: SHORT_DEAD,
            ran_previously: true,
            cronjob_created: Some(just_after_the_prior_hour()),
            last_schedule: Some(just_after_the_hour()),
            job_created: just_after_the_prior_hour(),
            now: week_after_the_hour() + mins(1) + secs(SHORT_DEAD + 1),
            expect_requeue: Some(hours(1) - secs(SHORT_DEAD + 1) + NEXT_SCHEDULE_DELTA),
            expect_update_status: true,
            job_in_active: true,
            expect_completed: true,
            ..Case::default()
        },
        Case {
            name: "do nothing if the namespace is terminating",
            create_error: Some(CreateError::NamespaceTerminating),
            policy: "Allow",
            schedule: ON_THE_HOUR,
            deadline: NO_DEAD,
            ran_previously: true,
            still_active: true,
            job_created: just_after_the_prior_hour(),
            now: just_after_the_hour(),
            expect_update_status: false,
            expect_err: true,
            job_in_active: false,
            ..Case::default()
        },
        Case {
            name: "set lastsuccessfultime if successfulJobHistoryLimit is zero",
            successful_limit: Some(0),
            ran_previously: true,
            schedule: ON_THE_HOUR,
            expect_update_status: true,
            expect_completed: true,
            job_in_active: true,
            ..Case::default()
        },
        Case {
            name: "set lastsuccessfultime if successfulJobHistoryLimit is ten",
            successful_limit: Some(10),
            ran_previously: true,
            schedule: ON_THE_HOUR,
            expect_update_status: true,
            expect_completed: true,
            job_in_active: true,
            ..Case::default()
        },
        Case {
            name: "set lastsuccessfultime if successfulJobHistoryLimit is nil",
            ran_previously: true,
            schedule: ON_THE_HOUR,
            expect_update_status: true,
            expect_completed: true,
            job_in_active: true,
            ..Case::default()
        },
    ]
}

#[tokio::test]
async fn sync_cron_job_table() {
    let zones = utc_zones();
    for case in sync_cases() {
        let name = case.name;
        let mut value = cron_job_json();
        value["spec"]["concurrencyPolicy"] = json!(case.policy);
        value["spec"]["suspend"] = json!(case.suspend);
        value["spec"]["schedule"] = json!(case.schedule);
        value["spec"]["timeZone"] = json!(case.time_zone);
        value["spec"]["successfulJobsHistoryLimit"] = json!(case.successful_limit);
        if case.deadline != NO_DEAD {
            value["spec"]["startingDeadlineSeconds"] = json!(case.deadline);
        }
        let mut fresh = value.clone();
        let mut jobs = Vec::new();
        let mut job = None;
        if case.ran_previously {
            let created = case
                .cronjob_created
                .unwrap_or_else(just_before_the_prior_hour);
            let last = case.last_schedule.unwrap_or_else(just_after_the_prior_hour);
            value["metadata"]["creationTimestamp"] = json!(Time(created));
            value["status"] = json!({"lastScheduleTime": Time(last)});
            let mut made =
                job_from_template(&cron_job_of(&value), case.job_created, &zones).unwrap();
            made["metadata"]["uid"] = json!("1234");
            made["metadata"]["creationTimestamp"] = json!(Time(case.job_created));
            if !case.still_active {
                made["status"] = json!({
                    "completionTime": Time(case.job_created + secs(10)),
                    "conditions": [{"type": "Complete", "status": "True"}],
                });
            }
            let made = job_of(&made);
            let reference = serde_json::to_value(made.reference()).unwrap();
            if case.job_in_active {
                value["status"]["active"] = json!([reference]);
            }
            if case.still_active {
                fresh["status"] = json!({"active": [reference]});
            }
            if !case.job_not_in_lister {
                jobs.push(made.clone());
            }
            job = Some(made);
        } else {
            let created = case.cronjob_created.unwrap_or_else(just_before_the_hour);
            value["metadata"]["creationTimestamp"] = json!(Time(created));
            assert!(!case.still_active, "{name}: makes no sense");
        }

        let control = FakeControl {
            job,
            cron_job: Some(cron_job_of(&fresh)),
            create_error: case.create_error,
            get_error: case.get_error,
            ..FakeControl::default()
        };
        let mut cron_job = cron_job_of(&value);
        let mut pass = pass(&control, &zones, case.now);
        let result = pass.sync_cron_job(&mut cron_job, &jobs).await;

        let fails = case.expect_err || case.get_error;
        assert_eq!(result.is_err(), fails, "{name}: {result:?}");
        if let Some(requeue) = case.expect_requeue {
            assert_eq!(result.as_ref().ok(), Some(&Some(requeue)), "{name}");
        }
        assert_eq!(pass.update_status, case.expect_update_status, "{name}");
        if case.ran_previously && !case.still_active {
            assert_eq!(
                cron_job.status.last_successful_time,
                Some(Time(whole(case.job_created + secs(10)))),
                "{name}"
            );
        }
        let created = control.created.lock().unwrap();
        assert_eq!(created.len(), usize::from(case.expect_create), "{name}");
        for job in created.iter() {
            assert_eq!(
                job["metadata"]["ownerReferences"],
                json!([{
                    "apiVersion": "batch/v1",
                    "kind": "CronJob",
                    "name": "mycronjob",
                    "uid": "1a2b3c",
                    "controller": true,
                    "blockOwnerDeletion": true,
                }]),
                "{name}"
            );
        }
        let deleted = control.deleted.lock().unwrap();
        assert_eq!(deleted.len(), usize::from(case.expect_delete), "{name}");

        let expected_events = usize::from(case.expect_create)
            + usize::from(case.expect_delete)
            + usize::from(case.expect_completed)
            + usize::from(name == "still active, is time, F")
            + case.warnings;
        assert_eq!(
            pass.events.len(),
            expected_events,
            "{name}: {:?}",
            pass.events
        );
        let warnings = pass
            .events
            .iter()
            .filter(|event| event.event_type == EventType::Warning)
            .count();
        assert_eq!(warnings, case.warnings, "{name}: {:?}", pass.events);
    }
}

#[test]
fn update_wakes_at_the_new_schedule() {
    let zones = utc_zones();
    let now = at("2016-05-19T09:59:59Z");
    let make = |schedule: &str, time_zone: Option<&str>, last: Option<Timestamp>| {
        let mut value = cron_job_json();
        value["spec"]["schedule"] = json!(schedule);
        value["spec"]["timeZone"] = json!(time_zone);
        value["status"] = json!({"lastScheduleTime": last.map(Time)});
        cron_job_of(&value)
    };
    let last = Some(just_before_the_hour());
    let cases = [
        (
            "template changed",
            make("", None, None),
            make("", None, None),
            Wake::Now,
        ),
        (
            "schedule changed",
            make("30 * * * *", None, last),
            make("*/1 * * * *", None, last),
            Wake::After(secs(1) + NEXT_SCHEDULE_DELTA),
        ),
        (
            "@every changed, cadence decrease",
            make("@every 1m", None, last),
            make("@every 3m", None, last),
            Wake::After(mins(2) + secs(1) + NEXT_SCHEDULE_DELTA),
        ),
        (
            "@every changed, cadence increase",
            make("@every 3m", None, last),
            make("@every 1m", None, last),
            Wake::After(secs(1) + NEXT_SCHEDULE_DELTA),
        ),
        (
            "time zone not changed",
            make("", Some(NEW_YORK), None),
            make("", Some(NEW_YORK), None),
            Wake::Now,
        ),
        (
            "time zone changed, no schedule",
            make("", Some(NEW_YORK), None),
            make("", None, None),
            Wake::Unparseable,
        ),
        (
            "time zone changed",
            make("0 10 * * *", None, last),
            make("0 10 * * *", Some(NEW_YORK), last),
            Wake::After(hours(4) + secs(1) + NEXT_SCHEDULE_DELTA),
        ),
    ];
    for (name, old, new, want) in cases {
        assert_eq!(wake_on_update(&old, &new, &zones, now), want, "{name}");
    }
}

#[tokio::test]
async fn finished_jobs_beyond_the_history_limit_are_deleted() {
    let zones = utc_zones();
    let finished = |name: &str, started: Timestamp| {
        job_of(&json!({
            "metadata": {"namespace": "foo-ns", "name": name, "uid": name},
            "status": {
                "startTime": Time(started),
                "conditions": [{"type": "Complete", "status": "True"}],
            },
        }))
    };
    let hour_ago = finished(
        "finished-job-started-hour-ago",
        just_before_the_prior_hour(),
    );
    let minute_ago = finished("finished-job-started-minute-ago", just_before_the_hour());
    // Deleting still works while creating does not, such as under an exhausted quota.
    let cases = [
        (
            just_after_the_hour(),
            1,
            vec![minute_ago, hour_ago.clone()],
            Some(CreateError::Internal),
            vec!["finished-job-started-hour-ago"],
        ),
        (just_before_the_hour(), 2, vec![hour_ago], None, vec![]),
    ];
    for (now, limit, jobs, create_error, want) in cases {
        let mut cron_job = cron_job_of(&json!({
            "metadata": {
                "namespace": "foo-ns",
                "name": "fooer",
                "creationTimestamp": Time(just_before_the_prior_hour()),
            },
            "spec": {
                "schedule": ON_THE_HOUR,
                "successfulJobsHistoryLimit": limit,
                "jobTemplate": {"metadata": {"labels": {"key": "value"}}},
            },
            "status": {"lastScheduleTime": Time(just_after_the_prior_hour())},
        }));
        let control = FakeControl {
            create_error,
            ..FakeControl::default()
        };
        let mut pass = pass(&control, &zones, now);
        pass.cleanup_finished_jobs(&mut cron_job, &jobs).await;
        let synced = pass.sync_cron_job(&mut cron_job, &jobs).await;
        assert_eq!(synced.is_err(), create_error.is_some());
        assert_eq!(*control.deleted.lock().unwrap(), want);
    }
}

#[tokio::test]
async fn failed_jobs_have_their_own_limit() {
    let zones = utc_zones();
    let job = |name: &str, kind: &str, started: Option<Timestamp>| {
        job_of(&json!({
            "metadata": {"namespace": "snazzycats", "name": name, "uid": name},
            "status": {
                "startTime": started.map(Time),
                "conditions": [{"type": kind, "status": "True"}],
            },
        }))
    };
    let jobs = [
        job("failed-late", "Failed", Some(just_before_the_hour())),
        job("failed-unstarted", "Failed", None),
        job("failed-early", "Failed", Some(just_before_the_prior_hour())),
        job("complete", "Complete", Some(just_before_the_prior_hour())),
        job_of(&json!({"metadata": {"namespace": "snazzycats", "name": "running", "uid": "r"}})),
    ];
    let mut value = cron_job_json();
    value["spec"]["failedJobsHistoryLimit"] = json!(1);
    value["spec"]["suspend"] = json!(true);
    let mut cron_job = cron_job_of(&value);
    let control = FakeControl::default();
    let mut pass = pass(&control, &zones, just_after_the_hour());
    pass.cleanup_finished_jobs(&mut cron_job, &jobs).await;
    assert_eq!(
        *control.deleted.lock().unwrap(),
        ["failed-early", "failed-late"]
    );
    assert_eq!(
        pass.events,
        [
            normal("SuccessfulDelete", "Deleted job failed-early".into()),
            normal("SuccessfulDelete", "Deleted job failed-late".into()),
        ]
    );

    let failing = FakeControl {
        get_error: true,
        ..FakeControl::default()
    };
    let mut pass = self::pass(&failing, &zones, just_after_the_hour());
    pass.cleanup_finished_jobs(&mut cron_job, &jobs).await;
    assert!(!pass.update_status);
    assert_eq!(
        pass.events[0],
        warning("FailedDelete", "Deleted job: request is invalid".into())
    );
}

/// A job of this schedule time exists already: its creation was not recorded in the status.
async fn already_exists(owned: bool) -> (CronJob, bool, FakeControl) {
    let zones = utc_zones();
    let mut value = cron_job_json();
    value["spec"]["concurrencyPolicy"] = json!("Forbid");
    value["spec"]["schedule"] = json!(EVERY_HOUR);
    value["status"] = json!({"lastScheduleTime": Time(just_before_the_prior_hour())});
    let mut cron_job = cron_job_of(&value);
    let mut job = job_from_template(&cron_job, just_after_the_prior_hour(), &zones).unwrap();
    job["metadata"]["uid"] = json!("1234");
    if !owned {
        job["metadata"]["ownerReferences"] = json!([]);
    }
    let control = FakeControl {
        job: Some(job_of(&job)),
        create_error: Some(CreateError::AlreadyExists),
        ..FakeControl::default()
    };
    let mut pass = pass(&control, &zones, just_before_the_hour());
    pass.cleanup_finished_jobs(&mut cron_job, &[]).await;
    pass.sync_cron_job(&mut cron_job, &[]).await.unwrap();
    let update = pass.update_status;
    assert_eq!(*control.job_gets.lock().unwrap(), ["snazzycats"]);
    (cron_job, update, control)
}

#[tokio::test]
async fn existing_job_of_this_cron_job_becomes_active() {
    let (cron_job, update, control) = already_exists(true).await;
    assert!(update);
    assert_eq!(
        cron_job.status.active,
        [control.job.as_ref().unwrap().reference()]
    );
    assert_eq!(
        cron_job.status.last_schedule_time,
        Some(Time(just_before_the_hour()))
    );
}

#[tokio::test]
async fn existing_job_of_another_owner_is_left_alone() {
    let (cron_job, update, _) = already_exists(false).await;
    assert!(!update);
    assert!(cron_job.status.active.is_empty());
}

#[test]
fn job_from_template_copies_metadata_and_stamps_the_scheduled_time() {
    let zones = utc_zones();
    let cases = [
        (Some("UTC"), json!({"x": "y"}), "2016-05-19T10:00:00Z", 2),
        (None, json!({"x": "y"}), "2016-05-19T10:00:00Z", 2),
        (
            Some(NEW_YORK),
            json!({"x": "y", "z": "x"}),
            "2016-05-19T06:00:00-04:00",
            3,
        ),
        (None, json!(null), "2016-05-19T10:00:00Z", 1),
    ];
    for (time_zone, annotations, stamp, count) in cases {
        let mut value = cron_job_json();
        value["spec"]["timeZone"] = json!(time_zone);
        value["spec"]["jobTemplate"]["metadata"]["annotations"] = annotations;
        value["spec"]["jobTemplate"]["spec"]["activeDeadlineSeconds"] = json!(1);
        value["spec"]["jobTemplate"]["spec"]["fieldFromTheFuture"] = json!({"kept": true});
        let job = job_from_template(&cron_job_of(&value), top_of_the_hour(), &zones).unwrap();
        assert_eq!(job["metadata"]["name"], "mycronjob-24394200");
        assert_eq!(job["metadata"]["namespace"], "snazzycats");
        assert_eq!(job["metadata"]["labels"], json!({"a": "b"}));
        let got = job["metadata"]["annotations"].as_object().unwrap();
        assert_eq!(got.len(), count);
        assert_eq!(got[SCHEDULED_TIMESTAMP_ANNOTATION], stamp);
        assert_eq!(job["spec"], value["spec"]["jobTemplate"]["spec"]);
    }
    let mut value = cron_job_json();
    value["spec"]["timeZone"] = json!(ERROR_TIME_ZONE);
    assert!(job_from_template(&cron_job_of(&value), top_of_the_hour(), &zones).is_err());
}

#[test]
fn next_schedule_time_cases() {
    let schedule = parse(ON_THE_HOUR);
    let t1 = top_of_the_hour();
    let t2 = t1 + hours(1);
    let next = |created, last, deadline, now| {
        let mut events = Vec::new();
        let time = next_schedule_time(
            &scheduled(ON_THE_HOUR, created, last, deadline),
            now,
            &schedule,
            &mut events,
        );
        (time, events)
    };
    // No known start times, and none needed yet.
    assert_eq!(next(t1 - mins(10), None, None, t1 - mins(7)).0, Ok(None));
    // No known start times, and one needed.
    assert_eq!(
        next(t1 - mins(10), None, None, t1 + secs(2)).0,
        Ok(Some(t1))
    );
    // A known last schedule time, no start needed.
    assert_eq!(
        next(t1 - mins(10), Some(t1), None, t1 + mins(2)).0,
        Ok(None)
    );
    // A known last schedule time, a start needed.
    assert_eq!(
        next(t1 - mins(10), Some(t1), None, t2 + mins(5)).0,
        Ok(Some(t2))
    );
    // Two starts needed: the latest wins.
    assert_eq!(
        next(t1 - hours(2), Some(t1 - hours(1)), None, t2 + mins(5)).0,
        Ok(Some(t2))
    );
    // Way ahead of the last start time, without a deadline.
    let (time, events) = next(t1 - hours(2), Some(t1 - hours(1)), None, t2 + hours(240));
    assert_eq!(time, Ok(Some(t2 + hours(240))));
    assert_eq!(
        events,
        [warning(
            "TooManyMissedTimes",
            "too many missed start times. Set or decrease .spec.startingDeadlineSeconds or check clock skew".into()
        )]
    );
    // The same with a short deadline.
    let (time, events) = next(
        t1 - hours(2),
        Some(t1 - hours(1)),
        Some(2 * 60 * 60),
        t2 + hours(240),
    );
    assert_eq!(time, Ok(Some(t2 + hours(240))));
    assert_eq!(events, []);
    // A schedule that never fires is an error.
    let mut events = Vec::new();
    let rogue = next_schedule_time(
        &scheduled("59 23 31 2 *", t1 + secs(10), None, None),
        t2,
        &parse("59 23 31 2 *"),
        &mut events,
    );
    assert_eq!(
        rogue,
        Err("time difference between two schedules is less than 1 second".into())
    );
}

#[test]
fn jobs_sort_by_start_time() {
    let job = |name: &str, started: Option<&str>| {
        job_of(&json!({
            "metadata": {"name": name},
            "status": {"startTime": started},
        }))
    };
    let (now, later) = ("2018-01-01T02:03:04Z", "2019-01-01T02:03:04Z");
    let cases = [
        ([("b", None), ("a", None)], ["a", "b"]),
        ([("a", None), ("b", Some(now))], ["b", "a"]),
        ([("a", Some(now)), ("b", None)], ["a", "b"]),
        ([("b", Some(now)), ("a", Some(now))], ["a", "b"]),
        ([("a", Some(later)), ("b", Some(now))], ["b", "a"]),
    ];
    for (input, want) in cases {
        let mut jobs: Vec<Job> = input
            .iter()
            .map(|(name, start)| job(name, *start))
            .collect();
        jobs.sort_by(by_start_time);
        let got: Vec<&str> = jobs.iter().map(Job::name).collect();
        assert_eq!(got, want);
    }
}

#[test]
fn most_recent_schedule_time_cases() {
    let top = top_of_the_hour();
    let half_past = top + mins(30);
    struct Case {
        name: &'static str,
        schedule: &'static str,
        created: Timestamp,
        last: Option<Timestamp>,
        deadline: Option<i64>,
        include_deadline: bool,
        now: Timestamp,
        // Earliest time, most recent time, missed.
        want: Option<(Timestamp, Option<Timestamp>, Missed)>,
    }
    let case = |name, schedule, created, last, now, want| Case {
        name,
        schedule,
        created,
        last,
        deadline: None,
        include_deadline: false,
        now,
        want,
    };
    let cases = [
        case(
            "now before next schedule",
            "0 * * * *",
            top,
            None,
            top + secs(30),
            Some((top, None, Missed::None)),
        ),
        case(
            "now just after next schedule",
            "0 * * * *",
            top,
            None,
            top + mins(61),
            Some((top, Some(top + mins(60)), Missed::None)),
        ),
        case(
            "missed 5 schedules",
            "0 * * * *",
            top + secs(10),
            None,
            top + mins(301),
            Some((top + secs(10), Some(top + mins(300)), Missed::Few)),
        ),
        case(
            "complex schedule",
            "30 6-16/4 * * 1-5",
            top,
            Some(half_past),
            top + hours(24) + mins(31),
            Some((half_past, Some(top + hours(24) + mins(30)), Missed::Few)),
        ),
        case(
            "another complex schedule",
            "30 10,11,12 * * 1-5",
            top,
            Some(half_past),
            top + hours(30) + mins(30),
            Some((half_past, None, Missed::Few)),
        ),
        case(
            "complex schedule with longer diff between executions",
            "30 6-16/4 * * 1-5",
            top,
            Some(half_past),
            top + hours(96) + mins(31),
            Some((half_past, Some(top + hours(96) + mins(30)), Missed::Few)),
        ),
        case(
            "complex schedule with shorter diff between executions",
            "30 6-16/4 * * 1-5",
            top,
            None,
            top + hours(24) + mins(31),
            Some((top, Some(top + hours(24) + mins(30)), Missed::Few)),
        ),
        Case {
            deadline: Some(10),
            ..case(
                "@every schedule",
                "@every 1h",
                top - mins(59),
                Some(top + mins(1)),
                top + hours(7 * 24),
                Some((
                    top + mins(1),
                    Some(top + hours(6 * 24 + 23) + mins(1)),
                    Missed::Many,
                )),
            )
        },
        case(
            "rogue cronjob",
            "59 23 31 2 *",
            top + secs(10),
            None,
            top + hours(1),
            None,
        ),
        case(
            "earliest time being creation and last schedule time",
            "0 * * * *",
            top,
            Some(top),
            top + secs(30),
            Some((top, None, Missed::None)),
        ),
        case(
            "earliest time being last schedule time",
            "*/5 * * * *",
            top,
            Some(half_past),
            top + mins(31),
            Some((half_past, None, Missed::None)),
        ),
        Case {
            deadline: Some(60),
            ..case(
                "earliest time being last schedule time, within the deadline",
                "*/5 * * * *",
                top,
                Some(half_past),
                top + mins(31),
                Some((half_past, None, Missed::None)),
            )
        },
        Case {
            deadline: Some(60),
            include_deadline: true,
            ..case(
                "earliest time being the deadline",
                "*/5 * * * *",
                top,
                Some(half_past),
                top + mins(32),
                Some((top + mins(31), None, Missed::None)),
            )
        },
    ];
    for case in cases {
        let cron_job = scheduled(case.schedule, case.created, case.last, case.deadline);
        let got = most_recent_schedule_time(
            &cron_job,
            case.now,
            &parse(case.schedule),
            case.include_deadline,
        )
        .ok()
        .map(|recent| (recent.earliest, recent.time, recent.missed));
        assert_eq!(got, case.want, "{}", case.name);
    }
}

#[test]
fn next_schedule_time_duration_cases() {
    let top = top_of_the_hour();
    let cases = [
        (
            "complex schedule skipping weekend",
            "30 6-16/4 * * 1-5",
            Some(top + mins(30)),
            top + hours(24) + mins(31),
            hours(3) + mins(59),
        ),
        (
            "another complex schedule skipping weekend",
            "30 10,11,12 * * 1-5",
            Some(top + mins(30)),
            top + hours(30) + mins(30),
            hours(66),
        ),
        (
            "once a week, missed two runs",
            "0 12 * * 4",
            Some(top + hours(2)),
            top + hours(19 * 24 + 1) + mins(30),
            hours(48) + mins(30),
        ),
        (
            "no previous run",
            "0 12 * * 5",
            None,
            top + hours(6),
            hours(20),
        ),
    ];
    for (name, schedule, last, now, want) in cases {
        let cron_job = scheduled(schedule, top, last, None);
        assert_eq!(
            next_schedule_time_duration(&cron_job, now, &parse(schedule)),
            want + NEXT_SCHEDULE_DELTA,
            "{name}"
        );
    }
    // A schedule that never fires asks for a look right away; the sync then reports it.
    let rogue = scheduled("59 23 31 2 *", top, None, None);
    let wait = next_schedule_time_duration(&rogue, top, &parse("59 23 31 2 *"));
    assert_eq!(non_negative(wait), Duration::ZERO);
}

const NS: &str = "default";

fn every_minute(name: &str, spec: &Value) -> Value {
    let mut body = json!({
        "apiVersion": "batch/v1",
        "kind": "CronJob",
        "metadata": {"name": name, "namespace": NS},
        "spec": {
            "schedule": "*/1 * * * ?",
            "concurrencyPolicy": "Allow",
            "suspend": false,
            "successfulJobsHistoryLimit": 3,
            "failedJobsHistoryLimit": 1,
            "jobTemplate": {
                "metadata": {"labels": {"job": name}},
                "spec": job_spec(),
            },
        },
    });
    for (key, value) in spec.as_object().unwrap() {
        body["spec"][key] = value.clone();
    }
    body
}

fn start(h: &mut Harness) {
    h.start(CronJobController::with_zones(&h.ctx, utc_zones()));
}

async fn job_names(h: &Harness) -> Vec<String> {
    let mut names: Vec<String> = h
        .list(&JOBS, NS)
        .await
        .iter()
        .map(|job| job.meta.name.to_string())
        .collect();
    names.sort();
    names
}

async fn status(h: &Harness, name: &str) -> Status {
    h.get::<View>(&CRON_JOBS, NS, name).await.status
}

async fn finish_job(h: &Harness, name: &str, condition: &str) {
    let patch = json!({"status": {
        "startTime": Time(h.now()),
        "completionTime": (condition == "Complete").then(|| Time(h.now())),
        "conditions": [{"type": condition, "status": "True"}],
    }});
    h.patch(&JOBS, NS, name, &patch).await;
    h.settle().await;
}

fn reasons(events: &[(String, String)]) -> Vec<&str> {
    events.iter().map(|(reason, _)| reason.as_str()).collect()
}

const MINUTE: Duration = Duration::from_secs(60);
/// Minutes since the epoch at the harness's start.
const START_MINUTE: i64 = crate::framework::testing::START / 60;

#[tokio::test(start_paused = true)]
async fn a_job_starts_every_minute() {
    let mut h = Harness::new();
    start(&mut h);
    let created = h
        .create(&CRON_JOBS, NS, &every_minute("concurrent", &json!({})))
        .await;
    h.settle().await;
    h.settle().await;
    assert!(job_names(&h).await.is_empty());

    h.advance(MINUTE).await;
    let first = format!("concurrent-{}", START_MINUTE + 1);
    assert_eq!(job_names(&h).await, [first.as_str()]);
    let job: Value = h.get(&JOBS, NS, &first).await;
    assert_eq!(job["metadata"]["labels"], json!({"job": "concurrent"}));
    assert_eq!(
        job["metadata"]["annotations"],
        json!({SCHEDULED_TIMESTAMP_ANNOTATION: "2026-01-01T00:01:00Z"})
    );
    assert_eq!(
        job["metadata"]["ownerReferences"],
        json!([{
            "apiVersion": "batch/v1",
            "kind": "CronJob",
            "name": "concurrent",
            "uid": &*created.meta.uid,
            "controller": true,
            "blockOwnerDeletion": true,
        }])
    );
    assert_eq!(job["spec"], job_spec());
    let now = status(&h, "concurrent").await;
    assert_eq!(now.active.len(), 1);
    assert_eq!(now.active[0].name.as_deref(), Some(&*first));
    assert_eq!(now.active[0].kind.as_deref(), Some("Job"));
    assert_eq!(now.active[0].api_version.as_deref(), Some("batch/v1"));
    assert_eq!(
        now.active[0].uid.as_deref(),
        job["metadata"]["uid"].as_str()
    );
    assert_eq!(
        now.last_schedule_time,
        Some(Time(at("2026-01-01T00:01:00Z")))
    );
    assert_eq!(now.last_successful_time, None);

    // Allow: the next one starts beside the first.
    h.advance(MINUTE).await;
    assert_eq!(job_names(&h).await.len(), 2);
    assert_eq!(status(&h, "concurrent").await.active.len(), 2);
    assert_eq!(
        h.events().await,
        [
            (
                "SuccessfulCreate".to_owned(),
                format!("Created job {first}")
            ),
            (
                "SuccessfulCreate".to_owned(),
                format!("Created job concurrent-{}", START_MINUTE + 2)
            ),
        ]
    );
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_suspended_cron_job_starts_nothing() {
    let mut h = Harness::new();
    start(&mut h);
    h.create(
        &CRON_JOBS,
        NS,
        &every_minute("suspended", &json!({"suspend": true})),
    )
    .await;
    h.settle().await;
    h.advance(3 * MINUTE).await;
    assert!(job_names(&h).await.is_empty());
    assert!(h.events().await.is_empty());

    // Resumed, it starts the activation that is due and none of the earlier ones.
    h.patch(
        &CRON_JOBS,
        NS,
        "suspended",
        &json!({"spec": {"suspend": false}}),
    )
    .await;
    h.settle().await;
    assert_eq!(
        job_names(&h).await,
        [format!("suspended-{}", START_MINUTE + 3)]
    );
    h.advance(MINUTE).await;
    assert_eq!(job_names(&h).await.len(), 2);
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn forbid_waits_for_the_running_job() {
    let mut h = Harness::new();
    start(&mut h);
    h.create(
        &CRON_JOBS,
        NS,
        &every_minute("forbid", &json!({"concurrencyPolicy": "Forbid"})),
    )
    .await;
    h.settle().await;
    h.advance(MINUTE).await;
    let first = format!("forbid-{}", START_MINUTE + 1);
    assert_eq!(job_names(&h).await, [first.as_str()]);

    h.advance(2 * MINUTE).await;
    assert_eq!(job_names(&h).await, [first.as_str()]);
    assert_eq!(status(&h, "forbid").await.active.len(), 1);
    let events = h.events().await;
    assert_eq!(
        events[1],
        (
            "JobAlreadyActive".to_owned(),
            "Not starting job because prior execution is running and concurrency policy is Forbid"
                .to_owned()
        )
    );

    // With the job done, the activation it held up starts right away.
    finish_job(&h, &first, "Complete").await;
    let third = format!("forbid-{}", START_MINUTE + 3);
    assert_eq!(job_names(&h).await, [first.clone(), third.clone()]);
    let now = status(&h, "forbid").await;
    assert_eq!(now.active.len(), 1);
    assert_eq!(now.active[0].name.as_deref(), Some(&*third));
    assert_eq!(now.last_successful_time, Some(Time(whole(h.now()))));
    assert!(h.events().await.contains(&(
        "SawCompletedJob".to_owned(),
        format!("Saw completed job: {first}, condition: Complete")
    )));

    h.advance(MINUTE).await;
    assert_eq!(job_names(&h).await, [first, third]);
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn replace_deletes_the_running_job() {
    let mut h = Harness::new();
    start(&mut h);
    h.create(
        &CRON_JOBS,
        NS,
        &every_minute("replace", &json!({"concurrencyPolicy": "Replace"})),
    )
    .await;
    h.settle().await;
    h.advance(MINUTE).await;
    let first = format!("replace-{}", START_MINUTE + 1);
    assert_eq!(job_names(&h).await, [first.as_str()]);

    h.advance(MINUTE).await;
    let second = format!("replace-{}", START_MINUTE + 2);
    assert_eq!(job_names(&h).await, [second.as_str()]);
    let now = status(&h, "replace").await;
    assert_eq!(now.active.len(), 1);
    assert_eq!(now.active[0].name.as_deref(), Some(&*second));
    assert_eq!(
        reasons(&h.events().await),
        ["SuccessfulCreate", "SuccessfulDelete", "SuccessfulCreate"]
    );
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn finished_jobs_are_kept_up_to_the_history_limits() {
    let mut h = Harness::new();
    start(&mut h);
    h.create(
        &CRON_JOBS,
        NS,
        &every_minute(
            "history",
            &json!({"successfulJobsHistoryLimit": 1, "failedJobsHistoryLimit": 0}),
        ),
    )
    .await;
    h.settle().await;
    for minute in 1..=3 {
        h.advance(MINUTE).await;
        let name = format!("history-{}", START_MINUTE + minute);
        let outcome = if minute == 2 { "Failed" } else { "Complete" };
        finish_job(&h, &name, outcome).await;
    }
    // The failed one went at once, the first successful one when the second finished.
    assert_eq!(
        job_names(&h).await,
        [format!("history-{}", START_MINUTE + 3)]
    );
    let now = status(&h, "history").await;
    assert!(now.active.is_empty());
    assert_eq!(now.last_successful_time, Some(Time(whole(h.now()))));
    let events = h.events().await;
    assert_eq!(
        events
            .iter()
            .filter(|(reason, _)| reason == "SuccessfulDelete")
            .map(|(_, message)| message.clone())
            .collect::<Vec<_>>(),
        [
            format!("Deleted job history-{}", START_MINUTE + 2),
            format!("Deleted job history-{}", START_MINUTE + 1),
        ]
    );
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn an_unknown_time_zone_stops_only_its_own_cron_job() {
    let mut h = Harness::new();
    start(&mut h);
    h.create(
        &CRON_JOBS,
        NS,
        &every_minute("lost", &json!({"timeZone": "Mars/Olympus_Mons"})),
    )
    .await;
    h.settle().await;
    h.create(
        &CRON_JOBS,
        NS,
        &every_minute("bad", &json!({"schedule": "not a schedule"})),
    )
    .await;
    h.create(
        &CRON_JOBS,
        NS,
        &every_minute("fine", &json!({"timeZone": "UTC"})),
    )
    .await;
    h.settle().await;
    h.advance(MINUTE).await;
    assert_eq!(job_names(&h).await, [format!("fine-{}", START_MINUTE + 1)]);
    let events = h.events().await;
    assert!(events.contains(&(
        "UnknownTimeZone".to_owned(),
        "invalid timeZone: \"Mars/Olympus_Mons\": unknown time zone Mars/Olympus_Mons".to_owned()
    )));
    assert!(events.contains(&(
        "UnparseableSchedule".to_owned(),
        "unparseable schedule: \"not a schedule\" : expected exactly 5 fields, found 3: [not a schedule]"
            .to_owned()
    )));
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn the_schedule_runs_in_the_time_zone_of_the_spec() {
    let mut h = Harness::new();
    start(&mut h);
    // The harness starts at 19:00 on New Year's Eve in New York.
    h.create(
        &CRON_JOBS,
        NS,
        &every_minute(
            "zoned",
            &json!({"schedule": "30 19 * * *", "timeZone": NEW_YORK}),
        ),
    )
    .await;
    h.settle().await;
    h.advance(29 * MINUTE).await;
    assert!(job_names(&h).await.is_empty());
    h.advance(MINUTE).await;
    let name = format!("zoned-{}", START_MINUTE + 30);
    assert_eq!(job_names(&h).await, [name.as_str()]);
    let job: Value = h.get(&JOBS, NS, &name).await;
    assert_eq!(
        job["metadata"]["annotations"][SCHEDULED_TIMESTAMP_ANNOTATION],
        "2025-12-31T19:30:00-05:00"
    );
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_missed_deadline_skips_the_run() {
    let mut h = Harness::new();
    h.create(
        &CRON_JOBS,
        NS,
        &every_minute(
            "late",
            &json!({"schedule": "1 * * * *", "startingDeadlineSeconds": 10}),
        ),
    )
    .await;
    h.settle().await;
    // The controller comes up half a minute after the only activation of this hour.
    h.advance(MINUTE + Duration::from_secs(30)).await;
    start(&mut h);
    h.settle().await;
    assert!(job_names(&h).await.is_empty());
    assert!(h.events().await.is_empty());

    let mut h = Harness::new();
    h.create(
        &CRON_JOBS,
        NS,
        &every_minute(
            "late",
            &json!({"schedule": "1 * * * *", "startingDeadlineSeconds": 200}),
        ),
    )
    .await;
    h.settle().await;
    h.advance(MINUTE + Duration::from_secs(30)).await;
    start(&mut h);
    h.settle().await;
    assert_eq!(job_names(&h).await, [format!("late-{}", START_MINUTE + 1)]);
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn jobs_that_vanish_or_appear_are_reported() {
    let mut h = Harness::new();
    start(&mut h);
    let cron_job = h
        .create(&CRON_JOBS, NS, &every_minute("watched", &json!({})))
        .await;
    h.settle().await;
    h.advance(MINUTE).await;
    let first = format!("watched-{}", START_MINUTE + 1);
    h.delete(&JOBS, NS, &first).await;
    h.settle().await;
    assert!(status(&h, "watched").await.active.is_empty());
    assert!(h.events().await.contains(&(
        "MissingJob".to_owned(),
        format!("Active job went missing: {first}")
    )));

    // A job someone else made in this CronJob's name.
    let stranger = json!({
        "apiVersion": "batch/v1",
        "kind": "Job",
        "metadata": {
            "name": "stranger",
            "namespace": NS,
            "ownerReferences": [{
                "apiVersion": "batch/v1",
                "kind": "CronJob",
                "name": "watched",
                "uid": &*cron_job.meta.uid,
                "controller": true,
            }],
        },
        "spec": job_spec(),
    });
    h.create(&JOBS, NS, &stranger).await;
    h.settle().await;
    assert!(h.events().await.contains(&(
        "UnexpectedJob".to_owned(),
        "Saw a job that the controller did not create or forgot: stranger".to_owned()
    )));
    assert!(status(&h, "watched").await.active.is_empty());
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_deleted_cron_job_is_forgotten() {
    let mut h = Harness::new();
    start(&mut h);
    h.create(&CRON_JOBS, NS, &every_minute("gone", &json!({})))
        .await;
    h.settle().await;
    h.advance(MINUTE).await;
    assert_eq!(job_names(&h).await.len(), 1);
    h.delete(&CRON_JOBS, NS, "gone").await;
    h.advance(3 * MINUTE).await;
    // The garbage collector removes the job; this controller starts no more.
    assert_eq!(job_names(&h).await.len(), 1);
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn the_delay_of_a_created_job_is_measured() {
    let measured = |suffix: &str| {
        let name = format!("cronjob_controller_job_creation_skew_duration_seconds_{suffix}");
        metric(&metrics::METRICS, &name, &[])
    };
    let (count, sum) = (measured("count"), measured("sum"));
    let mut h = Harness::new();
    h.create(
        &CRON_JOBS,
        NS,
        &every_minute("delayed", &json!({"schedule": "1 * * * *"})),
    )
    .await;
    h.advance(MINUTE + Duration::from_secs(30)).await;
    start(&mut h);
    h.settle().await;
    assert_eq!(job_names(&h).await.len(), 1);
    assert!(measured("count") >= count + 1.0);
    assert!(measured("sum") >= sum + 30.0);
    h.stop().await;
}
