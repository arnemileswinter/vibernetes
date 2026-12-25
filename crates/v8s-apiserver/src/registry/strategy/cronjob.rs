//! CronJob: the schedule and time zone a job template runs on.

mod schedule;
#[cfg(test)]
mod tests;

use v8s_api::status::field::{BadValue, Error, ErrorList, Path};
use v8s_api::time::Time;
use v8s_api::value::Value;

use super::access::{
    at, boolean, child_mut, default_to, existing_mut, field, int, is_true, list, opt_string,
    remove, string,
};
use super::apimachinery::{self, nonnegative};
use super::job;
use super::podspec::{self, Options};
use super::{AGE_COLUMN, Column, Context, Generation, NAME_COLUMN, Strategy, human_duration};

pub struct CronJob;

/// The controller appends `-<timestamp>` to name each job, and a job name is a label.
const MAX_NAME_LENGTH: usize = 63 - 11;
const CONCURRENCY_POLICIES: [&str; 3] = ["Allow", "Forbid", "Replace"];

const COLUMNS: [Column; 10] = [
    NAME_COLUMN,
    Column::new(
        "Schedule",
        "string",
        "schedule is the schedule in Cron format, see https://en.wikipedia.org/wiki/Cron.",
    ),
    Column::new(
        "Timezone",
        "string",
        "timeZone is the time zone name for the given schedule, see \
         https://en.wikipedia.org/wiki/List_of_tz_database_time_zones. If not specified, this \
         will default to the time zone of the kube-controller-manager process. The set of valid \
         time zone names and the time zone offset is loaded from the system-wide time zone \
         database by the API server during CronJob validation and the controller manager during \
         execution. If no system-wide time zone database can be found a bundled version of the \
         database is used instead. If the time zone name becomes invalid during the lifetime of \
         a CronJob or due to a change in host configuration, the controller will stop creating \
         new new Jobs and will create a system event with the reason UnknownTimeZone. More \
         information can be found in \
         https://kubernetes.io/docs/concepts/workloads/controllers/cron-jobs/#time-zones",
    ),
    Column::new(
        "Suspend",
        "boolean",
        "suspend is a flag that tells the controller to suspend subsequent executions, it does \
         not apply to already started executions.  Defaults to false.",
    ),
    Column::new(
        "Active",
        "integer",
        "A list of pointers to currently running jobs.",
    ),
    Column::new(
        "Last Schedule",
        "string",
        "Information when was the last time the job was successfully scheduled.",
    ),
    AGE_COLUMN,
    Column::new(
        "Containers",
        "string",
        "Names of each container in the template.",
    )
    .wide(),
    Column::new(
        "Images",
        "string",
        "Images referenced by each container in the template.",
    )
    .wide(),
    Column::new("Selector", "string", job::SELECTOR_DESCRIPTION).wide(),
];

fn spec(object: &Value) -> &Value {
    object.get("spec").unwrap_or(&Value::Null)
}

fn set_defaults(object: &mut Value, old: Option<&Value>) {
    let Some(spec) = child_mut(object, "spec") else {
        return;
    };
    if string(spec, "concurrencyPolicy").is_empty() {
        super::access::set(spec, "concurrencyPolicy", "Allow");
    }
    default_to(spec, "suspend", false);
    default_to(spec, "successfulJobsHistoryLimit", 3);
    default_to(spec, "failedJobsHistoryLimit", 1);
    if let Some(job_spec) =
        existing_mut(spec, "jobTemplate").and_then(|template| existing_mut(template, "spec"))
    {
        job::set_spec_defaults(
            job_spec,
            old.and_then(|old| at(old, "spec/jobTemplate/spec")),
        );
    }
}

fn drop_disabled_fields(object: &mut Value, old: Option<&Value>) {
    if let Some(job_spec) = existing_mut(object, "spec")
        .and_then(|spec| existing_mut(spec, "jobTemplate"))
        .and_then(|template| existing_mut(template, "spec"))
    {
        job::drop_disabled_fields(
            job_spec,
            old.and_then(|old| at(old, "spec/jobTemplate/spec")),
        );
    }
}

fn validate_schedule(
    schedule: &str,
    allow_zone_in_schedule: bool,
    time_zone: Option<&str>,
    path: &Path,
) -> ErrorList {
    let mut errors = ErrorList::new();
    if let Err(error) = schedule::parse(schedule) {
        errors.push(Error::invalid(path, schedule, error));
    }
    let names_zone = schedule.contains("TZ");
    if allow_zone_in_schedule && names_zone && time_zone.is_some() {
        errors.push(Error::invalid(
            path,
            schedule,
            "cannot use both timeZone field and TZ or CRON_TZ in schedule",
        ));
    } else if !allow_zone_in_schedule && names_zone {
        errors.push(Error::invalid(
            path,
            schedule,
            "cannot use TZ or CRON_TZ in schedule, use timeZone field instead",
        ));
    }
    errors
}

fn validate_time_zone(time_zone: &str, path: &Path) -> ErrorList {
    if time_zone.is_empty() {
        return Error::invalid(path, time_zone, "timeZone must be nil or non-empty string").into();
    }
    let well_formed = |part: &str| {
        (1..=14).contains(&part.len())
            && part != "."
            && part != ".."
            && !part.starts_with('-')
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".-_+".contains(&b))
    };
    if !time_zone.split('/').all(well_formed) {
        return Error::invalid(path, time_zone, format!("unknown time zone {time_zone}")).into();
    }
    let mut errors = ErrorList::new();
    if time_zone.eq_ignore_ascii_case("Local") {
        errors.push(Error::invalid(
            path,
            time_zone,
            "timeZone must be an explicit time zone as defined in \
             https://www.iana.org/time-zones",
        ));
    }
    if let Err(error) = schedule::check_time_zone(time_zone) {
        errors.push(Error::invalid(path, time_zone, error));
    }
    errors
}

fn validate_job_template(template: &Value, old: Option<&Value>, path: &Path) -> ErrorList {
    let job_spec = template.get("spec").unwrap_or(&Value::Null);
    let options = Options::for_template(
        field(job_spec, "template"),
        old.and_then(|old| at(old, "spec/template")),
    );
    let spec_path = path.child("spec");
    let mut errors = job::validate_spec_fields(job_spec, &spec_path, &options);
    errors.append(job::validate_delegation_annotations(
        template.get("metadata").unwrap_or(&Value::Null),
        old.map(|old| old.get("metadata").unwrap_or(&Value::Null)),
        &path.child("metadata").child("annotations"),
    ));
    if let Some(selector) = field(job_spec, "selector") {
        errors.push(Error::invalid(
            &spec_path.child("selector"),
            BadValue::Json(selector.clone()),
            "`selector` will be auto-generated",
        ));
    }
    if is_true(job_spec, "manualSelector") {
        errors.push(Error::not_supported(
            &spec_path.child("manualSelector"),
            true,
            &["nil", "false"],
        ));
    }
    errors
}

fn validate_spec(object: &Value, old: Option<&Value>) -> ErrorList {
    let path = Path::new("spec");
    let spec = spec(object);
    let old_spec = old.map(self::spec);
    let mut errors = ErrorList::new();
    let time_zone = opt_string(spec, "timeZone");
    let schedule = string(spec, "schedule");
    if !schedule.is_empty() {
        let zone_was_in_schedule =
            old_spec.is_some_and(|old| string(old, "schedule").contains("TZ"));
        errors.append(validate_schedule(
            schedule,
            zone_was_in_schedule,
            time_zone,
            &path.child("schedule"),
        ));
    }
    if let Some(deadline) = int(spec, "startingDeadlineSeconds") {
        errors.append(nonnegative(
            deadline,
            &path.child("startingDeadlineSeconds"),
        ));
    }
    if let Some(time_zone) = time_zone
        && old_spec.is_none_or(|old| opt_string(old, "timeZone") != Some(time_zone))
    {
        errors.append(validate_time_zone(time_zone, &path.child("timeZone")));
    }
    let policy = string(spec, "concurrencyPolicy");
    if policy.is_empty() {
        errors.push(Error::required(&path.child("concurrencyPolicy"), ""));
    } else if !CONCURRENCY_POLICIES.contains(&policy) {
        errors.push(Error::not_supported(
            &path.child("concurrencyPolicy"),
            policy,
            &CONCURRENCY_POLICIES,
        ));
    }
    errors.append(validate_job_template(
        field(spec, "jobTemplate").unwrap_or(&Value::Null),
        old_spec.and_then(|old| field(old, "jobTemplate")),
        &path.child("jobTemplate"),
    ));
    for key in ["successfulJobsHistoryLimit", "failedJobsHistoryLimit"] {
        if let Some(limit) = int(spec, key) {
            errors.append(nonnegative(limit, &path.child(key)));
        }
    }
    if schedule.is_empty() {
        errors.push(Error::required(&path.child("schedule"), ""));
    }
    errors
}

impl Strategy for CronJob {
    fn generation(&self) -> Generation {
        Generation::Spec
    }

    fn columns(&self) -> &'static [Column] {
        &COLUMNS
    }

    fn cells(&self, object: &Value) -> Vec<Value> {
        let spec = spec(object);
        let status = object.get("status").unwrap_or(&Value::Null);
        let last_schedule = string(status, "lastScheduleTime")
            .parse::<Time>()
            .map_or_else(
                |_| "<none>".to_owned(),
                |at| human_duration(crate::registry::now().unix() - at.unix()),
            );
        let suspend = boolean(spec, "suspend").map_or_else(
            || "<unset>".to_owned(),
            |suspend| if suspend { "True" } else { "False" }.to_owned(),
        );
        let job_spec = at(object, "spec/jobTemplate/spec").unwrap_or(&Value::Null);
        let (names, images) =
            podspec::container_cells(field(job_spec, "template").unwrap_or(&Value::Null));
        vec![
            string(spec, "schedule").into(),
            opt_string(spec, "timeZone").unwrap_or("<none>").into(),
            suspend.into(),
            list(status, "active").len().into(),
            last_schedule.into(),
            names.into(),
            images.into(),
            apimachinery::format_label_selector(field(job_spec, "selector")).into(),
        ]
    }

    fn prepare_for_create(&self, _ctx: &Context<'_>, object: &mut Value) {
        remove(object, "status");
        set_defaults(object, None);
        drop_disabled_fields(object, None);
    }

    fn prepare_for_update(&self, ctx: &Context<'_>, object: &mut Value, old: &Value) {
        if ctx.subresource == Some("status") {
            return;
        }
        set_defaults(object, Some(old));
        drop_disabled_fields(object, Some(old));
    }

    fn validate(&self, _ctx: &Context<'_>, object: &Value) -> ErrorList {
        let mut errors = validate_spec(object, None);
        let name = at(object, "metadata/name")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if name.len() > MAX_NAME_LENGTH {
            errors.push(Error::invalid(
                &Path::new("metadata").child("name"),
                name,
                "must be no more than 52 characters",
            ));
        }
        errors
    }

    fn validate_update(&self, ctx: &Context<'_>, object: &Value, old: &Value) -> ErrorList {
        if ctx.subresource == Some("status") {
            return ErrorList::new();
        }
        validate_spec(object, Some(old))
    }
}
