use serde_json::{Value, json};
use v8s_api::ident::{GroupVersionResource, ResourceRef, ResourceScope};
use v8s_store::{Config, Memory, Store};

use super::*;
use crate::registry::{Registry, WriteOptions};

static CRONJOBS: GroupVersionResource =
    GroupVersionResource::from_static("batch", "v1", "cronjobs");

/// A cron job as it is stored: defaulted.
#[expect(clippy::needless_pass_by_value, reason = "keeps the tables readable")]
fn cronjob(spec: Value) -> Value {
    let mut object = json!({
        "metadata": {"name": "mycronjob", "namespace": "default"},
        "spec": {
            "schedule": "* * * * ?",
            "concurrencyPolicy": "Allow",
            "jobTemplate": {"spec": {"template": {"spec": {
                "restartPolicy": "OnFailure",
                "dnsPolicy": "ClusterFirst",
                "terminationGracePeriodSeconds": 30,
                "containers": [{
                    "name": "ctr",
                    "image": "image",
                    "imagePullPolicy": "IfNotPresent",
                    "terminationMessagePolicy": "File",
                }],
            }}}},
        },
    });
    for (key, value) in spec.as_object().unwrap() {
        object["spec"][key] = value.clone();
    }
    object
}

fn with_job_spec(key: &str, value: Value) -> Value {
    let mut object = cronjob(json!({}));
    object["spec"]["jobTemplate"]["spec"][key] = value;
    object
}

fn errors(object: &Value, old: Option<&Value>) -> Vec<String> {
    validate_spec(object, old)
        .iter()
        .map(ToString::to_string)
        .collect()
}

#[test]
fn create_accepts() {
    for (name, object) in [
        ("basic scheduled job", cronjob(json!({}))),
        (
            "non-standard scheduled",
            cronjob(json!({"schedule": "@hourly"})),
        ),
        (
            "time zone",
            cronjob(json!({"schedule": "0 * * * *", "timeZone": "UTC"})),
        ),
        ("every", cronjob(json!({"schedule": "@every 1h30m"}))),
        (
            "names and steps",
            cronjob(json!({"schedule": "*/5 0-6,22 1 JAN-mar mon"})),
        ),
    ] {
        let found = errors(&object, None);
        assert!(found.is_empty(), "{name}: {found:?}");
    }
}

#[test]
fn create_rejects() {
    let nonnegative = "must be greater than or equal to 0";
    let cases = [
        (
            cronjob(json!({"schedule": "error"})),
            "spec.schedule: Invalid value: \"error\": expected exactly 5 fields, found 1: [error]"
                .to_owned(),
        ),
        (
            cronjob(json!({"schedule": "0 * * * *", "timeZone": ""})),
            "spec.timeZone: Invalid value: \"\": timeZone must be nil or non-empty string"
                .to_owned(),
        ),
        (
            cronjob(json!({"schedule": ""})),
            "spec.schedule: Required value".to_owned(),
        ),
        (
            cronjob(json!({"schedule": "0 * * * *", "timeZone": " Europe/Rome"})),
            "spec.timeZone: Invalid value: \" Europe/Rome\": unknown time zone  Europe/Rome"
                .to_owned(),
        ),
        (
            cronjob(json!({"schedule": "0 * * * *", "timeZone": "Europe/InvalidRome"})),
            "spec.timeZone: Invalid value: \"Europe/InvalidRome\": unknown time zone \
             Europe/InvalidRome"
                .to_owned(),
        ),
        (
            cronjob(json!({"schedule": "0 * * * *", "timeZone": " "})),
            "spec.timeZone: Invalid value: \" \": unknown time zone  ".to_owned(),
        ),
        (
            cronjob(json!({"schedule": "0 * * * *", "timeZone": "Europe/Rome "})),
            "spec.timeZone: Invalid value: \"Europe/Rome \": unknown time zone Europe/Rome "
                .to_owned(),
        ),
        (
            cronjob(json!({"startingDeadlineSeconds": -1})),
            format!("spec.startingDeadlineSeconds: Invalid value: -1: {nonnegative}"),
        ),
        (
            cronjob(json!({"successfulJobsHistoryLimit": -1})),
            format!("spec.successfulJobsHistoryLimit: Invalid value: -1: {nonnegative}"),
        ),
        (
            cronjob(json!({"failedJobsHistoryLimit": -1})),
            format!("spec.failedJobsHistoryLimit: Invalid value: -1: {nonnegative}"),
        ),
        (
            cronjob(json!({"concurrencyPolicy": ""})),
            "spec.concurrencyPolicy: Required value".to_owned(),
        ),
        (
            cronjob(json!({"concurrencyPolicy": "Sometimes"})),
            "spec.concurrencyPolicy: Unsupported value: \"Sometimes\": supported values: \
             \"Allow\", \"Forbid\", \"Replace\""
                .to_owned(),
        ),
        (
            with_job_spec("parallelism", json!(-1)),
            format!("spec.jobTemplate.spec.parallelism: Invalid value: -1: {nonnegative}"),
        ),
        (
            with_job_spec("completions", json!(-1)),
            format!("spec.jobTemplate.spec.completions: Invalid value: -1: {nonnegative}"),
        ),
        (
            with_job_spec("activeDeadlineSeconds", json!(-1)),
            format!(
                "spec.jobTemplate.spec.activeDeadlineSeconds: Invalid value: -1: {nonnegative}"
            ),
        ),
        (
            with_job_spec("selector", json!({"matchLabels": {"a": "b"}})),
            "spec.jobTemplate.spec.selector: Invalid value: {\"matchLabels\":{\"a\":\"b\"}}: \
             `selector` will be auto-generated"
                .to_owned(),
        ),
        (
            with_job_spec("manualSelector", json!(true)),
            "spec.jobTemplate.spec.manualSelector: Unsupported value: true: supported values: \
             \"nil\", \"false\""
                .to_owned(),
        ),
        (
            with_job_spec("ttlSecondsAfterFinished", json!(-1)),
            format!(
                "spec.jobTemplate.spec.ttlSecondsAfterFinished: Invalid value: -1: {nonnegative}"
            ),
        ),
        (
            with_job_spec("backoffLimit", json!(-1)),
            format!("spec.jobTemplate.spec.backoffLimit: Invalid value: -1: {nonnegative}"),
        ),
    ];
    for (object, expected) in cases {
        assert_eq!(errors(&object, None), [expected]);
    }

    assert_eq!(
        errors(
            &cronjob(json!({"schedule": "0 * * * *", "timeZone": "LOCAL"})),
            None
        ),
        [
            "spec.timeZone: Invalid value: \"LOCAL\": timeZone must be an explicit time zone as \
             defined in https://www.iana.org/time-zones",
            "spec.timeZone: Invalid value: \"LOCAL\": unknown time zone LOCAL",
        ]
    );
    let mut always = cronjob(json!({}));
    always["spec"]["jobTemplate"]["spec"]["template"]["spec"]["restartPolicy"] = "Always".into();
    assert_eq!(
        errors(&always, None),
        [
            "spec.jobTemplate.spec.template.spec.restartPolicy: Required value: valid values: \
          \"OnFailure\", \"Never\""
        ]
    );
    let mut indexed = with_job_spec("completionMode", json!("Indexed"));
    indexed["spec"]["jobTemplate"]["spec"]["completions"] = 2.into();
    indexed["spec"]["jobTemplate"]["spec"]["backoffLimitPerIndex"] = (-1).into();
    assert_eq!(
        errors(&indexed, None),
        [format!(
            "spec.jobTemplate.spec.backoffLimitPerIndex: Invalid value: -1: {nonnegative}"
        )]
    );
}

#[test]
fn zone_in_schedule() {
    let path = Path::new("spec").child("schedule");
    let check = |schedule: &str, allowed: bool, zone: Option<&str>| -> Vec<String> {
        validate_schedule(schedule, allowed, zone, &path)
            .iter()
            .map(v8s_api::status::field::Error::body)
            .collect()
    };
    assert!(check("0 0 * * *", false, None).is_empty());
    assert!(check("0 0 * * *", false, Some("UTC")).is_empty());
    assert!(check("TZ=UTC 0 0 * * *", true, None).is_empty());
    assert!(check("CRON_TZ=UTC 0 0 * * *", true, None).is_empty());
    assert_eq!(
        check("TZ=UTC 0 0 * * *", false, None),
        [
            "Invalid value: \"TZ=UTC 0 0 * * *\": cannot use TZ or CRON_TZ in schedule, use \
          timeZone field instead"
        ]
    );
    assert_eq!(
        check("TZ=UTC 0 0 * * *", true, Some("UTC")),
        [
            "Invalid value: \"TZ=UTC 0 0 * * *\": cannot use both timeZone field and TZ or CRON_TZ \
          in schedule"
        ]
    );
    for schedule in ["TZ=0", "TZ=", "CRON_TZ=UTC", "TZ=Invalid/Timezone"] {
        let found = check(schedule, false, None);
        assert!(found[0].contains("invalid schedule format"), "{found:?}");
    }

    let old = cronjob(json!({"schedule": "TZ=UTC 0 0 * * *"}));
    let same = errors(&old, Some(&old));
    assert!(same.is_empty(), "{same:?}");
    let with_field = cronjob(json!({"schedule": "TZ=UTC 0 0 * * *", "timeZone": "UTC"}));
    assert_eq!(errors(&with_field, Some(&old)).len(), 1);
}

#[test]
fn schedules() {
    for good in [
        "* * * * *",
        "? ? ? ? ?",
        "0 0 1 1 0",
        "59 23 31 12 6",
        "*/15 * * * *",
        "5/15 * * * *",
        "0-30/5 * * * *",
        "0,15,,30 * * * *",
        "0 0 * dec SAT",
        "@yearly",
        "@annually",
        "@monthly",
        "@weekly",
        "@daily",
        "@midnight",
        "@hourly",
        "@every 5m",
        "@every 1.5h",
        "@every 0",
        "  0   0 * * *  ",
    ] {
        assert_eq!(schedule::parse(good), Ok(()), "{good}");
    }
    for (bad, expected) in [
        ("", "empty spec string"),
        ("* * * *", "expected exactly 5 fields, found 4: [* * * *]"),
        (
            "* * * * * *",
            "expected exactly 5 fields, found 6: [* * * * * *]",
        ),
        ("60 * * * *", "end of range (60) above maximum (59): 60"),
        ("* 24 * * *", "end of range (24) above maximum (23): 24"),
        ("* * 0 * *", "beginning of range (0) below minimum (1): 0"),
        ("* * * 13 *", "end of range (13) above maximum (12): 13"),
        ("* * * * 7", "end of range (7) above maximum (6): 7"),
        (
            "5-1 * * * *",
            "beginning of range (5) beyond end of range (1): 5-1",
        ),
        ("1-2-3 * * * *", "too many hyphens: 1-2-3"),
        ("1/2/3 * * * *", "too many slashes: 1/2/3"),
        (
            "*/0 * * * *",
            "step of range should be a positive number: */0",
        ),
        (
            "a * * * *",
            "failed to parse int from a: strconv.Atoi: parsing \"a\": invalid syntax",
        ),
        (
            "-1 * * * *",
            "failed to parse int from : strconv.Atoi: parsing \"\": invalid syntax",
        ),
        ("*/-1 * * * *", "negative number (-1) not allowed: */-1"),
        (
            "* * * jan-xyz *",
            "failed to parse int from xyz: strconv.Atoi: parsing \"xyz\": invalid syntax",
        ),
        ("@reboot", "unrecognized descriptor: @reboot"),
        (
            "@every soon",
            "failed to parse duration @every soon: time: invalid duration \"soon\"",
        ),
        (
            "@every 5",
            "failed to parse duration @every 5: time: missing unit in duration \"5\"",
        ),
        (
            "@every 5d",
            "failed to parse duration @every 5d: time: unknown unit \"d\" in duration \"5d\"",
        ),
        (
            "TZ=Nowhere/Land 0 0 * * *",
            "provided bad location Nowhere/Land: unknown time zone Nowhere/Land",
        ),
    ] {
        assert_eq!(schedule::parse(bad), Err(expected.to_owned()), "{bad}");
    }
}

#[test]
fn zones_come_from_the_zone_database() {
    let directory = std::env::temp_dir().join(format!("v8s-zones-{}", std::process::id()));
    std::fs::create_dir_all(directory.join("Europe")).unwrap();
    std::fs::write(directory.join("Europe/Rome"), b"TZif2....").unwrap();
    std::fs::write(directory.join("Europe/Text"), b"not a zone").unwrap();
    let load = |name: &str| schedule::load_location_from(name, std::iter::once(directory.clone()));
    assert_eq!(load("Europe/Rome"), Ok(()));
    assert_eq!(load("UTC"), Ok(()));
    assert_eq!(
        load("Europe/Text"),
        Err("unknown time zone Europe/Text".to_owned())
    );
    assert_eq!(
        load("Europe/Nowhere"),
        Err("unknown time zone Europe/Nowhere".to_owned())
    );
    assert_eq!(
        load("../etc/passwd"),
        Err("time: invalid location name".to_owned())
    );
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn row() {
    let mut object = cronjob(json!({"suspend": false, "timeZone": "UTC"}));
    object["status"] = json!({"active": [{"name": "a"}, {"name": "b"}]});
    assert_eq!(
        CronJob.cells(&object),
        [
            json!("* * * * ?"),
            json!("UTC"),
            json!("False"),
            json!(2),
            json!("<none>"),
            json!("ctr"),
            json!("image"),
            json!("<none>"),
        ]
    );
    let bare = CronJob.cells(&cronjob(json!({})));
    assert_eq!(bare[1..4], [json!("<none>"), json!("<unset>"), json!(0)]);
}

#[tokio::test]
async fn create_and_update_through_the_registry() {
    let config = Registry::store_config(Config::default());
    let registry = Registry::new(Store::open(Box::new(Memory::new()), config).unwrap());
    registry.bootstrap().await.unwrap();
    let user = crate::registry::system_user("test");
    let scope = ResourceScope::namespaced(CRONJOBS.clone(), "default");
    let target = ResourceRef::namespaced(CRONJOBS.clone(), "default", "nightly");
    let write = WriteOptions::default();
    let parse = |bytes: &[u8]| -> Value { serde_json::from_slice(bytes).unwrap() };
    let body = |name: &str, schedule: &str| {
        json!({
            "metadata": {"name": name},
            "spec": {
                "schedule": schedule,
                "jobTemplate": {"spec": {"template": {"spec": {
                    "restartPolicy": "OnFailure",
                    "containers": [{"name": "c", "image": "busybox"}],
                }}}},
            },
            "status": {"lastScheduleTime": "2026-01-01T00:00:00Z"},
        })
    };

    let created = registry
        .create(
            &user,
            &scope,
            body("nightly", "0 3 * * *").to_string().as_bytes(),
            &write,
        )
        .await
        .unwrap();
    let created = parse(&created.object);
    assert_eq!(created["metadata"]["generation"], 1);
    assert!(created.get("status").is_none());
    let spec = &created["spec"];
    assert_eq!(spec["concurrencyPolicy"], "Allow");
    assert_eq!(spec["suspend"], false);
    assert_eq!(spec["successfulJobsHistoryLimit"], 3);
    assert_eq!(spec["failedJobsHistoryLimit"], 1);
    let job_spec = &spec["jobTemplate"]["spec"];
    assert_eq!(job_spec["template"]["spec"]["dnsPolicy"], "ClusterFirst");
    assert!(job_spec.get("completions").is_none());

    for (name, schedule, expected) in [
        (
            "bad".to_owned(),
            "0 3 * *",
            "spec.schedule: Invalid value: \"0 3 * *\": expected exactly 5 fields, found 4: [0 3 \
             * *]",
        ),
        (
            "a".repeat(53),
            "0 3 * * *",
            "metadata.name: Invalid value: \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\": \
             must be no more than 52 characters",
        ),
    ] {
        let error = registry
            .create(
                &user,
                &scope,
                body(&name, schedule).to_string().as_bytes(),
                &write,
            )
            .await
            .unwrap_err();
        assert_eq!(error.code, 422);
        assert!(error.message.contains(expected), "{}", error.message);
    }

    let mut status = created.clone();
    status["spec"]["schedule"] = "nonsense".into();
    status["status"] = json!({"lastScheduleTime": "2026-01-01T03:00:00Z"});
    let updated = registry
        .update(
            &user,
            &target.clone().subresource("status"),
            status.to_string().as_bytes(),
            &write,
        )
        .await
        .unwrap();
    let updated = parse(&updated.object);
    assert_eq!(updated["spec"]["schedule"], "0 3 * * *");
    assert_eq!(updated["metadata"]["generation"], 1);

    let mut changed = updated.clone();
    changed["spec"]["schedule"] = "@daily".into();
    changed["spec"]["suspend"] = true.into();
    let changed = registry
        .update(&user, &target, changed.to_string().as_bytes(), &write)
        .await
        .unwrap();
    let changed = parse(&changed.object);
    assert_eq!(changed["metadata"]["generation"], 2);
    assert_eq!(
        changed["status"]["lastScheduleTime"],
        "2026-01-01T03:00:00Z"
    );

    let mut zoned = changed.clone();
    zoned["spec"]["schedule"] = "TZ=UTC 0 3 * * *".into();
    let error = registry
        .update(&user, &target, zoned.to_string().as_bytes(), &write)
        .await
        .unwrap_err();
    assert!(
        error
            .message
            .contains("cannot use TZ or CRON_TZ in schedule, use timeZone field instead"),
        "{}",
        error.message
    );
}
