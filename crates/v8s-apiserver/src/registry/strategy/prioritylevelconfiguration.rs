use serde_json::json;
use v8s_api::status::field::{BadValue, Error, ErrorList, Path};
use v8s_api::value::Value;

use super::access::{default_to, existing_mut, field, int, map, remove, string};
use super::flowcontrol::{CATCH_ALL, EXEMPT, bootstrap_object, semantic, validate_status};
use super::{AGE_COLUMN, Column, Context, NAME_COLUMN, Strategy};

const TYPES: [&str; 2] = ["Exempt", "Limited"];
const LIMIT_RESPONSES: [&str; 2] = ["Queue", "Reject"];
const MAX_QUEUES: i64 = 10_000_000;
const MAX_HASH_BITS: f64 = 60.0;
const ZERO_SHARES_ANNOTATION: &str = "flowcontrol.k8s.io/v1beta3-preserve-zero-concurrency-shares";
const DEFAULT_SHARES: i64 = 30;
const DEFAULT_HAND_SIZE: i64 = 8;
const DEFAULT_QUEUES: i64 = 64;
const DEFAULT_QUEUE_LENGTH_LIMIT: i64 = 50;

pub struct PriorityLevelConfiguration;

fn spec(object: &Value) -> &Value {
    object.get("spec").unwrap_or(&Value::Null)
}

/// The bits of hash a hand of `hand` cards dealt from `deck` consumes.
fn required_entropy_bits(deck: i64, hand: i64) -> f64 {
    #[expect(clippy::cast_precision_loss, reason = "both are at most ten million")]
    let (deck, hand) = (deck as f64, hand as f64);
    (deck.log2() * hand).ceil()
}

fn validate_queuing(queuing: &Value, path: &Path) -> ErrorList {
    let mut errors = ErrorList::new();
    let value = |key| int(queuing, key).unwrap_or_default();
    let (length, queues, hand) = (
        value("queueLengthLimit"),
        value("queues"),
        value("handSize"),
    );
    if length <= 0 {
        errors.push(Error::invalid(
            &path.child("queueLengthLimit"),
            length,
            "must be positive",
        ));
    }
    if queues <= 0 {
        errors.push(Error::invalid(
            &path.child("queues"),
            queues,
            "must be positive",
        ));
    } else if queues > MAX_QUEUES {
        let detail = format!("must not be greater than {MAX_QUEUES}");
        errors.push(Error::invalid(&path.child("queues"), queues, detail));
    }
    let hand_path = path.child("handSize");
    if hand <= 0 {
        errors.push(Error::invalid(&hand_path, hand, "must be positive"));
    } else if hand > queues {
        let detail = format!("should not be greater than queues ({queues})");
        errors.push(Error::invalid(&hand_path, hand, detail));
    } else if required_entropy_bits(queues, hand) > MAX_HASH_BITS {
        let detail = format!(
            "required entropy bits of deckSize {queues} and handSize {hand} should not be \
             greater than {MAX_HASH_BITS}"
        );
        errors.push(Error::invalid(&hand_path, hand, detail));
    }
    errors
}

fn validate_limit_response(response: &Value, path: &Path) -> ErrorList {
    let queuing = field(response, "queuing");
    let queuing_path = path.child("queuing");
    match string(response, "type") {
        "Reject" => match queuing {
            Some(_) => Error::forbidden(
                &queuing_path,
                "must be nil if limited.limitResponse.type is not Limited",
            )
            .into(),
            None => ErrorList::new(),
        },
        "Queue" => match queuing {
            Some(queuing) => validate_queuing(queuing, &queuing_path),
            None => Error::required(
                &queuing_path,
                "must not be empty if limited.limitResponse.type is Limited",
            )
            .into(),
        },
        "" => Error::required(&path.child("type"), "").into(),
        other => Error::not_supported(&path.child("type"), other, &LIMIT_RESPONSES).into(),
    }
}

fn lendable_percent_error(config: &Value, path: &Path) -> Option<Error> {
    let percent = int(config, "lendablePercent")?;
    (!(0..=100).contains(&percent)).then(|| {
        let detail = "must be between 0 and 100, inclusive";
        Error::invalid(&path.child("lendablePercent"), percent, detail)
    })
}

fn shares_error(config: &Value, path: &Path) -> Option<Error> {
    let shares = int(config, "nominalConcurrencyShares")?;
    (shares < 0).then(|| {
        let path = path.child("nominalConcurrencyShares");
        Error::invalid(&path, shares, "must be a non-negative integer")
    })
}

fn validate_limited(limited: &Value, path: &Path) -> ErrorList {
    let mut errors = ErrorList::new();
    errors.append(shares_error(limited, path).into_iter().collect());
    let response = limited.get("limitResponse").unwrap_or(&Value::Null);
    errors.append(validate_limit_response(
        response,
        &path.child("limitResponse"),
    ));
    errors.append(lendable_percent_error(limited, path).into_iter().collect());
    if let Some(percent) = int(limited, "borrowingLimitPercent")
        && percent < 0
    {
        let detail = "if specified, must be a non-negative integer";
        errors.push(Error::invalid(
            &path.child("borrowingLimitPercent"),
            percent,
            detail,
        ));
    }
    errors
}

fn validate_spec(name: &str, spec: &Value) -> ErrorList {
    let path = Path::new("spec");
    let mut errors = ErrorList::new();
    let kind = string(spec, "type");
    if (name == EXEMPT) != (kind == "Exempt") {
        let detail = "must be 'Exempt' if and only if `name` is 'exempt'";
        errors.push(Error::invalid(&path.child("type"), kind, detail));
    }
    let (limited, exempt) = (field(spec, "limited"), field(spec, "exempt"));
    match kind {
        "Exempt" => {
            if limited.is_some() {
                let detail = "must be nil if the type is not Limited";
                errors.push(Error::forbidden(&path.child("limited"), detail));
            }
            if let Some(exempt) = exempt {
                let path = path.child("exempt");
                errors.append(shares_error(exempt, &path).into_iter().collect());
                errors.append(lendable_percent_error(exempt, &path).into_iter().collect());
            }
        }
        "Limited" => {
            if exempt.is_some() {
                let detail = "must be nil if the type is Limited";
                errors.push(Error::forbidden(&path.child("exempt"), detail));
            }
            match limited {
                Some(limited) => errors.append(validate_limited(limited, &path.child("limited"))),
                None => {
                    let detail = "must not be empty when type is Limited";
                    errors.push(Error::required(&path.child("limited"), detail));
                }
            }
        }
        "" => errors.push(Error::required(&path.child("type"), "")),
        other => errors.push(Error::not_supported(&path.child("type"), other, &TYPES)),
    }
    errors
}

/// The mandatory levels keep their fixed spec; `exempt` may tune its `exempt` member.
fn validate_mandatory(name: &str, spec: &Value) -> Option<Error> {
    let (_, fixed) = mandatory().into_iter().find(|(fixed, _)| *fixed == name)?;
    let (mut want, mut have) = (semantic(&fixed), semantic(spec));
    let detail = if name == EXEMPT {
        remove(&mut want, "exempt");
        remove(&mut have, "exempt");
        format!("spec of '{name}' except the 'spec.exempt' field must equal the fixed value")
    } else {
        format!("spec of '{name}' must equal the fixed value")
    };
    (want != have).then(|| Error::invalid(&Path::new("spec"), BadValue::Json(spec.clone()), detail))
}

fn validate(object: &Value) -> ErrorList {
    let metadata = object.get("metadata").unwrap_or(&Value::Null);
    let name = string(metadata, "name");
    let mut errors = ErrorList::new();
    if map(metadata, "annotations").contains_key(ZERO_SHARES_ANNOTATION) {
        errors.push(Error::forbidden(
            &Path::new("metadata").child("annotations"),
            format!("annotation '{ZERO_SHARES_ANNOTATION}' is forbidden"),
        ));
    }
    errors.append(validate_spec(name, spec(object)));
    errors.append(validate_mandatory(name, spec(object)).into_iter().collect());
    errors.append(validate_status(object));
    errors
}

fn default_when_zero(object: &mut Value, key: &str, value: i64) {
    if int(object, key).unwrap_or_default() == 0 {
        object[key] = value.into();
    }
}

fn set_defaults(object: &mut Value) {
    let Some(spec) = existing_mut(object, "spec") else {
        return;
    };
    if let Some(exempt) = existing_mut(spec, "exempt") {
        default_to(exempt, "nominalConcurrencyShares", 0);
        default_to(exempt, "lendablePercent", 0);
    }
    if let Some(limited) = existing_mut(spec, "limited") {
        default_to(limited, "nominalConcurrencyShares", DEFAULT_SHARES);
        default_to(limited, "lendablePercent", 0);
        if let Some(queuing) =
            existing_mut(limited, "limitResponse").and_then(|r| existing_mut(r, "queuing"))
        {
            default_when_zero(queuing, "handSize", DEFAULT_HAND_SIZE);
            default_when_zero(queuing, "queues", DEFAULT_QUEUES);
            default_when_zero(queuing, "queueLengthLimit", DEFAULT_QUEUE_LENGTH_LIMIT);
        }
    }
}

fn queuing_level(shares: i64, lendable: i64, queues: i64, hand: i64) -> Value {
    json!({
        "type": "Limited",
        "limited": {
            "nominalConcurrencyShares": shares,
            "lendablePercent": lendable,
            "limitResponse": {
                "type": "Queue",
                "queuing": {"queues": queues, "handSize": hand, "queueLengthLimit": 50},
            },
        },
    })
}

/// The levels the server cannot work without, by name.
fn mandatory() -> [(&'static str, Value); 2] {
    [
        (
            CATCH_ALL,
            json!({
                "type": "Limited",
                "limited": {
                    "nominalConcurrencyShares": 5,
                    "lendablePercent": 0,
                    "limitResponse": {"type": "Reject"},
                },
            }),
        ),
        (
            EXEMPT,
            json!({
                "type": "Exempt",
                "exempt": {"nominalConcurrencyShares": 0, "lendablePercent": 0},
            }),
        ),
    ]
}

/// The levels a new cluster starts with, by name. These may be changed.
fn suggested() -> [(&'static str, Value); 6] {
    [
        ("system", queuing_level(30, 33, 64, 6)),
        ("node-high", queuing_level(40, 25, 64, 6)),
        ("leader-election", queuing_level(10, 0, 16, 4)),
        ("workload-high", queuing_level(40, 50, 128, 6)),
        ("workload-low", queuing_level(100, 90, 128, 6)),
        ("global-default", queuing_level(20, 50, 128, 6)),
    ]
}

/// The PriorityLevelConfigurations a new cluster starts with.
pub(super) fn bootstrap_objects() -> Vec<Value> {
    mandatory()
        .into_iter()
        .chain(suggested())
        .map(|(name, spec)| bootstrap_object("PriorityLevelConfiguration", name, spec))
        .collect()
}

impl Strategy for PriorityLevelConfiguration {
    fn columns(&self) -> &'static [Column] {
        const COLUMNS: [Column; 7] = [
            NAME_COLUMN,
            Column::new(
                "Type",
                "string",
                "`type` indicates whether this priority level is subject to limitation on \
                 request execution.  A value of `\"Exempt\"` means that requests of this \
                 priority level are not subject to a limit (and thus are never queued) and do \
                 not detract from the capacity made available to other priority levels.  A \
                 value of `\"Limited\"` means that (a) requests of this priority level _are_ \
                 subject to limits and (b) some of the server's limited capacity is made \
                 available exclusively to this priority level. Required.",
            ),
            Column::new(
                "NominalConcurrencyShares",
                "string",
                "`nominalConcurrencyShares` (NCS) contributes to the computation of the \
                 NominalConcurrencyLimit (NominalCL) of this level.",
            ),
            Column::new(
                "Queues",
                "string",
                "`queues` is the number of queues for this priority level.",
            ),
            Column::new(
                "HandSize",
                "string",
                "`handSize` is a small positive number that configures the shuffle sharding \
                 of requests into queues.",
            ),
            Column::new(
                "QueueLengthLimit",
                "string",
                "`queueLengthLimit` is the maximum number of requests allowed to be waiting \
                 in a given queue of this priority level at a time; excess requests are \
                 rejected.",
            ),
            AGE_COLUMN,
        ];
        &COLUMNS
    }

    fn cells(&self, object: &Value) -> Vec<Value> {
        let spec = spec(object);
        let limited = field(spec, "limited");
        let queuing = limited.and_then(|limited| limited.pointer("/limitResponse/queuing"));
        let cell = |of: Option<&Value>, key| {
            of.and_then(|of| int(of, key))
                .map_or_else(|| "<none>".into(), Value::from)
        };
        vec![
            string(spec, "type").into(),
            limited.map_or_else(
                || "<none>".into(),
                |l| {
                    int(l, "nominalConcurrencyShares")
                        .unwrap_or_default()
                        .into()
                },
            ),
            cell(queuing, "queues"),
            cell(queuing, "handSize"),
            cell(queuing, "queueLengthLimit"),
        ]
    }

    fn prepare_for_create(&self, _ctx: &Context<'_>, object: &mut Value) {
        remove(object, "status");
        set_defaults(object);
    }

    fn prepare_for_update(&self, _ctx: &Context<'_>, object: &mut Value, _old: &Value) {
        set_defaults(object);
    }

    fn validate(&self, _ctx: &Context<'_>, object: &Value) -> ErrorList {
        validate(object)
    }

    fn validate_update(&self, ctx: &Context<'_>, object: &Value, _old: &Value) -> ErrorList {
        match ctx.subresource {
            Some("status") => validate_status(object),
            _ => validate(object),
        }
    }
}

#[cfg(test)]
mod tests {
    use v8s_api::ident::{GroupVersionResource, ResourceScope};
    use v8s_store::{Config, Memory, Store};

    use super::*;
    use crate::registry::{Registry, WriteOptions, system_user};

    const QUEUING: &str = "spec.limited.limitResponse.queuing";

    #[allow(
        clippy::needless_pass_by_value,
        reason = "the JSON built here borrows it"
    )]
    fn level(name: &str, spec: Value) -> Value {
        json!({"metadata": {"name": name}, "spec": spec})
    }

    #[allow(
        clippy::needless_pass_by_value,
        reason = "the JSON built here borrows it"
    )]
    fn limited(response: Value) -> Value {
        level(
            "system-foo",
            json!({
                "type": "Limited",
                "limited": {"nominalConcurrencyShares": 100, "limitResponse": response},
            }),
        )
    }

    fn queuing(queues: i64, hand: i64) -> Value {
        limited(json!({
            "type": "Queue",
            "queuing": {"queues": queues, "handSize": hand, "queueLengthLimit": 100},
        }))
    }

    fn texts(object: &Value) -> Vec<String> {
        validate(object).iter().map(ToString::to_string).collect()
    }

    fn fixed_spec(name: &str, spec: &Value, detail: &str) -> String {
        format!("spec: Invalid value: {spec}: spec of '{name}' {detail}")
    }

    #[test]
    fn validation_table() {
        const EXCEPT: &str = "except the 'spec.exempt' field must equal the fixed value";
        let reject = json!({
            "type": "Limited",
            "limited": {"nominalConcurrencyShares": 42, "limitResponse": {"type": "Reject"}},
        });
        let exempt_with = |shares: i64, lendable: i64| {
            json!({
                "type": "Exempt",
                "exempt": {"nominalConcurrencyShares": shares, "lendablePercent": lendable},
            })
        };
        let mut repurposed = reject.clone();
        repurposed["exempt"] = exempt_with(0, 0)["exempt"].clone();
        let mut exempt_and_limited = exempt_with(0, 0);
        exempt_and_limited["limited"] = reject["limited"].clone();
        let mut annotated = queuing(512, 4);
        annotated["metadata"]["annotations"] = json!({ZERO_SHARES_ANNOTATION: ""});
        let type_error = "spec.type: Invalid value: \"Limited\": must be 'Exempt' if and only if \
                          `name` is 'exempt'";
        let cases: Vec<(&str, Value, Vec<String>)> = vec![
            (
                "the exempt level",
                level(EXEMPT, mandatory()[1].1.clone()),
                vec![],
            ),
            (
                "the exempt level as a limited one",
                level(EXEMPT, reject.clone()),
                vec![type_error.into(), fixed_spec(EXEMPT, &reject, EXCEPT)],
            ),
            (
                "exempt values out of range, above",
                level(EXEMPT, exempt_with(-1, 101)),
                vec![
                    "spec.exempt.nominalConcurrencyShares: Invalid value: -1: must be a \
                     non-negative integer"
                        .into(),
                    "spec.exempt.lendablePercent: Invalid value: 101: must be between 0 and \
                     100, inclusive"
                        .into(),
                ],
            ),
            (
                "exempt values out of range, below",
                level(EXEMPT, exempt_with(-1, -1)),
                vec![
                    "spec.exempt.nominalConcurrencyShares: Invalid value: -1: must be a \
                     non-negative integer"
                        .into(),
                    "spec.exempt.lendablePercent: Invalid value: -1: must be between 0 and 100, \
                     inclusive"
                        .into(),
                ],
            ),
            (
                "the exempt level repurposed while keeping its exempt member",
                level(EXEMPT, repurposed.clone()),
                vec![
                    type_error.into(),
                    "spec.exempt: Forbidden: must be nil if the type is Limited".into(),
                    fixed_spec(EXEMPT, &repurposed, EXCEPT),
                ],
            ),
            (
                "the exempt level with a limited member",
                level(EXEMPT, exempt_and_limited.clone()),
                vec![
                    "spec.limited: Forbidden: must be nil if the type is not Limited".into(),
                    fixed_spec(EXEMPT, &exempt_and_limited, EXCEPT),
                ],
            ),
            (
                "the exempt level with tuned values",
                level(EXEMPT, exempt_with(100, 50)),
                vec![],
            ),
            (
                "limited level with an exempt member and no limited one",
                level("broken", json!({"type": "Limited", "exempt": {}})),
                vec![
                    "spec.exempt: Forbidden: must be nil if the type is Limited".into(),
                    "spec.limited: Required value: must not be empty when type is Limited".into(),
                ],
            ),
            (
                "limited level without details",
                level("broken", json!({"type": "Limited"})),
                vec!["spec.limited: Required value: must not be empty when type is Limited".into()],
            ),
            (
                "rejecting level",
                level("max-in-flight", reject.clone()),
                vec![],
            ),
            (
                "queuing details on a rejecting level",
                limited(json!({"type": "Reject", "queuing": {}})),
                vec![
                    "spec.limited.limitResponse.queuing: Forbidden: must be nil if \
                     limited.limitResponse.type is not Limited"
                        .into(),
                ],
            ),
            (
                "the catch-all level with another spec",
                level(CATCH_ALL, reject.clone()),
                vec![fixed_spec(CATCH_ALL, &reject, "must equal the fixed value")],
            ),
            (
                "the catch-all level",
                level(CATCH_ALL, mandatory()[0].1.clone()),
                vec![],
            ),
            (
                "queuing level without details",
                limited(json!({"type": "Queue"})),
                vec![
                    "spec.limited.limitResponse.queuing: Required value: must not be empty if \
                     limited.limitResponse.type is Limited"
                        .into(),
                ],
            ),
            ("customized queuing level", queuing(512, 4), vec![]),
            (
                "hand too large for the hash, 1",
                queuing(512, 8),
                vec![format!(
                    "{QUEUING}.handSize: Invalid value: 8: required entropy bits of deckSize \
                     512 and handSize 8 should not be greater than 60"
                )],
            ),
            (
                "hand too large for the hash, 2",
                queuing(128, 10),
                vec![format!(
                    "{QUEUING}.handSize: Invalid value: 10: required entropy bits of deckSize \
                     128 and handSize 10 should not be greater than 60"
                )],
            ),
            (
                "more queues than allowed",
                queuing(2_147_483_647, 3),
                vec![
                    format!(
                        "{QUEUING}.queues: Invalid value: 2147483647: must not be greater than \
                         10000000"
                    ),
                    format!(
                        "{QUEUING}.handSize: Invalid value: 3: required entropy bits of \
                         deckSize 2147483647 and handSize 3 should not be greater than 60"
                    ),
                ],
            ),
            (
                "ten million queues and a hand of two",
                queuing(10_000_000, 2),
                vec![],
            ),
            (
                "hand larger than the deck",
                queuing(7, 8),
                vec![format!(
                    "{QUEUING}.handSize: Invalid value: 8: should not be greater than queues (7)"
                )],
            ),
            (
                "the round-trip annotation",
                annotated,
                vec![format!(
                    "metadata.annotations: Forbidden: annotation '{ZERO_SHARES_ANNOTATION}' is \
                     forbidden"
                )],
            ),
            (
                "no type",
                level("broken", json!({})),
                vec!["spec.type: Required value".into()],
            ),
            (
                "no limit response type",
                limited(json!({})),
                vec!["spec.limited.limitResponse.type: Required value".into()],
            ),
            (
                "unknown types",
                level("broken", json!({"type": "Other"})),
                vec![
                    "spec.type: Unsupported value: \"Other\": supported values: \"Exempt\", \
                     \"Limited\""
                        .into(),
                ],
            ),
        ];
        for (name, object, expected) in cases {
            assert_eq!(texts(&object), expected, "{name}");
        }
    }

    #[test]
    fn limited_values_table() {
        let with = |key: &str, value: i64| {
            let mut object = limited(json!({"type": "Reject"}));
            object["spec"]["limited"][key] = value.into();
            texts(&object)
        };
        for (key, value, detail) in [
            (
                "nominalConcurrencyShares",
                -1,
                Some("must be a non-negative integer"),
            ),
            ("nominalConcurrencyShares", 0, None),
            ("nominalConcurrencyShares", 1, None),
            (
                "lendablePercent",
                -1,
                Some("must be between 0 and 100, inclusive"),
            ),
            ("lendablePercent", 0, None),
            ("lendablePercent", 100, None),
            (
                "lendablePercent",
                101,
                Some("must be between 0 and 100, inclusive"),
            ),
            (
                "borrowingLimitPercent",
                -1,
                Some("if specified, must be a non-negative integer"),
            ),
            ("borrowingLimitPercent", 0, None),
            ("borrowingLimitPercent", 101, None),
        ] {
            let expected: Vec<String> = detail
                .map(|detail| format!("spec.limited.{key}: Invalid value: {value}: {detail}"))
                .into_iter()
                .collect();
            assert_eq!(with(key, value), expected, "{key} {value}");
        }
    }

    #[test]
    fn status_table() {
        let with_conditions = |conditions: Value| {
            let mut object = queuing(512, 4);
            object["status"] = json!({"conditions": conditions});
            texts(&object)
        };
        assert_eq!(with_conditions(json!([])), [""; 0]);
        assert_eq!(
            with_conditions(json!([{"type": "1"}, {"type": "1"}])),
            ["status.conditions[1].type: Duplicate value: \"1\""]
        );
        assert_eq!(
            with_conditions(json!([{"type": ""}])),
            ["status.conditions[0].type: Required value"]
        );
    }

    #[test]
    fn bootstrap_objects_are_valid() {
        let objects = bootstrap_objects();
        assert_eq!(objects.len(), 8);
        for object in &objects {
            assert_eq!(texts(object), [""; 0], "{}", object["metadata"]["name"]);
        }
        let levels: Vec<&str> = objects
            .iter()
            .filter_map(|object| object["metadata"]["name"].as_str())
            .collect();
        for schema in super::super::flowschema::bootstrap_objects() {
            let level = schema["spec"]["priorityLevelConfiguration"]["name"]
                .as_str()
                .unwrap();
            assert!(levels.contains(&level), "{level}");
        }
        assert_eq!(
            PriorityLevelConfiguration.cells(&objects[2]),
            [json!("Limited"), json!(30), json!(64), json!(6), json!(50)]
        );
        assert_eq!(
            PriorityLevelConfiguration.cells(&objects[1]),
            [
                json!("Exempt"),
                json!("<none>"),
                json!("<none>"),
                json!("<none>"),
                json!("<none>")
            ]
        );
    }

    #[tokio::test]
    async fn defaults_are_applied_on_every_write() {
        let config = Registry::store_config(Config::default());
        let registry = Registry::new(Store::open(Box::new(Memory::new()), config).unwrap());
        let scope = ResourceScope::all(GroupVersionResource::from_static(
            super::super::flowcontrol::GROUP,
            "v1",
            "prioritylevelconfigurations",
        ));
        let user = system_user("test");
        let options = WriteOptions::default();
        let body = level(
            "custom",
            json!({"type": "Limited", "limited": {"limitResponse": {"type": "Queue", "queuing": {}}}}),
        );
        let created = registry
            .create(&user, &scope, body.to_string().as_bytes(), &options)
            .await
            .unwrap();
        let mut object: Value = serde_json::from_slice(&created.object).unwrap();
        assert_eq!(
            object["spec"]["limited"],
            json!({
                "nominalConcurrencyShares": 30,
                "lendablePercent": 0,
                "limitResponse": {
                    "type": "Queue",
                    "queuing": {"handSize": 8, "queues": 64, "queueLengthLimit": 50},
                },
            })
        );

        object["spec"]["limited"]["limitResponse"]["queuing"] = json!({"queues": 4});
        let refused = registry
            .update(
                &user,
                &scope.object("custom"),
                object.to_string().as_bytes(),
                &options,
            )
            .await
            .unwrap_err();
        assert!(
            refused
                .message
                .contains("should not be greater than queues (4)")
        );

        let exempt = level(EXEMPT, json!({"type": "Exempt", "exempt": {}}));
        let created = registry
            .create(&user, &scope, exempt.to_string().as_bytes(), &options)
            .await
            .unwrap();
        let object: Value = serde_json::from_slice(&created.object).unwrap();
        assert_eq!(
            object["spec"]["exempt"],
            json!({"nominalConcurrencyShares": 0, "lendablePercent": 0})
        );
    }
}
