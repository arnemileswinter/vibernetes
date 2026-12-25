use std::sync::{Mutex, PoisonError};
use std::time::Instant;

use serde::Deserialize;
use v8s_api::status::Status;
use v8s_api::status::field::{Error, ErrorList, Path};
use v8s_api::value::Value;

use super::plugin_configuration::decode;
use super::recent::Recent;
use super::{Operation, Outcome, Plugin, Request};

const DEFAULT_CACHE_SIZE: i32 = 4096;
const TYPES: [(&str, Shared); 4] = [
    ("Namespace", Shared::Namespace),
    ("Server", Shared::Server),
    ("SourceAndObject", Shared::SourceAndObject),
    ("User", Shared::User),
];

/// Which events share one budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Shared {
    Server,
    Namespace,
    User,
    SourceAndObject,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    #[serde(default)]
    limits: Vec<Entry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Entry {
    #[serde(default, rename = "type")]
    kind: String,
    #[serde(default)]
    qps: i32,
    #[serde(default)]
    burst: i32,
    #[serde(default)]
    cache_size: i32,
}

/// How many events may be written, by what they have in common.
#[derive(Debug)]
pub struct EventRateLimitConfiguration(Vec<LimitConfiguration>);

#[derive(Debug)]
struct LimitConfiguration {
    name: &'static str,
    shared: Shared,
    qps: f64,
    burst: f64,
    budgets: usize,
}

impl EventRateLimitConfiguration {
    /// # Errors
    /// When the value is of another kind or a limit in it is impossible.
    pub(super) fn from_value(value: Value) -> Result<Self, String> {
        let kinds = [("eventratelimit.admission.k8s.io/v1alpha1", "Configuration")];
        let file: File = decode(value, &kinds)?;
        let mut errors = ErrorList::new();
        let path = Path::new("limits");
        if file.limits.is_empty() {
            errors.push(Error::required(&path, "must not be empty"));
        }
        let mut limits = Vec::new();
        for (i, limit) in file.limits.iter().enumerate() {
            let at = path.index(i);
            for (field, value) in [("burst", limit.burst), ("qps", limit.qps)] {
                if value <= 0 {
                    errors.push(Error::invalid(&at.child(field), value, "must be positive"));
                }
            }
            if limit.cache_size < 0 && limit.kind != "Server" {
                errors.push(Error::invalid(
                    &at.child("cacheSize"),
                    limit.cache_size,
                    "must not be negative",
                ));
            }
            let Some((name, shared)) = TYPES.into_iter().find(|(name, _)| *name == limit.kind)
            else {
                errors.push(Error::not_supported(
                    &at.child("type"),
                    limit.kind.as_str(),
                    &TYPES.map(|(name, _)| name),
                ));
                continue;
            };
            let budgets = match (shared, limit.cache_size) {
                (Shared::Server, _) => 1,
                (_, 0) => DEFAULT_CACHE_SIZE,
                (_, size) => size,
            };
            limits.push(LimitConfiguration {
                name,
                shared,
                qps: limit.qps.into(),
                burst: limit.burst.into(),
                budgets: usize::try_from(budgets).unwrap_or(1),
            });
        }
        match errors.aggregate() {
            Some(errors) => Err(errors),
            None => Ok(Self(limits)),
        }
    }
}

/// What is left of a budget that fills up at a steady rate.
struct Budget {
    left: f64,
    at: Instant,
}

struct Limit {
    configuration: LimitConfiguration,
    budgets: Mutex<Recent<Budget>>,
}

impl Limit {
    fn new(configuration: LimitConfiguration) -> Self {
        let budgets = Mutex::new(Recent::new(configuration.budgets));
        Self {
            configuration,
            budgets,
        }
    }

    /// Spends one event of the budget `key` names, if there is one left.
    fn spend(&self, key: &str, now: Instant) -> bool {
        let LimitConfiguration { qps, burst, .. } = self.configuration;
        let mut budgets = self.budgets.lock().unwrap_or_else(PoisonError::into_inner);
        let budget = budgets.entry(key, || Budget {
            left: burst,
            at: now,
        });
        let elapsed = now.saturating_duration_since(budget.at).as_secs_f64();
        budget.left = (budget.left + elapsed * qps).min(burst);
        budget.at = budget.at.max(now);
        if budget.left < 1.0 {
            return false;
        }
        budget.left -= 1.0;
        true
    }
}

/// Bounds how many events are written.
pub struct EventRateLimit(Vec<Limit>);

fn source_and_object(event: &Value) -> String {
    [
        "/source/component",
        "/source/host",
        "/involvedObject/kind",
        "/involvedObject/namespace",
        "/involvedObject/name",
        "/involvedObject/uid",
        "/involvedObject/apiVersion",
    ]
    .iter()
    .filter_map(|field| event.pointer(field).and_then(Value::as_str))
    .collect()
}

impl EventRateLimit {
    #[must_use]
    pub fn new(configuration: EventRateLimitConfiguration) -> Self {
        Self(configuration.0.into_iter().map(Limit::new).collect())
    }

    /// Spends the event of every budget it falls under, also when one of them is empty.
    fn spend(
        &self,
        namespace: &str,
        user: &str,
        event: &Value,
        now: Instant,
    ) -> Result<(), Status> {
        let mut reached = Vec::new();
        for limit in &self.0 {
            let key = match limit.configuration.shared {
                Shared::Server => String::new(),
                Shared::Namespace => namespace.to_owned(),
                Shared::User => user.to_owned(),
                Shared::SourceAndObject => source_and_object(event),
            };
            if !limit.spend(&key, now) {
                let name = limit.configuration.name;
                reached.push(format!("limit reached on type {name} for key {key}"));
            }
        }
        let reached = match reached.len() {
            0 => return Ok(()),
            1 => reached.remove(0),
            _ => format!("[{}]", reached.join(", ")),
        };
        Err(Status {
            details: None,
            ..Status::too_many_requests(format!("Too many requests: {reached}"), 0)
        })
    }
}

impl Plugin for EventRateLimit {
    fn name(&self) -> &'static str {
        "EventRateLimit"
    }

    fn validate(
        &self,
        request: &Request<'_>,
        object: &Value,
        _outcome: &mut Outcome,
    ) -> Result<(), Status> {
        let is_event = request.kind.group.is_empty() && request.kind.kind == "Event";
        if !is_event
            || request.dry_run
            || !matches!(request.operation, Operation::Create | Operation::Update)
        {
            return Ok(());
        }
        self.spend(
            request.namespace,
            &request.user.name,
            object,
            Instant::now(),
        )
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use serde_json::json;
    use v8s_api::ident::GroupVersionResource;

    use super::super::Step;
    use super::super::tests::{CONFIGMAPS, Fixture};
    use super::*;

    fn configuration(limits: &Value) -> Result<EventRateLimitConfiguration, String> {
        EventRateLimitConfiguration::from_value(json!({
            "apiVersion": "eventratelimit.admission.k8s.io/v1alpha1",
            "kind": "Configuration",
            "limits": limits,
        }))
    }

    fn plugin(limits: &Value) -> EventRateLimit {
        EventRateLimit::new(configuration(limits).unwrap())
    }

    /// The namespaces of the events and whether each is accepted; they come at once.
    const SEQUENCES: [&[(&str, bool)]; 6] = [
        &[("A", true), ("A", true), ("A", true), ("A", false)],
        &[("A", true), ("A", true), ("A", true), ("B", true)],
        &[("A", true), ("A", true), ("B", true), ("A", true)],
        &[
            ("A", true),
            ("A", true),
            ("A", true),
            ("B", true),
            ("A", false),
        ],
        &[
            ("A", true),
            ("B", true),
            ("B", true),
            ("B", true),
            ("B", false),
        ],
        // C takes the place of B's budget, which is full when it comes back.
        &[
            ("A", true),
            ("A", true),
            ("B", true),
            ("B", true),
            ("B", true),
            ("A", true),
            ("B", false),
            ("A", false),
            ("C", true),
            ("A", false),
            ("B", true),
        ],
    ];

    #[test]
    fn events_share_a_budget_by_what_they_have_in_common() {
        for kind in ["Namespace", "User", "SourceAndObject"] {
            for sequence in SEQUENCES {
                let limits = plugin(&json!([
                    {"type": "Server", "qps": 1, "burst": 100},
                    {"type": kind, "qps": 1, "burst": 3, "cacheSize": 2},
                ]));
                let now = Instant::now();
                for (i, (label, accepted)) in sequence.iter().enumerate() {
                    let event = json!({"source": {"component": label}});
                    let answer = limits.spend(label, label, &event, now);
                    assert_eq!(answer.is_ok(), *accepted, "{kind} {sequence:?} {i}");
                }
                let later = now + Duration::from_secs(1);
                let event = json!({"source": {"component": "A"}});
                assert!(limits.spend("A", "A", &event, later).is_ok());
            }
        }
    }

    #[test]
    fn source_and_object_are_told_apart_by_every_field() {
        for (part, field) in [
            ("source", "component"),
            ("source", "host"),
            ("involvedObject", "kind"),
            ("involvedObject", "namespace"),
            ("involvedObject", "name"),
            ("involvedObject", "uid"),
            ("involvedObject", "apiVersion"),
        ] {
            let limits = plugin(&json!([{"type": "SourceAndObject", "qps": 1, "burst": 1}]));
            let now = Instant::now();
            let answers = ["A", "A", "B"].map(|label| {
                let event = json!({part: {field: label}});
                limits.spend("ns", "user", &event, now).is_ok()
            });
            assert_eq!(answers, [true, false, true], "{part}.{field}");
        }
    }

    #[tokio::test]
    async fn only_events_count_and_too_many_are_answered_429() {
        static EVENTS: GroupVersionResource = GroupVersionResource::from_static("", "v1", "events");
        let limits = json!([
            {"type": "Server", "qps": 1, "burst": 1},
            {"type": "Namespace", "qps": 1, "burst": 1},
        ]);
        let f = Fixture::new(vec![Step::sync(plugin(&limits))]).await;
        let event = |name: &str| {
            json!({
                "metadata": {"name": name, "namespace": "default"},
                "involvedObject": {"kind": "Pod", "namespace": "default", "name": "p"},
                "source": {"component": "test"},
                "type": "Normal",
            })
        };
        f.create(&EVENTS, Some("default"), event("a"))
            .await
            .unwrap();
        let refused = f
            .create(&EVENTS, Some("default"), event("b"))
            .await
            .unwrap_err();
        assert_eq!(refused.code, 429);
        assert_eq!(
            refused.message,
            "Too many requests: [limit reached on type Server for key , limit reached on type \
             Namespace for key default]"
        );
        let other = json!({"metadata": {"name": "c"}});
        f.create(&CONFIGMAPS, Some("default"), other).await.unwrap();
    }

    #[test]
    fn impossible_limits_are_refused() {
        for (limits, expected) in [
            (json!([]), "limits: Required value: must not be empty"),
            (
                json!([{"type": "Server", "qps": 1}]),
                "limits[0].burst: Invalid value: 0: must be positive",
            ),
            (
                json!([{"type": "Server", "burst": 1}]),
                "limits[0].qps: Invalid value: 0: must be positive",
            ),
            (
                json!([{"type": "User", "qps": 1, "burst": 1, "cacheSize": -1}]),
                "limits[0].cacheSize: Invalid value: -1: must not be negative",
            ),
            (
                json!([{"type": "unknown", "qps": 1, "burst": 1}]),
                "limits[0].type: Unsupported value: \"unknown\"",
            ),
        ] {
            let refused = configuration(&limits).unwrap_err();
            assert!(refused.starts_with(expected), "{refused}");
        }
        let server = json!([{"type": "Server", "qps": 1, "burst": 1, "cacheSize": -1}]);
        assert!(configuration(&server).is_ok());
    }
}
