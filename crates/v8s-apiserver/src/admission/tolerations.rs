//! Tolerations as the plugins that add to them or restrict them compare them.

use v8s_api::value::Value;

/// The most tolerations that are merged, as each is compared with every other.
pub(super) const MAX_MERGED: usize = 1024;

/// The fields of a toleration, absent ones as their zero value.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Fields<'a> {
    key: &'a str,
    operator: &'a str,
    value: &'a str,
    effect: &'a str,
    seconds: Option<i64>,
}

impl<'a> Fields<'a> {
    fn of(toleration: &'a Value) -> Self {
        let text = |key| {
            toleration
                .get(key)
                .and_then(Value::as_str)
                .unwrap_or_default()
        };
        Self {
            key: text("key"),
            operator: text("operator"),
            value: text("value"),
            effect: text("effect"),
            seconds: toleration.get("tolerationSeconds").and_then(Value::as_i64),
        }
    }

    fn timeless(self) -> Self {
        Self {
            seconds: None,
            ..self
        }
    }

    /// Whether everything `other` tolerates is tolerated by this one too.
    fn covers(self, other: Self) -> bool {
        if self == other {
            return true;
        }
        let any_key = self.key.is_empty() && self.operator == "Exists";
        if self.key != other.key && !any_key {
            return false;
        }
        if self.effect != other.effect && !self.effect.is_empty() {
            return false;
        }
        if self.effect == "NoExecute"
            && let Some(limit) = self.seconds
            && other.seconds.is_none_or(|seconds| seconds > limit)
        {
            return false;
        }
        match self.operator {
            "Equal" | "" => other.operator == "Equal" && self.value == other.value,
            "Exists" => true,
            _ => false,
        }
    }
}

/// Whether each of `tolerations` is covered by one that is allowed. An empty list of
/// allowed ones allows all.
pub(super) fn are_allowed(tolerations: &[Value], allowed: &[Value]) -> bool {
    allowed.is_empty()
        || tolerations.iter().all(|toleration| {
            let toleration = Fields::of(toleration);
            allowed.iter().any(|a| Fields::of(a).covers(toleration))
        })
}

/// The tolerations of both lists without those another one covers. Of equal ones the
/// first stays.
pub(super) fn merge(first: &[Value], second: &[Value]) -> Vec<Value> {
    let all: Vec<&Value> = first.iter().chain(second).collect();
    let mut merged: Vec<&Value> = Vec::new();
    for (i, toleration) in all.iter().enumerate() {
        let fields = Fields::of(toleration);
        let is_covered = merged.iter().any(|m| Fields::of(m).covers(fields))
            || all[i + 1..].iter().any(|later| {
                let later = Fields::of(later);
                later != fields && later.covers(fields)
            });
        if !is_covered {
            merged.push(toleration);
        }
    }
    merged.into_iter().cloned().collect()
}

/// Puts `toleration` in the place of the pod's tolerations of the same key, operator,
/// value and effect, or after all of them.
pub(super) fn set(pod: &mut Value, toleration: &Value) {
    let Some(spec) = pod.get_mut("spec").and_then(Value::as_object_mut) else {
        return;
    };
    let tolerations = spec
        .entry("tolerations")
        .or_insert_with(|| Value::Array(Vec::new()));
    if tolerations.is_null() {
        *tolerations = Value::Array(Vec::new());
    }
    let Some(tolerations) = tolerations.as_array_mut() else {
        return;
    };
    let mut replaced = false;
    for present in tolerations.iter_mut() {
        if Fields::of(present).timeless() == Fields::of(toleration).timeless() {
            present.clone_from(toleration);
            replaced = true;
        }
    }
    if !replaced {
        tolerations.push(toleration.clone());
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    const NAMES: [&str; 16] = [
        "all",
        "all-nosched",
        "all-noexec",
        "foo",
        "foo-bar",
        "foo-nosched",
        "foo-bar-nosched",
        "foo-baz-nosched",
        "faz-nosched",
        "faz-baz-nosched",
        "foo-prefnosched",
        "foo-noexec",
        "foo-bar-noexec",
        "foo-noexec-10",
        "foo-noexec-0",
        "foo-bar-noexec-10",
    ];

    /// The toleration a name spells: key, value, effect and seconds.
    fn named(name: &str) -> Value {
        let mut toleration = json!({"operator": "Exists"});
        for part in name.split('-') {
            match part {
                "all" => {}
                "foo" | "faz" => toleration["key"] = part.into(),
                "bar" | "baz" => {
                    toleration["operator"] = "Equal".into();
                    toleration["value"] = part.into();
                }
                "nosched" => toleration["effect"] = "NoSchedule".into(),
                "prefnosched" => toleration["effect"] = "PreferNoSchedule".into(),
                "noexec" => toleration["effect"] = "NoExecute".into(),
                seconds => {
                    toleration["tolerationSeconds"] = seconds.parse::<i64>().unwrap().into();
                }
            }
        }
        toleration
    }

    fn all_named(names: &[&str]) -> Vec<Value> {
        names.iter().map(|name| named(name)).collect()
    }

    #[test]
    fn one_toleration_covers_others() {
        let cases: [(&str, &[&str]); 16] = [
            ("all", &NAMES),
            (
                "all-nosched",
                &[
                    "foo-nosched",
                    "foo-bar-nosched",
                    "foo-baz-nosched",
                    "faz-nosched",
                    "faz-baz-nosched",
                ],
            ),
            (
                "all-noexec",
                &[
                    "foo-noexec",
                    "foo-bar-noexec",
                    "foo-noexec-10",
                    "foo-noexec-0",
                    "foo-bar-noexec-10",
                ],
            ),
            (
                "foo",
                &[
                    "foo-bar",
                    "foo-nosched",
                    "foo-bar-nosched",
                    "foo-baz-nosched",
                    "foo-prefnosched",
                    "foo-noexec",
                    "foo-bar-noexec",
                    "foo-noexec-10",
                    "foo-noexec-0",
                    "foo-bar-noexec-10",
                ],
            ),
            (
                "foo-bar",
                &["foo-bar-nosched", "foo-bar-noexec", "foo-bar-noexec-10"],
            ),
            ("foo-nosched", &["foo-bar-nosched", "foo-baz-nosched"]),
            ("foo-bar-nosched", &[]),
            ("foo-baz-nosched", &[]),
            ("faz-nosched", &["faz-baz-nosched"]),
            ("faz-baz-nosched", &[]),
            ("foo-prefnosched", &[]),
            (
                "foo-noexec",
                &[
                    "foo-bar-noexec",
                    "foo-noexec-10",
                    "foo-noexec-0",
                    "foo-bar-noexec-10",
                ],
            ),
            ("foo-bar-noexec", &["foo-bar-noexec-10"]),
            ("foo-noexec-10", &["foo-noexec-0", "foo-bar-noexec-10"]),
            ("foo-noexec-0", &[]),
            ("foo-bar-noexec-10", &[]),
        ];
        for (name, covered) in cases {
            for other in NAMES {
                let expected = other == name || covered.contains(&other);
                let covers = Fields::of(&named(name)).covers(Fields::of(&named(other)));
                assert_eq!(covers, expected, "{name} covers {other}");
            }
        }
    }

    #[test]
    fn tolerations_are_allowed() {
        for (tolerations, allowed, expected) in [
            (
                &["foo-bar-nosched", "foo-baz-nosched"][..],
                &["foo-bar-nosched", "foo-baz-nosched"][..],
                true,
            ),
            (
                &["foo-bar-nosched", "foo-bar-nosched"],
                &["foo-bar-nosched", "foo-baz-nosched"],
                true,
            ),
            (&["foo-bar-nosched", "foo-bar-nosched"], &["all"], true),
            (
                &["foo-bar-nosched", "foo-bar-nosched"],
                &["foo-baz-nosched"],
                false,
            ),
            (
                &["foo-bar-nosched", "foo-baz-nosched"],
                &["foo-baz-nosched"],
                false,
            ),
            (&["foo-bar-nosched"], &["foo-baz-nosched"], false),
            (&["foo-bar"], &["foo-nosched"], false),
            (&["foo-bar"], &[], true),
            (&[], &["foo-bar"], true),
        ] {
            assert_eq!(
                are_allowed(&all_named(tolerations), &all_named(allowed)),
                expected,
                "{tolerations:?} of {allowed:?}"
            );
        }
    }

    #[test]
    fn merged_tolerations_are_not_redundant() {
        for (first, second, expected) in [
            (
                &["foo-bar-nosched", "faz-baz-nosched", "foo-noexec-10"][..],
                &["foo-prefnosched", "foo-baz-nosched"][..],
                &[
                    "foo-bar-nosched",
                    "faz-baz-nosched",
                    "foo-noexec-10",
                    "foo-prefnosched",
                    "foo-baz-nosched",
                ][..],
            ),
            (
                &["foo-bar-nosched", "faz-baz-nosched", "foo-noexec-10"],
                &["foo-bar-nosched", "faz-baz-nosched", "foo-noexec-10"],
                &["foo-bar-nosched", "faz-baz-nosched", "foo-noexec-10"],
            ),
            (
                &["foo-bar-nosched", "foo-baz-nosched"],
                &["foo-nosched", "faz-baz-nosched"],
                &["foo-nosched", "faz-baz-nosched"],
            ),
            (
                &["foo-bar-nosched", "foo-baz-nosched", "foo-noexec-10"],
                &["all"],
                &["all"],
            ),
            (
                &["all"],
                &["foo-bar-nosched", "foo-baz-nosched", "foo-noexec-10"],
                &["all"],
            ),
        ] {
            assert_eq!(
                merge(&all_named(first), &all_named(second)),
                all_named(expected),
                "{first:?} and {second:?}"
            );
        }
    }
}
