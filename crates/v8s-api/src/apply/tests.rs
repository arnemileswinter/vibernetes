//! Every distinct operation the reference implementation's test suites
//! perform, replayed: the schema, the inputs and what it returned.

use std::collections::BTreeMap;

use serde::Deserialize;
use serde_json::{Value, json};

use super::set::Set;
use super::typed;
use super::types::{TypeRef, test};
use super::update::{
    ConvertError, Converter, Held, Managers, Typed, UpdateError, Updater, VersionedSet,
};
use crate::schema::Tables;
use crate::status::field::NOT_LISTED;

#[derive(Deserialize)]
struct Fixture {
    schemas: BTreeMap<String, Vec<test::TypeDef>>,
    cases: Vec<Value>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Operation {
    op: String,
    schema: String,
    #[serde(rename = "type")]
    ty: test::TypeRef,
    #[serde(default)]
    value: Value,
    #[serde(default)]
    rhs: Value,
    #[serde(default)]
    allow_duplicates: bool,
    set: Option<String>,
    out: Option<Value>,
    removed: Option<String>,
    modified: Option<String>,
    added: Option<String>,
    error: Option<String>,
}

#[derive(Deserialize)]
struct TypedValue {
    schema: String,
    #[serde(rename = "type")]
    ty: test::TypeRef,
    #[serde(default)]
    value: Value,
}

#[derive(Deserialize)]
struct Call {
    #[serde(rename = "in")]
    input: TypedValue,
    version: String,
    out: Option<TypedValue>,
    #[serde(default)]
    missing: bool,
    error: Option<String>,
}

#[derive(Deserialize)]
struct Owned {
    set: String,
    version: String,
    applied: bool,
}

#[derive(Deserialize)]
struct Conflict {
    manager: String,
    path: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Change {
    op: String,
    live: TypedValue,
    other: TypedValue,
    version: String,
    managers: BTreeMap<String, Owned>,
    manager: String,
    force: bool,
    return_input_on_noop: bool,
    ignored: BTreeMap<String, String>,
    #[serde(default)]
    calls: Vec<Call>,
    conflicts: Option<Vec<Conflict>>,
    error: Option<String>,
    out: Option<TypedValue>,
    out_managers: Option<BTreeMap<String, Owned>>,
}

fn set(text: &str) -> Set {
    Set::from_fields_v1(&serde_json::from_str(text).unwrap()).unwrap()
}

fn managers(owned: &BTreeMap<String, Owned>) -> Managers {
    owned
        .iter()
        .map(|(manager, owned)| {
            (
                manager.clone(),
                VersionedSet {
                    set: set(&owned.set),
                    api_version: owned.version.clone(),
                    applied: owned.applied,
                },
            )
        })
        .collect()
}

struct Schemas(BTreeMap<String, test::Schema>);

impl Schemas {
    fn typed<'a>(&'a self, value: &'a TypedValue) -> Typed<'a> {
        Typed {
            value: Held::Borrowed(&value.value),
            ty: TypeRef::Test(&self.0[&value.schema], &value.ty),
        }
    }
}

/// Answers conversions with what the reference converter answered.
struct Replay<'a> {
    schemas: &'a Schemas,
    calls: &'a [Call],
}

impl<'a> Converter<'a> for Replay<'a> {
    fn convert(&self, object: &Typed<'a>, version: &str) -> Result<Typed<'a>, ConvertError> {
        let TypeRef::Test(_, ty) = object.ty else {
            return Err(ConvertError::Failed("not a test type".to_owned()));
        };
        let call = self
            .calls
            .iter()
            .find(|call| {
                call.version == version && call.input.ty == *ty && call.input.value == *object.value
            })
            .ok_or_else(|| {
                ConvertError::Failed(format!(
                    "unexpected conversion of {} to {version}",
                    *object.value
                ))
            })?;
        match (&call.out, &call.error) {
            (Some(out), _) => Ok(self.schemas.typed(out)),
            (None, Some(error)) => Err(ConvertError::Failed(error.clone())),
            (None, None) => {
                assert!(call.missing);
                Err(ConvertError::MissingVersion)
            }
        }
    }
}

fn outcome<T, E: ToString>(result: Result<T, E>, show: impl Fn(T) -> String) -> String {
    match result {
        Ok(value) => show(value),
        Err(error) => format!("error: {}", error.to_string()),
    }
}

/// The reference tests read YAML, whose maps print as another type than
/// those of JSON.
fn expected(error: Option<&String>, value: impl FnOnce() -> String) -> String {
    match error {
        Some(error) => format!(
            "error: {}",
            error.replace("map[interface {}]interface {}", "map[string]interface {}")
        ),
        None => value(),
    }
}

/// The reference visits the fields of a map in no fixed order, so several
/// errors come in any order.
fn unordered(outcome: &str) -> Vec<&str> {
    let mut lines: Vec<&str> = outcome.lines().collect();
    if outcome.starts_with("error: errors:") {
        lines.sort_unstable();
    }
    lines
}

fn operation(schemas: &Schemas, case: &Operation) -> (String, String) {
    let ty = TypeRef::Test(&schemas.0[&case.schema], &case.ty);
    let error = case.error.as_ref();
    let given = |text: &Option<String>| text.clone().unwrap_or_default();
    match case.op.as_str() {
        "validate" => (
            outcome(
                typed::validate(ty, &case.value, case.allow_duplicates),
                |()| "valid".to_owned(),
            ),
            expected(error, || "valid".to_owned()),
        ),
        "fieldset" => (
            outcome(typed::field_set(ty, &case.value), |set| {
                set.to_fields_v1_json()
            }),
            expected(error, || given(&case.set)),
        ),
        "merge" => (
            outcome(typed::merge(ty, &case.value, &case.rhs), |out| {
                out.to_string()
            }),
            expected(error, || case.out.clone().unwrap_or_default().to_string()),
        ),
        "compare" => (
            outcome(typed::compare(ty, &case.value, &case.rhs), |c| {
                format!(
                    "removed {} modified {} added {}",
                    c.removed.to_fields_v1_json(),
                    c.modified.to_fields_v1_json(),
                    c.added.to_fields_v1_json()
                )
            }),
            expected(error, || {
                format!(
                    "removed {} modified {} added {}",
                    given(&case.removed),
                    given(&case.modified),
                    given(&case.added)
                )
            }),
        ),
        "remove" => (
            typed::remove(ty, &case.value, &set(&given(&case.set))).to_string(),
            case.out.clone().unwrap_or_default().to_string(),
        ),
        "named" => (
            typed::with_named_fields(&set(&given(&case.set)), ty).to_fields_v1_json(),
            case.out
                .as_ref()
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
        ),
        "reconcile" => (
            outcome(typed::reconcile(&set(&given(&case.set)), ty), |out| {
                out.map_or_else(|| "unchanged".to_owned(), |set| set.to_fields_v1_json())
            }),
            expected(error, || {
                case.out
                    .as_ref()
                    .and_then(Value::as_str)
                    .map_or_else(|| "unchanged".to_owned(), str::to_owned)
            }),
        ),
        other => panic!("unknown operation {other}"),
    }
}

fn show_managers(managers: &Managers) -> String {
    managers
        .iter()
        .map(|(manager, owned)| {
            format!(
                "{manager} {} applied={} {}\n",
                owned.api_version,
                owned.applied,
                owned.set.to_fields_v1_json()
            )
        })
        .collect()
}

fn change(schemas: &Schemas, case: &Change) -> (String, String) {
    let ignored: BTreeMap<String, Set> = case
        .ignored
        .iter()
        .map(|(version, text)| (version.clone(), set(text)))
        .collect();
    let converter = Replay {
        schemas,
        calls: &case.calls,
    };
    let updater = Updater {
        converter: &converter,
        ignored: &ignored,
        return_input_on_noop: case.return_input_on_noop,
    };
    let live = schemas.typed(&case.live);
    let other = schemas.typed(&case.other);
    let before = managers(&case.managers);
    let result = match case.op.as_str() {
        "apply" => updater.applied(
            &live,
            &other,
            &case.version,
            before,
            &case.manager,
            case.force,
        ),
        _ => updater
            .updated(&live, &other, &case.version, before, &case.manager)
            .map(|managers| (Some(other.clone()), managers)),
    };
    let got = match result {
        Ok((object, managers)) => format!(
            "object {}\n{}",
            object.map_or(Value::Null, |object| object.value.into_value()),
            show_managers(&managers)
        ),
        Err(UpdateError::Conflicts(conflicts)) => {
            let mut lines: Vec<String> = conflicts
                .iter()
                .map(|c| {
                    format!(
                        "conflict {} {}",
                        c.manager,
                        super::path::path_string(&c.path)
                    )
                })
                .collect();
            lines.sort();
            lines.join("\n")
        }
        Err(UpdateError::Failed(error)) => format!("error: {error}"),
    };
    let want = if let Some(conflicts) = &case.conflicts {
        let mut lines: Vec<String> = conflicts
            .iter()
            .map(|c| format!("conflict {} {}", c.manager, c.path))
            .collect();
        lines.sort();
        lines.join("\n")
    } else if let Some(error) = &case.error {
        format!("error: {error}")
    } else {
        format!(
            "object {}\n{}",
            case.out
                .as_ref()
                .map_or(Value::Null, |out| out.value.clone()),
            show_managers(&managers(case.out_managers.as_ref().unwrap()))
        )
    };
    (got, want)
}

#[test]
fn reference_operations() {
    let fixture: Fixture = serde_json::from_str(include_str!("testdata/smd.json")).unwrap();
    let schemas = Schemas(
        fixture
            .schemas
            .into_iter()
            .map(|(id, types)| (id, test::Schema { types }))
            .collect(),
    );
    let mut counts: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    let mut failures = Vec::new();
    for case in fixture.cases {
        let op = case["op"].as_str().unwrap().to_owned();
        let (got, want) = if op == "apply" || op == "update" {
            let case: Change = serde_json::from_value(case.clone()).unwrap();
            change(&schemas, &case)
        } else {
            let parsed: Operation = serde_json::from_value(case.clone()).unwrap();
            operation(&schemas, &parsed)
        };
        let count = counts.entry(op.clone()).or_default();
        count.0 += 1;
        if unordered(&got) != unordered(&want) {
            count.1 += 1;
            if failures.len() < 12 {
                failures.push(format!("{op}: {case}\nwant {want}\ngot  {got}"));
            }
        }
    }
    let failed: usize = counts.values().map(|count| count.1).sum();
    assert!(
        failed == 0,
        "{}\n\n(run, failed) per operation: {counts:?}",
        failures.join("\n\n")
    );
    let run: Vec<(&str, usize)> = counts
        .iter()
        .map(|(op, count)| (op.as_str(), count.0))
        .collect();
    assert_eq!(
        run,
        [
            ("apply", 320),
            ("compare", 389),
            ("fieldset", 294),
            ("merge", 287),
            ("named", 187),
            ("reconcile", 115),
            ("remove", 216),
            ("update", 64),
            ("validate", 407),
        ]
    );
}

#[test]
fn many_errors_and_long_lists_stay_cheap() {
    let schema = Tables::builtin().kind("", "v1", "ConfigMap").unwrap();
    let ty = TypeRef::object(schema);
    let object = |finalizers: Vec<String>| json!({"metadata": {"finalizers": finalizers}});
    let names = |range: std::ops::Range<u32>| object(range.map(|i| format!("a/{i}")).collect());

    // Looking each element up among all before it would take billions of comparisons.
    let (old, new) = (names(0..200_000), names(1..200_001));
    let found = typed::compare(ty, &old, &new).unwrap();
    assert_eq!(
        (
            found.removed.size(),
            found.modified.size(),
            found.added.size()
        ),
        (1, 0, 1)
    );
    assert_eq!(typed::field_set(ty, &old).unwrap().size(), 200_000);

    let repeated = object(vec!["a/b".to_owned(); 200_000]);
    let errors = typed::validate(ty, &repeated, false).unwrap_err();
    assert_eq!(errors.0.len(), 100);
    assert!(errors.to_string().ends_with(NOT_LISTED));
}
