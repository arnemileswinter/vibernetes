//! Validation of CustomResourceDefinition objects.
//!
//! Errors are located as upstream locates them: in the internal form of the type, where
//! what all versions share (`schema`, `subresources`, `additionalPrinterColumns`,
//! `selectableFields`) sits once under `spec`.

use std::collections::HashSet;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;
use serde_json::{Value, json};
use v8s_api::meta::validation::{is_dns1035_label, is_dns1123_subdomain};
use v8s_api::schema::{OwnedSchema, Schema, prune, validate as validate_value, validate_resources};
use v8s_api::status::field::{BadValue, Error, ErrorList, Path};
use v8s_cel::{Budget, RUNTIME_BUDGET};

use super::cel_schema::Place;
use super::field_path::{self, Brackets};
use super::rules::Rules;
use super::structural;
use super::types::{
    API_APPROVED_ANNOTATION, ClientConfig, Column, Conversion, Definition, Items, Names, Props,
    PropsOrBool, SelectableField, Subresources, Version,
};
use crate::limits;

pub const MAX_SELECTABLE_FIELDS: usize = 8;

const COLUMN_TYPES: [&str; 5] = ["boolean", "date", "integer", "number", "string"];
const COLUMN_FORMATS: [&str; 8] = [
    "byte",
    "date",
    "date-time",
    "double",
    "float",
    "int32",
    "int64",
    "password",
];
const OPENAPI_TYPES: [&str; 6] = ["array", "boolean", "integer", "number", "object", "string"];
const RULE_REASONS: [&str; 4] = [
    "FieldValueDuplicate",
    "FieldValueForbidden",
    "FieldValueInvalid",
    "FieldValueRequired",
];
/// The version of ConversionReview that webhooks are sent.
const REVIEW_VERSION: &str = "v1";
const REVIEW_VERSION_REQUIRED: &str = "must include v1, the only version webhooks are called with";
const META_FIELDS: [&str; 3] = ["metadata", "kind", "apiVersion"];
/// The fields a root schema may set when the status subresource is enabled, by their
/// upstream names, which the error message lists.
const ROOT_FIELDS_WITH_STATUS: &str = "[Description Type Format Title Maximum ExclusiveMaximum \
    Minimum ExclusiveMinimum MaxLength MinLength Pattern MaxItems MinItems UniqueItems MultipleOf \
    Required Items Properties ExternalDocs Example XPreserveUnknownFields XValidations]";

/// Checks rules written in the Common Expression Language. Without one, schemas that
/// carry rules are refused, so a rule is never accepted and then not enforced.
pub trait RuleChecker: Send + Sync {
    /// The problem with a rule of the schema node `schema`, if it does not compile. With
    /// `optional_old_self` its `oldSelf` is an optional.
    fn check(
        &self,
        schema: &Value,
        place: Place,
        rule: &str,
        is_message: bool,
        optional_old_self: bool,
    ) -> Result<RuleInfo, String>;
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RuleInfo {
    pub uses_old_self: bool,
    /// The most one evaluation costs, estimated from the bounds the schema declares.
    pub max_cost: u64,
    /// How often the schema node can occur in one object when nothing above it bounds
    /// that.
    pub max_cardinality: u64,
}

/// The most the estimated cost of one rule over all its occurrences may be.
const RULE_COST_LIMIT: u64 = 10_000_000;
/// The most the estimated costs of all rules of one schema may add up to.
const SCHEMA_COST_LIMIT: u64 = 100_000_000;
/// Rules named as the expensive ones when a schema is over its limit.
const MOST_EXPENSIVE: usize = 4;

fn over_budget(what: &str, cost: u64, limit: u64) -> String {
    let factor = cost as f64 / limit as f64;
    let factor = if factor > 100.0 {
        "more than 100x".to_owned()
    } else if factor < 1.5 {
        format!("{factor:.6}x")
    } else {
        format!("{factor:.1}x")
    };
    format!(
        "{what} exceeds budget by factor of {factor} (try simplifying the rule, or adding \
         maxItems, maxProperties, and maxLength where arrays, maps, and strings are declared)"
    )
}

struct Options<'a> {
    rules: Option<&'a dyn RuleChecker>,
    allow_invalid_ca_bundle: bool,
    require_review_version: bool,
    /// Versions whose schema an update leaves as it was: their rules are not held to
    /// the limit for one rule again.
    unchanged: Vec<&'a str>,
}

/// What all versions agree on is validated once, where the internal type holds it.
struct Shared {
    schema: bool,
    subresources: bool,
    columns: bool,
    selectable_fields: bool,
}

impl Shared {
    fn of(versions: &[Version]) -> Self {
        let Some(first) = versions.first() else {
            return Self {
                schema: false,
                subresources: false,
                columns: false,
                selectable_fields: false,
            };
        };
        Self {
            schema: versions.iter().all(|v| v.schema == first.schema),
            subresources: versions
                .iter()
                .all(|v| v.subresources == first.subresources),
            columns: versions
                .iter()
                .all(|v| v.additional_printer_columns == first.additional_printer_columns),
            selectable_fields: versions
                .iter()
                .all(|v| v.selectable_fields == first.selectable_fields),
        }
    }
}

pub fn validate_create(
    crd: &Definition,
    raw: &Value,
    rules: Option<&dyn RuleChecker>,
) -> ErrorList {
    let options = Options {
        rules,
        allow_invalid_ca_bundle: true,
        require_review_version: true,
        unchanged: Vec::new(),
    };
    let mut errors = validate_name(crd);
    errors.append(validate_spec(crd, raw, &options));
    errors.append(validate_status(crd));
    errors.append(validate_stored_versions(crd));
    errors.append(validate_api_approval(crd, None));
    errors.append(validate_preserve_unknown_fields(crd));
    errors
}

pub fn validate_update(
    crd: &Definition,
    raw: &Value,
    old: &Definition,
    rules: Option<&dyn RuleChecker>,
) -> ErrorList {
    let unchanged = crd.spec.versions.iter().filter(|version| {
        let before = old.spec.versions.iter().find(|v| v.name == version.name);
        before.is_some_and(|before| before.schema == version.schema)
    });
    let options = Options {
        rules,
        allow_invalid_ca_bundle: allow_invalid_ca_bundle(old),
        require_review_version: !lacks_review_version(old),
        unchanged: unchanged.map(|version| version.name.as_str()).collect(),
    };
    let spec = Path::new("spec");
    let mut errors = validate_spec(crd, raw, &options);
    let mut immutable = |changed: bool, path: Path, value: &str| {
        if changed {
            errors.push(Error::invalid(&path, value, "field is immutable"));
        }
    };
    if old.condition_is_true("Established") {
        immutable(
            crd.spec.scope != old.spec.scope,
            spec.child("scope"),
            &crd.spec.scope,
        );
        immutable(
            crd.spec.names.kind != old.spec.names.kind,
            spec.child("names").child("kind"),
            &crd.spec.names.kind,
        );
    }
    immutable(
        crd.spec.group != old.spec.group,
        spec.child("group"),
        &crd.spec.group,
    );
    immutable(
        crd.spec.names.plural != old.spec.names.plural,
        spec.child("names").child("plural"),
        &crd.spec.names.plural,
    );
    errors.append(validate_status(crd));
    errors.append(validate_stored_versions(crd));
    errors.append(validate_api_approval(crd, Some(old)));
    errors.append(validate_preserve_unknown_fields(crd));
    errors
}

pub fn validate_status_update(crd: &Definition) -> ErrorList {
    validate_status(crd)
}

fn validate_name(crd: &Definition) -> ErrorList {
    let mut errors = ErrorList::new();
    let required = format!("{}.{}", crd.spec.names.plural, crd.spec.group);
    if crd.metadata.name != required {
        errors.push(Error::invalid(
            &Path::new("metadata").child("name"),
            crd.metadata.name.as_str(),
            "must be spec.names.plural+\".\"+spec.group",
        ));
    }
    errors
}

fn validate_status(crd: &Definition) -> ErrorList {
    validate_names(
        &crd.status.accepted_names,
        &Path::new("status").child("acceptedNames"),
    )
}

fn validate_stored_versions(crd: &Definition) -> ErrorList {
    let path = Path::new("status").child("storedVersions");
    let stored = &crd.status.stored_versions;
    let shown = || BadValue::Json(serde_json::json!(stored));
    let mut errors = ErrorList::new();
    if stored.is_empty() {
        errors.push(Error::invalid(
            &path,
            shown(),
            "must have at least one stored version",
        ));
        return errors;
    }
    for version in &crd.spec.versions {
        if version.storage && !stored.contains(&version.name) {
            errors.push(Error::invalid(
                &path,
                shown(),
                format!("must have the storage version {}", version.name),
            ));
        }
    }
    for (i, version) in stored.iter().enumerate() {
        if !crd.spec.versions.iter().any(|v| v.name == *version) {
            errors.push(Error::invalid(
                &path.index(i),
                version.as_str(),
                format!(
                    "missing from spec.versions; {version} was previously a storage version, \
                     and must remain in spec.versions until a storage migration ensures no \
                     data remains persisted in {version} and removes {version} from \
                     status.storedVersions"
                ),
            ));
        }
    }
    errors
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Approval {
    Invalid,
    Missing,
    Approved,
    Bypassed,
}

#[must_use]
pub fn is_protected_group(group: &str) -> bool {
    ["k8s.io", "kubernetes.io"]
        .iter()
        .any(|domain| group == *domain || group.ends_with(&format!(".{domain}")))
}

/// The approval state the annotation of a CRD in a protected group expresses, and the
/// text explaining it.
#[must_use]
pub fn api_approval<S>(crd: &Definition<S>) -> (Approval, String) {
    let annotation = crd
        .metadata
        .annotations
        .get(API_APPROVED_ANNOTATION)
        .map_or("", String::as_str);
    let is_url = annotation.split_once("://").is_some_and(|(scheme, rest)| {
        !scheme.is_empty() && !rest.starts_with('/') && !rest.is_empty()
    });
    if annotation.is_empty() {
        (
            Approval::Missing,
            format!(
                "protected groups must have approval annotation \"{API_APPROVED_ANNOTATION}\", \
                 see https://github.com/kubernetes/enhancements/pull/1111"
            ),
        )
    } else if annotation.starts_with("unapproved") {
        (
            Approval::Bypassed,
            format!("not approved: {}", gofmt_quote(annotation)),
        )
    } else if is_url {
        (Approval::Approved, format!("approved in {annotation}"))
    } else {
        (
            Approval::Invalid,
            format!(
                "protected groups must have approval annotation \"{API_APPROVED_ANNOTATION}\" \
                 with either a URL or a reason starting with \"unapproved\", see \
                 https://github.com/kubernetes/enhancements/pull/1111"
            ),
        )
    }
}

fn gofmt_quote(text: &str) -> String {
    BadValue::String(text.to_owned()).to_string()
}

fn validate_api_approval(crd: &Definition, old: Option<&Definition>) -> ErrorList {
    let mut errors = ErrorList::new();
    if !is_protected_group(&crd.spec.group) {
        return errors;
    }
    let (state, reason) = api_approval(crd);
    if old.is_some_and(|old| api_approval(old).0 == state) {
        return errors;
    }
    let path = Path::new("metadata")
        .child("annotations")
        .key(API_APPROVED_ANNOTATION);
    match state {
        Approval::Approved | Approval::Bypassed => {}
        Approval::Missing => errors.push(Error::required(&path, reason)),
        Approval::Invalid => {
            let value = crd
                .metadata
                .annotations
                .get(API_APPROVED_ANNOTATION)
                .cloned()
                .unwrap_or_default();
            errors.push(Error::invalid(&path, value, reason));
        }
    }
    errors
}

fn validate_preserve_unknown_fields(crd: &Definition) -> ErrorList {
    let mut errors = ErrorList::new();
    if crd.spec.preserve_unknown_fields == Some(true) {
        errors.push(Error::invalid(
            &Path::new("spec").child("preserveUnknownFields"),
            true,
            "cannot set to true, set x-kubernetes-preserve-unknown-fields to true in \
             spec.versions[*].schema instead",
        ));
    }
    errors
}

fn enum_string(path: &Path, value: &str, accepted: &[&str]) -> ErrorList {
    let mut errors = ErrorList::new();
    if value.is_empty() {
        errors.push(Error::required(path, ""));
    } else if !accepted.contains(&value) {
        errors.push(Error::not_supported(path, value, accepted));
    }
    errors
}

fn has_status(subresources: Option<&Subresources>) -> bool {
    subresources.is_some_and(|s| s.status.is_some())
}

fn versions_json(raw: &Value) -> BadValue {
    BadValue::Json(
        raw.pointer("/spec/versions")
            .cloned()
            .unwrap_or(Value::Null),
    )
}

fn validate_spec(crd: &Definition, raw: &Value, options: &Options<'_>) -> ErrorList {
    let spec = &crd.spec;
    let path = Path::new("spec");
    let mut errors = ErrorList::new();

    let group = path.child("group");
    if spec.group.is_empty() {
        errors.push(Error::required(&group, ""));
    } else {
        let problems = is_dns1123_subdomain(&spec.group);
        if !problems.is_empty() {
            errors.push(Error::invalid(
                &group,
                spec.group.as_str(),
                problems.join(","),
            ));
        } else if !spec.group.contains('.') {
            errors.push(Error::invalid(
                &group,
                spec.group.as_str(),
                "should be a domain with at least one dot",
            ));
        }
    }
    errors.append(enum_string(
        &path.child("scope"),
        &spec.scope,
        &["Cluster", "Namespaced"],
    ));

    let shared = Shared::of(&spec.versions);
    let first = spec.versions.first();
    let shared_schema = first
        .filter(|_| shared.schema)
        .and_then(|v| v.schema.as_ref())
        .and_then(|v| v.open_api_v3_schema.as_ref());
    if shared_schema.is_none() {
        for (i, version) in spec.versions.iter().enumerate() {
            let has = version
                .schema
                .as_ref()
                .is_some_and(|s| s.open_api_v3_schema.is_some());
            if !has {
                let path = path
                    .child("versions")
                    .index(i)
                    .child("schema")
                    .child("openAPIV3Schema");
                errors.push(Error::required(&path, ""));
            }
        }
    }

    let raw_schema = |i: usize| {
        raw.pointer(&format!("/spec/versions/{i}/schema/openAPIV3Schema"))
            .unwrap_or(&Value::Null)
    };
    let mut names = HashSet::new();
    let mut unique = true;
    for (i, version) in spec.versions.iter().enumerate() {
        unique &= names.insert(version.name.as_str());
        let path = path.child("versions").index(i);
        let problems = is_dns1035_label(&version.name);
        if !problems.is_empty() {
            errors.push(Error::invalid(
                &path.child("name"),
                version.name.as_str(),
                problems.join(","),
            ));
        }
        let status = has_status(version.subresources.as_ref());
        errors.append(validate_version(
            version,
            raw_schema(i),
            &shared,
            &path,
            status,
            options,
        ));
    }
    if !unique {
        errors.push(Error::invalid(
            &path.child("versions"),
            versions_json(raw),
            "must contain unique version names",
        ));
    }
    if spec.versions.iter().filter(|v| v.storage).count() != 1 {
        errors.push(Error::invalid(
            &path.child("versions"),
            versions_json(raw),
            "must have exactly one version marked as storage version",
        ));
    }

    let names_path = path.child("names");
    for (field, value) in [
        ("plural", &spec.names.plural),
        ("singular", &spec.names.singular),
        ("kind", &spec.names.kind),
        ("listKind", &spec.names.list_kind),
    ] {
        if value.is_empty() {
            errors.push(Error::required(&names_path.child(field), ""));
        }
    }
    errors.append(validate_names(&spec.names, &names_path));

    if let Some(first) = first {
        let any_status = spec
            .versions
            .iter()
            .any(|v| has_status(v.subresources.as_ref()));
        if shared.schema
            && let Some(schema) = shared_schema
        {
            errors.append(validate_schema_root(
                schema,
                raw_schema(0),
                any_status,
                &path.child("validation"),
                options,
                options.unchanged.contains(&first.name.as_str()),
            ));
        }
        if shared.subresources {
            errors.append(validate_subresources(
                first.subresources.as_ref(),
                &path.child("subresources"),
            ));
        }
        if shared.columns {
            for (i, column) in first.additional_printer_columns.iter().enumerate() {
                let path = path.child("additionalPrinterColumns").index(i);
                errors.append(validate_column(column, &path));
            }
        }
        if shared.selectable_fields && !first.selectable_fields.is_empty() {
            match shared_schema {
                None => errors.push(Error::invalid(
                    &path.child("selectableFields"),
                    "",
                    "may only be set when validations.schema is included",
                )),
                Some(schema) => errors.append(validate_selectable_fields(
                    &first.selectable_fields,
                    schema,
                    &path.child("selectableFields"),
                    &path.child("schema.openAPIV3Schema"),
                )),
            }
        }
    }

    errors.append(validate_conversion(
        spec.conversion.as_ref(),
        &path.child("conversion"),
        options,
    ));
    errors
}

fn validate_version(
    version: &Version,
    raw_schema: &Value,
    shared: &Shared,
    path: &Path,
    status_enabled: bool,
    options: &Options<'_>,
) -> ErrorList {
    let mut errors = ErrorList::new();
    for problem in deprecation_warning_problems(version) {
        errors.push(Error::invalid(
            &path.child("deprecationWarning"),
            version.deprecation_warning.clone().unwrap_or_default(),
            problem,
        ));
    }
    let schema = version
        .schema
        .as_ref()
        .and_then(|s| s.open_api_v3_schema.as_ref());
    if !shared.schema
        && let Some(schema) = schema
    {
        errors.append(validate_schema_root(
            schema,
            raw_schema,
            status_enabled,
            &path.child("schema"),
            options,
            options.unchanged.contains(&version.name.as_str()),
        ));
    }
    if !shared.subresources {
        errors.append(validate_subresources(
            version.subresources.as_ref(),
            &path.child("subresources"),
        ));
    }
    if !shared.columns {
        for (i, column) in version.additional_printer_columns.iter().enumerate() {
            let path = path.child("additionalPrinterColumns").index(i);
            errors.append(validate_column(column, &path));
        }
    }
    if !shared.selectable_fields && !version.selectable_fields.is_empty() {
        match schema {
            None => errors.push(Error::invalid(
                &path.child("selectableFields"),
                "",
                "may only be set when `version.schema.openAPIV3Schema` is not included",
            )),
            Some(schema) => errors.append(validate_selectable_fields(
                &version.selectable_fields,
                schema,
                &path.child("selectableFields"),
                &path.child("schema.openAPIV3Schema"),
            )),
        }
    }
    errors
}

/// Whether a character is a letter, mark, number, punctuation, symbol or the ASCII space.
fn is_printable(c: char) -> bool {
    // Marks are escaped only where nothing stands before them.
    matches!(c, '"' | '\'' | '\\') || format!("a{c}").escape_debug().eq(['a', c])
}

fn deprecation_warning_problems(version: &Version) -> Vec<String> {
    let Some(warning) = &version.deprecation_warning else {
        return Vec::new();
    };
    if !version.deprecated {
        return vec!["can only be set for deprecated versions".to_owned()];
    }
    let mut problems = Vec::new();
    if warning.len() > 256 {
        problems.push("must be <= 256 characters long".to_owned());
    }
    if warning.is_empty() {
        problems.push("must not be an empty string".to_owned());
    }
    if let Some((i, _)) = warning.char_indices().find(|(_, c)| !is_printable(*c)) {
        problems.push(format!(
            "must only contain printable UTF-8 characters; non-printable character found at \
             index {i}"
        ));
    }
    problems
}

fn validate_names(names: &Names, path: &Path) -> ErrorList {
    let mut errors = ErrorList::new();
    let mut label = |path: Path, value: &str, prefix: &str, lower: bool| {
        if value.is_empty() {
            return;
        }
        let problems = if lower {
            is_dns1035_label(&value.to_lowercase())
        } else {
            is_dns1035_label(value)
        };
        if !problems.is_empty() {
            let detail = format!("{prefix}{}", problems.join(","));
            errors.push(Error::invalid(&path, value, detail));
        }
    };
    const MIXED: &str = "may have mixed case, but should otherwise match: ";
    label(path.child("plural"), &names.plural, "", false);
    label(path.child("singular"), &names.singular, "", false);
    label(path.child("kind"), &names.kind, MIXED, true);
    label(path.child("listKind"), &names.list_kind, MIXED, true);
    for (i, short) in names.short_names.iter().enumerate() {
        let problems = is_dns1035_label(short);
        if !problems.is_empty() {
            errors.push(Error::invalid(
                &path.child("shortNames").index(i),
                short.as_str(),
                problems.join(","),
            ));
        }
    }
    if !names.kind.is_empty() && names.kind == names.list_kind {
        errors.push(Error::invalid(
            &path.child("listKind"),
            names.list_kind.as_str(),
            "kind and listKind may not be the same",
        ));
    }
    for (i, category) in names.categories.iter().enumerate() {
        let problems = is_dns1035_label(category);
        if !problems.is_empty() {
            errors.push(Error::invalid(
                &path.child("categories").index(i),
                category.as_str(),
                problems.join(","),
            ));
        }
    }
    errors
}

fn simple_json_path(text: &str, path: &Path) -> ErrorList {
    let mut errors = ErrorList::new();
    if text.is_empty() {
        errors.push(Error::invalid(path, text, "must not be empty"));
    } else if !text.starts_with('.') {
        errors.push(Error::invalid(
            path,
            text,
            "must be a simple json path starting with .",
        ));
    }
    errors
}

fn validate_column(column: &Column, path: &Path) -> ErrorList {
    let mut errors = ErrorList::new();
    if column.name.is_empty() {
        errors.push(Error::required(&path.child("name"), ""));
    }
    let types = format!("must be one of {}", COLUMN_TYPES.join(","));
    if column.kind.is_empty() {
        errors.push(Error::required(&path.child("type"), types));
    } else if !COLUMN_TYPES.contains(&column.kind.as_str()) {
        errors.push(Error::invalid(
            &path.child("type"),
            column.kind.as_str(),
            types,
        ));
    }
    if !column.format.is_empty() && !COLUMN_FORMATS.contains(&column.format.as_str()) {
        errors.push(Error::invalid(
            &path.child("format"),
            column.format.as_str(),
            format!("must be one of {}", COLUMN_FORMATS.join(",")),
        ));
    }
    if column.json_path.is_empty() {
        errors.push(Error::required(&path.child("JSONPath"), ""));
    } else {
        errors.append(simple_json_path(&column.json_path, &path.child("JSONPath")));
    }
    errors
}

fn validate_subresources(subresources: Option<&Subresources>, path: &Path) -> ErrorList {
    let mut errors = ErrorList::new();
    let Some(scale) = subresources.and_then(|s| s.scale.as_ref()) else {
        return errors;
    };
    let mut check = |field: &str, value: &str, prefixes: &[&str], detail: &str| {
        let path = path.child(field);
        if value.is_empty() {
            errors.push(Error::required(&path, ""));
            return;
        }
        let problems = simple_json_path(value, &path);
        if !problems.is_empty() {
            errors.append(problems);
        } else if !prefixes.iter().any(|p| value.starts_with(p)) {
            errors.push(Error::invalid(&path, value, detail));
        }
    };
    check(
        "scale.specReplicasPath",
        &scale.spec_replicas_path,
        &[".spec."],
        "should be a json path under .spec",
    );
    check(
        "scale.statusReplicasPath",
        &scale.status_replicas_path,
        &[".status."],
        "should be a json path under .status",
    );
    if let Some(selector) = scale
        .label_selector_path
        .as_deref()
        .filter(|p| !p.is_empty())
    {
        check(
            "scale.labelSelectorPath",
            selector,
            &[".spec.", ".status."],
            "should be a json path under either .spec or .status",
        );
    }
    errors
}

fn validate_selectable_fields(
    fields: &[SelectableField],
    schema: &Props,
    path: &Path,
    schema_path: &Path,
) -> ErrorList {
    let mut errors = ErrorList::new();
    if let Some(reason) = structural::unsupported(schema) {
        errors.push(Error::invalid(schema_path, "", reason));
    }
    let mut seen = HashSet::new();
    for (i, field) in fields.iter().enumerate() {
        let path = path.index(i).child("jsonPath");
        let json_path = field.json_path.as_str();
        if json_path.is_empty() {
            errors.push(Error::required(&path, ""));
            continue;
        }
        let (canonical, found) = match field_path::resolve(schema, json_path, Brackets::Refused) {
            Ok(found) => found,
            Err(problem) => {
                errors.push(Error::invalid(
                    &path,
                    json_path,
                    format!("is an invalid path: {problem}"),
                ));
                continue;
            }
        };
        let canonical = canonical.as_str().to_owned();
        if canonical == "metadata" || canonical.starts_with("metadata.") {
            errors.push(Error::invalid(
                &path,
                json_path,
                "must not point to fields in metadata",
            ));
        }
        let selectable = ["string", "boolean", "integer"];
        if !found.is_some_and(|found| selectable.contains(&found.kind.as_str())) {
            errors.push(Error::invalid(
                &path,
                json_path,
                "must point to a field of type string, boolean or integer. Enum string fields \
                 and strings with formats are allowed.",
            ));
        }
        if !seen.insert(canonical) {
            errors.push(Error::duplicate(&path, json_path));
        }
    }
    if seen.len() > MAX_SELECTABLE_FIELDS {
        errors.push(Error::too_many(path, seen.len(), MAX_SELECTABLE_FIELDS));
    }
    errors
}

/// PEM certificates of a CA bundle as it is on the wire (base64 of PEM).
pub fn ca_certificates(ca_bundle: &str) -> Result<Vec<CertificateDer<'static>>, String> {
    let pem = STANDARD
        .decode(ca_bundle)
        .map_err(|e| format!("illegal base64 data: {e}"))?;
    let certificates: Vec<_> = CertificateDer::pem_slice_iter(&pem)
        .collect::<Result<_, _>>()
        .map_err(|e| format!("unable to load root certificates: {e}"))?;
    if certificates.is_empty() {
        return Err(
            "unable to load root certificates: unable to parse bytes as PEM block".to_owned(),
        );
    }
    Ok(certificates)
}

fn ca_bundle_is_invalid(config: &ClientConfig) -> bool {
    config
        .ca_bundle
        .as_deref()
        .is_some_and(|bundle| !bundle.is_empty() && ca_certificates(bundle).is_err())
}

/// Whether the conversion webhook of the CRD has a CA bundle that does not parse.
#[must_use]
pub fn has_invalid_ca_bundle<S>(crd: &Definition<S>) -> bool {
    crd.spec
        .conversion
        .as_ref()
        .and_then(|c| c.webhook.as_ref())
        .and_then(|w| w.client_config.as_ref())
        .is_some_and(ca_bundle_is_invalid)
}

fn allow_invalid_ca_bundle(old: &Definition) -> bool {
    !old.condition_is_true("Established") || has_invalid_ca_bundle(old)
}

/// Whether the webhook of a stored definition accepts only versions that are not spoken.
fn lacks_review_version(old: &Definition) -> bool {
    let conversion = old.spec.conversion.as_ref();
    conversion
        .and_then(|c| c.webhook.as_ref())
        .map(|w| &w.conversion_review_versions)
        .is_some_and(|versions| !versions.is_empty() && !has_review_version(versions))
}

fn has_review_version(versions: &[String]) -> bool {
    versions.iter().any(|version| version == REVIEW_VERSION)
}

struct Url<'a> {
    scheme: &'a str,
    host: &'a str,
    user: Option<&'a str>,
    fragment: &'a str,
    query: &'a str,
}

fn split_url(url: &str) -> Url<'_> {
    let (rest, fragment) = url.split_once('#').unwrap_or((url, ""));
    let (rest, query) = rest.split_once('?').unwrap_or((rest, ""));
    let (scheme, rest) = rest.split_once("://").unwrap_or(("", rest));
    let authority = rest.split('/').next().unwrap_or_default();
    let (user, host) = match authority.rsplit_once('@') {
        Some((user, host)) => (Some(user), host),
        None => (None, authority),
    };
    Url {
        scheme,
        host: if scheme.is_empty() { "" } else { host },
        user: user.filter(|_| !scheme.is_empty()),
        fragment,
        query,
    }
}

fn validate_webhook_url(path: &Path, url: &str) -> ErrorList {
    const FORM: &str = "; desired format: https://host[/path]";
    let mut errors = ErrorList::new();
    let parts = split_url(url);
    if parts.scheme != "https" {
        errors.push(Error::invalid(
            path,
            parts.scheme,
            format!("'https' is the only allowed URL scheme{FORM}"),
        ));
    }
    if parts.host.is_empty() {
        errors.push(Error::invalid(
            path,
            "",
            format!("host must be specified{FORM}"),
        ));
    }
    if let Some(user) = parts.user {
        errors.push(Error::invalid(
            path,
            user,
            "user information is not permitted in the URL",
        ));
    }
    if !parts.fragment.is_empty() {
        errors.push(Error::invalid(
            path,
            parts.fragment,
            "fragments are not permitted in the URL",
        ));
    }
    if !parts.query.is_empty() {
        errors.push(Error::invalid(
            path,
            parts.query,
            "query parameters are not permitted in the URL",
        ));
    }
    errors
}

fn validate_webhook_service(path: &Path, config: &ClientConfig) -> ErrorList {
    let mut errors = ErrorList::new();
    let Some(service) = &config.service else {
        return errors;
    };
    if service.name.is_empty() {
        errors.push(Error::required(&path.child("name"), ""));
    }
    if service.namespace.is_empty() {
        errors.push(Error::required(&path.child("namespace"), ""));
    }
    let port = service.port.unwrap_or(443);
    if !(1..=65535).contains(&port) {
        errors.push(Error::invalid(
            &path.child("port"),
            port,
            "port is not valid: must be between 1 and 65535, inclusive",
        ));
    }
    let Some(url_path) = service.path.as_deref() else {
        return errors;
    };
    let path = path.child("path");
    if url_path.is_empty() || url_path == "/" {
        return errors;
    }
    if url_path == "//" {
        errors.push(Error::invalid(
            &path,
            url_path,
            "segment[0] may not be empty",
        ));
        return errors;
    }
    if !url_path.starts_with('/') {
        errors.push(Error::invalid(&path, url_path, "must start with a '/'"));
    }
    let to_check = url_path.get(1..).unwrap_or_default();
    let to_check = to_check.strip_suffix('/').unwrap_or(to_check);
    for (i, step) in to_check.split('/').enumerate() {
        if step.is_empty() {
            errors.push(Error::invalid(
                &path,
                url_path,
                format!("segment[{i}] may not be empty"),
            ));
            continue;
        }
        for failure in is_dns1123_subdomain(step) {
            errors.push(Error::invalid(
                &path,
                url_path,
                format!("segment[{i}]: {failure}"),
            ));
        }
    }
    errors
}

fn validate_conversion(
    conversion: Option<&Conversion>,
    path: &Path,
    options: &Options<'_>,
) -> ErrorList {
    let mut errors = ErrorList::new();
    let Some(conversion) = conversion else {
        return errors;
    };
    errors.append(enum_string(
        &path.child("strategy"),
        &conversion.strategy,
        &["None", "Webhook"],
    ));
    let config_path = path.child("webhookClientConfig");
    let versions_path = path.child("conversionReviewVersions");
    let webhook = conversion.webhook.as_ref();
    let config = webhook.and_then(|w| w.client_config.as_ref());
    let versions = webhook.map_or(&[][..], |w| &w.conversion_review_versions[..]);
    if conversion.strategy != "Webhook" {
        if config.is_some() {
            errors.push(Error::forbidden(
                &config_path,
                "should not be set when strategy is not set to Webhook",
            ));
        }
        if !versions.is_empty() {
            errors.push(Error::forbidden(
                &versions_path,
                "should not be set when strategy is not set to Webhook",
            ));
        }
        return errors;
    }
    match config {
        None => errors.push(Error::required(
            &config_path,
            "required when strategy is set to Webhook",
        )),
        Some(config) => {
            match (&config.url, &config.service) {
                (Some(url), None) => {
                    errors.append(validate_webhook_url(&config_path.child("url"), url));
                }
                (None, Some(_)) => {
                    errors.append(validate_webhook_service(
                        &config_path.child("service"),
                        config,
                    ));
                }
                _ => errors.push(Error::required(
                    &config_path,
                    "exactly one of url or service is required",
                )),
            }
            if !options.allow_invalid_ca_bundle
                && let Some(bundle) = config.ca_bundle.as_deref().filter(|b| !b.is_empty())
                && let Err(problem) = ca_certificates(bundle)
            {
                errors.push(Error::invalid(
                    &config_path.child("caBundle"),
                    BadValue::Omitted,
                    problem,
                ));
            }
        }
    }
    if versions.is_empty() {
        errors.push(Error::required(&versions_path, REVIEW_VERSION_REQUIRED));
        return errors;
    }
    let mut seen = HashSet::new();
    for (i, version) in versions.iter().enumerate() {
        let path = versions_path.index(i);
        if !seen.insert(version.as_str()) {
            errors.push(Error::invalid(&path, version.as_str(), "duplicate version"));
            continue;
        }
        for problem in is_dns1035_label(version) {
            errors.push(Error::invalid(&path, version.as_str(), problem));
        }
    }
    if options.require_review_version && !has_review_version(versions) {
        errors.push(Error::invalid(
            &versions_path,
            BadValue::Json(serde_json::json!(versions)),
            REVIEW_VERSION_REQUIRED,
        ));
    }
    errors
}

/// The fields of a root schema that are set, by their upstream names and in upstream's
/// order, with whether a root schema may set them when status is a subresource.
fn root_fields(s: &Props) -> Vec<(&'static str, bool)> {
    let all = [
        ("ID", !s.id.is_empty(), false),
        ("Schema", !s.schema.is_empty(), false),
        ("Ref", s.reference.is_some(), false),
        ("Description", !s.description.is_empty(), true),
        ("Type", !s.kind.is_empty(), true),
        ("Format", !s.format.is_empty(), true),
        ("Title", !s.title.is_empty(), true),
        ("Default", s.default.is_some(), false),
        ("Maximum", s.maximum.is_some(), true),
        ("ExclusiveMaximum", s.exclusive_maximum, true),
        ("Minimum", s.minimum.is_some(), true),
        ("ExclusiveMinimum", s.exclusive_minimum, true),
        ("MaxLength", s.max_length.is_some(), true),
        ("MinLength", s.min_length.is_some(), true),
        ("Pattern", !s.pattern.is_empty(), true),
        ("MaxItems", s.max_items.is_some(), true),
        ("MinItems", s.min_items.is_some(), true),
        ("UniqueItems", s.unique_items, true),
        ("MultipleOf", s.multiple_of.is_some(), true),
        ("Enum", !s.enumeration.is_empty(), false),
        ("MaxProperties", s.max_properties.is_some(), false),
        ("MinProperties", s.min_properties.is_some(), false),
        ("Required", !s.required.is_empty(), true),
        ("Items", s.items.is_some(), true),
        ("AllOf", !s.all_of.is_empty(), false),
        ("OneOf", !s.one_of.is_empty(), false),
        ("AnyOf", !s.any_of.is_empty(), false),
        ("Not", s.not.is_some(), false),
        ("Properties", !s.properties.is_empty(), true),
        (
            "AdditionalProperties",
            s.additional_properties.is_some(),
            false,
        ),
        ("PatternProperties", !s.pattern_properties.is_empty(), false),
        ("Dependencies", !s.dependencies.is_empty(), false),
        ("AdditionalItems", s.additional_items.is_some(), false),
        ("Definitions", !s.definitions.is_empty(), false),
        ("ExternalDocs", s.external_docs.is_some(), true),
        ("Example", s.example.is_some(), true),
        ("Nullable", s.nullable, false),
        (
            "XPreserveUnknownFields",
            s.x_preserve_unknown_fields.is_some(),
            true,
        ),
        ("XEmbeddedResource", s.x_embedded_resource, false),
        ("XIntOrString", s.x_int_or_string, false),
        ("XListMapKeys", !s.x_list_map_keys.is_empty(), false),
        ("XListType", s.x_list_type.is_some(), false),
        ("XMapType", s.x_map_type.is_some(), false),
        ("XValidations", !s.x_validations.is_empty(), true),
    ];
    all.into_iter()
        .filter(|(_, set, _)| *set)
        .map(|(name, _, allowed)| (name, allowed))
        .collect()
}

fn validate_schema_root(
    schema: &Props,
    raw: &Value,
    status_enabled: bool,
    path: &Path,
    options: &Options<'_>,
    unchanged: bool,
) -> ErrorList {
    let schema_path = path.child("openAPIV3Schema");
    let mut errors = ErrorList::new();
    if status_enabled {
        for (name, allowed) in root_fields(schema) {
            if name == "Type" {
                if schema.kind != "object" {
                    errors.push(Error::invalid(
                        &path.child("openAPIV3Schema.type"),
                        schema.kind.as_str(),
                        "only \"object\" is allowed as the type at the root of the schema if \
                         the status subresource is enabled",
                    ));
                    break;
                }
            } else if !allowed {
                errors.push(Error::invalid(
                    &schema_path,
                    BadValue::Omitted,
                    format!(
                        "only {ROOT_FIELDS_WITH_STATUS} fields are allowed at the root of the \
                         schema if the status subresource is enabled"
                    ),
                ));
                break;
            }
        }
    }
    if schema.nullable {
        errors.push(Error::forbidden(
            &path.child("openAPIV3Schema.nullable"),
            "nullable cannot be true at the root",
        ));
    }

    let table = OwnedSchema::from_openapi(raw);
    let mut init_error = None;
    let mut rules_usable = false;
    if let Some(reason) = structural::unsupported(schema) {
        init_error = Some(Error::invalid(&schema_path, "", reason));
    } else {
        let structure = structural::validate(&schema_path, schema);
        if structure.is_empty() {
            let mut defaults = Defaults {
                rules: options
                    .rules
                    .map(|_| Budget::new(RUNTIME_BUDGET).with_deadline(limits::deadline())),
                errors: ErrorList::new(),
                stopped: false,
            };
            if let Ok(table) = &table {
                let within = Within {
                    resource: table.root(),
                    steps: Vec::new(),
                    of_metadata: false,
                };
                let place = Place::Resource;
                defaults.check(schema, raw, table.root(), place, &within, &schema_path);
            }
            rules_usable = defaults.errors.is_empty();
            errors.append(defaults.errors);
        } else {
            errors.append(structure);
        }
    }

    let walk = Walk {
        options,
        check_rules: rules_usable,
        limit_each_rule: !unchanged,
    };
    let state = State {
        allow_defaults: true,
        no_defaults_reason: "",
        inside_meta: false,
        uncorrelatable: None,
        cardinality: Some(1),
        place: Place::Resource,
    };
    let mut found = Found::default();
    walk.schema(schema, raw, &schema_path, &state, true, true, &mut found);
    errors.0.append(&mut found.schema);
    errors.0.append(&mut found.rules);
    if found.total_cost > SCHEMA_COST_LIMIT {
        for (path, _) in &found.most_expensive {
            errors.push(Error::forbidden(
                path,
                "contributed to estimated rule cost total exceeding cost limit for entire \
                 OpenAPIv3 schema",
            ));
        }
        errors.push(Error::forbidden(
            &schema_path,
            over_budget(
                "x-kubernetes-validations estimated rule cost total for entire OpenAPIv3 schema",
                found.total_cost,
                SCHEMA_COST_LIMIT,
            ),
        ));
    }

    if errors.is_empty()
        && let Some(error) = init_error
    {
        errors.push(error);
    }
    if errors.is_empty()
        && let Err(error) = table
    {
        errors.push(Error::invalid(
            path,
            "",
            format!("error building validator: {error}"),
        ));
    }
    errors
}

/// Checks that defaults are valid values of the schema they sit in and hold no fields the
/// schema would prune.
struct Defaults {
    /// Whether rules are held against the defaults, and what they may still cost.
    rules: Option<Budget>,
    errors: ErrorList,
    /// The budget is spent: no further default is checked.
    stopped: bool,
}

/// How a value inside of the type or metadata of a resource is reached.
#[derive(Clone)]
enum Step {
    Property(String),
    Item,
}

/// The resource that a schema is a part of.
#[derive(Clone)]
struct Within<'t> {
    resource: Schema<'t>,
    steps: Vec<Step>,
    /// Whether the schema is part of its type or metadata.
    of_metadata: bool,
}

impl Within<'_> {
    fn step(&self, step: Step, of_metadata: bool) -> Self {
        let mut steps = self.steps.clone();
        steps.push(step);
        Self {
            resource: self.resource,
            steps,
            of_metadata: self.of_metadata || of_metadata,
        }
    }

    /// The resource with nothing but `value` at this place, and a type if that is not it.
    fn resource_with(&self, value: &Value) -> Value {
        let mut resource = self
            .steps
            .iter()
            .rev()
            .fold(value.clone(), |held, step| match step {
                Step::Property(name) => json!({ name: held }),
                Step::Item => json!([held]),
            });
        if let Some(resource) = resource.as_object_mut() {
            for (field, value) in [("kind", "Validation"), ("apiVersion", "validation/v1")] {
                resource.entry(field).or_insert_with(|| value.into());
            }
        }
        resource
    }
}

impl Defaults {
    fn check(
        &mut self,
        schema: &Props,
        raw: &Value,
        table: Schema<'_>,
        place: Place,
        within: &Within<'_>,
        path: &Path,
    ) {
        let is_resource = place == Place::Resource || schema.x_embedded_resource;
        let root = Within {
            resource: table,
            steps: Vec::new(),
            of_metadata: false,
        };
        let within = if is_resource { &root } else { within };
        if let Some(default) = &schema.default {
            let path = path.child("default");
            let mut errors = Self::values(default, table, is_resource, within, &path);
            if errors.is_empty()
                && let Some(budget) = &mut self.rules
                && let Some(rules) = Rules::compile(raw, place)
            {
                let (found, complete) = rules.check_default(default, table, &path, budget);
                errors = found;
                self.stopped = !complete;
            }
            self.errors.append(errors);
        }
        if self.stopped {
            return;
        }
        if let (Some(items), Some(table)) = (schema.item(), table.items()) {
            let raw = raw.get("items").unwrap_or(&Value::Null);
            let within = within.step(Step::Item, false);
            let path = path.child("items");
            self.check(items, raw, table, Place::Elsewhere, &within, &path);
        }
        for (name, property) in &schema.properties {
            if self.stopped {
                return;
            }
            let Some(field) = table.field(name) else {
                continue;
            };
            let raw = raw
                .get("properties")
                .and_then(|p| p.get(name))
                .unwrap_or(&Value::Null);
            let of_metadata = is_resource && META_FIELDS.contains(&name.as_str());
            let within = within.step(Step::Property(name.clone()), of_metadata);
            let path = path.child("properties").key(name);
            self.check(
                property,
                raw,
                field.schema(),
                Place::Elsewhere,
                &within,
                &path,
            );
        }
    }

    /// What is wrong with a default apart from rules.
    fn values(
        default: &Value,
        table: Schema<'_>,
        is_resource: bool,
        within: &Within<'_>,
        path: &Path,
    ) -> ErrorList {
        if within.of_metadata {
            let resource = within.resource_with(default);
            let errors = validate_resources(&resource, within.resource, &Path::default(), true);
            if let Some(problem) = errors.aggregate() {
                let detail = format!("must result in valid metadata: {problem}");
                return Error::invalid(path, default, detail).into();
            }
            return validate_value(default, table, path, is_resource);
        }
        let mut errors = ErrorList::new();
        let mut pruned = default.clone();
        prune(&mut pruned, table, is_resource);
        if pruned != *default {
            let detail = "must not have unknown fields";
            errors.push(Error::invalid(path, default, detail));
        }
        errors.append(validate_value(default, table, path, is_resource));
        errors
    }
}

#[derive(Clone)]
struct State {
    allow_defaults: bool,
    no_defaults_reason: &'static str,
    inside_meta: bool,
    /// The schema below which `oldSelf` has nothing to be correlated with.
    uncorrelatable: Option<Path>,
    /// How often this schema node can occur in one object; `None` when a list or map
    /// above it declares no bound.
    cardinality: Option<u64>,
    place: Place,
}

impl State {
    /// The state of what `s` holds.
    fn below(&self, s: &Props) -> Self {
        let bound = |declared: Option<i64>| declared.map(|max| u64::try_from(max).unwrap_or(0));
        let elements = match s.kind.as_str() {
            "object" if s.additional_properties.is_some() => bound(s.max_properties),
            "array" => bound(s.max_items),
            _ => Some(1),
        };
        Self {
            cardinality: self
                .cardinality
                .zip(elements)
                .map(|(above, elements)| above.saturating_mul(elements)),
            place: Place::Elsewhere,
            ..self.clone()
        }
    }

    fn forbid_defaults(&self, reason: &'static str) -> Self {
        Self {
            allow_defaults: false,
            no_defaults_reason: reason,
            ..self.clone()
        }
    }

    fn forbid_old_self(&self, path: &Path) -> Self {
        Self {
            uncorrelatable: self.uncorrelatable.clone().or_else(|| Some(path.clone())),
            ..self.clone()
        }
    }
}

#[derive(Default)]
struct Found {
    schema: Vec<Error>,
    rules: Vec<Error>,
    /// The estimated costs of all rules together.
    total_cost: u64,
    /// The rules that weigh at least a hundredth of the limit, the heaviest first.
    most_expensive: Vec<(Path, u64)>,
}

impl Found {
    fn observe(&mut self, path: Path, cost: u64) {
        self.total_cost = self.total_cost.saturating_add(cost);
        if cost < SCHEMA_COST_LIMIT / 100 {
            return;
        }
        self.most_expensive.push((path, cost));
        self.most_expensive
            .sort_by_key(|(_, cost)| std::cmp::Reverse(*cost));
        self.most_expensive.truncate(MOST_EXPENSIVE);
    }
}

struct Walk<'a> {
    options: &'a Options<'a>,
    check_rules: bool,
    limit_each_rule: bool,
}

impl Walk<'_> {
    fn standard(s: &Props, path: &Path, state: &State, errors: &mut Vec<Error>) {
        if !s.kind.is_empty() && !OPENAPI_TYPES.contains(&s.kind.as_str()) {
            errors.push(Error::not_supported(
                &path.child("type"),
                s.kind.as_str(),
                &OPENAPI_TYPES,
            ));
        }
        if s.default.is_some() && !state.allow_defaults {
            let mut detail = "must not be set".to_owned();
            if !state.no_defaults_reason.is_empty() {
                detail.push(' ');
                detail.push_str(state.no_defaults_reason);
            }
            errors.push(Error::forbidden(&path.child("default"), detail));
        }
        let mut forbid = |present: bool, field: &str, detail: &str| {
            if present {
                errors.push(Error::forbidden(&path.child(field), detail));
            }
        };
        forbid(!s.id.is_empty(), "id", "id is not supported");
        forbid(
            s.additional_items.is_some(),
            "additionalItems",
            "additionalItems is not supported",
        );
        forbid(
            !s.pattern_properties.is_empty(),
            "patternProperties",
            "patternProperties is not supported",
        );
        forbid(
            !s.definitions.is_empty(),
            "definitions",
            "definitions is not supported",
        );
        forbid(
            !s.dependencies.is_empty(),
            "dependencies",
            "dependencies is not supported",
        );
        forbid(s.reference.is_some(), "$ref", "$ref is not supported");
        forbid(
            s.kind == "null",
            "type",
            "type cannot be set to null, use nullable as an alternative",
        );
        forbid(
            matches!(&s.items, Some(Items::Array(a)) if !a.is_empty()),
            "items",
            "items must be a schema object and not an array",
        );
        forbid(
            state.inside_meta && s.x_embedded_resource,
            "x-kubernetes-embedded-resource",
            "must not be used inside of resource meta",
        );
    }

    #[expect(clippy::too_many_arguments, reason = "the walk carries its position")]
    fn schema(
        &self,
        s: &Props,
        raw: &Value,
        path: &Path,
        state: &State,
        is_root: bool,
        rules_context: bool,
        found: &mut Found,
    ) {
        let before = found.schema.len();
        let errors = &mut found.schema;
        Self::standard(s, path, state, errors);
        let own = state;
        let state = &own.below(s);
        if s.unique_items {
            errors.push(Error::forbidden(
                &path.child("uniqueItems"),
                "uniqueItems cannot be set to true since the runtime complexity becomes quadratic",
            ));
        }

        let child_raw = |key: &str| raw.get(key).unwrap_or(&Value::Null);
        if let Some(additional) = &s.additional_properties {
            let additional_path = path.child("additionalProperties");
            if !s.properties.is_empty() && !matches!(additional, PropsOrBool::Bool(true)) {
                found.schema.push(Error::forbidden(
                    &additional_path,
                    "additionalProperties and properties are mutual exclusive",
                ));
            }
            if let PropsOrBool::Schema(schema) = additional {
                let state = if state.inside_meta {
                    state.forbid_defaults("inside additionalProperties applying to object metadata")
                } else {
                    state.clone()
                };
                self.schema(
                    schema,
                    child_raw("additionalProperties"),
                    &additional_path,
                    &state,
                    false,
                    rules_context,
                    found,
                );
            }
        }

        let correlatable_map = s.x_map_type.as_deref().is_none_or(|t| t == "granular");
        for (name, property) in &s.properties {
            let mut state = state.clone();
            state.place = own.place.property(raw, name);
            if !correlatable_map {
                state = state.forbid_old_self(path);
            }
            if (is_root || s.x_embedded_resource) && META_FIELDS.contains(&name.as_str()) {
                state.inside_meta = true;
                if is_root {
                    state = state.forbid_defaults(match name.as_str() {
                        "metadata" => "in top-level metadata",
                        "kind" => "in top-level kind",
                        _ => "in top-level apiVersion",
                    });
                }
            }
            let raw = child_raw("properties").get(name).unwrap_or(&Value::Null);
            let path = path.child("properties").key(name);
            self.schema(property, raw, &path, &state, false, rules_context, found);
        }

        if let Some(not) = &s.not {
            self.schema(
                not,
                child_raw("not"),
                &path.child("not"),
                state,
                false,
                false,
                found,
            );
        }
        for (key, clauses) in [
            ("allOf", &s.all_of),
            ("oneOf", &s.one_of),
            ("anyOf", &s.any_of),
        ] {
            for (i, clause) in clauses.iter().enumerate() {
                let raw = child_raw(key).get(i).unwrap_or(&Value::Null);
                self.schema(
                    clause,
                    raw,
                    &path.child(key).index(i),
                    state,
                    false,
                    false,
                    found,
                );
            }
        }
        for (name, definition) in &s.definitions {
            let path = path.child("definitions").key(name);
            self.schema(definition, &Value::Null, &path, state, false, false, found);
        }
        match &s.items {
            Some(Items::Schema(items)) => {
                let state = if s.x_list_type.as_deref() == Some("map") {
                    state.clone()
                } else {
                    state.forbid_old_self(path)
                };
                self.schema(
                    items,
                    child_raw("items"),
                    &path.child("items"),
                    &state,
                    false,
                    rules_context,
                    found,
                );
            }
            Some(Items::Array(schemas)) => {
                let state = state.forbid_old_self(path);
                for (i, schema) in schemas.iter().enumerate() {
                    let path = path.child("items").index(i);
                    self.schema(
                        schema,
                        &Value::Null,
                        &path,
                        &state,
                        false,
                        rules_context,
                        found,
                    );
                }
            }
            None => {}
        }

        Self::extensions(s, path, &mut found.schema);
        Self::map_list_keys(s, path, &mut found.schema);
        self.rules(s, raw, path, own, rules_context, before, found);
    }

    fn extensions(s: &Props, path: &Path, errors: &mut Vec<Error>) {
        if s.x_preserve_unknown_fields == Some(false) {
            errors.push(Error::invalid(
                &path.child("x-kubernetes-preserve-unknown-fields"),
                false,
                "must be true or undefined",
            ));
        }
        let typed = |errors: &mut Vec<Error>, expected: &str, extension: &str| {
            let detail = format!("must be {expected} if {extension} is specified");
            if s.kind.is_empty() {
                errors.push(Error::required(&path.child("type"), detail));
            } else {
                errors.push(Error::invalid(&path.child("type"), s.kind.as_str(), detail));
            }
        };
        if let Some(map_type) = s.x_map_type.as_deref() {
            if s.kind != "object" {
                typed(errors, "object", "x-kubernetes-map-type");
            }
            if map_type != "atomic" && map_type != "granular" {
                errors.push(Error::not_supported(
                    &path.child("x-kubernetes-map-type"),
                    map_type,
                    &["atomic", "granular"],
                ));
            }
        }
        let list_type = s.x_list_type.as_deref();
        let items = s.item();
        if list_type.is_some() && s.kind != "array" {
            typed(errors, "array", "x-kubernetes-list-type");
        } else if list_type == Some("set")
            && let Some(items) = items
        {
            const DETAIL: &str = "must be atomic as item of a list with x-kubernetes-list-type=set";
            match items.kind.as_str() {
                "array" if items.x_list_type.as_deref().is_some_and(|t| t != "atomic") => {
                    errors.push(Error::invalid(
                        &path.child("items").child("x-kubernetes-list-type"),
                        items.x_list_type.clone().unwrap_or_default(),
                        DETAIL,
                    ));
                }
                "object" if items.x_map_type.as_deref() != Some("atomic") => {
                    errors.push(Error::invalid(
                        &path.child("items").child("x-kubernetes-map-type"),
                        BadValue::Omitted,
                        DETAIL,
                    ));
                }
                _ => {}
            }
        }
        if let Some(list_type) = list_type
            && !["atomic", "set", "map"].contains(&list_type)
        {
            errors.push(Error::not_supported(
                &path.child("x-kubernetes-list-type"),
                list_type,
                &["atomic", "set", "map"],
            ));
        }
        let keys = &s.x_list_map_keys;
        let keys_path = path.child("x-kubernetes-list-map-keys");
        let keys_shown = || BadValue::Json(serde_json::json!(keys));
        if !keys.is_empty() {
            const DETAIL: &str = "must be map if x-kubernetes-list-map-keys is non-empty";
            match list_type {
                None => errors.push(Error::required(
                    &path.child("x-kubernetes-list-type"),
                    DETAIL,
                )),
                Some("map") => {}
                Some(other) => errors.push(Error::invalid(
                    &path.child("x-kubernetes-list-type"),
                    other,
                    DETAIL,
                )),
            }
        }
        if list_type != Some("map") {
            return;
        }
        if keys.is_empty() {
            errors.push(Error::required(
                &keys_path,
                "must not be empty if x-kubernetes-list-type is map",
            ));
        }
        match (&s.items, items) {
            (None, _) => errors.push(Error::required(
                &path.child("items"),
                "must have a schema if x-kubernetes-list-type is map",
            )),
            (Some(_), None) => errors.push(Error::invalid(
                &path.child("items"),
                BadValue::Omitted,
                "must only have a single schema if x-kubernetes-list-type is map",
            )),
            (Some(_), Some(items)) if items.kind != "object" => errors.push(Error::invalid(
                &path.child("items").child("type"),
                items.kind.as_str(),
                "must be object if parent array's x-kubernetes-list-type is map",
            )),
            (Some(_), Some(items)) => {
                let mut seen = HashSet::new();
                for key in keys {
                    match items.properties.get(key) {
                        Some(property) if matches!(property.kind.as_str(), "array" | "object") => {
                            errors.push(Error::invalid(
                                &path
                                    .child("items")
                                    .child("properties")
                                    .key(key)
                                    .child("type"),
                                items.kind.as_str(),
                                "must be a scalar type if parent array's x-kubernetes-list-type \
                                 is map",
                            ));
                        }
                        Some(_) => {}
                        None => errors.push(Error::invalid(
                            &keys_path,
                            keys_shown(),
                            "entries must all be names of item properties",
                        )),
                    }
                    if !seen.insert(key) {
                        errors.push(Error::invalid(
                            &keys_path,
                            keys_shown(),
                            "must not contain duplicate entries",
                        ));
                    }
                }
            }
        }
    }

    fn map_list_keys(s: &Props, path: &Path, errors: &mut Vec<Error>) {
        let (Some(items), Some(list_type)) = (s.item(), s.x_list_type.as_deref()) else {
            return;
        };
        if list_type != "set" && list_type != "map" {
            return;
        }
        if items.nullable {
            errors.push(Error::forbidden(
                &path.child("items").child("nullable"),
                format!("cannot be nullable when x-kubernetes-list-type is {list_type}"),
            ));
        }
        if list_type != "map" {
            return;
        }
        for key in &s.x_list_map_keys {
            let Some(property) = items.properties.get(key) else {
                continue;
            };
            let path = path.child("items").child("properties").key(key);
            if !items.required.contains(key) && property.default.is_none() {
                errors.push(Error::required(
                    &path.child("default"),
                    "this property is in x-kubernetes-list-map-keys, so it must have a default \
                     or be a required property",
                ));
            }
            if property.nullable {
                errors.push(Error::forbidden(
                    &path.child("nullable"),
                    "this property is in x-kubernetes-list-map-keys, so it cannot be nullable",
                ));
            }
        }
    }

    #[expect(clippy::too_many_arguments, reason = "the walk carries its position")]
    fn rules(
        &self,
        s: &Props,
        raw: &Value,
        path: &Path,
        state: &State,
        rules_context: bool,
        errors_before: usize,
        found: &mut Found,
    ) {
        let has_newlines = |text: &str| text.contains(['\n', '\r']);
        for (i, rule) in s.x_validations.iter().enumerate() {
            let path = path.child("x-kubernetes-validations").index(i);
            let errors = &mut found.schema;
            let trimmed_rule = rule.rule.trim();
            let trimmed_message = rule.message.trim();
            if trimmed_rule.is_empty() {
                errors.push(Error::required(
                    &path.child("rule"),
                    "rule is not specified",
                ));
            } else if !rule.message.is_empty() && trimmed_message.is_empty() {
                errors.push(Error::invalid(
                    &path.child("message"),
                    rule.message.as_str(),
                    "must be non-empty if specified",
                ));
            } else if has_newlines(trimmed_message) {
                errors.push(Error::invalid(
                    &path.child("message"),
                    rule.message.as_str(),
                    "must not contain line breaks",
                ));
            } else if has_newlines(trimmed_rule) && trimmed_message.is_empty() {
                errors.push(Error::required(
                    &path.child("message"),
                    "message must be specified if rule contains line breaks",
                ));
            }
            if !rule.message_expression.is_empty() && rule.message_expression.trim().is_empty() {
                errors.push(Error::required(
                    &path.child("messageExpression"),
                    "messageExpression must be non-empty if specified",
                ));
            }
            if let Some(reason) = rule.reason.as_deref()
                && !RULE_REASONS.contains(&reason)
            {
                errors.push(Error::not_supported(
                    &path.child("reason"),
                    reason,
                    &RULE_REASONS,
                ));
            }
            let field_path = rule.field_path.as_str();
            if !field_path.is_empty() && field_path.trim().is_empty() {
                errors.push(Error::invalid(
                    &path.child("fieldPath"),
                    field_path,
                    "must be non-empty if specified",
                ));
            }
            if has_newlines(field_path) {
                errors.push(Error::invalid(
                    &path.child("fieldPath"),
                    field_path,
                    "must not contain line breaks",
                ));
            }
            if !field_path.is_empty()
                && structural::unsupported(s).is_none()
                && field_path::resolve(s, field_path, Brackets::Allowed).is_err()
            {
                errors.push(Error::invalid(
                    &path.child("fieldPath"),
                    field_path,
                    "must be a valid path",
                ));
            }
        }
        if s.x_validations.is_empty()
            || found.schema.len() != errors_before
            || !self.check_rules
            || !rules_context
        {
            return;
        }
        let rules_path = path.child("x-kubernetes-validations");
        let Some(checker) = self.options.rules else {
            found.rules.push(Error::forbidden(
                &rules_path,
                "validation rules cannot be evaluated by this server",
            ));
            return;
        };
        for (i, rule) in s.x_validations.iter().enumerate() {
            let path = rules_path.index(i);
            let shown = || {
                BadValue::Json(
                    raw.get("x-kubernetes-validations")
                        .and_then(|rules| rules.get(i))
                        .cloned()
                        .unwrap_or(Value::Null),
                )
            };
            let optional = rule.optional_old_self == Some(true);
            let checked = checker.check(raw, state.place, &rule.rule, false, optional);
            if let Ok(info) = &checked {
                let occurrences = state.cardinality.unwrap_or(info.max_cardinality);
                let cost = info.max_cost.saturating_mul(occurrences);
                if self.limit_each_rule && cost > RULE_COST_LIMIT {
                    found.rules.push(Error::forbidden(
                        &path.child("rule"),
                        over_budget("estimated rule cost", cost, RULE_COST_LIMIT),
                    ));
                }
                found.observe(path.child("rule"), cost);
            }
            match checked {
                Err(problem) => {
                    found
                        .rules
                        .push(Error::invalid(&path.child("rule"), shown(), problem));
                }
                Ok(info) if info.uses_old_self => {
                    if let Some(uncorrelatable) = &state.uncorrelatable {
                        found.rules.push(Error::invalid(
                            &path.child("rule"),
                            rule.rule.as_str(),
                            format!(
                                "oldSelf cannot be used on the uncorrelatable portion of the \
                                 schema within {uncorrelatable}"
                            ),
                        ));
                    }
                }
                Ok(_) => {
                    if let Some(set) = rule.optional_old_self {
                        found.rules.push(Error::invalid(
                            &path.child("optionalOldSelf"),
                            set,
                            "may not be set if oldSelf is not used in rule",
                        ));
                    }
                }
            }
            if rule.message_expression.is_empty() {
                continue;
            }
            let path = path.child("messageExpression");
            match checker.check(raw, state.place, &rule.message_expression, true, optional) {
                Err(problem) => found.rules.push(Error::invalid(&path, shown(), problem)),
                Ok(info) => {
                    if self.limit_each_rule && info.max_cost > RULE_COST_LIMIT {
                        found.rules.push(Error::forbidden(
                            &path,
                            over_budget(
                                "estimated messageExpression cost",
                                info.max_cost,
                                RULE_COST_LIMIT,
                            ),
                        ));
                    }
                    found.observe(path, info.max_cost);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The table of upstream's `Test_validateDeprecationWarning` (v1.38), and characters
    /// that are neither printable nor control characters.
    #[test]
    fn deprecation_warnings_are_short_printable_text() {
        let problems = |deprecated: bool, warning: Option<&str>| {
            deprecation_warning_problems(&Version {
                deprecated,
                deprecation_warning: warning.map(str::to_owned),
                ..Version::default()
            })
        };
        let long = "x".repeat(256);
        let combined = "e\u{301}";
        for valid in [
            "Iñtërnâtiônàlizætiøn,💝🐹🌇⛔",
            "\"it's\" \\ gone",
            combined,
            long.as_str(),
        ] {
            assert_eq!(problems(true, Some(valid)), [""; 0], "{valid:?}");
        }
        assert_eq!(problems(false, None), [""; 0]);
        let undeprecated = "can only be set for deprecated versions";
        assert_eq!(problems(false, Some("")), [undeprecated]);
        assert_eq!(problems(true, Some("")), ["must not be an empty string"]);
        let too_long = format!("{long}x");
        assert_eq!(
            problems(true, Some(&too_long)),
            ["must be <= 256 characters long"]
        );
        for (text, index) in [
            ("Test\tmessage", 4),
            ("Test\u{0}message", 4),
            ("a\u{a0}b", 1),
            ("\u{200b}", 0),
        ] {
            let detail = format!(
                "must only contain printable UTF-8 characters; non-printable character found at \
                 index {index}"
            );
            assert_eq!(problems(true, Some(text)), [detail], "{text:?}");
        }
    }
}

/// The tables of upstream's `TestCostInfo` and `TestPerCRDEstimatedCost` (v1.38).
#[cfg(test)]
mod cost_tests {
    use serde_json::json;

    use super::*;

    /// How often a leaf below these schemas, outermost first, can occur.
    fn cardinality(schemas: &[Value]) -> Option<u64> {
        let root = State {
            allow_defaults: true,
            no_defaults_reason: "",
            inside_meta: false,
            uncorrelatable: None,
            cardinality: Some(1),
            place: Place::Resource,
        };
        schemas
            .iter()
            .fold(root, |state, schema| {
                let props: Props = serde_json::from_value(schema.clone()).unwrap();
                state.below(&props)
            })
            .cardinality
    }

    #[test]
    fn cardinality_multiplies_the_bounds_above_a_schema() {
        let map = |max: Option<i64>| {
            let mut schema = json!({"type": "object", "additionalProperties": {"type": "string"}});
            if let Some(max) = max {
                schema["maxProperties"] = json!(max);
            }
            schema
        };
        let array = |max: Option<i64>| {
            let mut schema = json!({"type": "array"});
            if let Some(max) = max {
                schema["maxItems"] = json!(max);
            }
            schema
        };
        let object = || json!({"type": "object"});
        assert_eq!(cardinality(&[object()]), Some(1));
        assert_eq!(cardinality(&[array(Some(5))]), Some(5));
        assert_eq!(cardinality(&[array(None)]), None);
        assert_eq!(cardinality(&[map(Some(10))]), Some(10));
        assert_eq!(cardinality(&[map(None)]), None);
        assert_eq!(cardinality(&[map(Some(5)), array(Some(5))]), Some(25));
        assert_eq!(cardinality(&[map(Some(5)), array(None)]), None);
        assert_eq!(cardinality(&[array(Some(3)), object()]), Some(3));
        assert_eq!(
            cardinality(&[array(Some(2)), object(), map(Some(4))]),
            Some(8)
        );
        assert_eq!(
            cardinality(&[array(Some(i64::MAX)), array(Some(100))]),
            Some(u64::MAX)
        );
    }

    #[test]
    fn the_total_keeps_the_four_most_expensive_rules() {
        let half = u64::MAX / 2;
        let cases: [(&[u64], &[u64], u64); 8] = [
            (&[], &[], 0),
            (&[1_000_000], &[1_000_000], 1_000_000),
            // Below a hundredth of the limit a rule is not named.
            (&[900_000], &[], 900_000),
            (
                &[5_000_000, 25_000_000],
                &[25_000_000, 5_000_000],
                30_000_000,
            ),
            (
                &[5_000_000, 25_000_000, 900_000],
                &[25_000_000, 5_000_000],
                30_900_000,
            ),
            (
                &[16_000_000, 50_000_000, 34_000_000, 50_000_000],
                &[50_000_000, 50_000_000, 34_000_000, 16_000_000],
                150_000_000,
            ),
            (
                &[
                    16_000_000, 50_000_000, 900_000, 34_000_000, 50_000_000, 50_000_001,
                ],
                &[50_000_001, 50_000_000, 50_000_000, 34_000_000],
                200_900_001,
            ),
            (&[half, half, 1, 10, 100, 1000], &[half, half], u64::MAX),
        ];
        for (costs, expensive, total) in cases {
            let mut found = Found::default();
            for cost in costs {
                found.observe(Path::new("rule"), *cost);
            }
            let named: Vec<u64> = found.most_expensive.iter().map(|(_, cost)| *cost).collect();
            assert_eq!(named, expensive, "{costs:?}");
            assert_eq!(found.total_cost, total, "{costs:?}");
        }
    }
}
