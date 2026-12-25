//! Request options from the query string and, for deletes, the body.

use std::borrow::Cow;

use serde::Deserialize;
use v8s_api::client::{DeleteOptions, Preconditions, PropagationPolicy};
use v8s_api::ident::GroupKind;
use v8s_api::selector::FieldSelector;
use v8s_api::status::Status;
use v8s_api::status::field::{Error, ErrorList, Path};

use crate::query;
use crate::registry::{FieldValidation, ListOptions, WriteOptions};

/// The longest field manager name, as upstream.
const FIELD_MANAGER_MAX_LENGTH: usize = 128;
const IGNORE_READ_ERRORS: &str = "ignoreStoreReadErrorWithClusterBreakingPotential";

#[derive(Clone, Copy)]
pub(super) struct Query<'a>(pub &'a str);

fn invalid(kind: &str, error: Error) -> Status {
    Status::invalid(&GroupKind::new("meta.k8s.io", kind), "", &error.into())
}

impl<'a> Query<'a> {
    pub fn first(self, key: &'a str) -> Option<Cow<'a, str>> {
        query::values(self.0, key).next()
    }

    fn text(self, key: &'a str) -> Option<String> {
        self.first(key)
            .map(Cow::into_owned)
            .filter(|v| !v.is_empty())
    }

    /// A flag as upstream converts it: present means true unless it says otherwise.
    pub fn flag(self, key: &'a str) -> Option<bool> {
        self.first(key)
            .map(|value| !matches!(&*value.to_ascii_lowercase(), "false" | "0"))
    }

    fn integer(self, key: &'a str) -> Result<Option<i64>, Status> {
        match self.first(key) {
            None => Ok(None),
            Some(value) => value.parse().map(Some).map_err(|_| {
                Status::bad_request(format!(
                    "strconv.ParseInt: parsing {value:?}: invalid syntax"
                ))
            }),
        }
    }

    pub fn list(self) -> Result<ListOptions, Status> {
        Ok(ListOptions {
            label_selector: self.text("labelSelector"),
            field_selector: self.text("fieldSelector"),
            limit: self.integer("limit")?,
            continue_token: self.text("continue"),
            resource_version: self.text("resourceVersion"),
            resource_version_match: self.text("resourceVersionMatch"),
            allow_watch_bookmarks: self.flag("allowWatchBookmarks").unwrap_or(false),
            send_initial_events: self.flag("sendInitialEvents"),
            shard_selector: self.text("shardSelector"),
        })
    }

    pub fn timeout_seconds(self) -> Result<Option<u64>, Status> {
        Ok(self
            .integer("timeoutSeconds")?
            .and_then(|seconds| u64::try_from(seconds).ok())
            .filter(|seconds| *seconds > 0))
    }

    fn dry_run(self, kind: &str, values: &[String]) -> Result<bool, Status> {
        match values {
            [] => Ok(false),
            [all] if all == "All" => Ok(true),
            other => Err(invalid(
                kind,
                Error::not_supported(&Path::new("dryRun"), other.join(","), &["All"]),
            )),
        }
    }

    fn dry_run_values(self) -> Vec<String> {
        query::values(self.0, "dryRun")
            .flat_map(|value| value.split(',').map(str::to_owned).collect::<Vec<_>>())
            .filter(|value| !value.is_empty())
            .collect()
    }

    pub fn write(self, kind: &str) -> Result<WriteOptions, Status> {
        let field_manager = self.text("fieldManager");
        if let Some(manager) = &field_manager {
            let path = Path::new("fieldManager");
            if manager.len() > FIELD_MANAGER_MAX_LENGTH {
                return Err(invalid(
                    kind,
                    Error::too_long(&path, FIELD_MANAGER_MAX_LENGTH),
                ));
            }
            if manager.chars().any(char::is_control) {
                return Err(invalid(
                    kind,
                    Error::invalid(
                        &path,
                        manager.as_str(),
                        "should only contain printable characters",
                    ),
                ));
            }
        }
        let field_validation = match self.first("fieldValidation").as_deref() {
            None | Some("" | "Warn") => FieldValidation::Warn,
            Some("Ignore") => FieldValidation::Ignore,
            Some("Strict") => FieldValidation::Strict,
            Some(other) => {
                let error = Error::not_supported(
                    &Path::new("fieldValidation"),
                    other,
                    &["Ignore", "Warn", "Strict"],
                );
                return Err(invalid(kind, error));
            }
        };
        Ok(WriteOptions {
            dry_run: self.dry_run(kind, &self.dry_run_values())?,
            field_manager,
            field_validation,
            client: None,
            alias: None,
        })
    }

    /// Whether the delete names `orphanDependents: false`: only then is a delete that
    /// leaves the object behind answered as accepted rather than done.
    pub fn keeps_no_orphans(self, body: &[u8]) -> bool {
        let asked = if body.iter().all(u8::is_ascii_whitespace) {
            self.flag("orphanDependents")
        } else {
            serde_json::from_slice::<DeleteBody>(body)
                .ok()
                .and_then(|wire| wire.orphan_dependents)
        };
        asked == Some(false)
    }

    /// Whether the delete is to go ahead when the object cannot be read.
    ///
    /// # Errors
    /// 422 for a request that also says how such an object is to be deleted.
    pub fn ignores_read_errors(self, body: &[u8]) -> Result<bool, Status> {
        let (ignores, others) = if body.iter().all(u8::is_ascii_whitespace) {
            let others = [
                (
                    "propagationPolicy",
                    self.text("propagationPolicy").is_some(),
                ),
                ("orphanDependents", self.flag("orphanDependents").is_some()),
                (
                    "gracePeriodSeconds",
                    self.first("gracePeriodSeconds").is_some(),
                ),
                ("preconditions", false),
            ];
            (self.flag(IGNORE_READ_ERRORS), others)
        } else {
            let Ok(wire) = serde_json::from_slice::<DeleteBody>(body) else {
                return Ok(false);
            };
            let others = [
                ("propagationPolicy", wire.propagation_policy.is_some()),
                ("orphanDependents", wire.orphan_dependents.is_some()),
                ("gracePeriodSeconds", wire.grace_period_seconds.is_some()),
                ("preconditions", wire.preconditions.is_some()),
            ];
            (wire.ignore_read_errors, others)
        };
        if ignores != Some(true) {
            return Ok(false);
        }
        let errors: ErrorList = others
            .into_iter()
            .filter(|(_, given)| *given)
            .map(|(option, _)| {
                let detail = format!("cannot be set together with .{option}");
                Error::invalid(&Path::new(IGNORE_READ_ERRORS), true, detail)
            })
            .collect();
        if errors.is_empty() {
            return Ok(true);
        }
        let kind = GroupKind::new("meta.k8s.io", "DeleteOptions");
        Err(Status::invalid(&kind, "", &errors))
    }

    /// [`Query::delete`] for a collection, whose objects cannot be deleted unread.
    pub fn delete_collection(self, body: &[u8]) -> Result<DeleteOptions, Status> {
        let options = self.delete(body)?;
        if self.ignores_read_errors(body)? {
            let detail =
                "is not allowed with DELETECOLLECTION, try again after removing the option";
            let error = Error::invalid(&Path::new(IGNORE_READ_ERRORS), true, detail);
            return Err(invalid("DeleteOptions", error));
        }
        Ok(options)
    }

    /// Delete options from the body if there is one, else from the query.
    pub fn delete(self, body: &[u8]) -> Result<DeleteOptions, Status> {
        const KIND: &str = "DeleteOptions";
        let wire = if body.iter().all(u8::is_ascii_whitespace) {
            DeleteBody {
                kind: None,
                grace_period_seconds: self.integer("gracePeriodSeconds")?,
                preconditions: None,
                orphan_dependents: self.flag("orphanDependents"),
                propagation_policy: self.text("propagationPolicy"),
                dry_run: Some(self.dry_run_values()),
                ignore_read_errors: None,
            }
        } else {
            let wire: DeleteBody = serde_json::from_slice(body)
                .map_err(|e| Status::bad_request(format!("decoding DeleteOptions: {e}")))?;
            if wire.kind.as_deref().is_some_and(|kind| kind != KIND) {
                return Err(Status::bad_request(format!(
                    "the body of a delete must be DeleteOptions, not {}",
                    wire.kind.unwrap_or_default()
                )));
            }
            wire
        };
        let policy_path = Path::new("propagationPolicy");
        let propagation_policy = match (wire.propagation_policy.as_deref(), wire.orphan_dependents)
        {
            (Some(_), Some(_)) => {
                let error = Error::invalid(
                    &policy_path,
                    wire.propagation_policy.unwrap_or_default(),
                    "orphanDependents and deletionPropagation cannot be both set",
                );
                return Err(invalid(KIND, error));
            }
            (None, Some(true)) => {
                let error = Error::invalid(
                    &Path::new("orphanDependents"),
                    true,
                    "is not supported, use propagationPolicy: Orphan",
                );
                return Err(invalid(KIND, error));
            }
            (Some("Orphan"), None) => Some(PropagationPolicy::Orphan),
            (Some("Background"), None) | (None, Some(false)) => Some(PropagationPolicy::Background),
            (Some("Foreground"), None) => Some(PropagationPolicy::Foreground),
            (Some(other), None) => {
                let supported = ["Foreground", "Background", "Orphan"];
                let error = Error::not_supported(&policy_path, other, &supported);
                return Err(invalid(KIND, error));
            }
            (None, None) => None,
        };
        let preconditions = wire.preconditions.unwrap_or_default();
        Ok(DeleteOptions {
            grace_period_seconds: wire.grace_period_seconds,
            preconditions: Preconditions {
                uid: preconditions.uid.filter(|uid| !uid.is_empty()),
                resource_version: preconditions.resource_version.filter(|v| !v.is_empty()),
            },
            propagation_policy,
            dry_run: self.dry_run(KIND, &wire.dry_run.unwrap_or_default())?,
        })
    }
}

/// Restricts a watch to the object the request was authorized for: a field selector may
/// narrow it further and not lead away from it.
pub(super) fn pin_name(options: &mut ListOptions, name: &str) -> Result<(), Status> {
    if name.is_empty() {
        return Ok(());
    }
    let selector = match options.field_selector.as_deref() {
        Some(text) => FieldSelector::parse(text).map_err(|e| Status::bad_request(e.to_string()))?,
        None => FieldSelector::everything(),
    };
    if selector.is_empty() {
        options.field_selector =
            Some(FieldSelector::one_term_equal("metadata.name", name).to_string());
        return Ok(());
    }
    if selector.requires_exact_match("metadata.name") == Some(name) {
        return Ok(());
    }
    Err(Status::bad_request(
        "fieldSelector metadata.name doesn't match requested name",
    ))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DeleteBody {
    kind: Option<String>,
    grace_period_seconds: Option<i64>,
    preconditions: Option<WirePreconditions>,
    orphan_dependents: Option<bool>,
    propagation_policy: Option<String>,
    dry_run: Option<Vec<String>>,
    #[serde(rename = "ignoreStoreReadErrorWithClusterBreakingPotential")]
    ignore_read_errors: Option<bool>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct WirePreconditions {
    uid: Option<String>,
    resource_version: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_delete_past_read_errors_says_nothing_else() {
        let none = Query("");
        let body = |more: &str| format!(r#"{{"{IGNORE_READ_ERRORS}":true{more}}}"#);
        assert!(none.ignores_read_errors(body("").as_bytes()).unwrap());
        let dry = body(r#","dryRun":["All"]"#);
        assert!(none.ignores_read_errors(dry.as_bytes()).unwrap());
        for ordinary in ["", "{}", r#"{"propagationPolicy":"Orphan"}"#] {
            assert!(!none.ignores_read_errors(ordinary.as_bytes()).unwrap());
        }
        for other in [
            r#""propagationPolicy":"Orphan""#,
            r#""orphanDependents":false"#,
            r#""gracePeriodSeconds":0"#,
            r#""preconditions":{}"#,
        ] {
            let body = body(&format!(",{other}"));
            let refused = none.ignores_read_errors(body.as_bytes()).unwrap_err();
            assert_eq!(refused.code, 422, "{other}");
        }
        let query = format!("{IGNORE_READ_ERRORS}=true");
        assert!(Query(&query).ignores_read_errors(b"").unwrap());
        assert_eq!(Query(&query).delete_collection(b"").unwrap_err().code, 422);
        let query = format!("{query}&gracePeriodSeconds=0");
        assert!(Query(&query).ignores_read_errors(b"").is_err());
    }

    #[test]
    fn list_options_come_from_the_query() {
        let query = Query(
            "labelSelector=a%3Db&limit=5&continue=abc&watch&allowWatchBookmarks=true\
             &sendInitialEvents=false&resourceVersionMatch=NotOlderThan&timeoutSeconds=7",
        );
        let options = query.list().unwrap();
        assert_eq!(options.label_selector.as_deref(), Some("a=b"));
        assert_eq!(options.limit, Some(5));
        assert!(options.allow_watch_bookmarks);
        assert_eq!(options.send_initial_events, Some(false));
        assert_eq!(query.flag("watch"), Some(true));
        assert_eq!(query.timeout_seconds().unwrap(), Some(7));
        assert_eq!(Query("limit=x").list().unwrap_err().code, 400);
        assert_eq!(
            Query("timeoutSeconds=9223372036854775807")
                .timeout_seconds()
                .unwrap(),
            Some(i64::MAX.unsigned_abs())
        );
    }

    #[test]
    fn a_named_watch_stays_with_its_object() {
        let pinned = |query: &'static str, name: &str| {
            let mut options = Query(query).list().unwrap();
            pin_name(&mut options, name).map(|()| options.field_selector)
        };
        assert_eq!(pinned("", "").unwrap(), None);
        assert_eq!(pinned("", "a").unwrap().as_deref(), Some("metadata.name=a"));
        let narrowed = "fieldSelector=metadata.name%3Da,type%3DOpaque";
        assert_eq!(
            pinned(narrowed, "a").unwrap().as_deref(),
            Some("metadata.name=a,type=Opaque")
        );
        for away in [
            "fieldSelector=type%3DOpaque",
            "fieldSelector=metadata.name%3Db",
            "fieldSelector=metadata.name!%3Da",
        ] {
            assert_eq!(pinned(away, "a").unwrap_err().code, 400, "{away}");
        }
    }

    #[test]
    fn write_options_are_validated() {
        let options = Query("dryRun=All&fieldManager=kubectl&fieldValidation=Strict")
            .write("CreateOptions")
            .unwrap();
        assert!(options.dry_run);
        assert_eq!(options.field_validation, FieldValidation::Strict);
        assert_eq!(
            Query("").write("CreateOptions").unwrap(),
            WriteOptions::default()
        );
        for bad in [
            "dryRun=Some",
            "fieldValidation=Maybe",
            "dryRun=All&dryRun=All",
        ] {
            assert_eq!(
                Query(bad).write("UpdateOptions").unwrap_err().code,
                422,
                "{bad}"
            );
        }
    }

    #[test]
    fn delete_options_come_from_the_body_or_the_query() {
        let body = br#"{"kind":"DeleteOptions","apiVersion":"v1","gracePeriodSeconds":0,
            "preconditions":{"uid":"u"},"propagationPolicy":"Foreground","dryRun":["All"]}"#;
        let options = Query("").delete(body).unwrap();
        assert_eq!(options.grace_period_seconds, Some(0));
        assert_eq!(options.preconditions.uid.as_deref(), Some("u"));
        assert_eq!(
            options.propagation_policy,
            Some(PropagationPolicy::Foreground)
        );
        assert!(options.dry_run);

        let options = Query("propagationPolicy=Orphan&gracePeriodSeconds=3")
            .delete(b"")
            .unwrap();
        assert_eq!(options.propagation_policy, Some(PropagationPolicy::Orphan));
        assert_eq!(options.grace_period_seconds, Some(3));
        assert!(Query("orphanDependents=false").keeps_no_orphans(b""));
        assert!(Query("").keeps_no_orphans(br#"{"orphanDependents":false}"#));
        assert!(!Query("").keeps_no_orphans(br#"{"propagationPolicy":"Background"}"#));
        assert_eq!(
            Query("orphanDependents=false")
                .delete(b"")
                .unwrap()
                .propagation_policy,
            Some(PropagationPolicy::Background)
        );
        for (query, body) in [
            ("orphanDependents=true", ""),
            ("", r#"{"orphanDependents":true}"#),
        ] {
            let refused = Query(query).delete(body.as_bytes()).unwrap_err();
            assert_eq!(refused.code, 422);
            assert!(
                refused.message.contains("use propagationPolicy: Orphan"),
                "{}",
                refused.message
            );
        }
        assert_eq!(
            Query("propagationPolicy=Never")
                .delete(b"")
                .unwrap_err()
                .code,
            422
        );
        let both = br#"{"orphanDependents":true,"propagationPolicy":"Orphan"}"#;
        assert_eq!(Query("").delete(both).unwrap_err().code, 422);
        assert_eq!(
            Query("").delete(br#"{"kind":"Pod"}"#).unwrap_err().code,
            400
        );
    }
}
