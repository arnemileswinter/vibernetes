//! The API error model: every failure a client can see is a [`Status`].

pub mod field;

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::gofmt::quote;
use crate::ident::{GroupKind, GroupResource};

/// The machine-readable class of a failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Reason {
    /// No reason given, or one this version does not know; the HTTP code decides.
    #[default]
    Unknown,
    Unauthorized,
    Forbidden,
    NotFound,
    AlreadyExists,
    Conflict,
    Gone,
    Invalid,
    ServerTimeout,
    StoreReadError,
    Timeout,
    TooManyRequests,
    BadRequest,
    MethodNotAllowed,
    NotAcceptable,
    RequestEntityTooLarge,
    UnsupportedMediaType,
    InternalError,
    Expired,
    ServiceUnavailable,
}

impl Reason {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "",
            Self::Unauthorized => "Unauthorized",
            Self::Forbidden => "Forbidden",
            Self::NotFound => "NotFound",
            Self::AlreadyExists => "AlreadyExists",
            Self::Conflict => "Conflict",
            Self::Gone => "Gone",
            Self::Invalid => "Invalid",
            Self::ServerTimeout => "ServerTimeout",
            Self::StoreReadError => "StorageReadError",
            Self::Timeout => "Timeout",
            Self::TooManyRequests => "TooManyRequests",
            Self::BadRequest => "BadRequest",
            Self::MethodNotAllowed => "MethodNotAllowed",
            Self::NotAcceptable => "NotAcceptable",
            Self::RequestEntityTooLarge => "RequestEntityTooLarge",
            Self::UnsupportedMediaType => "UnsupportedMediaType",
            Self::InternalError => "InternalError",
            Self::Expired => "Expired",
            Self::ServiceUnavailable => "ServiceUnavailable",
        }
    }

    fn from_wire(s: &str) -> Self {
        const ALL: [Reason; 19] = [
            Reason::Unauthorized,
            Reason::Forbidden,
            Reason::NotFound,
            Reason::AlreadyExists,
            Reason::Conflict,
            Reason::Gone,
            Reason::Invalid,
            Reason::ServerTimeout,
            Reason::StoreReadError,
            Reason::Timeout,
            Reason::TooManyRequests,
            Reason::BadRequest,
            Reason::MethodNotAllowed,
            Reason::NotAcceptable,
            Reason::RequestEntityTooLarge,
            Reason::UnsupportedMediaType,
            Reason::InternalError,
            Reason::Expired,
            Reason::ServiceUnavailable,
        ];
        ALL.into_iter()
            .find(|r| r.as_str() == s)
            .unwrap_or(Self::Unknown)
    }

    fn is_unknown(&self) -> bool {
        *self == Self::Unknown
    }
}

impl Serialize for Reason {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for Reason {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = <std::borrow::Cow<'de, str>>::deserialize(deserializer)?;
        Ok(Self::from_wire(&s))
    }
}

/// Cause type of an unexpected, non-API response relayed by a client.
pub const CAUSE_UNEXPECTED_SERVER_RESPONSE: &str = "UnexpectedServerResponse";
/// Cause type of a server-side apply ownership conflict.
pub const CAUSE_FIELD_MANAGER_CONFLICT: &str = "FieldManagerConflict";
/// Cause type of a request for a resource version the server has not reached yet.
pub const CAUSE_RESOURCE_VERSION_TOO_LARGE: &str = "ResourceVersionTooLarge";

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct StatusCause {
    /// A field error type's wire name, or one of the `CAUSE_*` constants.
    #[serde(rename = "reason", default, skip_serializing_if = "String::is_empty")]
    pub cause_type: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub message: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub field: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StatusDetails {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub group: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub kind: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub uid: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub causes: Vec<StatusCause>,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub retry_after_seconds: i32,
}

#[expect(
    clippy::trivially_copy_pass_by_ref,
    reason = "signature dictated by serde"
)]
fn is_zero(v: &i32) -> bool {
    *v == 0
}

/// A failed API request. Serialises as a `v1` `Status` object with `status: Failure`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    pub code: u16,
    pub reason: Reason,
    pub message: String,
    pub details: Option<Box<StatusDetails>>,
}

impl fmt::Display for Status {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Status {}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct WireOut<'a> {
    kind: &'static str,
    api_version: &'static str,
    metadata: Empty,
    status: &'static str,
    #[serde(skip_serializing_if = "str::is_empty")]
    message: &'a str,
    #[serde(skip_serializing_if = "Reason::is_unknown")]
    reason: Reason,
    #[serde(skip_serializing_if = "Option::is_none")]
    details: Option<&'a StatusDetails>,
    code: u16,
}

#[derive(Serialize)]
struct Empty {}

#[derive(Deserialize)]
struct WireIn {
    #[serde(default)]
    message: String,
    #[serde(default)]
    reason: Reason,
    #[serde(default)]
    details: Option<Box<StatusDetails>>,
    #[serde(default)]
    code: u16,
}

impl Serialize for Status {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        WireOut {
            kind: "Status",
            api_version: "v1",
            metadata: Empty {},
            status: "Failure",
            message: &self.message,
            reason: self.reason,
            details: self.details.as_deref(),
            code: self.code,
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Status {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let w = WireIn::deserialize(deserializer)?;
        Ok(Self {
            code: w.code,
            reason: w.reason,
            message: w.message,
            details: w.details,
        })
    }
}

fn resource_details(resource: &GroupResource, name: &str) -> Option<Box<StatusDetails>> {
    Some(Box::new(StatusDetails {
        group: resource.group.to_string(),
        kind: resource.resource.to_string(),
        name: name.to_owned(),
        ..StatusDetails::default()
    }))
}

fn retry_details(retry_after_seconds: i32) -> Option<Box<StatusDetails>> {
    Some(Box::new(StatusDetails {
        retry_after_seconds,
        ..StatusDetails::default()
    }))
}

impl Status {
    fn bare(code: u16, reason: Reason, message: String) -> Self {
        Self {
            code,
            reason,
            message,
            details: None,
        }
    }

    #[must_use]
    pub fn not_found(resource: &GroupResource, name: &str) -> Self {
        Self {
            code: 404,
            reason: Reason::NotFound,
            message: format!("{resource} {} not found", quote(name)),
            details: resource_details(resource, name),
        }
    }

    #[must_use]
    pub fn already_exists(resource: &GroupResource, name: &str) -> Self {
        Self {
            code: 409,
            reason: Reason::AlreadyExists,
            message: format!("{resource} {} already exists", quote(name)),
            details: resource_details(resource, name),
        }
    }

    /// No unused name could be generated from a `generateName` prefix.
    #[must_use]
    pub fn generate_name_conflict(
        resource: &GroupResource,
        name: &str,
        retry_after_seconds: i32,
    ) -> Self {
        let mut details = resource_details(resource, name);
        if let Some(d) = details.as_deref_mut() {
            d.retry_after_seconds = retry_after_seconds;
        }
        Self {
            code: 409,
            reason: Reason::AlreadyExists,
            message: format!(
                "{resource} {} already exists, the server was not able to generate a unique name \
                 for the object",
                quote(name)
            ),
            details,
        }
    }

    #[must_use]
    pub fn unauthorized(reason: &str) -> Self {
        let message = if reason.is_empty() {
            "not authorized"
        } else {
            reason
        };
        Self::bare(401, Reason::Unauthorized, message.to_owned())
    }

    #[must_use]
    pub fn forbidden(resource: &GroupResource, name: &str, cause: impl fmt::Display) -> Self {
        let message = if resource.is_empty() {
            format!("forbidden: {cause}")
        } else if name.is_empty() {
            format!("{resource} is forbidden: {cause}")
        } else {
            format!("{resource} {} is forbidden: {cause}", quote(name))
        };
        Self {
            code: 403,
            reason: Reason::Forbidden,
            message,
            details: resource_details(resource, name),
        }
    }

    #[must_use]
    pub fn conflict(resource: &GroupResource, name: &str, cause: impl fmt::Display) -> Self {
        Self {
            code: 409,
            reason: Reason::Conflict,
            message: format!(
                "Operation cannot be fulfilled on {resource} {}: {cause}",
                quote(name)
            ),
            details: resource_details(resource, name),
        }
    }

    /// A server-side apply conflict; each cause names a field and its current manager.
    #[must_use]
    pub fn apply_conflict(causes: Vec<StatusCause>, message: impl Into<String>) -> Self {
        Self {
            code: 409,
            reason: Reason::Conflict,
            message: message.into(),
            details: Some(Box::new(StatusDetails {
                causes,
                ..StatusDetails::default()
            })),
        }
    }

    #[must_use]
    pub fn gone(message: impl Into<String>) -> Self {
        Self::bare(410, Reason::Gone, message.into())
    }

    /// A resource version or continue token that is older than what the server retains.
    #[must_use]
    pub fn resource_expired(message: impl Into<String>) -> Self {
        Self::bare(410, Reason::Expired, message.into())
    }

    #[must_use]
    pub fn invalid(kind: &GroupKind, name: &str, errors: &field::ErrorList) -> Self {
        let mut causes: Vec<StatusCause> = errors
            .iter()
            .map(|e| StatusCause {
                cause_type: e.error_type.as_str().to_owned(),
                message: e.body(),
                field: e.field.clone(),
            })
            .collect();
        if errors.is_full() {
            causes.push(StatusCause {
                cause_type: field::ErrorType::TooMany.as_str().to_owned(),
                message: field::NOT_LISTED.to_owned(),
                field: field::Path::default().to_string(),
            });
        }
        let message = match errors.aggregate() {
            None => format!("{kind} {} is invalid", quote(name)),
            Some(aggregate) => format!("{kind} {} is invalid: {aggregate}", quote(name)),
        };
        Self {
            code: 422,
            reason: Reason::Invalid,
            message,
            details: Some(Box::new(StatusDetails {
                group: kind.group.to_string(),
                kind: kind.kind.to_string(),
                name: name.to_owned(),
                causes,
                ..StatusDetails::default()
            })),
        }
    }

    #[must_use]
    pub fn bad_request(reason: impl Into<String>) -> Self {
        Self::bare(400, Reason::BadRequest, reason.into())
    }

    #[must_use]
    pub fn too_many_requests(message: impl Into<String>, retry_after_seconds: i32) -> Self {
        Self {
            code: 429,
            reason: Reason::TooManyRequests,
            message: message.into(),
            details: retry_details(retry_after_seconds),
        }
    }

    #[must_use]
    pub fn service_unavailable(reason: impl Into<String>) -> Self {
        Self::bare(503, Reason::ServiceUnavailable, reason.into())
    }

    #[must_use]
    pub fn method_not_supported(resource: &GroupResource, action: &str) -> Self {
        Self {
            code: 405,
            reason: Reason::MethodNotAllowed,
            message: format!(
                "{action} is not supported on resources of kind {}",
                quote(&resource.to_string())
            ),
            details: resource_details(resource, ""),
        }
    }

    /// The server could not complete `operation` right now; the client should retry.
    #[must_use]
    pub fn server_timeout(
        resource: &GroupResource,
        operation: &str,
        retry_after_seconds: i32,
    ) -> Self {
        let mut details = resource_details(resource, operation);
        if let Some(d) = details.as_deref_mut() {
            d.retry_after_seconds = retry_after_seconds;
        }
        Self {
            code: 500,
            reason: Reason::ServerTimeout,
            message: format!(
                "The {operation} operation against {resource} could not be completed at this \
                 time, please try again."
            ),
            details,
        }
    }

    /// An error without a class of its own, as upstream answers one it did not expect.
    #[must_use]
    pub fn unclassified(message: impl Into<String>) -> Self {
        Self::bare(500, Reason::Unknown, message.into())
    }

    #[must_use]
    pub fn internal_error(cause: impl fmt::Display) -> Self {
        let cause = cause.to_string();
        Self {
            code: 500,
            reason: Reason::InternalError,
            message: format!("Internal error occurred: {cause}"),
            details: Some(Box::new(StatusDetails {
                causes: vec![StatusCause {
                    message: cause,
                    ..StatusCause::default()
                }],
                ..StatusDetails::default()
            })),
        }
    }

    /// The request did not finish in time; it may still be in progress.
    #[must_use]
    pub fn timeout(message: &str, retry_after_seconds: i32) -> Self {
        Self {
            code: 504,
            reason: Reason::Timeout,
            message: format!("Timeout: {message}"),
            details: retry_details(retry_after_seconds),
        }
    }

    #[must_use]
    pub fn request_entity_too_large(message: &str) -> Self {
        Self::bare(
            413,
            Reason::RequestEntityTooLarge,
            format!("Request entity too large: {message}"),
        )
    }

    #[must_use]
    pub fn not_acceptable(accepted: &[&str]) -> Self {
        Self::bare(
            406,
            Reason::NotAcceptable,
            format!(
                "only the following media types are accepted: {}",
                accepted.join(", ")
            ),
        )
    }

    #[must_use]
    pub fn unsupported_media_type(accepted: &[&str]) -> Self {
        Self::bare(
            415,
            Reason::UnsupportedMediaType,
            format!(
                "the body of the request was in an unknown format - accepted media types \
                 include: {}",
                accepted.join(", ")
            ),
        )
    }

    fn is(&self, reason: Reason, code: u16) -> bool {
        self.reason == reason || (self.reason == Reason::Unknown && self.code == code)
    }

    #[must_use]
    pub fn is_not_found(&self) -> bool {
        self.is(Reason::NotFound, 404)
    }

    #[must_use]
    pub fn is_already_exists(&self) -> bool {
        self.reason == Reason::AlreadyExists
    }

    #[must_use]
    pub fn is_conflict(&self) -> bool {
        self.is(Reason::Conflict, 409)
    }

    #[must_use]
    pub fn is_invalid(&self) -> bool {
        self.is(Reason::Invalid, 422)
    }

    #[must_use]
    pub fn is_gone(&self) -> bool {
        self.is(Reason::Gone, 410)
    }

    #[must_use]
    pub fn is_resource_expired(&self) -> bool {
        self.reason == Reason::Expired
    }

    /// A watch or list has to start over: the revision is gone or the token expired.
    #[must_use]
    pub fn requires_relist(&self) -> bool {
        self.is_gone() || self.is_resource_expired()
    }

    #[must_use]
    pub fn is_forbidden(&self) -> bool {
        self.is(Reason::Forbidden, 403)
    }

    #[must_use]
    pub fn is_unauthorized(&self) -> bool {
        self.is(Reason::Unauthorized, 401)
    }

    #[must_use]
    pub fn is_bad_request(&self) -> bool {
        self.is(Reason::BadRequest, 400)
    }

    #[must_use]
    pub fn is_method_not_supported(&self) -> bool {
        self.is(Reason::MethodNotAllowed, 405)
    }

    #[must_use]
    pub fn is_not_acceptable(&self) -> bool {
        self.is(Reason::NotAcceptable, 406)
    }

    #[must_use]
    pub fn is_unsupported_media_type(&self) -> bool {
        self.is(Reason::UnsupportedMediaType, 415)
    }

    #[must_use]
    pub fn is_service_unavailable(&self) -> bool {
        self.is(Reason::ServiceUnavailable, 503)
    }

    #[must_use]
    pub fn is_timeout(&self) -> bool {
        self.is(Reason::Timeout, 504)
    }

    #[must_use]
    pub fn is_server_timeout(&self) -> bool {
        self.reason == Reason::ServerTimeout
    }

    #[must_use]
    pub fn is_internal_error(&self) -> bool {
        self.is(Reason::InternalError, 500)
    }

    #[must_use]
    pub fn is_too_many_requests(&self) -> bool {
        self.reason == Reason::TooManyRequests || self.code == 429
    }

    #[must_use]
    pub fn is_request_entity_too_large(&self) -> bool {
        self.reason == Reason::RequestEntityTooLarge || self.code == 413
    }

    /// Seconds the server asks the client to wait before retrying, if it asks.
    #[must_use]
    pub fn retry_after_seconds(&self) -> Option<i32> {
        let details = self.details.as_deref()?;
        (self.reason == Reason::ServerTimeout || details.retry_after_seconds > 0)
            .then_some(details.retry_after_seconds)
    }

    /// The first cause of the given type.
    #[must_use]
    pub fn cause(&self, cause_type: &str) -> Option<&StatusCause> {
        self.details
            .as_deref()?
            .causes
            .iter()
            .find(|c| c.cause_type == cause_type)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::field::{Error, ErrorList, Path};
    use super::*;

    const PODS: GroupResource = GroupResource::from_static("", "pods");
    const DEPLOYMENTS: GroupResource = GroupResource::from_static("apps", "deployments");

    #[test]
    fn constructors_match_upstream_messages() {
        for (status, code, reason, message) in [
            (
                Status::not_found(&PODS, "web"),
                404,
                Reason::NotFound,
                "pods \"web\" not found",
            ),
            (
                Status::not_found(&DEPLOYMENTS, "web"),
                404,
                Reason::NotFound,
                "deployments.apps \"web\" not found",
            ),
            (
                Status::already_exists(&PODS, "web"),
                409,
                Reason::AlreadyExists,
                "pods \"web\" already exists",
            ),
            (
                Status::generate_name_conflict(&PODS, "web-", 1),
                409,
                Reason::AlreadyExists,
                "pods \"web-\" already exists, the server was not able to generate a unique name \
                 for the object",
            ),
            (
                Status::unauthorized(""),
                401,
                Reason::Unauthorized,
                "not authorized",
            ),
            (
                Status::unauthorized("bad token"),
                401,
                Reason::Unauthorized,
                "bad token",
            ),
            (
                Status::forbidden(&PODS, "web", "no"),
                403,
                Reason::Forbidden,
                "pods \"web\" is forbidden: no",
            ),
            (
                Status::forbidden(&PODS, "", "no"),
                403,
                Reason::Forbidden,
                "pods is forbidden: no",
            ),
            (
                Status::forbidden(&GroupResource::from_static("", ""), "", "no"),
                403,
                Reason::Forbidden,
                "forbidden: no",
            ),
            (
                Status::conflict(&PODS, "web", "the object has been modified"),
                409,
                Reason::Conflict,
                "Operation cannot be fulfilled on pods \"web\": the object has been modified",
            ),
            (Status::gone("too old"), 410, Reason::Gone, "too old"),
            (
                Status::resource_expired("too old"),
                410,
                Reason::Expired,
                "too old",
            ),
            (Status::bad_request("bad"), 400, Reason::BadRequest, "bad"),
            (
                Status::too_many_requests("slow down", 2),
                429,
                Reason::TooManyRequests,
                "slow down",
            ),
            (
                Status::service_unavailable("later"),
                503,
                Reason::ServiceUnavailable,
                "later",
            ),
            (
                Status::method_not_supported(&DEPLOYMENTS, "create"),
                405,
                Reason::MethodNotAllowed,
                "create is not supported on resources of kind \"deployments.apps\"",
            ),
            (
                Status::server_timeout(&PODS, "list", 3),
                500,
                Reason::ServerTimeout,
                "The list operation against pods could not be completed at this time, please try \
                 again.",
            ),
            (
                Status::internal_error("boom"),
                500,
                Reason::InternalError,
                "Internal error occurred: boom",
            ),
            (
                Status::timeout("waited", 1),
                504,
                Reason::Timeout,
                "Timeout: waited",
            ),
            (
                Status::request_entity_too_large("limit is 3"),
                413,
                Reason::RequestEntityTooLarge,
                "Request entity too large: limit is 3",
            ),
            (
                Status::not_acceptable(&["application/json", "application/yaml"]),
                406,
                Reason::NotAcceptable,
                "only the following media types are accepted: application/json, application/yaml",
            ),
            (
                Status::unsupported_media_type(&["application/json"]),
                415,
                Reason::UnsupportedMediaType,
                "the body of the request was in an unknown format - accepted media types \
                 include: application/json",
            ),
        ] {
            assert_eq!(status.code, code, "{message}");
            assert_eq!(status.reason, reason, "{message}");
            assert_eq!(status.message, message);
            assert_eq!(status.to_string(), message);
        }
    }

    #[test]
    fn invalid_lists_causes_and_aggregates_the_message() {
        let kind = GroupKind::from_static("apps", "Deployment");
        let spec = Path::new("spec");
        let errors: ErrorList = [
            Error::required(&spec.child("selector"), ""),
            Error::invalid(
                &spec.child("replicas"),
                -1,
                "must be greater than or equal to 0",
            ),
            Error::required(&spec.child("selector"), ""),
        ]
        .into_iter()
        .collect();
        let status = Status::invalid(&kind, "web", &errors);
        assert_eq!(
            status.message,
            "Deployment.apps \"web\" is invalid: [spec.selector: Required value, spec.replicas: \
             Invalid value: -1: must be greater than or equal to 0]"
        );
        let details = status.details.as_deref().unwrap();
        assert_eq!(details.causes.len(), 3);
        assert_eq!(details.causes[1].cause_type, "FieldValueInvalid");
        assert_eq!(
            details.causes[1].message,
            "Invalid value: -1: must be greater than or equal to 0"
        );
        assert_eq!(details.causes[1].field, "spec.replicas");

        let one = Status::invalid(
            &GroupKind::from_static("", "Pod"),
            "p",
            &errors.iter().next().unwrap().clone().into(),
        );
        assert_eq!(
            one.message,
            "Pod \"p\" is invalid: spec.selector: Required value"
        );
        let many = (0..350_000).map(|i| Error::invalid(&spec, format!("{i}"), "bad"));
        let many = Status::invalid(&kind, "web", &many.collect());
        assert!(many.message.len() < 10_000);
        assert!(
            many.message
                .ends_with(&format!("bad, {}]", field::NOT_LISTED))
        );
        let causes = many.details.unwrap().causes;
        assert_eq!(causes.len(), field::Reported::MAX_COUNT + 1);
        assert_eq!(causes.last().unwrap().message, field::NOT_LISTED);
        let none = Status::invalid(&GroupKind::from_static("", "Pod"), "p", &ErrorList::new());
        assert_eq!(none.message, "Pod \"p\" is invalid");
    }

    #[test]
    fn json_shape() {
        let status = Status::not_found(&DEPLOYMENTS, "web");
        let text = serde_json::to_string(&status).unwrap();
        assert_eq!(
            text,
            "{\"kind\":\"Status\",\"apiVersion\":\"v1\",\"metadata\":{},\"status\":\"Failure\",\
             \"message\":\"deployments.apps \\\"web\\\" not found\",\"reason\":\"NotFound\",\
             \"details\":{\"name\":\"web\",\"group\":\"apps\",\"kind\":\"deployments\"},\
             \"code\":404}"
        );
        assert_eq!(serde_json::from_str::<Status>(&text).unwrap(), status);

        let timeout = Status::timeout("t", 5);
        let value = serde_json::to_value(&timeout).unwrap();
        assert_eq!(value["details"], json!({"retryAfterSeconds": 5}));
        assert_eq!(serde_json::from_value::<Status>(value).unwrap(), timeout);

        let internal = serde_json::to_value(Status::internal_error("x")).unwrap();
        assert_eq!(internal["details"], json!({"causes": [{"message": "x"}]}));

        let bare = serde_json::to_string(&Status::bad_request("b")).unwrap();
        assert!(!bare.contains("details"));
    }

    #[test]
    fn unknown_reasons_fall_back_to_the_code() {
        let foreign: Status =
            serde_json::from_value(json!({"kind": "Status", "reason": "Novel", "code": 404}))
                .unwrap();
        assert_eq!(foreign.reason, Reason::Unknown);
        assert!(foreign.is_not_found());
        assert!(!foreign.is_conflict());

        let known = Status {
            code: 404,
            reason: Reason::Forbidden,
            message: String::new(),
            details: None,
        };
        assert!(!known.is_not_found());
        assert!(known.is_forbidden());

        let throttled = Status {
            code: 429,
            reason: Reason::Forbidden,
            message: String::new(),
            details: None,
        };
        assert!(throttled.is_too_many_requests());
    }

    #[test]
    fn predicates_and_retry_hint() {
        assert!(Status::gone("g").requires_relist());
        assert!(Status::resource_expired("g").requires_relist());
        assert!(!Status::resource_expired("g").is_gone());
        assert!(Status::conflict(&PODS, "a", "x").is_conflict());
        assert!(!Status::already_exists(&PODS, "a").is_conflict());
        assert!(Status::already_exists(&PODS, "a").is_already_exists());
        assert_eq!(
            Status::server_timeout(&PODS, "get", 0).retry_after_seconds(),
            Some(0)
        );
        assert_eq!(
            Status::too_many_requests("m", 7).retry_after_seconds(),
            Some(7)
        );
        assert_eq!(Status::timeout("m", 0).retry_after_seconds(), None);
        assert_eq!(Status::bad_request("m").retry_after_seconds(), None);
        let apply = Status::apply_conflict(
            vec![StatusCause {
                cause_type: CAUSE_FIELD_MANAGER_CONFLICT.to_owned(),
                message: "conflict with \"kubectl\"".to_owned(),
                field: ".spec.replicas".to_owned(),
            }],
            "Apply failed with 1 conflict",
        );
        assert_eq!(
            apply.cause(CAUSE_FIELD_MANAGER_CONFLICT).unwrap().field,
            ".spec.replicas"
        );
        assert!(apply.cause(CAUSE_UNEXPECTED_SERVER_RESPONSE).is_none());
    }
}
