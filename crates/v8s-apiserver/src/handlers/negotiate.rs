//! Content negotiation: which representation the `Accept` header asks for.
//!
//! JSON serialises everything; protobuf the built-in kinds, but not tables.

use http::HeaderMap;
use http::header::{ACCEPT, CONTENT_TYPE};
use v8s_api::status::Status;

pub(super) const JSON: &str = "application/json";
pub(super) const YAML: &str = "application/yaml";
pub(super) use v8s_api::proto::CONTENT_TYPE as PROTOBUF;
/// The media types responses can be serialised as.
pub(super) const SERIALIZATIONS: [&str; 2] = [JSON, PROTOBUF];
/// The media types of the request bodies that are objects.
pub(super) const BODIES: [&str; 3] = [JSON, YAML, PROTOBUF];

const META_GROUP: &str = "meta.k8s.io";

/// What the object in a response is turned into.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Transform {
    /// The object itself.
    None,
    Table,
    PartialObjectMetadata,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Output {
    pub transform: Transform,
    pub media_type: &'static str,
}

impl Output {
    pub const JSON: Self = Self {
        transform: Transform::None,
        media_type: JSON,
    };

    pub fn protobuf(self) -> bool {
        self.media_type == PROTOBUF
    }
}

struct Clause<'a> {
    media_type: &'a str,
    quality: f32,
    convert: Option<&'a str>,
    group: Option<&'a str>,
    version: Option<&'a str>,
}

fn clauses(headers: &HeaderMap) -> Vec<Clause<'_>> {
    let mut clauses: Vec<Clause<'_>> = headers
        .get_all(ACCEPT)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .filter(|clause| !clause.trim().is_empty())
        .map(|clause| {
            let mut parts = clause.split(';').map(str::trim);
            let mut parsed = Clause {
                media_type: parts.next().unwrap_or_default(),
                quality: 1.0,
                convert: None,
                group: None,
                version: None,
            };
            for parameter in parts {
                match parameter.split_once('=') {
                    Some(("q", q)) => parsed.quality = q.parse().unwrap_or(1.0),
                    Some(("as", value)) => parsed.convert = Some(value),
                    Some(("g", value)) => parsed.group = Some(value),
                    Some(("v", value)) => parsed.version = Some(value),
                    _ => {}
                }
            }
            parsed
        })
        .collect();
    // Of equal quality, what is named goes before a wildcard; otherwise the client's order.
    clauses.sort_by(|a, b| {
        let wildcards = |clause: &Clause<'_>| clause.media_type.matches('*').count();
        let quality = b.quality.total_cmp(&a.quality);
        quality.then_with(|| wildcards(a).cmp(&wildcards(b)))
    });
    clauses
}

/// Picks, for a document published in the forms `offered`, the one the client prefers;
/// the first where it leaves the choice.
pub(crate) fn form(headers: &HeaderMap, offered: &[&'static str]) -> Result<&'static str, Status> {
    let clauses = clauses(headers);
    let first = offered.first().copied().unwrap_or(JSON);
    if clauses.is_empty() {
        return Ok(first);
    }
    clauses
        .iter()
        .find_map(|clause| match clause.media_type {
            "*/*" | "*" | "application/*" => Some(first),
            named => offered.iter().find(|form| **form == named).copied(),
        })
        .ok_or_else(|| Status::not_acceptable(offered))
}

/// Picks the first acceptable clause. `transforms` says whether the endpoint can answer as
/// a table or as bare metadata, `protobuf` whether its kind has a protobuf form.
pub(super) fn output(
    headers: &HeaderMap,
    transforms: bool,
    protobuf: bool,
) -> Result<Output, Status> {
    let offered = if protobuf {
        &SERIALIZATIONS[..]
    } else {
        &SERIALIZATIONS[..1]
    };
    let clauses = clauses(headers);
    if clauses.is_empty() {
        return Ok(Output::JSON);
    }
    for clause in clauses {
        let media_type = match clause.media_type {
            "*/*" | "application/*" => JSON,
            other => match offered.iter().find(|s| **s == other) {
                Some(media_type) => media_type,
                None => continue,
            },
        };
        let transform = match (clause.convert, clause.group, clause.version) {
            (None, None, None) => Transform::None,
            (Some(kind), Some(META_GROUP), Some("v1")) if transforms => match kind {
                "Table" => Transform::Table,
                "PartialObjectMetadata" | "PartialObjectMetadataList" => {
                    Transform::PartialObjectMetadata
                }
                _ => continue,
            },
            _ => continue,
        };
        if transform == Transform::Table && media_type == PROTOBUF {
            continue;
        }
        return Ok(Output {
            transform,
            media_type,
        });
    }
    Err(Status::not_acceptable(offered))
}

/// The media type of a request body; JSON when the client does not say.
pub(super) fn content_type(headers: &HeaderMap) -> &str {
    headers
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .map(str::trim)
        .filter(|media_type| !media_type.is_empty())
        .unwrap_or(JSON)
}

#[cfg(test)]
mod tests {
    use http::HeaderValue;

    use super::*;

    fn negotiate(accept: &'static str, transforms: bool) -> Result<Output, Status> {
        let mut headers = HeaderMap::new();
        headers.insert(ACCEPT, HeaderValue::from_static(accept));
        output(&headers, transforms, false)
    }

    #[test]
    fn protobuf_is_chosen_where_the_kind_and_the_form_have_it() {
        let mut headers = HeaderMap::new();
        let client = "application/vnd.kubernetes.protobuf,application/json";
        headers.insert(ACCEPT, HeaderValue::from_static(client));
        assert!(output(&headers, true, true).unwrap().protobuf());
        assert_eq!(output(&headers, true, false).unwrap(), Output::JSON);
        let watch = "application/vnd.kubernetes.protobuf;stream=watch";
        headers.insert(ACCEPT, HeaderValue::from_static(watch));
        assert!(output(&headers, true, true).unwrap().protobuf());
        let metadata =
            "application/vnd.kubernetes.protobuf;as=PartialObjectMetadata;g=meta.k8s.io;v=v1";
        headers.insert(ACCEPT, HeaderValue::from_static(metadata));
        let chosen = output(&headers, true, true).unwrap();
        assert!(chosen.protobuf());
        assert_eq!(chosen.transform, Transform::PartialObjectMetadata);
        let table = "application/vnd.kubernetes.protobuf;as=Table;g=meta.k8s.io;v=v1";
        headers.insert(ACCEPT, HeaderValue::from_static(table));
        assert_eq!(output(&headers, true, true).unwrap_err().code, 406);
    }

    #[test]
    fn json_is_the_default_and_the_fallback() {
        assert_eq!(output(&HeaderMap::new(), true, true).unwrap(), Output::JSON);
        assert_eq!(negotiate("*/*", true).unwrap(), Output::JSON);
        assert_eq!(
            negotiate("application/json, */*", true).unwrap(),
            Output::JSON
        );
        let mixed = "application/vnd.kubernetes.protobuf,application/json";
        assert_eq!(negotiate(mixed, true).unwrap(), Output::JSON);
    }

    #[test]
    fn tables_and_metadata_are_negotiated_per_clause() {
        let kubectl = "application/json;as=Table;v=v1;g=meta.k8s.io,\
                       application/json;as=Table;v=v1beta1;g=meta.k8s.io,application/json";
        assert_eq!(
            negotiate(kubectl, true).unwrap().transform,
            Transform::Table
        );
        assert_eq!(negotiate(kubectl, false).unwrap(), Output::JSON);
        let metadata = "application/json;as=PartialObjectMetadataList;g=meta.k8s.io;v=v1";
        let chosen = negotiate(metadata, true).unwrap();
        assert_eq!(chosen.transform, Transform::PartialObjectMetadata);
        let preferred = "application/json;q=0.5,application/json;as=Table;v=v1;g=meta.k8s.io";
        assert_eq!(
            negotiate(preferred, true).unwrap().transform,
            Transform::Table
        );
        let beta = "application/json;as=Table;v=v1beta1;g=meta.k8s.io,application/json";
        assert_eq!(negotiate(beta, true).unwrap(), Output::JSON);
    }

    #[test]
    fn a_form_is_chosen_by_quality_then_by_name() {
        let offered = [JSON, PROTOBUF];
        let form = |accept| {
            let mut headers = HeaderMap::new();
            headers.insert(ACCEPT, HeaderValue::from_static(accept));
            form(&headers, &offered).map_err(|refused| refused.code)
        };
        for (accept, chosen) in [
            ("", Ok(JSON)),
            ("*/*", Ok(JSON)),
            ("application/*", Ok(JSON)),
            ("application/vnd.kubernetes.protobuf", Ok(PROTOBUF)),
            ("*/*, application/vnd.kubernetes.protobuf", Ok(PROTOBUF)),
            (
                "application/json;q=0.4, application/vnd.kubernetes.protobuf;q=0.5",
                Ok(PROTOBUF),
            ),
            (
                "application/vnd.kubernetes.protobuf;q=0.5, application/json",
                Ok(JSON),
            ),
            ("application/yaml, */*;q=0.1", Ok(JSON)),
            ("application/yaml", Err(406)),
        ] {
            assert_eq!(form(accept), chosen, "{accept}");
        }
    }

    #[test]
    fn nothing_acceptable_is_406() {
        for (accept, transforms) in [
            ("application/vnd.kubernetes.protobuf", true),
            ("application/yaml", true),
            ("application/json;as=Table;v=v1;g=meta.k8s.io", false),
            ("application/json;as=Table;v=v1beta1;g=meta.k8s.io", true),
            ("application/json;as=Scale;v=v1;g=autoscaling", true),
        ] {
            let refused = negotiate(accept, transforms).unwrap_err();
            assert_eq!(refused.code, 406, "{accept}");
            assert_eq!(
                refused.message,
                "only the following media types are accepted: application/json"
            );
        }
    }
}
