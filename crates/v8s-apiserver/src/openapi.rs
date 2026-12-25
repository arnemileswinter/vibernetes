//! The published OpenAPI documents. They are embedded gzipped, with their hashes, by the
//! build script; nothing is decoded or compressed at run time.

use http::header::{ACCEPT, CACHE_CONTROL, EXPIRES};
use http::{HeaderMap, HeaderValue, Response};
use serde_json::{Map, json};
use v8s_api::status::Status;

use crate::document::Document;
use crate::query;
use crate::serve::Body;

include!(concat!(env!("OUT_DIR"), "/openapi.rs"));

const JSON: &str = "application/json";

pub struct OpenApi {
    root: Document,
}

/// Whether the request accepts JSON: no preference, a wildcard, or JSON named.
fn accepts_json(request: &HeaderMap) -> bool {
    let mut clauses = request
        .get_all(ACCEPT)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .map(|clause| clause.split(';').next().unwrap_or_default().trim())
        .peekable();
    clauses.peek().is_none()
        || clauses.any(|media_type| matches!(media_type, JSON | "*/*" | "application/*"))
}

impl Default for OpenApi {
    fn default() -> Self {
        Self::new()
    }
}

impl OpenApi {
    #[must_use]
    pub fn new() -> Self {
        let paths: Map<_, _> = V3
            .iter()
            .map(|(path, hash, _)| {
                let url = format!("/openapi/v3/{path}?hash={hash}");
                ((*path).to_owned(), json!({"serverRelativeURL": url}))
            })
            .collect();
        let root = serde_json::to_vec(&json!({"paths": paths})).unwrap_or_default();
        Self {
            root: Document::new(root),
        }
    }

    /// The answer to a GET below `/openapi/`, or `None` if `path` names no document.
    ///
    /// # Errors
    /// 406 when the client accepts only a form that is not published.
    pub fn respond(
        &self,
        path: &str,
        query: Option<&str>,
        request: &HeaderMap,
    ) -> Option<Result<Response<Body>, Status>> {
        let document = match path.trim_end_matches('/') {
            "/openapi/v2" => Document::from_gzip(V2.1, V2.0),
            "/openapi/v3" => return Some(Ok(self.root.respond(request, JSON))),
            other => {
                let name = other.strip_prefix("/openapi/v3/")?;
                let (_, hash, member) = V3.iter().find(|(path, _, _)| *path == name)?;
                Document::from_gzip(member, hash)
            }
        };
        if !accepts_json(request) {
            return Some(Err(Status::not_acceptable(&[JSON])));
        }
        let mut response = document.respond(request, JSON);
        // A URL that names the content's hash never changes its content.
        if query.is_some_and(|q| query::values(q, "hash").next().is_some()) {
            let headers = response.headers_mut();
            headers.insert(
                CACHE_CONTROL,
                HeaderValue::from_static("public, immutable, max-age=31536000"),
            );
            headers.insert(
                EXPIRES,
                HeaderValue::from_static("Fri, 31 Dec 9999 23:59:59 GMT"),
            );
        }
        Some(Ok(response))
    }
}

#[cfg(test)]
mod tests {
    use http::StatusCode;
    use http_body_util::BodyExt;
    use serde_json::Value;

    use super::*;

    async fn json_of(response: Response<Body>) -> Value {
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        serde_json::from_slice(&bytes).unwrap()
    }

    #[tokio::test]
    async fn v3_index_points_at_every_served_group_version() {
        let openapi = OpenApi::new();
        let request = HeaderMap::new();
        let root = json_of(
            openapi
                .respond("/openapi/v3", None, &request)
                .unwrap()
                .unwrap(),
        )
        .await;
        let paths = root["paths"].as_object().unwrap();
        assert!(paths.contains_key("api/v1") && paths.contains_key("apis/apps/v1"));
        assert!(!paths.contains_key("apis/certificates.k8s.io/v1beta1"));

        let url = paths["apis/batch/v1"]["serverRelativeURL"]
            .as_str()
            .unwrap();
        let (path, query) = url.split_once('?').unwrap();
        let response = openapi
            .respond(path, Some(query), &request)
            .unwrap()
            .unwrap();
        assert!(
            response.headers()[CACHE_CONTROL]
                .to_str()
                .unwrap()
                .contains("immutable")
        );
        let document = json_of(response).await;
        assert!(document["components"]["schemas"]["io.k8s.api.batch.v1.Job"].is_object());
        assert!(
            openapi
                .respond("/openapi/v3/apis/nope/v1", None, &request)
                .is_none()
        );
    }

    #[tokio::test]
    async fn v2_is_derived_from_the_v3_documents() {
        let openapi = OpenApi::new();
        let request = HeaderMap::new();
        let v2 = json_of(
            openapi
                .respond("/openapi/v2", None, &request)
                .unwrap()
                .unwrap(),
        )
        .await;
        assert_eq!(v2["swagger"], "2.0");
        let pod = &v2["definitions"]["io.k8s.api.core.v1.Pod"];
        assert_eq!(
            pod["properties"]["spec"]["$ref"],
            "#/definitions/io.k8s.api.core.v1.PodSpec"
        );
        let quantity = &v2["definitions"]["io.k8s.apimachinery.pkg.api.resource.Quantity"];
        assert_eq!(quantity["type"], "string");
        let create = &v2["paths"]["/api/v1/namespaces/{namespace}/configmaps"]["post"];
        assert_eq!(create["parameters"][0]["in"], "body");
        assert_eq!(
            create["parameters"][0]["schema"]["$ref"],
            "#/definitions/io.k8s.api.core.v1.ConfigMap"
        );
        assert_eq!(create["parameters"][1]["type"], "string");
        assert_eq!(
            create["responses"]["200"]["schema"]["$ref"],
            "#/definitions/io.k8s.api.core.v1.ConfigMap"
        );
        assert!(
            !serde_json::to_string(&v2)
                .unwrap()
                .contains("#/components/schemas/")
        );
    }

    #[test]
    fn protobuf_only_clients_are_told_what_is_published() {
        let openapi = OpenApi::new();
        let mut request = HeaderMap::new();
        let protobuf = "application/com.github.proto-openapi.spec.v2@v1.0+protobuf";
        request.insert(ACCEPT, HeaderValue::from_static(protobuf));
        let refused = openapi
            .respond("/openapi/v2", None, &request)
            .unwrap()
            .unwrap_err();
        assert_eq!(refused.code, 406);
    }
}
