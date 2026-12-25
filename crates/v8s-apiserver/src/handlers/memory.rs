//! The memory a write takes: not what its body weighs on the wire, but what this and the
//! stored object become when they are decoded.

use http::request::Parts;
use v8s_api::patch::{APPLY_PATCH_YAML, JSON_PATCH, yaml};
use v8s_api::status::Status;
use v8s_api::{proto, weight};

use super::negotiate::{self, PROTOBUF, YAML};
use crate::authn::UserInfo;
use crate::limits::RequestLimits;
use crate::registry::MAX_COPY_BYTES;

/// The objects a write holds for each it decodes: of a patch, the stored one, the patch,
/// and what is made of both.
const COPIES: usize = 2;
/// What a byte of JSON takes at most: `{"":` and `}` make a map.
const DENSEST: usize = 140;
/// Text that takes long to weigh.
const LONG: usize = 256 * 1024;

/// Does the `work` of a write with `body` on an object that is `stored`, if there is one,
/// once there is memory for both.
pub(super) async fn with_memory<T>(
    limits: &RequestLimits,
    user: &UserInfo,
    parts: &Parts,
    body: &[u8],
    stored: &[u8],
    work: impl Future<Output = Result<T, Status>>,
) -> Result<T, Status> {
    let content_type = negotiate::content_type(&parts.headers);
    let weighing = async { needed(content_type, body, weight::of_json(stored)) };
    let long = body.len() + stored.len() >= LONG;
    let bytes = limits.apart(long, std::pin::pin!(weighing)).await;
    limits.with_memory(user, bytes, work).await
}

fn needed(content_type: &str, body: &[u8], stored: usize) -> usize {
    let decoded = match content_type {
        PROTOBUF => proto::weight(body),
        YAML | APPLY_PATCH_YAML => yaml::weight(body),
        _ => weight::of_json(body),
    };
    let both = decoded.saturating_add(stored);
    let copied = match content_type {
        JSON_PATCH => copied(body, both),
        _ => 0,
    };
    both.saturating_add(copied).saturating_mul(COPIES)
}

/// What the `copy` operations of a JSON patch can add to an object: each may double it.
fn copied(patch: &[u8], object: usize) -> usize {
    let found = |text: &[u8]| patch.windows(text.len()).filter(|at| *at == text).count();
    // A letter may be written as an escape.
    let copies = found(b"copy") + found(br"\u");
    let factor = u32::try_from(copies)
        .ok()
        .and_then(|copies| 1usize.checked_shl(copies))
        .unwrap_or(usize::MAX);
    object
        .saturating_mul(factor.saturating_sub(1))
        .min(MAX_COPY_BYTES * DENSEST)
}

#[cfg(test)]
mod tests {
    use super::*;

    const JSON: &str = negotiate::JSON;

    #[test]
    fn the_stored_object_counts_as_much_as_the_body() {
        let patch = br#"{"a":1}"#;
        let alone = needed(JSON, patch, 0);
        assert_eq!(alone, COPIES * weight::of_json(patch));
        assert_eq!(needed(JSON, patch, 1 << 20), alone + COPIES * (1 << 20));
        assert_eq!(needed(JSON, patch, usize::MAX), usize::MAX);
    }

    #[test]
    fn copies_of_a_json_patch_count() {
        let add = br#"[{"op":"add","path":"/a","value":1}]"#;
        assert_eq!(needed(JSON_PATCH, add, 0), needed(JSON, add, 0));
        let copy = br#"[{"op":"copy","from":"/a","path":"/b"}]"#;
        assert_eq!(needed(JSON_PATCH, copy, 0), 2 * needed(JSON, copy, 0));
        let hidden = br#"[{"op":"\u0063opy","from":"/a","path":"/b"}]"#;
        assert_eq!(needed(JSON_PATCH, hidden, 0), 2 * needed(JSON, hidden, 0));
        let many = copy.repeat(1000);
        let most = COPIES * MAX_COPY_BYTES * DENSEST;
        assert_eq!(needed(JSON_PATCH, &many, 0), needed(JSON, &many, 0) + most);
    }

    #[test]
    fn no_text_is_denser() {
        let chain = |depth: usize| format!("{}0{}", "{\"\":".repeat(depth), "}".repeat(depth));
        let text = format!("[{}]", vec![chain(126); 100].join(","));
        assert!(weight::of_json(text.as_bytes()) <= text.len() * DENSEST);
        let maps = format!("[{}]", vec!["{\"\":0}"; 1000].join(","));
        assert!(weight::of_json(maps.as_bytes()) <= maps.len() * DENSEST);
    }
}
