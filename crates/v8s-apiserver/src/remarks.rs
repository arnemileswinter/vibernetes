//! What parts of the server have to say about the request they work on, beside its result:
//! warnings for the client and annotations of the audit record.

use std::cell::RefCell;
use std::collections::BTreeMap;

use v8s_api::status::field::Reported;

#[derive(Default)]
struct Remarks {
    warnings: Vec<String>,
    /// What `warnings` still has room for.
    reported: Reported,
    annotations: BTreeMap<String, String>,
}

tokio::task_local! {
    static REMARKS: RefCell<Remarks>;
}

/// Runs the work of one request and returns the warnings made on the way with its output.
/// Remarks do not reach here from tasks spawned by `work`.
pub async fn collect<F: Future>(work: F) -> (F::Output, Vec<String>) {
    REMARKS
        .scope(RefCell::default(), async {
            let output = work.await;
            let warnings =
                REMARKS.with(|remarks| std::mem::take(&mut remarks.borrow_mut().warnings));
            (output, warnings)
        })
        .await
}

/// Warns the client, once however often the same is said, and of the first hundred things
/// only. Outside of a request, nobody.
pub fn warn(text: &str) {
    let _ = REMARKS.try_with(|remarks| {
        let remarks = &mut *remarks.borrow_mut();
        let known = remarks.warnings.iter().any(|warning| warning == text);
        if !known && remarks.reported.take(text.len()) {
            remarks.warnings.push(text.to_owned());
        }
    });
}

/// Adds to the audit record. What was said first under a key stays.
pub fn annotate(key: &str, value: &str) {
    let _ = REMARKS.try_with(|remarks| {
        let annotations = &mut remarks.borrow_mut().annotations;
        annotations
            .entry(key.to_owned())
            .or_insert_with(|| value.to_owned());
    });
}

/// The annotations made on the request so far.
#[must_use]
pub fn annotations() -> BTreeMap<String, String> {
    REMARKS
        .try_with(|remarks| remarks.borrow().annotations.clone())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn warnings_are_bounded() {
        let ((), warnings) = collect(async {
            for i in 0..1000 {
                warn(&i.to_string());
            }
        })
        .await;
        assert_eq!(
            (warnings.len(), &*warnings[99]),
            (Reported::MAX_COUNT, "99")
        );
    }

    #[tokio::test]
    async fn remarks_belong_to_the_request_they_are_made_in() {
        warn("nobody hears this");
        annotate("lost", "yes");
        let (annotations, warnings) = collect(async {
            warn("first");
            tokio::task::yield_now().await;
            warn("second");
            warn("first");
            annotate("key", "kept");
            annotate("key", "ignored");
            annotations()
        })
        .await;
        assert_eq!(warnings, ["first", "second"]);
        assert_eq!(
            annotations,
            BTreeMap::from([("key".to_owned(), "kept".to_owned())])
        );
        assert!(super::annotations().is_empty());
    }
}
