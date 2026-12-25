//! Tokens without expiry, kept in Secrets. They count while the Secret holds them.

use v8s_metrics::{CounterVec, Group};

use super::service_account::{ServiceAccountLookup, TokenError};
use crate::remarks;

static TOTAL: CounterVec<0> = CounterVec::new(
    "serviceaccount_legacy_tokens_total",
    "Cumulative legacy service account tokens used",
    [],
    1,
    (),
);
static MANUAL: CounterVec<0> = CounterVec::new(
    "serviceaccount_legacy_manual_token_uses_total",
    "Cumulative manually created legacy tokens used",
    [],
    1,
    (),
);
pub(crate) static METRICS: Group = Group(&[&TOTAL, &MANUAL]);

/// Notes that a token names no audience, as only those kept in Secrets do.
pub(super) fn note_presented(subject: &str) {
    remarks::annotate("authentication.k8s.io/legacy-token", subject);
    TOTAL.get().inc();
}

/// Decides about a token whose Secret and service account were found to exist.
pub(super) fn check<L: ServiceAccountLookup>(
    lookup: &L,
    token: &str,
    namespace: &str,
    secret: &str,
) -> Result<(), TokenError> {
    let stored = lookup
        .kept_token(namespace, secret)
        .ok()
        .flatten()
        .ok_or(TokenError::Invalidated)?;
    if !v8s_crypto::ct::eq(&stored, token.as_bytes()) {
        return Err(TokenError::NotTheServersCopy);
    }
    remarks::annotate("authentication.k8s.io/legacy-token-manual-secret", secret);
    MANUAL.get().inc();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authn::{BoundKind, LiveObject, LookupError};

    struct Stored(Result<Option<&'static str>, &'static str>);

    impl ServiceAccountLookup for Stored {
        fn get(
            &self,
            _kind: BoundKind,
            _namespace: &str,
            _name: &str,
        ) -> Result<Option<LiveObject>, LookupError> {
            Ok(None)
        }

        fn kept_token(&self, namespace: &str, name: &str) -> Result<Option<Vec<u8>>, LookupError> {
            assert_eq!((namespace, name), ("ns", "secretname"));
            match self.0 {
                Ok(token) => Ok(token.map(|token| token.as_bytes().to_vec())),
                Err(error) => Err(LookupError(error.to_owned())),
            }
        }

        fn is_withdrawn(&self, _node: &str, _issued: i64) -> Result<bool, LookupError> {
            Ok(false)
        }
    }

    /// The outcome and the annotations.
    async fn present(stored: Stored) -> (Result<(), String>, Vec<(String, String)>) {
        let ((outcome, annotations), warnings) = remarks::collect(async {
            let outcome = check(&stored, "signed", "ns", "secretname");
            (outcome, remarks::annotations())
        })
        .await;
        assert!(warnings.is_empty());
        (
            outcome.map_err(|error| error.to_string()),
            annotations.into_iter().collect(),
        )
    }

    #[tokio::test]
    async fn the_token_the_secret_holds_is_accepted() {
        let (outcome, annotations) = present(Stored(Ok(Some("signed")))).await;
        assert_eq!(outcome, Ok(()));
        assert_eq!(
            annotations,
            [(
                "authentication.k8s.io/legacy-token-manual-secret".to_owned(),
                "secretname".to_owned()
            )]
        );
    }

    #[tokio::test]
    async fn no_other_token_counts() {
        let other = "token does not match server's copy";
        let gone = "service account token has been invalidated";
        for (stored, expected) in [
            (Ok(Some("")), other),
            (Ok(Some("signe")), other),
            (Ok(Some("another")), other),
            (Ok(None), gone),
            (Err("unreadable"), gone),
        ] {
            let (outcome, annotations) = present(Stored(stored)).await;
            assert_eq!(outcome, Err(expected.to_owned()));
            assert!(annotations.is_empty());
        }
    }
}
