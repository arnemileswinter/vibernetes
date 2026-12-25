//! JSON Web Signature compact serialization (RFC 7515), as far as service
//! account tokens need it: one signature, the algorithm and key id in the
//! protected header. Nothing here bounds the size of a signature or key id.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use v8s_crypto::key::{KeyError, PrivateKey};

#[derive(Debug, Serialize, Deserialize)]
pub(super) struct Header {
    pub alg: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
    /// Extensions a reader has to understand; there are none that are understood here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crit: Option<serde_json::Value>,
}

/// A token taken apart. Nothing in it is verified.
pub(super) struct Unverified<'a> {
    pub header: Header,
    pub payload: Vec<u8>,
    /// The bytes the signature covers.
    pub signed: &'a [u8],
    pub signature: Vec<u8>,
}

pub(super) fn parse(token: &str) -> Option<Unverified<'_>> {
    let (signed, signature) = token.rsplit_once('.')?;
    let (header, payload) = signed.split_once('.')?;
    if payload.contains('.') {
        return None;
    }
    Some(Unverified {
        header: serde_json::from_slice(&URL_SAFE_NO_PAD.decode(header).ok()?).ok()?,
        payload: URL_SAFE_NO_PAD.decode(payload).ok()?,
        signed: signed.as_bytes(),
        signature: URL_SAFE_NO_PAD.decode(signature).ok()?,
    })
}

/// Who issued the token by its own account, however malformed the rest of it is.
pub(super) fn unverified_issuer(token: &str) -> Option<String> {
    #[derive(Deserialize)]
    struct Claims {
        iss: String,
    }
    let payload = token.split('.').nth(1)?.trim_end_matches('=');
    let payload = URL_SAFE_NO_PAD.decode(payload).ok()?;
    serde_json::from_slice(&payload)
        .ok()
        .map(|claims: Claims| claims.iss)
}

/// Signs `payload` (a JSON object) with `key`, naming the key and its algorithm in the header.
pub(super) fn sign(key: &PrivateKey, payload: &[u8]) -> Result<String, KeyError> {
    let header = format!(
        r#"{{"alg":"{}","kid":"{}"}}"#,
        key.key_type().signature_algorithm().id(),
        key.public_key().id()
    );
    let mut token = URL_SAFE_NO_PAD.encode(header);
    token.push('.');
    token.push_str(&URL_SAFE_NO_PAD.encode(payload));
    let signature = key.sign(token.as_bytes())?;
    token.push('.');
    token.push_str(&URL_SAFE_NO_PAD.encode(signature));
    Ok(token)
}

#[cfg(test)]
mod tests {
    use v8s_crypto::alg::KeyType;

    use super::*;

    #[test]
    fn signed_token_parses_back() {
        let key = PrivateKey::generate(KeyType::DEFAULT).unwrap();
        let token = sign(&key, br#"{"iss":"x"}"#).unwrap();
        let parts = parse(&token).unwrap();
        assert_eq!(
            parts.header.alg,
            KeyType::DEFAULT.signature_algorithm().id()
        );
        assert_eq!(
            parts.header.kid.as_deref(),
            Some(key.public_key().id().as_str())
        );
        assert_eq!(parts.payload, br#"{"iss":"x"}"#);
        assert!(key.public_key().verify(parts.signed, &parts.signature));
    }

    #[test]
    fn malformed_tokens_do_not_parse() {
        let key = PrivateKey::generate(KeyType::DEFAULT).unwrap();
        let token = sign(&key, b"{}").unwrap();
        let (rest, signature) = token.rsplit_once('.').unwrap();
        let (header, payload) = rest.split_once('.').unwrap();
        let no_alg = URL_SAFE_NO_PAD.encode(r#"{"kid":"a"}"#);
        for bad in [
            String::new(),
            "abc".to_owned(),
            format!("{header}.{payload}"),
            format!("{header}.{payload}.{signature}.x"),
            format!("{header}.{payload}.{signature}="),
            format!("{header}.{payload}=.{signature}"),
            format!("{no_alg}.{payload}.{signature}"),
            format!("{{}}.{payload}.{signature}"),
        ] {
            assert!(parse(&bad).is_none(), "{bad}");
        }
        // A signature of any length is carried as it is.
        let long = URL_SAFE_NO_PAD.encode(vec![7u8; 8192]);
        assert_eq!(
            parse(&format!("{header}.{payload}.{long}"))
                .unwrap()
                .signature
                .len(),
            8192
        );
    }
}
