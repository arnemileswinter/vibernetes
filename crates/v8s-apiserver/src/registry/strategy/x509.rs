//! What the certificate kinds read from PEM text. The DER inside is judged by `v8s-crypto`.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use rustls_pki_types::CertificateDer;
use v8s_crypto::cert::{CertificateInfo, inspect};

pub(super) const CERTIFICATE: &str = "CERTIFICATE";
pub(super) const CERTIFICATE_REQUEST: &str = "CERTIFICATE REQUEST";

const BEGIN: &str = "-----BEGIN ";
const END: &str = "-----END ";
const DASHES: &str = "-----";

pub(super) struct Block<'a> {
    pub kind: &'a str,
    pub has_headers: bool,
    pub der: Vec<u8>,
}

/// The lines of `text` with their line ends removed, and what follows each.
fn line(text: &str) -> (&str, &str) {
    let (line, rest) = text.split_once('\n').unwrap_or((text, ""));
    (line.strip_suffix('\r').unwrap_or(line), rest)
}

/// The block that starts at `text`, which begins after a `-----BEGIN `, and the text
/// after it.
fn block_at(text: &str) -> Option<(Block<'_>, &str)> {
    let (first, mut rest) = line(text);
    let kind = first.trim_end_matches([' ', '\t']).strip_suffix(DASHES)?;
    let mut has_headers = false;
    loop {
        let (next, after) = line(rest);
        if next.starts_with(DASHES) || !next.contains(':') {
            break;
        }
        has_headers = true;
        rest = after;
    }
    if has_headers {
        let (blank, after) = line(rest);
        if blank.trim().is_empty() {
            rest = after;
        }
    }
    let mut body = String::new();
    loop {
        let (next, after) = line(rest);
        if let Some(tail) = next.strip_prefix(END) {
            let closes = tail
                .trim_end_matches([' ', '\t'])
                .strip_suffix(DASHES)
                .is_some_and(|closing| closing == kind);
            let der = STANDARD.decode(body.as_bytes()).ok()?;
            return closes.then_some((
                Block {
                    kind,
                    has_headers,
                    der,
                },
                after,
            ));
        }
        if rest.is_empty() {
            return None;
        }
        body.extend(next.chars().filter(|c| !c.is_ascii_whitespace()));
        rest = after;
    }
}

/// The first well-formed PEM block of `text` and the text after it; whatever precedes
/// the block is skipped.
pub(super) fn decode(mut text: &str) -> Option<(Block<'_>, &str)> {
    loop {
        let at = if text.starts_with(BEGIN) {
            0
        } else {
            text.find("\n-----BEGIN ")? + 1
        };
        text = &text[at + BEGIN.len()..];
        if let Some(found) = block_at(text) {
            return Some(found);
        }
    }
}

/// Subject and validity of a DER certificate, if it is one.
pub(super) fn certificate(der: &[u8]) -> Option<CertificateInfo> {
    inspect(&CertificateDer::from(der)).ok()
}

#[cfg(test)]
pub(super) mod testing {
    use v8s_crypto::alg::KeyType;
    use v8s_crypto::cert::{CertificateAuthority, Validity};

    use crate::pki::pem_encode;

    /// A new CA certificate valid from `not_before` to `not_after`, as PEM.
    pub(in super::super) fn authority(name: &str, not_before: i64, not_after: i64) -> String {
        let validity = Validity {
            not_before,
            not_after,
        };
        let (authority, _) =
            CertificateAuthority::generate(KeyType::DEFAULT, name, validity).unwrap();
        pem_encode("CERTIFICATE", authority.certificate())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_blocks_and_skips_what_is_not_one() {
        let text = "junk\n-----BEGIN A-----\nAQID\n-----END A-----\nmore\n-----BEGIN B C-----\n\
                    k: v\n\nBA==\n-----END B C-----\ntail";
        let (first, rest) = decode(text).unwrap();
        assert_eq!(
            (first.kind, first.has_headers, first.der.as_slice()),
            ("A", false, &[1, 2, 3][..])
        );
        let (second, rest) = decode(rest).unwrap();
        assert_eq!(
            (second.kind, second.has_headers, second.der.as_slice()),
            ("B C", true, &[4][..])
        );
        assert!(decode(rest).is_none());
    }

    #[test]
    fn refuses_malformed_blocks() {
        assert!(decode("").is_none());
        assert!(decode("-----BEGIN A-----\nAQID\n").is_none());
        assert!(decode("-----BEGIN A-----\nAQID\n-----END B-----\n").is_none());
        assert!(decode("-----BEGIN A-----\n!!\n-----END A-----\n").is_none());
        let late = "-----BEGIN A-----\n!!\n-----END A-----\n-----BEGIN C-----\n-----END C-----";
        assert_eq!(decode(late).unwrap().0.kind, "C");
    }

    #[test]
    fn tells_certificates_from_other_data() {
        let pem = testing::authority("ca", 1_000_000, 2_000_000);
        let (block, _) = decode(&pem).unwrap();
        let info = certificate(&block.der).unwrap();
        assert_eq!((info.not_before, info.not_after), (1_000_000, 2_000_000));
        assert!(certificate(&[1, 2, 3]).is_none());
    }
}
