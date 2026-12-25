//! PEM as the certificate APIs carry it: the blocks of a bundle, and blocks written back
//! without headers or anything between them.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;

const BEGIN: &str = "-----BEGIN ";
const END: &str = "-----END ";
const DASHES: &str = "-----";
const LINE: usize = 64;

/// The content of every well-formed block in `input`, in order. Text outside blocks,
/// headers and blocks that do not decode are skipped.
pub(crate) fn blocks(input: &str) -> Vec<Vec<u8>> {
    let mut found = Vec::new();
    let mut lines = input.lines().map(str::trim);
    while let Some(line) = lines.next() {
        let Some(label) = line
            .strip_prefix(BEGIN)
            .and_then(|rest| rest.strip_suffix(DASHES))
        else {
            continue;
        };
        let mut body = String::new();
        let mut closed = false;
        for line in lines.by_ref() {
            if let Some(end) = line.strip_prefix(END) {
                closed = end.strip_suffix(DASHES) == Some(label);
                break;
            }
            if !line.contains(':') {
                body.push_str(line);
            }
        }
        if closed && let Ok(content) = STANDARD.decode(body) {
            found.push(content);
        }
    }
    found
}

/// Appends `content` to `out` as one block labelled `label`.
pub(crate) fn encode(label: &str, content: &[u8], out: &mut Vec<u8>) {
    let body = STANDARD.encode(content);
    out.extend_from_slice(format!("{BEGIN}{label}{DASHES}\n").as_bytes());
    for line in body.as_bytes().chunks(LINE) {
        out.extend_from_slice(line);
        out.push(b'\n');
    }
    out.extend_from_slice(format!("{END}{label}{DASHES}\n").as_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_survive_a_round_trip_without_their_surroundings() {
        let first: Vec<u8> = (0..100).collect();
        let mut bundle = b"leading text\n".to_vec();
        encode("CERTIFICATE", &first, &mut bundle);
        bundle.extend_from_slice(
            b"# comment\n-----BEGIN CERTIFICATE-----\nSubject: someone\n\nAQID\n-----END CERTIFICATE-----\n",
        );
        bundle.extend_from_slice(b"-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----\n");
        bundle.extend_from_slice(b"-----BEGIN CERTIFICATE-----\nAQID\n-----END OTHER-----\n");
        bundle.extend_from_slice(b"-----BEGIN CERTIFICATE-----\nBAUG\n");
        let text = String::from_utf8(bundle).unwrap();
        assert_eq!(blocks(&text), [first.clone(), vec![1, 2, 3]]);

        let mut encoded = Vec::new();
        encode("CERTIFICATE", &first, &mut encoded);
        let text = String::from_utf8(encoded).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines[0], "-----BEGIN CERTIFICATE-----");
        assert_eq!(lines[1].len(), 64);
        assert_eq!(lines[4], "-----END CERTIFICATE-----");
        assert!(text.ends_with("-----\n"));
    }
}
