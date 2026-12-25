//! Minimal DER reader and writer for the few structures read or built
//! outside the certificate libraries: subject names, validity, public and
//! private key wrappers. Signature and chain verification stay with webpki.

use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum DerError {
    #[error("malformed DER")]
    Malformed,
    #[error("unsupported string type in subject")]
    UnsupportedString,
    #[error("invalid time")]
    InvalidTime,
}

pub(crate) const INTEGER: u8 = 0x02;
pub(crate) const BIT_STRING: u8 = 0x03;
pub(crate) const OCTET_STRING: u8 = 0x04;
pub(crate) const SEQUENCE: u8 = 0x30;
const SET: u8 = 0x31;
const OID: u8 = 0x06;
const CONTEXT_0: u8 = 0xa0;

const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
const OID_ORGANIZATION: &[u8] = &[0x55, 0x04, 0x0a];
const OID_USER_UID: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x83, 0xc2, 0x53, 0x02];

pub(crate) struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    pub(crate) fn new(input: &'a [u8]) -> Self {
        Self(input)
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Reads one tag-length-value and returns the tag and the value.
    pub(crate) fn any(&mut self) -> Result<(u8, &'a [u8]), DerError> {
        self.tlv()
    }

    pub(crate) fn expect(&mut self, tag: u8) -> Result<&'a [u8], DerError> {
        let (found, value) = self.any()?;
        if found == tag {
            Ok(value)
        } else {
            Err(DerError::Malformed)
        }
    }

    pub(crate) fn peek_tag(&self) -> Option<u8> {
        self.0.first().copied()
    }

    fn tlv(&mut self) -> Result<(u8, &'a [u8]), DerError> {
        let input = self.0;
        let (&tag, rest) = input.split_first().ok_or(DerError::Malformed)?;
        // High tag numbers do not occur in the structures read here.
        if tag & 0x1f == 0x1f {
            return Err(DerError::Malformed);
        }
        let (&first, rest) = rest.split_first().ok_or(DerError::Malformed)?;
        let (len, rest) = if first < 0x80 {
            (usize::from(first), rest)
        } else {
            let n = usize::from(first & 0x7f);
            if n == 0 || n > 4 || rest.len() < n {
                return Err(DerError::Malformed);
            }
            let (len_bytes, rest) = rest.split_at(n);
            let len = len_bytes
                .iter()
                .fold(0usize, |acc, &b| (acc << 8) | usize::from(b));
            // DER demands the shortest length encoding.
            if len < 0x80 || len_bytes[0] == 0 {
                return Err(DerError::Malformed);
            }
            (len, rest)
        };
        if rest.len() < len {
            return Err(DerError::Malformed);
        }
        let (value, remaining) = rest.split_at(len);
        self.0 = remaining;
        Ok((tag, value))
    }
}

/// The certificate fields read outside of webpki.
pub(crate) struct CertFields<'a> {
    pub(crate) common_name: Option<String>,
    pub(crate) organizations: Vec<String>,
    /// Values of the subject attribute 1.3.6.1.4.1.57683.2, a user's UID.
    pub(crate) uids: Vec<String>,
    pub(crate) not_before: i64,
    pub(crate) not_after: i64,
    /// The `subjectPublicKey` bit string content, without the unused-bits octet.
    pub(crate) key_bits: &'a [u8],
}

pub(crate) fn parse_certificate(der: &[u8]) -> Result<CertFields<'_>, DerError> {
    let mut outer = Reader::new(der);
    let mut cert = Reader::new(outer.expect(SEQUENCE)?);
    if !outer.is_empty() {
        return Err(DerError::Malformed);
    }
    let mut tbs = Reader::new(cert.expect(SEQUENCE)?);
    if tbs.peek_tag() == Some(CONTEXT_0) {
        tbs.any()?;
    }
    tbs.any()?; // serial
    tbs.expect(SEQUENCE)?; // signature algorithm
    tbs.expect(SEQUENCE)?; // issuer
    let mut validity = Reader::new(tbs.expect(SEQUENCE)?);
    let not_before = parse_time(validity.any()?)?;
    let not_after = parse_time(validity.any()?)?;
    let subject = parse_name(tbs.expect(SEQUENCE)?)?;
    let (_, key_bits) = parse_spki(tbs.expect(SEQUENCE)?)?;
    Ok(CertFields {
        common_name: subject.common_name,
        organizations: subject.organizations,
        uids: subject.uids,
        not_before,
        not_after,
        key_bits,
    })
}

/// Splits a PKCS#8 `PrivateKeyInfo` into its algorithm identifier body and key octets.
pub(crate) fn parse_pkcs8(der: &[u8]) -> Result<(&[u8], &[u8]), DerError> {
    let mut outer = Reader::new(der);
    let mut info = Reader::new(outer.expect(SEQUENCE)?);
    if !outer.is_empty() {
        return Err(DerError::Malformed);
    }
    info.expect(INTEGER)?;
    let algorithm = info.expect(SEQUENCE)?;
    let key = info.expect(OCTET_STRING)?;
    Ok((algorithm, key))
}

/// Encodes one element.
pub(crate) fn encode(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(content.len() + 6);
    out.push(tag);
    let len = content.len();
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes = len.to_be_bytes();
        let skip = bytes.iter().take_while(|b| **b == 0).count();
        out.push(0x80 | (bytes.len() - skip) as u8);
        out.extend_from_slice(&bytes[skip..]);
    }
    out.extend_from_slice(content);
    out
}

/// Splits a `SubjectPublicKeyInfo` body into its algorithm identifier body and key bits.
pub(crate) fn parse_spki(spki: &[u8]) -> Result<(&[u8], &[u8]), DerError> {
    let mut spki = Reader::new(spki);
    let algorithm = spki.expect(SEQUENCE)?;
    let bits = spki.expect(BIT_STRING)?;
    match bits.split_first() {
        Some((0, key)) if spki.is_empty() => Ok((algorithm, key)),
        _ => Err(DerError::Malformed),
    }
}

/// Reads a complete DER `SubjectPublicKeyInfo`.
pub(crate) fn parse_spki_der(der: &[u8]) -> Result<(&[u8], &[u8]), DerError> {
    let mut outer = Reader::new(der);
    let body = outer.expect(SEQUENCE)?;
    if !outer.is_empty() {
        return Err(DerError::Malformed);
    }
    parse_spki(body)
}

/// Returns the common name (the last one wins) and all organisations, in order.
/// The subject attributes identities are read from.
#[derive(Debug, Default, PartialEq, Eq)]
struct Subject {
    common_name: Option<String>,
    organizations: Vec<String>,
    uids: Vec<String>,
}

fn parse_name(name: &[u8]) -> Result<Subject, DerError> {
    let mut subject = Subject::default();
    let mut rdns = Reader::new(name);
    while !rdns.is_empty() {
        let mut set = Reader::new(rdns.expect(SET)?);
        while !set.is_empty() {
            let mut attribute = Reader::new(set.expect(SEQUENCE)?);
            let oid = attribute.expect(OID)?;
            let (tag, value) = attribute.any()?;
            if oid == OID_COMMON_NAME {
                subject.common_name = Some(parse_string(tag, value)?);
            } else if oid == OID_ORGANIZATION {
                subject.organizations.push(parse_string(tag, value)?);
            } else if oid == OID_USER_UID {
                subject.uids.push(parse_string(tag, value)?);
            }
        }
    }
    Ok(subject)
}

fn parse_string(tag: u8, value: &[u8]) -> Result<String, DerError> {
    match tag {
        // UTF8String, PrintableString, IA5String
        0x0c | 0x13 | 0x16 => {
            String::from_utf8(value.to_vec()).map_err(|_| DerError::UnsupportedString)
        }
        // BMPString
        0x1e => {
            let (pairs, rest) = value.as_chunks::<2>();
            if !rest.is_empty() {
                return Err(DerError::UnsupportedString);
            }
            char::decode_utf16(pairs.iter().map(|pair| u16::from_be_bytes(*pair)))
                .collect::<Result<String, _>>()
                .map_err(|_| DerError::UnsupportedString)
        }
        _ => Err(DerError::UnsupportedString),
    }
}

fn parse_time(element: (u8, &[u8])) -> Result<i64, DerError> {
    let (tag, value) = element;
    let text = std::str::from_utf8(value).map_err(|_| DerError::InvalidTime)?;
    let digits = text.strip_suffix('Z').ok_or(DerError::InvalidTime)?;
    if !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(DerError::InvalidTime);
    }
    let num = |range: std::ops::Range<usize>| -> Result<i64, DerError> {
        digits
            .get(range)
            .and_then(|s| s.parse().ok())
            .ok_or(DerError::InvalidTime)
    };
    let (year, rest) = match (tag, digits.len()) {
        // UTCTime: two-digit years 50..=99 are 19xx, 00..=49 are 20xx.
        (0x17, 12) => {
            let yy = num(0..2)?;
            (if yy >= 50 { 1900 + yy } else { 2000 + yy }, 2)
        }
        // GeneralizedTime
        (0x18, 14) => (num(0..4)?, 4),
        _ => return Err(DerError::InvalidTime),
    };
    let month = num(rest..rest + 2)?;
    let day = num(rest + 2..rest + 4)?;
    let hour = num(rest + 4..rest + 6)?;
    let minute = num(rest + 6..rest + 8)?;
    let second = num(rest + 8..rest + 10)?;
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return Err(DerError::InvalidTime);
    }
    Ok(days_from_civil(year, month, day) * 86400 + hour * 3600 + minute * 60 + second)
}

/// Days since 1970-01-01 in the proleptic Gregorian calendar.
pub(crate) fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn civil_days() {
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(days_from_civil(2000, 3, 1), 11017);
        assert_eq!(days_from_civil(2026, 12, 24), 20811);
    }

    #[test]
    fn times() {
        assert_eq!(parse_time((0x17, b"700101000000Z")), Ok(0));
        assert_eq!(parse_time((0x17, b"491231235959Z")), Ok(2_524_607_999));
        assert_eq!(parse_time((0x18, b"20500101000000Z")), Ok(2_524_608_000));
        assert_eq!(
            parse_time((0x17, b"7001010000Z")),
            Err(DerError::InvalidTime)
        );
        assert_eq!(
            parse_time((0x17, b"701301000000Z")),
            Err(DerError::InvalidTime)
        );
        assert_eq!(
            parse_time((0x18, b"20500101000000+0100")),
            Err(DerError::InvalidTime)
        );
    }

    #[test]
    fn encode_round_trips() {
        for len in [0usize, 1, 127, 128, 255, 256, 70_000] {
            let content = vec![5u8; len];
            let encoded = encode(OCTET_STRING, &content);
            let mut reader = Reader::new(&encoded);
            assert_eq!(reader.any(), Ok((OCTET_STRING, &content[..])));
            assert!(reader.is_empty());
        }
    }

    #[test]
    fn lengths() {
        assert_eq!(
            Reader::new(&[0x04, 0x02, 1, 2]).any(),
            Ok((0x04, &[1u8, 2][..]))
        );
        assert_eq!(
            Reader::new(&[0x04, 0x81, 0x01, 1]).any(),
            Err(DerError::Malformed)
        );
        assert_eq!(
            Reader::new(&[0x04, 0x03, 1, 2]).any(),
            Err(DerError::Malformed)
        );
        assert_eq!(Reader::new(&[0x04, 0x80]).any(), Err(DerError::Malformed));
        assert_eq!(
            Reader::new(&[0x1f, 0x01, 0]).any(),
            Err(DerError::Malformed)
        );
        let mut long = vec![0x04, 0x81, 0x80];
        long.extend([7u8; 128]);
        assert_eq!(Reader::new(&long).any().map(|(_, v)| v.len()), Ok(128));
    }

    #[test]
    fn name_with_several_organizations() {
        fn attr(oid: &[u8], tag: u8, value: &[u8]) -> Vec<u8> {
            let mut inner = vec![OID, oid.len() as u8];
            inner.extend(oid);
            inner.extend([tag, value.len() as u8]);
            inner.extend(value);
            let mut seq = vec![SEQUENCE, inner.len() as u8];
            seq.extend(inner);
            let mut set = vec![SET, seq.len() as u8];
            set.extend(seq);
            set
        }
        let mut name = attr(OID_ORGANIZATION, 0x0c, b"system:nodes");
        name.extend(attr(OID_ORGANIZATION, 0x13, b"other"));
        name.extend(attr(&[0x55, 0x04, 0x06], 0x13, b"DE"));
        name.extend(attr(OID_COMMON_NAME, 0x1e, &[0, b'a', 0, b'b']));
        name.extend(attr(OID_USER_UID, 0x0c, b"1234"));
        let subject = parse_name(&name).unwrap();
        assert_eq!(subject.common_name.as_deref(), Some("ab"));
        assert_eq!(subject.organizations, ["system:nodes", "other"]);
        assert_eq!(subject.uids, ["1234"]);
        assert_eq!(
            parse_name(&attr(OID_COMMON_NAME, 0x14, b"t61")),
            Err(DerError::UnsupportedString)
        );
    }
}
