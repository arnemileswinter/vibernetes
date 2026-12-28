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
pub(crate) const OID: u8 = 0x06;
pub(crate) const BOOLEAN: u8 = 0x01;
const CONTEXT_0: u8 = 0xa0;
const CONTEXT_3: u8 = 0xa3;

const OID_EXTENSION_REQUEST: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x0e];
pub(crate) const OID_SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1d, 0x11];
pub(crate) const OID_AUTHORITY_KEY_IDENTIFIER: &[u8] = &[0x55, 0x1d, 0x23];
const OID_EXTENDED_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x25];
pub(crate) const OID_ANY_EXTENDED_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x25, 0x00];
pub(crate) const OID_SERVER_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];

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

    /// Reads one element and returns its tag, its value and the whole encoding.
    pub(crate) fn element(&mut self) -> Result<(u8, &'a [u8], &'a [u8]), DerError> {
        let before = self.0;
        let (tag, value) = self.tlv()?;
        Ok((tag, value, &before[..before.len() - self.0.len()]))
    }

    /// Reads an element of the given tag and returns its whole encoding.
    pub(crate) fn whole(&mut self, tag: u8) -> Result<&'a [u8], DerError> {
        match self.element()? {
            (found, _, whole) if found == tag => Ok(whole),
            _ => Err(DerError::Malformed),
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
    /// The encodings of the signature algorithm, the issuer name and the
    /// `SubjectPublicKeyInfo`, each complete.
    pub(crate) signature_algorithm: &'a [u8],
    pub(crate) issuer: &'a [u8],
    pub(crate) spki: &'a [u8],
    /// The complete authority key identifier extension, if present.
    pub(crate) authority_key_identifier: Option<&'a [u8]>,
    /// The subject alternative names; none if the extension is there but cannot be read.
    pub(crate) names: Option<GeneralNames>,
    /// The purposes the extended key usage extension names: none without the extension,
    /// empty if it cannot be read.
    pub(crate) key_purposes: Option<Vec<&'a [u8]>>,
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
    let signature_algorithm = tbs.whole(SEQUENCE)?;
    let issuer = tbs.whole(SEQUENCE)?;
    let mut validity = Reader::new(tbs.expect(SEQUENCE)?);
    let not_before = parse_time(validity.any()?)?;
    let not_after = parse_time(validity.any()?)?;
    let subject = parse_name(tbs.expect(SEQUENCE)?)?;
    let (_, spki_body, spki) = tbs.element()?;
    let (_, key_bits) = parse_spki(spki_body)?;
    let mut authority_key_identifier = None;
    let mut names = Some(GeneralNames::default());
    let mut key_purposes = None;
    while !tbs.is_empty() {
        let (tag, value) = tbs.any()?;
        if tag == CONTEXT_3 {
            let mut extensions = Reader::new(Reader::new(value).expect(SEQUENCE)?);
            while !extensions.is_empty() {
                let (_, body, whole) = extensions.element()?;
                let mut extension = Reader::new(body);
                let oid = extension.expect(OID)?;
                if oid == OID_AUTHORITY_KEY_IDENTIFIER {
                    authority_key_identifier = Some(whole);
                } else if oid == OID_SUBJECT_ALT_NAME {
                    if extension.peek_tag() == Some(BOOLEAN) {
                        extension.any()?;
                    }
                    let value = extension.expect(OCTET_STRING).ok();
                    names = value.and_then(|value| parse_general_names(value).ok());
                } else if oid == OID_EXTENDED_KEY_USAGE {
                    if extension.peek_tag() == Some(BOOLEAN) {
                        extension.any()?;
                    }
                    let value = extension.expect(OCTET_STRING).ok();
                    let purposes = value.and_then(|value| parse_key_purposes(value).ok());
                    key_purposes = Some(purposes.unwrap_or_default());
                }
            }
        }
    }
    Ok(CertFields {
        signature_algorithm,
        issuer,
        spki,
        authority_key_identifier,
        names,
        key_purposes,
        common_name: subject.common_name,
        organizations: subject.organizations,
        uids: subject.uids,
        not_before,
        not_after,
        key_bits,
    })
}

fn parse_key_purposes(value: &[u8]) -> Result<Vec<&[u8]>, DerError> {
    let mut outer = Reader::new(value);
    let mut listed = Reader::new(outer.expect(SEQUENCE)?);
    if !outer.is_empty() {
        return Err(DerError::Malformed);
    }
    let mut purposes = Vec::new();
    while !listed.is_empty() {
        purposes.push(listed.expect(OID)?);
    }
    Ok(purposes)
}

/// The names of a `GeneralNames` value this tree acts on. Other kinds are skipped.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct GeneralNames {
    pub(crate) dns_names: Vec<String>,
    pub(crate) email_addresses: Vec<String>,
    pub(crate) uris: Vec<String>,
    pub(crate) ip_addresses: Vec<std::net::IpAddr>,
}

fn parse_general_names(value: &[u8]) -> Result<GeneralNames, DerError> {
    let mut outer = Reader::new(value);
    let mut names = Reader::new(outer.expect(SEQUENCE)?);
    if !outer.is_empty() {
        return Err(DerError::Malformed);
    }
    let mut out = GeneralNames::default();
    let text = |value: &[u8]| {
        if !value.is_ascii() {
            return Err(DerError::UnsupportedString);
        }
        Ok(String::from_utf8_lossy(value).into_owned())
    };
    while !names.is_empty() {
        match names.any()? {
            (0x81, value) => out.email_addresses.push(text(value)?),
            (0x82, value) => out.dns_names.push(text(value)?),
            (0x86, value) => out.uris.push(text(value)?),
            (0x87, value) => out
                .ip_addresses
                .push(if let Ok(v4) = <[u8; 4]>::try_from(value) {
                    v4.into()
                } else if let Ok(v6) = <[u8; 16]>::try_from(value) {
                    v6.into()
                } else {
                    return Err(DerError::Malformed);
                }),
            _ => {}
        }
    }
    Ok(out)
}

/// The fields of a PKCS#10 `CertificationRequest`.
pub(crate) struct RequestFields<'a> {
    /// The complete `CertificationRequestInfo`, which the signature covers.
    pub(crate) info: &'a [u8],
    /// The complete subject `Name`.
    pub(crate) subject: &'a [u8],
    pub(crate) common_name: Option<String>,
    pub(crate) organizations: Vec<String>,
    /// The complete `SubjectPublicKeyInfo`.
    pub(crate) spki: &'a [u8],
    pub(crate) names: GeneralNames,
    pub(crate) signature_algorithm: &'a [u8],
    pub(crate) signature: &'a [u8],
}

pub(crate) fn parse_request(der: &[u8]) -> Result<RequestFields<'_>, DerError> {
    let mut outer = Reader::new(der);
    let mut request = Reader::new(outer.expect(SEQUENCE)?);
    if !outer.is_empty() {
        return Err(DerError::Malformed);
    }
    let (tag, info_body, info) = request.element()?;
    if tag != SEQUENCE {
        return Err(DerError::Malformed);
    }
    let signature_algorithm = Reader::new(request.expect(SEQUENCE)?).expect(OID)?;
    let signature = match request.expect(BIT_STRING)?.split_first() {
        Some((0, signature)) if request.is_empty() => signature,
        _ => return Err(DerError::Malformed),
    };

    let mut info_reader = Reader::new(info_body);
    info_reader.expect(INTEGER)?;
    let (_, subject_body, subject) = info_reader.element()?;
    let parsed = parse_name(subject_body)?;
    let spki = info_reader.whole(SEQUENCE)?;
    let mut names = GeneralNames::default();
    if !info_reader.is_empty() {
        let mut attributes = Reader::new(info_reader.expect(CONTEXT_0)?);
        while !attributes.is_empty() {
            let mut attribute = Reader::new(attributes.expect(SEQUENCE)?);
            if attribute.expect(OID)? != OID_EXTENSION_REQUEST {
                continue;
            }
            let mut values = Reader::new(attribute.expect(SET)?);
            let mut extensions = Reader::new(values.expect(SEQUENCE)?);
            while !extensions.is_empty() {
                let mut extension = Reader::new(extensions.expect(SEQUENCE)?);
                let oid = extension.expect(OID)?;
                if extension.peek_tag() == Some(BOOLEAN) {
                    extension.any()?;
                }
                let value = extension.expect(OCTET_STRING)?;
                if oid == OID_SUBJECT_ALT_NAME {
                    names = parse_general_names(value)?;
                }
            }
        }
    }
    Ok(RequestFields {
        info,
        subject,
        common_name: parsed.common_name,
        organizations: parsed.organizations,
        spki,
        names,
        signature_algorithm,
        signature,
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

/// Encodes a time as X.509 does: `UTCTime` through 2049, `GeneralizedTime` after.
pub(crate) fn encode_time(seconds: i64) -> Result<Vec<u8>, DerError> {
    let days = seconds.div_euclid(86400);
    let second_of_day = seconds.rem_euclid(86400);
    let (year, month, day) = civil_from_days(days);
    if !(1950..=9999).contains(&year) {
        return Err(DerError::InvalidTime);
    }
    let clock = format!(
        "{month:02}{day:02}{:02}{:02}{:02}Z",
        second_of_day / 3600,
        second_of_day % 3600 / 60,
        second_of_day % 60
    );
    Ok(if year < 2050 {
        encode(0x17, format!("{:02}{clock}", year % 100).as_bytes())
    } else {
        encode(0x18, format!("{year:04}{clock}").as_bytes())
    })
}

/// The inverse of [`days_from_civil`].
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let day_of_era = z.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted_month + 2) / 5 + 1;
    let month = if shifted_month < 10 {
        shifted_month + 3
    } else {
        shifted_month - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    (year, month, day)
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
