use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use v8s_api::status::Status;
use v8s_api::value::Value;

use super::certificate_approval::signer_name;
use super::{Operation, Outcome, Plugin, Request};

const CLIENT_SIGNER: &str = "kubernetes.io/kube-apiserver-client";
const PRIVILEGED_GROUP: &str = "system:masters";
/// DER of the attribute type `organizationName`, 2.5.4.10.
const OID_ORGANIZATION: [u8; 3] = [0x55, 0x04, 0x0a];

/// Nobody gets a client certificate for the group that bypasses authorization.
pub struct CertificateSubjectRestriction;

/// One DER element: its tag, its content, and what follows it.
fn element(der: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = der.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (length, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let count = usize::from(first & 0x7f);
        if count == 0 || count > 4 || rest.len() < count {
            return None;
        }
        let length = rest[..count]
            .iter()
            .fold(0usize, |length, byte| (length << 8) | usize::from(*byte));
        (length, &rest[count..])
    };
    (rest.len() >= length).then(|| (tag, &rest[..length], &rest[length..]))
}

fn pem_body(pem: &str) -> Result<Vec<u8>, &'static str> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE REQUEST-----";
    const END: &str = "-----END CERTIFICATE REQUEST-----";
    let invalid = "PEM block type must be CERTIFICATE REQUEST";
    let start = pem.find(BEGIN).ok_or(invalid)? + BEGIN.len();
    let end = pem[start..].find(END).ok_or(invalid)? + start;
    let body: String = pem[start..end].split_whitespace().collect();
    STANDARD.decode(body).map_err(|_| invalid)
}

/// The values of one attribute type in the subject of a certificate request, given as
/// the API carries it: base64 of the PEM text.
pub(super) fn subject_values(request: &str, oid: &[u8]) -> Result<Vec<String>, &'static str> {
    const MALFORMED: &str = "asn1: structure error: malformed certificate request";
    const SEQUENCE: u8 = 0x30;
    const SET: u8 = 0x31;
    const OID: u8 = 0x06;
    let pem = STANDARD
        .decode(request)
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
        .unwrap_or_default();
    let der = pem_body(&pem)?;
    let sequence = |der| match element(der) {
        Some((SEQUENCE, content, rest)) => Ok((content, rest)),
        _ => Err(MALFORMED),
    };
    let (request, _) = sequence(&der)?;
    let (info, _) = sequence(request)?;
    let (_, _, after_version) = element(info).ok_or(MALFORMED)?;
    let (mut subject, _) = sequence(after_version)?;
    let mut found = Vec::new();
    while !subject.is_empty() {
        let (tag, mut set, rest) = element(subject).ok_or(MALFORMED)?;
        if tag != SET {
            return Err(MALFORMED);
        }
        subject = rest;
        while !set.is_empty() {
            let (attribute, rest) = sequence(set)?;
            set = rest;
            let (tag, attribute_type, value) = element(attribute).ok_or(MALFORMED)?;
            let (_, value, _) = element(value).ok_or(MALFORMED)?;
            if tag == OID && attribute_type == oid {
                found.push(String::from_utf8_lossy(value).into_owned());
            }
        }
    }
    Ok(found)
}

impl Plugin for CertificateSubjectRestriction {
    fn name(&self) -> &'static str {
        "CertificateSubjectRestriction"
    }

    fn validate(
        &self,
        request: &Request<'_>,
        object: &Value,
        _outcome: &mut Outcome,
    ) -> Result<(), Status> {
        if request.operation != Operation::Create
            || !request.is_resource("certificates.k8s.io", "certificatesigningrequests")
            || !request.subresource.is_empty()
            || signer_name(object) != CLIENT_SIGNER
        {
            return Ok(());
        }
        let encoded = object
            .pointer("/spec/request")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let groups = subject_values(encoded, &OID_ORGANIZATION)
            .map_err(|e| request.forbidden(object, format_args!("failed to parse CSR: {e}")))?;
        if groups.iter().any(|group| group == PRIVILEGED_GROUP) {
            return Err(request.forbidden(
                object,
                format_args!(
                    "use of {CLIENT_SIGNER} signer with {PRIVILEGED_GROUP} group is not allowed"
                ),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if content.len() < 0x80 {
            out.push(content.len() as u8);
        } else {
            out.extend([0x82, (content.len() >> 8) as u8, content.len() as u8]);
        }
        out.extend(content);
        out
    }

    pub(in crate::admission) fn csr(organizations: &[&str], common_name: &str) -> String {
        let attribute = |oid: &[u8], value: &str| {
            let pair = [tlv(0x06, oid), tlv(0x0c, value.as_bytes())].concat();
            tlv(0x31, &tlv(0x30, &pair))
        };
        let mut subject = Vec::new();
        for organization in organizations {
            subject.extend(attribute(&OID_ORGANIZATION, organization));
        }
        subject.extend(attribute(&[0x55, 0x04, 0x03], common_name));
        let info = [tlv(0x02, &[0]), tlv(0x30, &subject), tlv(0x30, &[0; 200])].concat();
        let request = tlv(
            0x30,
            &[tlv(0x30, &info), tlv(0x30, &[]), tlv(0x03, &[0])].concat(),
        );
        let pem = format!(
            "-----BEGIN CERTIFICATE REQUEST-----\n{}\n-----END CERTIFICATE REQUEST-----\n",
            STANDARD.encode(request)
        );
        STANDARD.encode(pem)
    }

    #[test]
    fn subject_attributes_are_read() {
        let request = csr(&["system:masters", "team"], "admin");
        assert_eq!(
            subject_values(&request, &OID_ORGANIZATION).unwrap(),
            ["system:masters", "team"]
        );
        assert_eq!(
            subject_values(&request, &[0x55, 0x04, 0x03]).unwrap(),
            ["admin"]
        );
        assert!(
            subject_values(&csr(&[], "nobody"), &OID_ORGANIZATION)
                .unwrap()
                .is_empty()
        );
        let pem = |text: &str| STANDARD.encode(text);
        let wrong_type = pem("-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----");
        assert!(subject_values(&wrong_type, &OID_ORGANIZATION).is_err());
        let truncated =
            pem("-----BEGIN CERTIFICATE REQUEST-----\nMAA=\n-----END CERTIFICATE REQUEST-----");
        assert!(subject_values(&truncated, &OID_ORGANIZATION).is_err());
        assert!(subject_values("%%%", &OID_ORGANIZATION).is_err());
    }
}
