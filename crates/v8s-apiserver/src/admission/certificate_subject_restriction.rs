use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use v8s_api::status::Status;
use v8s_api::value::Value;
use v8s_crypto::csr::RequestSubject;

use super::certificate_approval::signer_name;
use super::{Operation, Outcome, Plugin, Request};

const CLIENT_SIGNER: &str = "kubernetes.io/kube-apiserver-client";
const PRIVILEGED_GROUP: &str = "system:masters";

/// Nobody gets a client certificate for the group that bypasses authorization.
pub struct CertificateSubjectRestriction;

fn pem_body(pem: &str) -> Result<Vec<u8>, &'static str> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE REQUEST-----";
    const END: &str = "-----END CERTIFICATE REQUEST-----";
    let invalid = "PEM block type must be CERTIFICATE REQUEST";
    let start = pem.find(BEGIN).ok_or(invalid)? + BEGIN.len();
    let end = pem[start..].find(END).ok_or(invalid)? + start;
    let body: String = pem[start..end].split_whitespace().collect();
    STANDARD.decode(body).map_err(|_| invalid)
}

/// The subject of a certificate request, given as the API carries it: base64 of the PEM
/// text. It is read as the authenticator reads the subject of the certificate that
/// is issued for the request, so that no encoding of a name gets past a comparison
/// here and is recognised there.
pub(super) fn subject(request: &str) -> Result<RequestSubject, &'static str> {
    let pem = STANDARD
        .decode(request)
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
        .unwrap_or_default();
    RequestSubject::from_der(&pem_body(&pem)?)
        .map_err(|_| "asn1: structure error: malformed certificate request")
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
        let subject = subject(encoded)
            .map_err(|e| request.forbidden(object, format_args!("failed to parse CSR: {e}")))?;
        if subject
            .organizations
            .iter()
            .any(|group| group == PRIVILEGED_GROUP)
        {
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

    const OID_ORGANIZATION: [u8; 3] = [0x55, 0x04, 0x0a];
    const OID_COMMON_NAME: [u8; 3] = [0x55, 0x04, 0x03];
    const UTF8_STRING: u8 = 0x0c;
    const BMP_STRING: u8 = 0x1e;

    fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if content.len() < 0x80 {
            out.push(content.len() as u8);
        } else if content.len() < 0x100 {
            out.extend([0x81, content.len() as u8]);
        } else {
            out.extend([0x82, (content.len() >> 8) as u8, content.len() as u8]);
        }
        out.extend(content);
        out
    }

    /// An unsigned request whose organizations are strings of the type `tag`, given
    /// as their content octets.
    pub(in crate::admission) fn csr_encoded(
        tag: u8,
        organizations: &[Vec<u8>],
        common_name: &str,
    ) -> String {
        let attribute = |oid: &[u8], tag: u8, value: &[u8]| {
            let pair = [tlv(0x06, oid), tlv(tag, value)].concat();
            tlv(0x31, &tlv(0x30, &pair))
        };
        let mut subject = Vec::new();
        for organization in organizations {
            subject.extend(attribute(&OID_ORGANIZATION, tag, organization));
        }
        subject.extend(attribute(
            &OID_COMMON_NAME,
            UTF8_STRING,
            common_name.as_bytes(),
        ));
        let info = [tlv(0x02, &[0]), tlv(0x30, &subject), tlv(0x30, &[0; 200])].concat();
        let algorithm = tlv(0x30, &tlv(0x06, &[0x2b, 0x65, 0x70]));
        let request = tlv(
            0x30,
            &[tlv(0x30, &info), algorithm, tlv(0x03, &[0])].concat(),
        );
        let pem = format!(
            "-----BEGIN CERTIFICATE REQUEST-----\n{}\n-----END CERTIFICATE REQUEST-----\n",
            STANDARD.encode(request)
        );
        STANDARD.encode(pem)
    }

    pub(in crate::admission) fn csr(organizations: &[&str], common_name: &str) -> String {
        let organizations: Vec<Vec<u8>> = organizations
            .iter()
            .map(|organization| organization.as_bytes().to_vec())
            .collect();
        csr_encoded(UTF8_STRING, &organizations, common_name)
    }

    /// The request with its one organization as a BMPString, two octets a character.
    pub(in crate::admission) fn csr_bmp(organization: &str, common_name: &str) -> String {
        let wide: Vec<u8> = organization
            .encode_utf16()
            .flat_map(u16::to_be_bytes)
            .collect();
        csr_encoded(BMP_STRING, &[wide], common_name)
    }

    #[test]
    fn the_subject_is_read() {
        let read = subject(&csr(&["system:masters", "team"], "admin")).unwrap();
        assert_eq!(read.organizations, ["system:masters", "team"]);
        assert_eq!(read.common_name.as_deref(), Some("admin"));
        assert!(
            subject(&csr(&[], "nobody"))
                .unwrap()
                .organizations
                .is_empty()
        );
        let pem = |text: &str| STANDARD.encode(text);
        let wrong_type = pem("-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----");
        assert!(subject(&wrong_type).is_err());
        let truncated =
            pem("-----BEGIN CERTIFICATE REQUEST-----\nMAA=\n-----END CERTIFICATE REQUEST-----");
        assert!(subject(&truncated).is_err());
        assert!(subject("%%%").is_err());
    }

    #[test]
    fn a_name_reads_the_same_in_every_string_type() {
        let read = subject(&csr_bmp("system:masters", "admin")).unwrap();
        assert_eq!(read.organizations, ["system:masters"]);
        // A string type no certificate is read with names nobody.
        const T61_STRING: u8 = 0x14;
        let teletex = csr_encoded(T61_STRING, &[b"system:masters".to_vec()], "admin");
        assert!(subject(&teletex).is_err());
    }
}
