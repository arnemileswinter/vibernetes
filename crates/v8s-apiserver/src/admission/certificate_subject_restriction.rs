use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use v8s_api::status::Status;
use v8s_api::value::Value;
use v8s_crypto::csr::RequestSubject;

use super::certificate_approval::signer_name;
use super::{Operation, Outcome, Plugin, Request};
use crate::authz::{OWN_PREFIX, PRIVILEGED_GROUP};
use crate::pki::request_der;

const CLIENT_SIGNER: &str = "kubernetes.io/kube-apiserver-client";

/// Nobody gets a client certificate for the group that bypasses authorization, or for a
/// user or group of the distribution itself.
pub struct CertificateSubjectRestriction;

/// The subject of a certificate request, given as the API carries it: base64 of the PEM
/// text. It is read as the authenticator reads the subject of the certificate that
/// is issued for the request, so that no encoding of a name gets past a comparison
/// here and is recognised there.
pub(super) fn subject(request: &str) -> Result<RequestSubject, &'static str> {
    let pem = STANDARD.decode(request).unwrap_or_default();
    let der = request_der(&pem).map_err(|_| "PEM block type must be CERTIFICATE REQUEST")?;
    RequestSubject::from_der(&der)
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
        let mut names = subject.organizations.iter().chain(&subject.common_name);
        if let Some(name) = names.find(|name| name.starts_with(OWN_PREFIX)) {
            return Err(request.forbidden(
                object,
                format_args!(
                    "use of {CLIENT_SIGNER} signer with {name:?} is not allowed: names that begin \
                     with {OWN_PREFIX:?} are the server's own"
                ),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
pub(super) mod tests {
    use v8s_crypto::alg::KeyType;
    use v8s_crypto::key::PrivateKey;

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

    /// A request whose organizations are strings of the type `tag`, given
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
        let key = PrivateKey::generate(KeyType::Ed25519).unwrap();
        let info = [
            tlv(0x02, &[0]),
            tlv(0x30, &subject),
            key.public_key().spki().to_vec(),
            tlv(0xa0, &[]),
        ];
        let info = tlv(0x30, &info.concat());
        let algorithm = tlv(0x30, &tlv(0x06, &[0x2b, 0x65, 0x70]));
        let signature = [vec![0], key.sign(&info).unwrap()].concat();
        let request = tlv(0x30, &[info, algorithm, tlv(0x03, &signature)].concat());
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
    fn the_subject_is_that_of_the_request_that_is_signed() {
        let text = |request: String| String::from_utf8(STANDARD.decode(request).unwrap()).unwrap();
        let decoy = text(csr(&["team"], "jane"));
        let real = text(csr(&["system:masters"], "jane"));
        let read = subject(&STANDARD.encode(format!("x{decoy}{real}"))).unwrap();
        assert_eq!(read.organizations, ["system:masters"]);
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
