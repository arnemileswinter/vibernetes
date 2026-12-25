//! The scheduler's configuration, from the file of `--scheduler-config`, and its
//! connections to the extenders the file names.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use v8s_api::client::BoxFuture;
use v8s_api::patch::yaml;
use v8s_api::value::Value;
use v8s_apiserver::egress::ServerTrust;
use v8s_apiserver::egress::callout::Callout;
use v8s_client::{certificates_from_pem, private_key_from_pem};
use v8s_crypto::cert::TrustBundle;
use v8s_crypto::secret::{self, SecretFileError};
use v8s_scheduler::{Configuration, Connection, Endpoint, Tls};

use crate::Error;

pub fn read(path: Option<&Path>) -> Result<Configuration, Error> {
    let Some(path) = path else {
        return Ok(Configuration::default());
    };
    let refused = |reason: String| format!("--scheduler-config: {}: {reason}", path.display());
    let text = secret::read_judged(path, holds_key)
        .map_err(|error| format!("--scheduler-config: {error}"))?;
    let connect = |connection: Connection| connect(connection).map_err(|error| error.to_string());
    let configuration =
        Configuration::parse(&text, &connect).map_err(|error| refused(error.to_string()))?;
    Ok(configuration)
}

/// Whether the key for an extender is in the file itself. Also true of a text that is not
/// YAML: what it holds is not known.
fn holds_key(text: &[u8]) -> bool {
    let Ok(document) = yaml::to_value(text) else {
        return true;
    };
    let extenders = document.get("extenders").and_then(Value::as_array);
    extenders.into_iter().flatten().any(|extender| {
        extender
            .pointer("/tlsConfig/keyData")
            .is_some_and(|key| !key.is_null() && *key != "")
    })
}

struct Https(Callout);

impl Endpoint for Https {
    fn call<'a>(
        &'a self,
        verb: &'a str,
        body: Bytes,
    ) -> BoxFuture<'a, Result<(u16, Bytes), String>> {
        Box::pin(async move {
            let answer = self.0.post(verb, body).await;
            answer.map_err(|error| error.to_string())
        })
    }
}

/// A PEM document the configuration holds itself or names the file of, which `read` reads,
/// and what to call it in errors.
fn document(
    name: &str,
    data: Option<String>,
    file: Option<PathBuf>,
    read: fn(&Path) -> Result<Vec<u8>, SecretFileError>,
) -> Result<Option<(Vec<u8>, PathBuf)>, Error> {
    if let Some(data) = data.filter(|data| !data.is_empty()) {
        let name = format!("tlsConfig.{name}Data");
        let pem = STANDARD
            .decode(data)
            .map_err(|_| format!("{name}: not base64"))?;
        return Ok(Some((pem, name.into())));
    }
    let Some(file) = file.filter(|file| !file.as_os_str().is_empty()) else {
        return Ok(None);
    };
    Ok(Some((read(&file)?, file)))
}

/// An extender sees every pod it is asked about and decides where it runs, so it is called
/// over TLS only and has to prove who it is.
fn connect(connection: Connection) -> Result<Arc<dyn Endpoint>, Error> {
    let Tls {
        insecure,
        server_name,
        cert_file,
        key_file,
        ca_file,
        cert_data,
        key_data,
        ca_data,
    } = connection.tls;
    if insecure {
        return Err(
            "tlsConfig.insecure is not supported: name the authority of the extender's \
             certificate in caFile or caData"
                .into(),
        );
    }
    let trust = match document("ca", ca_data, ca_file, secret::read_trusted)? {
        Some((pem, origin)) => TrustBundle::new(certificates_from_pem(&pem, &origin)?)?,
        None => TrustBundle::system()?,
    };
    let certificate = document("cert", cert_data, cert_file, secret::read_trusted)?;
    let key = document("key", key_data, key_file, secret::read_file)?;
    let identity = match (certificate, key) {
        (Some((certificate, certificate_origin)), Some((key, key_origin))) => Some((
            certificates_from_pem(&certificate, &certificate_origin)?,
            private_key_from_pem(&key, &key_origin)?,
        )),
        (None, None) => None,
        _ => return Err("tlsConfig: a certificate and its key are given together".into()),
    };
    let server_name = server_name.filter(|name| !name.is_empty());
    let callout = Callout::new(
        &connection.url,
        &ServerTrust::Bundle(trust),
        identity.as_ref().map(|(chain, key)| (chain.clone(), key)),
        server_name.as_deref(),
        connection.timeout,
    )?;
    Ok(Arc::new(Https(callout)))
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use v8s_apiserver::pki::pem_encode;
    use v8s_crypto::alg::KeyType;
    use v8s_crypto::cert::{CertificateAuthority, Validity};

    use super::*;

    #[test]
    fn extenders_are_verified() {
        let refusal = |url: &str, tls: Tls| {
            let connection = Connection {
                url: url.to_owned(),
                tls,
                timeout: Duration::from_secs(5),
            };
            connect(connection).err().map(|error| error.to_string())
        };
        let authority = || {
            let validity = Validity {
                not_before: 0,
                not_after: 2_000_000_000,
            };
            let generated = CertificateAuthority::generate(KeyType::DEFAULT, "ca", validity);
            let pem = pem_encode("CERTIFICATE", generated.unwrap().0.certificate());
            Tls {
                ca_data: Some(STANDARD.encode(pem)),
                ..Tls::default()
            }
        };
        assert_eq!(refusal("https://extender.example/v1", authority()), None);
        let plain = refusal("http://extender.example/v1", authority());
        assert!(plain.unwrap().contains("https://"));
        let insecure = Tls {
            insecure: true,
            ..authority()
        };
        let insecure = refusal("https://extender.example/v1", insecure);
        assert!(insecure.unwrap().contains("insecure"));
        let half = Tls {
            cert_data: Some(STANDARD.encode("x")),
            ..authority()
        };
        assert!(refusal("https://extender.example/v1", half).is_some());
        let empty = Tls {
            ca_data: Some(STANDARD.encode("no certificate")),
            ..Tls::default()
        };
        assert!(refusal("https://extender.example/v1", empty).is_some());
    }

    #[test]
    fn a_configuration_with_a_key_is_secret() {
        let extender = |tls: &str| format!("extenders: [{{urlPrefix: a}}, {{tlsConfig: {tls}}}]");
        assert!(holds_key(extender("{keyData: a2V5}").as_bytes()));
        assert!(holds_key(b"{"));
        for tls in ["{keyFile: /k, certData: YQ==}", "{keyData: ''}", "null"] {
            assert!(!holds_key(extender(tls).as_bytes()), "{tls}");
        }
        assert!(!holds_key(b"profiles: []"));
    }
}
