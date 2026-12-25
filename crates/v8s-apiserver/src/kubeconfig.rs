//! Kubeconfig files that say how to reach a webhook: the server, whom to trust and how
//! to authenticate. What this server does not do is refused, never ignored.

use std::path::{Path, PathBuf};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use serde::Deserialize;
use serde::de::IgnoredAny;
use serde_json::Value;
use v8s_api::kubeconfig::holds_secret;
use v8s_api::patch::yaml;
use v8s_crypto::cert::TrustBundle;
use v8s_crypto::key::PrivateKey;
use v8s_crypto::secret::{self, SecretFileError};

use crate::config_file::{ConfigError, read, read_secret};
use crate::remote::{Bearer, Remote, bearer};

/// What any client may have noted here, and what means nothing for a webhook.
type Ignored = Option<IgnoredAny>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Named<T> {
    name: String,
    #[serde(alias = "cluster", alias = "user", alias = "context")]
    entry: Option<T>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
struct Cluster {
    #[serde(default)]
    server: String,
    certificate_authority: Option<String>,
    certificate_authority_data: Option<String>,
    tls_server_name: Option<String>,
    insecure_skip_tls_verify: Option<bool>,
    proxy_url: Option<String>,
    #[serde(rename = "disable-compression")]
    _disable_compression: Ignored,
    #[serde(rename = "min-connection-pool-size")]
    _min_connection_pool_size: Ignored,
    #[serde(rename = "extensions")]
    _extensions: Ignored,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
struct User {
    client_certificate: Option<String>,
    client_certificate_data: Option<String>,
    client_key: Option<String>,
    client_key_data: Option<String>,
    token: Option<String>,
    #[serde(rename = "tokenFile")]
    token_file: Option<String>,
    #[serde(rename = "as")]
    impersonate: Option<Value>,
    as_uid: Option<Value>,
    as_groups: Option<Value>,
    as_user_extra: Option<Value>,
    exec: Option<Value>,
    auth_provider: Option<Value>,
    username: Option<String>,
    password: Option<String>,
    #[serde(rename = "extensions")]
    _extensions: Ignored,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct Context {
    #[serde(default)]
    cluster: String,
    #[serde(default)]
    user: String,
    #[serde(rename = "namespace")]
    _namespace: Ignored,
    #[serde(rename = "extensions")]
    _extensions: Ignored,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
struct File {
    #[serde(rename = "apiVersion")]
    _api_version: Ignored,
    #[serde(rename = "kind")]
    _kind: Ignored,
    #[serde(rename = "preferences")]
    _preferences: Ignored,
    #[serde(rename = "extensions")]
    _extensions: Ignored,

    clusters: Option<Vec<Named<Cluster>>>,
    users: Option<Vec<Named<User>>>,
    contexts: Option<Vec<Named<Context>>>,
    current_context: Option<String>,
}

fn find<T: Default>(entries: Option<Vec<Named<T>>>, kind: &str, name: &str) -> Result<T, String> {
    entries
        .into_iter()
        .flatten()
        .find(|entry| entry.name == name)
        .map(|entry| entry.entry.unwrap_or_default())
        .ok_or_else(|| format!("{kind} {name:?} does not exist"))
}

/// The bytes of a field given inline or as a file next to the kubeconfig.
fn material(
    field: &str,
    data: Option<&str>,
    file: Option<&str>,
    directory: &Path,
    read: fn(&Path) -> Result<Vec<u8>, ConfigError>,
) -> Result<Option<Vec<u8>>, String> {
    match (data, file) {
        (Some(data), _) => STANDARD
            .decode(data.trim())
            .map(Some)
            .map_err(|_| format!("{field}-data is not base64")),
        (None, Some(file)) => read(&directory.join(file))
            .map(Some)
            .map_err(|e| e.to_string()),
        (None, None) => Ok(None),
    }
}

fn certificates(field: &str, pem: &[u8]) -> Result<Vec<CertificateDer<'static>>, String> {
    CertificateDer::pem_slice_iter(pem)
        .collect::<Result<Vec<_>, _>>()
        .ok()
        .filter(|certificates| !certificates.is_empty())
        .ok_or_else(|| format!("{field} holds no PEM certificates"))
}

fn refuse_unsupported(cluster: &Cluster, user: &User) -> Result<(), String> {
    let unsupported = [
        (
            cluster.insecure_skip_tls_verify == Some(true),
            "insecure-skip-tls-verify",
        ),
        (cluster.proxy_url.is_some(), "proxy-url"),
        (
            [
                &user.impersonate,
                &user.as_uid,
                &user.as_groups,
                &user.as_user_extra,
            ]
            .into_iter()
            .any(Option::is_some),
            "impersonation",
        ),
        (
            user.exec.is_some() || user.auth_provider.is_some(),
            "credential plugins",
        ),
        (
            user.username.is_some() || user.password.is_some(),
            "basic authentication",
        ),
    ];
    unsupported
        .into_iter()
        .find(|(present, _)| *present)
        .map_or(Ok(()), |(_, what)| {
            Err(format!("{what}: not supported in a webhook's kubeconfig"))
        })
}

fn remote(text: &[u8], directory: &Path) -> Result<Remote, String> {
    // The document holds secrets: errors about it quote nothing of it, not even the name
    // of an unknown field, which can be a value that lost its indentation.
    let document = yaml::to_value(text).map_err(|_| "not valid YAML".to_owned())?;
    let file = File::deserialize(document)
        .map_err(|_| "not a kubeconfig, or it has fields that are not known".to_owned())?;
    let current = file.current_context.unwrap_or_default();
    let context = find(file.contexts, "context", &current)?;
    let cluster = find(file.clusters, "cluster", &context.cluster)?;
    let user = if context.user.is_empty() {
        User::default()
    } else {
        find(file.users, "user", &context.user)?
    };
    refuse_unsupported(&cluster, &user)?;
    let authority = material(
        "certificate-authority",
        cluster.certificate_authority_data.as_deref(),
        cluster.certificate_authority.as_deref(),
        directory,
        read,
    )?;
    let trust = match authority {
        Some(pem) => TrustBundle::new(certificates("certificate-authority", &pem)?),
        None => TrustBundle::system(),
    }
    .map_err(|e| format!("certificate-authority: {e}"))?;
    let chain = material(
        "client-certificate",
        user.client_certificate_data.as_deref(),
        user.client_certificate.as_deref(),
        directory,
        read,
    )?;
    let key = material(
        "client-key",
        user.client_key_data.as_deref(),
        user.client_key.as_deref(),
        directory,
        read_secret,
    )?;
    let identity = match (chain, key) {
        (None, None) => None,
        (Some(chain), Some(key)) => {
            let der = PrivatePkcs8KeyDer::from_pem_slice(&key)
                .map_err(|_| "client-key is not a PEM PKCS#8 private key".to_owned())?;
            let key = PrivateKey::from_pkcs8(der.secret_pkcs8_der())
                .map_err(|e| format!("client-key: {e}"))?;
            Some((certificates("client-certificate", &chain)?, key))
        }
        _ => return Err("client-certificate and client-key go together".to_owned()),
    };
    let identity = identity.as_ref().map(|(chain, key)| (chain.clone(), key));
    let tls = v8s_crypto::tls::client_config(&trust, identity).map_err(|e| e.to_string())?;
    let credential = match (
        user.token.filter(|token| !token.is_empty()),
        user.token_file,
    ) {
        (Some(token), _) => Some(Bearer::Token(
            bearer(&token).map_err(|e| format!("token {e}"))?,
        )),
        (None, Some(file)) => {
            let file = directory.join(file);
            // One that is not there yet may come; one that others can read stays wrong.
            match secret::check_file(&file) {
                Ok(()) | Err(SecretFileError::Io { .. }) => Some(Bearer::File(file)),
                Err(error) => return Err(error.to_string()),
            }
        }
        (None, None) => None,
    };
    let remote = Remote::new(&cluster.server, tls, cluster.tls_server_name.as_deref())?;
    Ok(remote.with_bearer(credential))
}

/// The server the file's current context names.
pub(crate) fn load(path: &Path) -> Result<Remote, ConfigError> {
    let text = secret::read_judged(path, holds_secret)?;
    let directory = path.parent().map_or_else(PathBuf::new, Path::to_owned);
    remote(&text, &directory).map_err(|reason| ConfigError::Setup {
        what: format!("kubeconfig {}", path.display()),
        reason,
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use v8s_crypto::alg::KeyType;
    use v8s_crypto::cert::{CertificateAuthority, Validity};

    use super::*;

    fn file(cluster: &Value, user: &Value) -> String {
        json!({
            "apiVersion": "v1",
            "kind": "Config",
            "current-context": "webhook",
            "contexts": [{"name": "webhook", "context": {"cluster": "it", "user": "me"}}],
            "clusters": [{"name": "it", "cluster": cluster}],
            "users": [{"name": "me", "user": user}],
        })
        .to_string()
    }

    fn load(cluster: &Value, user: &Value) -> Result<Remote, String> {
        remote(file(cluster, user).as_bytes(), Path::new("/nowhere"))
    }

    fn authority() -> String {
        let validity = Validity {
            not_before: 0,
            not_after: 4_000_000_000,
        };
        let (ca, _) = CertificateAuthority::generate(KeyType::EcdsaP256, "test", validity).unwrap();
        STANDARD.encode(crate::pki::pem_encode("CERTIFICATE", ca.certificate()))
    }

    #[test]
    fn the_current_context_decides() {
        let cluster = json!({
            "server": "https://hook.example/authorize",
            "certificate-authority-data": authority(),
        });
        assert!(load(&cluster, &json!({"token": "secret"})).is_ok());
        let error = load(&cluster, &json!({"client-key-data": "QQ=="}))
            .err()
            .unwrap();
        assert!(error.contains("go together"), "{error}");
        let error = load(&cluster, &json!({"token": "sec\nret"})).err().unwrap();
        assert!(!error.contains("sec"), "{error}");
    }

    #[test]
    fn secrets_in_files_are_their_owners_alone() {
        use std::os::unix::fs::PermissionsExt;

        let cluster = json!({
            "server": "https://hook.example",
            "certificate-authority-data": authority(),
        });
        let token = crate::remote::testing::temporary("secret");
        let user = json!({"tokenFile": token.to_str().unwrap()});
        assert!(load(&cluster, &user).is_ok());
        assert!(load(&cluster, &json!({"tokenFile": "not-there-yet"})).is_ok());
        std::fs::set_permissions(&token, PermissionsExt::from_mode(0o644)).unwrap();
        let error = load(&cluster, &user).err().unwrap();
        assert!(error.contains("chmod 600"), "{error}");
        std::fs::remove_file(token).unwrap();

        // The kubeconfig as a whole goes by what is in it.
        for (user, mode, remedy) in [
            (json!({"token": "secret"}), 0o600, None),
            (json!({"token": "secret"}), 0o644, Some("chmod 600")),
            (json!({"tokenFile": "/not/there"}), 0o444, None),
            (
                json!({"tokenFile": "/not/there"}),
                0o664,
                Some("chmod go-w"),
            ),
        ] {
            let path = crate::remote::testing::temporary(&file(&cluster, &user));
            std::fs::set_permissions(&path, PermissionsExt::from_mode(mode)).unwrap();
            let refused = super::load(&path).err().map(|error| error.to_string());
            match (refused, remedy) {
                (None, None) => {}
                (Some(refused), Some(remedy)) => assert!(refused.contains(remedy), "{refused}"),
                (refused, _) => panic!("{user} {mode:o}: {refused:?}"),
            }
            std::fs::remove_file(path).unwrap();
        }
    }

    #[test]
    fn what_is_not_done_is_refused() {
        let cluster = |extra: Value| {
            let mut cluster = json!({
                "server": "https://hook.example",
                "certificate-authority-data": authority(),
            });
            for (key, value) in extra.as_object().unwrap() {
                cluster[key] = value.clone();
            }
            cluster
        };
        for extra in [
            json!({"insecure-skip-tls-verify": true}),
            json!({"proxy-url": "http://proxy"}),
            json!({"server": "http://hook.example"}),
            json!({"certificate-authority-data": "QQ=="}),
            json!({"tls-servername": "hook"}),
        ] {
            assert!(
                load(&cluster(extra.clone()), &json!({})).is_err(),
                "{extra}"
            );
        }
        for user in [
            json!({"exec": {"command": "x"}}),
            json!({"username": "a", "password": "b"}),
            json!({"as": "admin"}),
            json!({"as-uid": "1"}),
            json!({"as-groups": ["a"]}),
            json!({"as-user-extra": {"a": ["b"]}}),
            json!({"Token": "secret"}),
        ] {
            assert!(load(&cluster(json!({})), &user).is_err(), "{user}");
        }
    }

    #[test]
    fn what_every_client_may_write_is_accepted() {
        let extensions = json!([{"name": "tool", "extension": {"a": 1}}]);
        let file = json!({
            "apiVersion": "v1",
            "kind": "Config",
            "preferences": {"colors": true},
            "extensions": extensions,
            "current-context": "webhook",
            "contexts": [{"name": "webhook", "context": {
                "cluster": "it", "user": "me", "namespace": "a", "extensions": extensions,
            }}],
            "clusters": [{"name": "it", "cluster": {
                "server": "https://hook.example",
                "certificate-authority-data": authority(),
                "disable-compression": true,
                "extensions": extensions,
            }}],
            "users": [{"name": "me", "user": {"extensions": extensions}}],
        });
        assert!(remote(file.to_string().as_bytes(), Path::new("/nowhere")).is_ok());
    }

    #[test]
    fn errors_quote_nothing() {
        for text in ["token: `secret", "token: \"secret", "users:\nsecret: x\n"] {
            let error = remote(text.as_bytes(), Path::new("/nowhere"))
                .err()
                .unwrap();
            assert!(!error.contains('`') && !error.contains("secret"), "{error}");
        }
    }
}
