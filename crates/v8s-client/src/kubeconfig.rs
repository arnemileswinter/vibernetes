//! Kubeconfig files: clusters, users and contexts, with certificates and keys inline or in
//! files, and bearer tokens. Credential plugins (`exec`, `auth-provider`) and basic
//! authentication are not supported, and neither is switching server verification off.
//!
//! The file is YAML, of which JSON is a part.

use std::path::{Path, PathBuf};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::Deserialize;
use serde_json::Value;
use v8s_api::kubeconfig::holds_secret;
use v8s_crypto::cert::TrustBundle;
use v8s_crypto::secret;

use crate::config::{
    Config, Credentials, Error, Server, Token, certificates_from_pem, private_key_from_pem, read,
    read_secret,
};

fn parse_document(text: &str) -> Result<Value, Error> {
    // The document holds secrets, and an error of the parser can quote it.
    v8s_api::patch::yaml::to_value(text.as_bytes())
        .map_err(|_| Error::Kubeconfig("not valid YAML".to_owned()))
}

#[derive(Deserialize)]
struct Named<T> {
    name: String,
    #[serde(alias = "cluster", alias = "user", alias = "context")]
    entry: Option<T>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
struct Cluster {
    #[serde(default)]
    server: String,
    certificate_authority: Option<String>,
    certificate_authority_data: Option<String>,
    tls_server_name: Option<String>,
    insecure_skip_tls_verify: Option<bool>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
struct User {
    client_certificate: Option<String>,
    client_certificate_data: Option<String>,
    client_key: Option<String>,
    client_key_data: Option<String>,
    token: Option<String>,
    #[serde(rename = "tokenFile")]
    token_file: Option<String>,
    exec: Option<Value>,
    auth_provider: Option<Value>,
    username: Option<String>,
    password: Option<String>,
    #[serde(rename = "as")]
    impersonate: Option<String>,
}

#[derive(Deserialize, Default)]
struct Context {
    #[serde(default)]
    cluster: String,
    #[serde(default)]
    user: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
struct File {
    clusters: Option<Vec<Named<Cluster>>>,
    users: Option<Vec<Named<User>>>,
    contexts: Option<Vec<Named<Context>>>,
    current_context: Option<String>,
}

fn find<T: Default>(entries: Option<Vec<Named<T>>>, kind: &str, name: &str) -> Result<T, Error> {
    entries
        .into_iter()
        .flatten()
        .find(|entry| entry.name == name)
        .map(|entry| entry.entry.unwrap_or_default())
        .ok_or_else(|| Error::Kubeconfig(format!("{kind} {name:?} is not defined")))
}

fn inline(field: &str, data: &str) -> Result<Vec<u8>, Error> {
    STANDARD
        .decode(data.trim())
        .map_err(|_| Error::Kubeconfig(format!("{field} is not base64")))
}

/// The bytes of a field given inline or as a file, and where they came from.
fn material(
    field: &str,
    data: Option<&str>,
    file: Option<&str>,
    dir: &Path,
    read: fn(&Path) -> Result<Vec<u8>, Error>,
) -> Result<Option<(Vec<u8>, PathBuf)>, Error> {
    match (data, file) {
        (Some(data), _) => Ok(Some((
            inline(&format!("{field}-data"), data)?,
            PathBuf::from(format!("{field}-data")),
        ))),
        (None, Some(file)) => {
            let path = dir.join(file);
            Ok(Some((read(&path)?, path)))
        }
        (None, None) => Ok(None),
    }
}

fn credentials(user: User, dir: &Path) -> Result<Credentials, Error> {
    if user.exec.is_some() || user.auth_provider.is_some() {
        return Err(Error::Kubeconfig(
            "credential plugins are not supported".to_owned(),
        ));
    }
    if user.impersonate.is_some() {
        return Err(Error::Kubeconfig(
            "impersonation is not supported".to_owned(),
        ));
    }
    if user.username.is_some() || user.password.is_some() {
        return Err(Error::Kubeconfig(
            "basic authentication is not supported".to_owned(),
        ));
    }
    let has_certificate =
        user.client_certificate.is_some() || user.client_certificate_data.is_some();
    let has_key = user.client_key.is_some() || user.client_key_data.is_some();
    if has_certificate != has_key {
        return Err(Error::Kubeconfig(
            "client certificate and key must be given together".to_owned(),
        ));
    }
    // Files stay files so that a rotated certificate is picked up.
    if let (Some(certificate), Some(key), None, None) = (
        &user.client_certificate,
        &user.client_key,
        &user.client_certificate_data,
        &user.client_key_data,
    ) {
        return Ok(Credentials::CertificateFiles {
            certificate: dir.join(certificate),
            key: dir.join(key),
        });
    }
    if has_certificate {
        let certificate = material(
            "client-certificate",
            user.client_certificate_data.as_deref(),
            user.client_certificate.as_deref(),
            dir,
            read,
        )?;
        let key = material(
            "client-key",
            user.client_key_data.as_deref(),
            user.client_key.as_deref(),
            dir,
            read_secret,
        )?;
        if let (Some((certificate, certificate_origin)), Some((key, key_origin))) =
            (certificate, key)
        {
            return Ok(Credentials::Certificate {
                chain: certificates_from_pem(&certificate, &certificate_origin)?,
                key: private_key_from_pem(&key, &key_origin)?.into(),
            });
        }
    }
    if let Some(token) = user.token {
        return Ok(Credentials::Token(Token::new(token)?));
    }
    if let Some(file) = user.token_file {
        return Ok(Credentials::TokenFile(dir.join(file)));
    }
    Ok(Credentials::Anonymous)
}

/// The users of a kubeconfig, for a client that chooses among them by server.
#[derive(Debug)]
pub struct Users {
    pub users: Vec<(String, Credentials)>,
    /// The user of the current context.
    pub current: Option<String>,
}

fn users(text: &str, dir: &Path) -> Result<Users, Error> {
    let file: File = serde_json::from_value(parse_document(text)?)
        .map_err(|_| Error::Kubeconfig("a field has the wrong type or is missing".to_owned()))?;
    let current = match file.current_context.as_deref() {
        None | Some("") => None,
        Some(name) => Some(find(file.contexts, "context", name)?.user),
    };
    let users = file
        .users
        .into_iter()
        .flatten()
        .map(|named| {
            let user = named.entry.unwrap_or_default();
            if (user.client_certificate.is_some() || user.client_certificate_data.is_some())
                && (user.token.is_some() || user.token_file.is_some())
            {
                return Err(Error::Kubeconfig(format!(
                    "user {:?}: a client certificate and a token together are not supported",
                    named.name
                )));
            }
            credentials(user, dir)
                .map(|credentials| (named.name.clone(), credentials))
                .map_err(|e| Error::Kubeconfig(format!("user {:?}: {e}", named.name)))
        })
        .collect::<Result<_, _>>()?;
    Ok(Users {
        users,
        current: current.filter(|name| !name.is_empty()),
    })
}

fn config(text: &str, dir: &Path, context: Option<&str>) -> Result<Config, Error> {
    let file: File = serde_json::from_value(parse_document(text)?)
        .map_err(|_| Error::Kubeconfig("a field has the wrong type or is missing".to_owned()))?;
    let context_name = context
        .or(file.current_context.as_deref())
        .filter(|name| !name.is_empty())
        .ok_or_else(|| Error::Kubeconfig("no current context".to_owned()))?;
    let context = find(file.contexts, "context", context_name)?;
    let cluster = find(file.clusters, "cluster", &context.cluster)?;
    let user = if context.user.is_empty() {
        User::default()
    } else {
        find(file.users, "user", &context.user)?
    };
    if cluster.insecure_skip_tls_verify == Some(true) {
        return Err(Error::Kubeconfig(
            "insecure-skip-tls-verify is not supported; name the certificate authority".to_owned(),
        ));
    }
    let (authority, origin) = material(
        "certificate-authority",
        cluster.certificate_authority_data.as_deref(),
        cluster.certificate_authority.as_deref(),
        dir,
        read,
    )?
    .ok_or_else(|| Error::Kubeconfig("the cluster names no certificate authority".to_owned()))?;
    let credentials = credentials(user, dir)?;
    let trust = TrustBundle::new(certificates_from_pem(&authority, &origin)?)?;
    let server = Server::parse(&cluster.server, cluster.tls_server_name.as_deref())?;
    Ok(Config::new(server, trust, credentials))
}

/// Loads the configuration of `context`, or of the file's current context.
///
/// # Errors
/// When the file cannot be read, is not a kubeconfig, or asks for what is not supported.
pub fn load(path: &Path, context: Option<&str>) -> Result<Config, Error> {
    let (text, dir) = open(path)?;
    config(&text, dir, context)
}

/// Loads every user of the file.
///
/// # Errors
/// When the file cannot be read, is not a kubeconfig, or asks for what is not supported.
pub fn load_users(path: &Path) -> Result<Users, Error> {
    let (text, dir) = open(path)?;
    users(&text, dir)
}

/// The text of a file and the directory its relative paths start from.
fn open(path: &Path) -> Result<(String, &Path), Error> {
    let text = String::from_utf8(secret::read_judged(path, holds_secret)?).map_err(|_| {
        Error::Invalid {
            path: path.into(),
            reason: "not text".to_owned(),
        }
    })?;
    Ok((text, path.parent().unwrap_or(Path::new("."))))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn block_yaml_as_tools_write_it() {
        let text = r#"
# a comment
apiVersion: v1
kind: Config
clusters:
- cluster:
    server: https://10.0.0.1:6443   # trailing comment
    certificate-authority-data: QUJD
  name: one
-   name: "two # not a comment"
    cluster:
      server: 'https://it''s:6443'
contexts:
  - context:
      cluster: one
      user: admin
    name: default
users: []
preferences: {}
current-context: default
empty:
flag: true
"quoted key": "value with: colon"
"#;
        assert_eq!(
            parse_document(text).unwrap(),
            json!({
                "apiVersion": "v1",
                "kind": "Config",
                "clusters": [
                    {"cluster": {"server": "https://10.0.0.1:6443", "certificate-authority-data": "QUJD"}, "name": "one"},
                    {"name": "two # not a comment", "cluster": {"server": "https://it's:6443"}},
                ],
                "contexts": [{"context": {"cluster": "one", "user": "admin"}, "name": "default"}],
                "users": [],
                "preferences": {},
                "current-context": "default",
                "empty": null,
                "flag": true,
                "quoted key": "value with: colon",
            })
        );
    }

    #[test]
    fn scalars_in_sequences_and_json_documents() {
        assert_eq!(
            parse_document("a:\n  - x\n  - 'y'\n  -\n    k: v\nb: 1\n").unwrap(),
            json!({"a": ["x", "y", {"k": "v"}], "b": 1})
        );
        assert_eq!(
            parse_document(r#" {"current-context": "c"} "#).unwrap(),
            json!({"current-context": "c"})
        );
    }

    #[test]
    fn all_of_yaml_is_read_and_what_is_not_yaml_is_an_error() {
        assert_eq!(
            parse_document("a: |\n  block\nb: {c: d}\n").unwrap(),
            json!({"a": "block\n", "b": {"c": "d"}})
        );
        for text in ["a: \"open\n", "- a\nb: c\n", "a: [1, 2\n"] {
            assert!(parse_document(text).is_err(), "{text:?}");
        }
    }

    fn authority() -> String {
        use v8s_crypto::alg::KeyType;
        use v8s_crypto::cert::{CertificateAuthority, Validity};
        let validity = Validity {
            not_before: 0,
            not_after: 4_000_000_000,
        };
        let (ca, _) = CertificateAuthority::generate(KeyType::DEFAULT, "test", validity).unwrap();
        STANDARD.encode(v8s_apiserver::pki::pem_encode(
            "CERTIFICATE",
            ca.certificate(),
        ))
    }

    fn kubeconfig(user: &str) -> String {
        let ca = authority();
        format!(
            "clusters:\n- name: c\n  cluster:\n    server: https://server:6443\n    certificate-authority-data: {ca}\nusers:\n- name: u\n  user:\n{user}contexts:\n- name: x\n  context:\n    cluster: c\n    user: u\ncurrent-context: x\n"
        )
    }

    fn error(text: &str) -> String {
        match config(text, Path::new("/etc/v8s"), None) {
            Ok(_) => panic!("accepted"),
            Err(error) => error.to_string(),
        }
    }

    #[test]
    fn unsupported_and_unsafe_settings_are_refused() {
        assert!(error(&kubeconfig("    exec: {}\n")).contains("plugins"));
        assert!(error(&kubeconfig("    username: a\n    password: b\n")).contains("basic"));
        assert!(error(&kubeconfig("    client-certificate: a.crt\n")).contains("together"));
        assert!(error(&kubeconfig("    token: t\n    as: admin\n")).contains("impersonation"));
        let insecure = kubeconfig("    token: t\n").replace(
            "    server:",
            "    insecure-skip-tls-verify: true\n    server:",
        );
        assert!(error(&insecure).contains("insecure-skip-tls-verify"));
        let no_ca: String = kubeconfig("    token: t\n")
            .lines()
            .filter(|l| !l.contains("certificate-authority-data"))
            .map(|l| format!("{l}\n"))
            .collect();
        assert!(error(&no_ca).contains("certificate authority"));
        assert!(error("current-context: nope\n").contains("not defined"));
        assert!(error("clusters: []\n").contains("no current context"));
    }

    #[test]
    fn tokens_token_files_and_certificate_files() {
        let dir = Path::new("/etc/v8s");
        let loaded = config(&kubeconfig("    token: abc.def\n"), dir, Some("x")).unwrap();
        assert_eq!(loaded.server.authority, "server:6443");
        assert_eq!(loaded.trust.certificates().len(), 1);
        assert!(matches!(loaded.credentials, Credentials::Token(_)));

        let loaded = config(&kubeconfig("    tokenFile: token\n"), dir, None).unwrap();
        assert!(
            matches!(loaded.credentials, Credentials::TokenFile(path) if path == dir.join("token"))
        );

        let user = "    client-certificate: pki/a.crt\n    client-key: /abs/a.key\n";
        let loaded = config(&kubeconfig(user), dir, None).unwrap();
        assert!(matches!(
            loaded.credentials,
            Credentials::CertificateFiles { certificate, key }
                if certificate == dir.join("pki/a.crt") && key == Path::new("/abs/a.key")
        ));

        let loaded = config(&kubeconfig(""), dir, None).unwrap();
        assert!(matches!(loaded.credentials, Credentials::Anonymous));
    }

    #[test]
    fn a_file_is_judged_by_what_is_in_it() {
        use std::os::unix::fs::PermissionsExt;

        let path = std::env::temp_dir().join(format!("v8s-kubeconfig-{}", std::process::id()));
        for (user, mode, remedy) in [
            ("    token: secret\n", 0o600, None),
            ("    token: secret\n", 0o644, Some("chmod 600")),
            ("    tokenFile: /not/there\n", 0o444, None),
            ("    tokenFile: /not/there\n", 0o664, Some("chmod go-w")),
        ] {
            std::fs::write(&path, kubeconfig(user)).unwrap();
            std::fs::set_permissions(&path, PermissionsExt::from_mode(mode)).unwrap();
            for refused in [
                load(&path, None).err().map(|error| error.to_string()),
                load_users(&path).err().map(|error| error.to_string()),
            ] {
                match (refused, remedy) {
                    (None, None) => {}
                    (Some(refused), Some(remedy)) => {
                        assert!(refused.contains(remedy), "{refused}");
                    }
                    (refused, _) => panic!("{user} {mode:o}: {refused:?}"),
                }
            }
            std::fs::remove_file(&path).unwrap();
        }
    }

    #[test]
    fn errors_quote_nothing() {
        for text in [
            "users: `secret",
            "users: secret",
            "users: [{name: u, user: secret}]",
        ] {
            let of_users = users(text, Path::new("/etc")).unwrap_err().to_string();
            for error in [error(text), of_users] {
                assert!(!error.contains('`') && !error.contains("secret"), "{error}");
            }
        }
    }

    #[test]
    fn every_user_of_a_file() {
        let read = |text: &str| users(text, Path::new("/etc/v8s"));
        let text = "users:\n- name: '*.default.svc'\n  user: {token: a}\n- name: '*'\n  user: {tokenFile: b}\n- name: none\n";
        let found = read(text).unwrap();
        assert_eq!(found.current, None);
        assert!(matches!(
            &found.users[..],
            [(services, Credentials::Token(_)), (rest, Credentials::TokenFile(file)), (none, Credentials::Anonymous)]
                if services == "*.default.svc" && rest == "*" && none == "none"
                    && file == Path::new("/etc/v8s/b")
        ));
        let context = "contexts:\n- name: x\n  context: {user: none}\ncurrent-context: x\n";
        let found = read(&format!("{text}{context}")).unwrap();
        assert_eq!(found.current.as_deref(), Some("none"));
        let refused = read("users:\n- name: u\n  user: {username: a}\n").unwrap_err();
        assert!(refused.to_string().contains("user \"u\""), "{refused}");
        let both = "users:\n- name: u\n  user: {client-certificate: c, client-key: k, token: t}\n";
        assert!(read(both).unwrap_err().to_string().contains("together"));
        assert!(read("current-context: x\n").is_err());
    }
}
