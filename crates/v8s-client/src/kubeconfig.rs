//! Kubeconfig files: clusters, users and contexts, with certificates and keys inline or in
//! files, and bearer tokens. Credential plugins (`exec`, `auth-provider`) and basic
//! authentication are not supported, and neither is switching server verification off.
//!
//! The file is YAML in the block style every tool writes, or JSON. The reader below covers
//! that subset: mappings, sequences, plain and quoted scalars, comments.

use std::path::{Path, PathBuf};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::Deserialize;
use serde_json::{Map, Value};
use v8s_crypto::cert::TrustBundle;

use crate::config::{
    Config, Credentials, Error, Server, Token, certificates_from_pem, private_key_from_pem, read,
};

struct Line<'a> {
    number: usize,
    indent: usize,
    text: &'a str,
}

struct Yaml<'a> {
    lines: Vec<Line<'a>>,
    at: usize,
}

fn syntax(number: usize, reason: &str) -> Error {
    Error::Kubeconfig(format!("line {number}: {reason}"))
}

/// The end of a plain scalar: a `#` after whitespace starts a comment.
fn strip_comment(text: &str) -> &str {
    let mut previous = b' ';
    for (i, byte) in text.bytes().enumerate() {
        if byte == b'#' && previous.is_ascii_whitespace() {
            return text[..i].trim_end();
        }
        previous = byte;
    }
    text.trim_end()
}

/// Reads a quoted scalar at the start of `text`; returns it and what follows.
fn quoted(text: &str, number: usize) -> Result<(String, &str), Error> {
    if text.starts_with('"') {
        let mut stream = serde_json::Deserializer::from_str(text).into_iter::<String>();
        let value = stream
            .next()
            .and_then(Result::ok)
            .ok_or_else(|| syntax(number, "malformed double-quoted string"))?;
        return Ok((value, &text[stream.byte_offset()..]));
    }
    let mut value = String::new();
    let mut rest = &text[1..];
    loop {
        let end = rest
            .find('\'')
            .ok_or_else(|| syntax(number, "unterminated single-quoted string"))?;
        value.push_str(&rest[..end]);
        rest = &rest[end + 1..];
        match rest.strip_prefix('\'') {
            Some(after) => {
                value.push('\'');
                rest = after;
            }
            None => return Ok((value, rest)),
        }
    }
}

fn is_quote(text: &str) -> bool {
    text.starts_with(['"', '\''])
}

/// Splits `key: value`; `None` when the text is not a mapping entry.
fn entry(text: &str, number: usize) -> Result<Option<(String, &str)>, Error> {
    if is_quote(text) {
        let (key, rest) = quoted(text, number)?;
        return Ok(rest
            .trim_start()
            .strip_prefix(':')
            .filter(|rest| rest.is_empty() || rest.starts_with(' '))
            .map(|rest| (key, rest.trim_start())));
    }
    if let Some((key, rest)) = text.split_once(": ") {
        return Ok(Some((key.trim_end().to_owned(), rest.trim_start())));
    }
    Ok(strip_comment(text)
        .strip_suffix(':')
        .map(|key| (key.to_owned(), "")))
}

fn scalar(text: &str, number: usize) -> Result<Value, Error> {
    if is_quote(text) {
        let (value, rest) = quoted(text, number)?;
        if !strip_comment(rest).trim().is_empty() {
            return Err(syntax(number, "unexpected text after a quoted string"));
        }
        return Ok(Value::String(value));
    }
    let plain = strip_comment(text);
    match plain.as_bytes().first() {
        Some(b'{' | b'[') => {
            serde_json::from_str(plain).map_err(|_| syntax(number, "unsupported flow collection"))
        }
        Some(b'|' | b'>' | b'&' | b'*' | b'!' | b'%' | b'@' | b'`') => {
            Err(syntax(number, "unsupported YAML construct"))
        }
        _ => Ok(match plain {
            "" | "~" | "null" => Value::Null,
            "true" => Value::Bool(true),
            "false" => Value::Bool(false),
            other => Value::String(other.to_owned()),
        }),
    }
}

fn dash(text: &str) -> Option<&str> {
    match text.strip_prefix('-') {
        Some(rest) if rest.is_empty() || rest.starts_with(' ') => Some(rest),
        _ => None,
    }
}

impl<'a> Yaml<'a> {
    fn new(text: &'a str) -> Result<Self, Error> {
        let mut lines = Vec::new();
        for (index, raw) in text.lines().enumerate() {
            let content = raw.trim_start_matches(' ');
            if content.starts_with('\t') {
                return Err(syntax(index + 1, "tab in indentation"));
            }
            let content = content.trim_end();
            if content.is_empty() || content.starts_with('#') || content == "---" {
                continue;
            }
            lines.push(Line {
                number: index + 1,
                indent: raw.len() - raw.trim_start_matches(' ').len(),
                text: content,
            });
        }
        Ok(Self { lines, at: 0 })
    }

    fn peek(&self) -> Option<(usize, usize, &'a str)> {
        self.lines
            .get(self.at)
            .map(|l| (l.number, l.indent, l.text))
    }

    /// The node made of the lines at exactly `indent`, starting at the current line.
    fn node(&mut self, indent: usize) -> Result<Value, Error> {
        let Some((number, _, text)) = self.peek() else {
            return Ok(Value::Null);
        };
        if dash(text).is_some() {
            return self.sequence(indent);
        }
        if entry(text, number)?.is_some() {
            return self.mapping(indent);
        }
        self.at += 1;
        scalar(text, number)
    }

    fn sequence(&mut self, indent: usize) -> Result<Value, Error> {
        let mut items = Vec::new();
        while let Some((number, at, text)) = self.peek() {
            let Some(rest) = dash(text).filter(|_| at == indent) else {
                if at > indent {
                    return Err(syntax(number, "unexpected indentation"));
                }
                break;
            };
            let content = rest.trim_start();
            if content.is_empty() {
                self.at += 1;
                items.push(self.nested(indent, false)?);
            } else {
                // The rest of the line is a node of its own, indented to where it starts.
                let inner = indent + text.len() - content.len();
                self.lines[self.at].indent = inner;
                self.lines[self.at].text = content;
                items.push(self.node(inner)?);
            }
        }
        Ok(Value::Array(items))
    }

    fn mapping(&mut self, indent: usize) -> Result<Value, Error> {
        let mut map = Map::new();
        while let Some((number, at, text)) = self.peek() {
            if at < indent {
                break;
            }
            if at > indent {
                return Err(syntax(number, "unexpected indentation"));
            }
            let Some((key, rest)) = entry(text, number)? else {
                if dash(text).is_some() {
                    break;
                }
                return Err(syntax(number, "expected `key: value`"));
            };
            self.at += 1;
            let value = if rest.is_empty() || rest.starts_with('#') {
                self.nested(indent, true)?
            } else {
                scalar(rest, number)?
            };
            if map.insert(key, value).is_some() {
                return Err(syntax(number, "duplicate key"));
            }
        }
        Ok(Value::Object(map))
    }

    /// The value on the lines below a key or a dash: deeper lines, or for a key also a
    /// sequence at the key's own indentation.
    fn nested(&mut self, indent: usize, under_key: bool) -> Result<Value, Error> {
        match self.peek() {
            Some((_, at, _)) if at > indent => self.node(at),
            Some((_, at, text)) if under_key && at == indent && dash(text).is_some() => {
                self.sequence(indent)
            }
            _ => Ok(Value::Null),
        }
    }
}

fn parse_document(text: &str) -> Result<Value, Error> {
    if text.trim_start().starts_with('{') {
        return serde_json::from_str(text).map_err(|e| Error::Kubeconfig(e.to_string()));
    }
    let mut yaml = Yaml::new(text)?;
    let indent = yaml.peek().map_or(0, |(_, indent, _)| indent);
    let document = yaml.node(indent)?;
    match yaml.peek() {
        Some((number, ..)) => Err(syntax(number, "unexpected content")),
        None => Ok(document),
    }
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
        )?;
        let key = material(
            "client-key",
            user.client_key_data.as_deref(),
            user.client_key.as_deref(),
            dir,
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

fn config(text: &str, dir: &Path, context: Option<&str>) -> Result<Config, Error> {
    let file: File = serde_json::from_value(parse_document(text)?)
        .map_err(|e| Error::Kubeconfig(e.to_string()))?;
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
    let text = String::from_utf8(read(path)?).map_err(|_| Error::Invalid {
        path: path.into(),
        reason: "not text".to_owned(),
    })?;
    let dir = path.parent().unwrap_or(Path::new("."));
    config(&text, dir, context)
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
"quoted key": value with: colon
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
            json!({"a": ["x", "y", {"k": "v"}], "b": "1"})
        );
        assert_eq!(
            parse_document(r#" {"current-context": "c"} "#).unwrap(),
            json!({"current-context": "c"})
        );
    }

    #[test]
    fn what_the_reader_does_not_cover_is_an_error() {
        for text in [
            "a: |\n  block\n",
            "a: &anchor x\n",
            "a: 1\n   b: 2\n",
            "a: 1\na: 2\n",
            "\ta: 1\n",
            "a: \"open\n",
            "a: 'open\n",
            "a: {b: c}\n",
            "- a\nb: c\n",
        ] {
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
}
