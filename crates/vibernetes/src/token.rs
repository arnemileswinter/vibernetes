//! `vibernetes token`: the bootstrap tokens nodes join with. A token is a Secret of type
//! `bootstrap.kubernetes.io/token` in `kube-system`; these commands are an administrator's
//! way to make, see and withdraw them.

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use k8s_openapi::jiff::Timestamp;
use serde::Deserialize;
use serde_json::json;
use v8s_api::client::{Client, DeleteOptions, ListOptions, Patch, WriteOptions};
use v8s_api::ident::{GroupVersionResource, ResourceScope};
use v8s_api::status::Reason;
use v8s_apiserver::authn::NODE_NAMES_KEY;
use v8s_client::{HttpClient, JoinToken, TokenNodes, certificates_from_pem, load_kubeconfig};
use v8s_crypto::cert::CaPin;

use crate::Error;
use crate::exit;
use crate::flags::{self, FlagError};

pub const USAGE: &str = "\
usage: vibernetes token <command> [flags]

  create     make a token; prints the content of a token file: the token and the hash
             of the cluster's certificate authority
    --ttl=<duration>         how long nodes can join with it, as 30m, 24h or 7d
                             (default 24h; 0 for no end)
    --node-name=<name>       the node it is for; may be given more than once. No machine
                             joins under another name with it. Without this it is good
                             for every name that is free
    --description=<text>     what it is for
    --out=<file>             write the token file there instead of printing it
    --print-join-command     also print the command that joins a node
    --server=<url>           the API server as nodes reach it, for that command
  generate   print a random token without asking or telling a cluster: for the
             --agent-token-file of the servers and the --token-file of the nodes.
             One that somebody made up can be guessed, and is refused where that shows
    --node-name=<name>       the node it is for; may be given more than once
    --any-node               instead: whoever has it joins under every name that is free
    --ca-file=<file>         append the hash of this certificate authority
    --out=<file>             write it there instead of printing it
  list       show the tokens, without their secrets
  delete <id>                withdraw a token
  ca-hash --ca-file=<file>   print the hash of a certificate authority

  --kubeconfig=<file>        administrator identity (default: $KUBECONFIG, then
                             /var/lib/vibernetes/admin.kubeconfig)";

const NAMESPACE: &str = "kube-system";
const SECRET_TYPE: &str = "bootstrap.kubernetes.io/token";
const NAME_PREFIX: &str = "bootstrap-token-";
/// How long a token is good for unless told otherwise.
pub const DEFAULT_TTL: Duration = Duration::from_secs(24 * 3600);

fn secrets() -> ResourceScope {
    ResourceScope::namespaced(GroupVersionResource::new("", "v1", "secrets"), NAMESPACE)
}

/// The name and the body of the Secret that makes `token` one nodes can join with. Without
/// `ttl` it does not expire.
fn secret_of(
    token: &JoinToken,
    ttl: Option<Duration>,
    description: &str,
) -> Result<(String, Bytes), Error> {
    let (id, secret) = token.parts();
    let encode = |text: &str| STANDARD.encode(text);
    let mut data = json!({
        "token-id": encode(id),
        "token-secret": encode(secret),
        "usage-bootstrap-authentication": encode("true"),
    });
    if let Some(ttl) = ttl {
        let expires = SystemTime::now()
            .checked_add(ttl)
            .ok_or("the time to live is out of range")?;
        let seconds = expires.duration_since(UNIX_EPOCH)?.as_secs();
        let expires = Timestamp::from_second(i64::try_from(seconds)?).map_err(|e| e.to_string())?;
        data["expiration"] = json!(encode(&expires.to_string()));
    }
    if let Some(names) = token.nodes.as_ref().and_then(TokenNodes::names) {
        data[NODE_NAMES_KEY] = json!(encode(&names.join(",")));
    }
    if !description.is_empty() {
        data["description"] = json!(encode(description));
    }
    let name = format!("{NAME_PREFIX}{id}");
    let body = Bytes::from(
        json!({
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": {"name": name, "namespace": NAMESPACE},
            "type": SECRET_TYPE,
            "data": data,
        })
        .to_string(),
    );
    Ok((name, body))
}

/// Makes a token nodes can join with from now on, replacing one of the same id. Without
/// `ttl` it does not expire.
pub async fn provision(
    client: &dyn Client,
    token: &JoinToken,
    ttl: Option<Duration>,
    description: &str,
) -> Result<(), Error> {
    let (name, body) = secret_of(token, ttl, description)?;
    let scope = secrets();
    let options = WriteOptions::default();
    match client.create(&scope, body.clone(), &options).await {
        Ok(_) => Ok(()),
        Err(status) if status.reason == Reason::AlreadyExists => {
            client.update(&scope.object(&*name), body, &options).await?;
            Ok(())
        }
        Err(status) => Err(status.into()),
    }
}

/// Where the cluster remembers which tokens of a `--token-file` it has made valid.
const SEEN: &str = "vibernetes-token-file";

/// Makes the token of a server's `--token-file` valid for `ttl`, once: the time counts
/// from the first start that sees the token, in whichever server of the cluster, and a
/// later start does not extend it. Returns whether this call made it valid. A Secret of
/// the token's id that is already there stays as it is: the server may add token Secrets,
/// not change Secrets.
///
/// # Errors
/// When the API refuses.
pub async fn provision_once(
    client: &dyn Client,
    token: &JoinToken,
    ttl: Duration,
    description: &str,
) -> Result<bool, Error> {
    let (id, _) = token.parts();
    let scope =
        ResourceScope::namespaced(GroupVersionResource::new("", "v1", "configmaps"), NAMESPACE);
    let target = scope.object(SEEN);
    let seen = match client.get(&target).await {
        Ok(object) => Some(object.decode::<serde_json::Value>()?),
        Err(status) if status.reason == Reason::NotFound => None,
        Err(status) => return Err(status.into()),
    };
    if seen
        .as_ref()
        .is_some_and(|map| map["data"].get(id).is_some())
    {
        return Ok(false);
    }
    let (_, body) = secret_of(token, Some(ttl), description)?;
    let options = WriteOptions::default();
    let made = match client.create(&secrets(), body, &options).await {
        Ok(_) => true,
        Err(status) if status.reason == Reason::AlreadyExists => false,
        Err(status) => return Err(status.into()),
    };
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    if seen.is_some() {
        let patch = json!({"data": {id: now.to_string()}}).to_string();
        client.patch(&target, Patch::merge(patch), &options).await?;
    } else {
        let body = json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {"name": SEEN, "namespace": NAMESPACE},
            "data": {id: now.to_string()},
        });
        client
            .create(&scope, Bytes::from(body.to_string()), &options)
            .await?;
    }
    Ok(made)
}

/// A new token: 6 and 16 characters of `[a-z0-9]`, each drawn uniformly.
fn generate() -> Result<String, Error> {
    const ALPHABET: &[u8; 36] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let mut token = String::with_capacity(23);
    while token.len() < 23 {
        if token.len() == 6 {
            token.push('.');
        }
        let [byte] = v8s_crypto::random::bytes::<1>().map_err(|_| "no randomness")?;
        // 252 is the largest multiple of 36 a byte can hold.
        if byte < 252 {
            token.push(char::from(ALPHABET[usize::from(byte % 36)]));
        }
    }
    Ok(token)
}

fn parse_ttl(text: &str) -> Result<Option<Duration>, String> {
    if text == "0" {
        return Ok(None);
    }
    let unit = match text.as_bytes().last() {
        Some(b's') => 1,
        Some(b'm') => 60,
        Some(b'h') => 3600,
        Some(b'd') => 86400,
        _ => return Err("expected a number followed by s, m, h or d".to_owned()),
    };
    let count: u64 = text[..text.len() - 1]
        .parse()
        .map_err(|_| "expected a number followed by s, m, h or d")?;
    match count.checked_mul(unit) {
        Some(seconds) if seconds > 0 => Ok(Some(Duration::from_secs(seconds))),
        _ => Err("out of range".to_owned()),
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Ttl(Option<Duration>);

impl std::str::FromStr for Ttl {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        parse_ttl(text).map(Self)
    }
}

fn admin(kubeconfig: Option<PathBuf>) -> Result<HttpClient, Error> {
    let path = kubeconfig
        .or_else(|| std::env::var_os("KUBECONFIG").map(PathBuf::from))
        .unwrap_or_else(|| Path::new(crate::flags::DATA_DIR).join("admin.kubeconfig"));
    Ok(HttpClient::new(load_kubeconfig(&path, None)?)?)
}

/// Writes `contents` to a new file at `out` that only its owner reads, or prints them.
pub fn hand_out(out: Option<&Path>, contents: &str) -> Result<(), Error> {
    if let Some(path) = out {
        return write_new_secret(path, contents);
    }
    print!("{contents}");
    Ok(())
}

/// Writes a new file only its owner reads.
pub fn write_new_secret(path: &Path, contents: &str) -> Result<(), Error> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(file.write_all(contents.as_bytes())?)
}

/// A new token file: a token, the nodes it is for and the authority of its cluster.
fn token_file(nodes: Option<&TokenNodes>, pin: Option<&CaPin>) -> Result<String, Error> {
    let mut contents = generate()?;
    if let Some(nodes) = nodes {
        contents.push_str(&format!(" {nodes}"));
    }
    if let Some(pin) = pin {
        contents.push_str(&format!(" {pin}"));
    }
    contents.push('\n');
    // Reads the names as whoever is given the file does.
    JoinToken::parse(&contents).map_err(|e| exit::unusable(format!("--node-name: {e}")))?;
    Ok(contents)
}

async fn create(args: impl Iterator<Item = String>) -> Result<(), Error> {
    let mut names = Vec::new();
    let (mut kubeconfig, mut ttl, mut description) = (None, Ttl(Some(DEFAULT_TTL)), String::new());
    let (mut out, mut join_command, mut server) = (None::<PathBuf>, false, None);
    flags::parse(args, |flag| {
        match flag.name() {
            "kubeconfig" => kubeconfig = Some(flag.value()?.into()),
            "ttl" => ttl = flag.parse()?,
            "node-name" => names.push(flag.value()?),
            "description" => description = flag.value()?,
            "out" => out = Some(flag.value()?.into()),
            "print-join-command" => join_command = flag.switch()?,
            "server" => server = Some(flag.value()?),
            _ => return Err(flag.unknown()),
        }
        Ok(())
    })?;
    let client = admin(kubeconfig)?;
    let trust = client.trust();
    let authority = trust
        .certificates()
        .first()
        .ok_or("the kubeconfig names no certificate authority")?;
    let pin = CaPin::of(authority)?;
    let nodes = (!names.is_empty()).then_some(TokenNodes::Only(names));
    let contents = token_file(nodes.as_ref(), Some(&pin))?;
    let token = JoinToken::parse(&contents).map_err(|e| format!("generated token: {e}"))?;
    provision(&client, &token, ttl.0, &description).await?;

    let file = match &out {
        Some(path) => {
            write_new_secret(path, &contents)?;
            path.display().to_string()
        }
        None => {
            print!("{contents}");
            "<file holding the line above>".to_owned()
        }
    };
    if join_command {
        let server = server.unwrap_or_else(|| client.server().to_string());
        println!("vibernetes agent --server={server} --token-file={file}");
    }
    Ok(())
}

/// Makes a token file from nothing but, when named, the cluster's authority.
fn generate_file(args: impl Iterator<Item = String>) -> Result<(), Error> {
    let (mut ca_file, mut out) = (None::<PathBuf>, None::<PathBuf>);
    let (mut names, mut any) = (Vec::new(), false);
    flags::parse(args, |flag| {
        match flag.name() {
            "node-name" => names.push(flag.value()?),
            "any-node" => any = flag.switch()?,
            "ca-file" => ca_file = Some(flag.value()?.into()),
            "out" => out = Some(flag.value()?.into()),
            _ => return Err(flag.unknown()),
        }
        Ok(())
    })?;
    if any != names.is_empty() {
        return Err(FlagError::Incomplete(
            "say which node the token is for: either --node-name=<name> or --any-node",
        )
        .into());
    }
    let nodes = if any {
        TokenNodes::Any
    } else {
        TokenNodes::Only(names)
    };
    let pin = ca_file.as_deref().map(pin_of).transpose()?;
    let contents = token_file(Some(&nodes), pin.as_ref())?;
    hand_out(out.as_deref(), &contents)
}

#[derive(Deserialize)]
struct Stored {
    #[serde(default)]
    data: std::collections::BTreeMap<String, String>,
}

impl Stored {
    fn text(&self, key: &str) -> String {
        self.data
            .get(key)
            .and_then(|value| STANDARD.decode(value).ok())
            .and_then(|value| String::from_utf8(value).ok())
            .unwrap_or_default()
    }
}

async fn list(args: impl Iterator<Item = String>) -> Result<(), Error> {
    let client = admin(kubeconfig_only(args)?)?;
    let options = ListOptions {
        field_selector: Some(format!("type={SECRET_TYPE}")),
        ..ListOptions::default()
    };
    let tokens = client.list(&secrets(), &options).await?;
    println!("{:<8} {:<22} {:<16} DESCRIPTION", "ID", "EXPIRES", "NODES");
    for token in &tokens.items {
        let stored: Stored = token.decode()?;
        let expires = match stored.text("expiration") {
            expires if expires.is_empty() => "never".to_owned(),
            expires => expires,
        };
        let nodes = match stored.text(NODE_NAMES_KEY) {
            nodes if stored.data.contains_key(NODE_NAMES_KEY) => nodes,
            _ => "any".to_owned(),
        };
        println!(
            "{:<8} {:<22} {:<16} {}",
            stored.text("token-id"),
            expires,
            nodes,
            stored.text("description")
        );
    }
    Ok(())
}

fn kubeconfig_only(args: impl Iterator<Item = String>) -> Result<Option<PathBuf>, FlagError> {
    let mut kubeconfig = None;
    flags::parse(args, |flag| {
        match flag.name() {
            "kubeconfig" => kubeconfig = Some(flag.value()?.into()),
            _ => return Err(flag.unknown()),
        }
        Ok(())
    })?;
    Ok(kubeconfig)
}

async fn delete(mut args: impl Iterator<Item = String>) -> Result<(), Error> {
    let id = flags::argument(&mut args, "which token? give its id")?;
    let well_formed = id.len() == 6
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
    if !well_formed {
        // The id only: whoever pastes a whole token here does not get it echoed.
        return Err("a token id is the six characters before the dot".into());
    }
    let client = admin(kubeconfig_only(args)?)?;
    let name = format!("{NAME_PREFIX}{id}");
    let target = secrets().object(&*name);
    client.delete(&target, &DeleteOptions::default()).await?;
    println!("token {id} deleted");
    Ok(())
}

fn pin_of(ca_file: &Path) -> Result<CaPin, Error> {
    let pem = std::fs::read(ca_file).map_err(|e| format!("{}: {e}", ca_file.display()))?;
    let certificates = certificates_from_pem(&pem, ca_file)?;
    let authority = certificates.first().ok_or("no certificate")?;
    Ok(CaPin::of(authority)?)
}

fn ca_hash(args: impl Iterator<Item = String>) -> Result<(), Error> {
    let mut file = None::<PathBuf>;
    flags::parse(args, |flag| {
        match flag.name() {
            "ca-file" => file = Some(flag.value()?.into()),
            _ => return Err(flag.unknown()),
        }
        Ok(())
    })?;
    let file = file.ok_or(FlagError::Incomplete("--ca-file is required"))?;
    println!("{}", pin_of(&file)?);
    Ok(())
}

pub fn main(mut args: impl Iterator<Item = String>) -> Result<(), Error> {
    let command = flags::command(&mut args)?;
    let runtime = || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
    };
    match command.as_str() {
        "create" => runtime()?.block_on(create(args)),
        "generate" => generate_file(args),
        "list" => runtime()?.block_on(list(args)),
        "delete" => runtime()?.block_on(delete(args)),
        "ca-hash" => ca_hash(args),
        _ => Err(FlagError::Command(command).into()),
    }
}

#[cfg(test)]
mod tests {
    use v8s_api::client::fake::FakeClient;

    use super::*;

    #[test]
    fn generated_tokens_are_bootstrap_tokens() {
        let first = generate().unwrap();
        assert!(!JoinToken::parse(&first).unwrap().is_guessable());
        assert_ne!(first, generate().unwrap());
    }

    #[test]
    fn a_token_file_says_which_nodes_it_is_for() {
        let only = TokenNodes::Only(vec!["n1".to_owned(), "n2".to_owned()]);
        for nodes in [None, Some(TokenNodes::Any), Some(only)] {
            let contents = token_file(nodes.as_ref(), None).unwrap();
            assert_eq!(JoinToken::parse(&contents).unwrap().nodes, nodes);
        }
        for bad in ["", "n1,", "N1", "n 1"] {
            let nodes = TokenNodes::Only(vec![bad.to_owned()]);
            assert!(token_file(Some(&nodes), None).is_err(), "{bad:?}");
        }
        let generated = |args: &[&str]| generate_file(args.iter().map(ToString::to_string));
        assert!(generated(&[]).is_err());
        assert!(generated(&["--any-node", "--node-name=n1"]).is_err());
    }

    #[tokio::test]
    async fn the_secret_of_a_token_for_a_node_names_it() {
        let client = FakeClient::new();
        let token = JoinToken::parse("abcdef.0123456789abcdef node=n1,n2").unwrap();
        provision(&client, &token, None, "").await.unwrap();
        let target = secrets().object("bootstrap-token-abcdef");
        let stored: Stored = client.get(&target).await.unwrap().decode().unwrap();
        assert_eq!(stored.text(NODE_NAMES_KEY), "n1,n2");
    }

    #[test]
    fn durations() {
        assert_eq!(parse_ttl("0"), Ok(None));
        assert_eq!(parse_ttl("90s"), Ok(Some(Duration::from_secs(90))));
        assert_eq!(parse_ttl("30m"), Ok(Some(Duration::from_secs(1800))));
        assert_eq!(parse_ttl("24h"), Ok(Some(DEFAULT_TTL)));
        assert_eq!(parse_ttl("7d"), Ok(Some(Duration::from_secs(7 * 86400))));
        for bad in ["", "h", "24", "-1h", "0h", "1.5h", "99999999999999999999d"] {
            assert!(parse_ttl(bad).is_err(), "{bad}");
        }
    }

    #[tokio::test]
    async fn a_provisioned_token_is_a_bootstrap_token_secret() {
        let client = FakeClient::new();
        let token = JoinToken::parse("abcdef.0123456789abcdef").unwrap();
        provision(&client, &token, Some(DEFAULT_TTL), "for tests")
            .await
            .unwrap();
        let read = |object: v8s_api::client::Object| -> (serde_json::Value, Stored) {
            (object.decode().unwrap(), object.decode().unwrap())
        };
        let target = secrets().object("bootstrap-token-abcdef");
        let (secret, stored) = read(client.get(&target).await.unwrap());
        assert_eq!(secret["type"], SECRET_TYPE);
        assert_eq!(stored.text("token-id"), "abcdef");
        assert_eq!(stored.text("token-secret"), "0123456789abcdef");
        assert_eq!(stored.text("usage-bootstrap-authentication"), "true");
        assert_eq!(stored.text("description"), "for tests");
        let expires: Timestamp = stored.text("expiration").parse().unwrap();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let left = expires.as_second() - i64::try_from(now).unwrap();
        assert!((86300..=86400).contains(&left), "{left}");

        // Provisioned again, as at every start of a server, it is replaced.
        let renewed = JoinToken::parse("abcdef.fedcba9876543210").unwrap();
        provision(&client, &renewed, None, "").await.unwrap();
        let (_, stored) = read(client.get(&target).await.unwrap());
        assert_eq!(stored.text("token-secret"), "fedcba9876543210");
        assert_eq!(stored.text("expiration"), "");
    }

    #[tokio::test]
    async fn a_token_file_token_is_made_valid_once() {
        let client = FakeClient::new();
        let token = JoinToken::parse("abcdef.0123456789abcdef").unwrap();
        assert!(
            provision_once(&client, &token, DEFAULT_TTL, "")
                .await
                .unwrap()
        );
        let target = secrets().object("bootstrap-token-abcdef");
        let first = client.get(&target).await.unwrap().bytes;

        // The next start leaves it as it is, and does not bring it back once it is gone.
        assert!(
            !provision_once(&client, &token, DEFAULT_TTL, "")
                .await
                .unwrap()
        );
        assert_eq!(client.get(&target).await.unwrap().bytes, first);
        client
            .delete(&target, &DeleteOptions::default())
            .await
            .unwrap();
        assert!(
            !provision_once(&client, &token, DEFAULT_TTL, "")
                .await
                .unwrap()
        );
        assert!(client.get(&target).await.is_err());

        // A new token in the file is another token.
        let other = JoinToken::parse("ghijkl.0123456789abcdef").unwrap();
        assert!(
            provision_once(&client, &other, DEFAULT_TTL, "")
                .await
                .unwrap()
        );
    }
}
