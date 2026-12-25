//! A server's `--agent-token-file`: standing tokens nodes join with, declared outside the
//! cluster. The file is the only place they are managed in: what it holds is accepted,
//! what it no longer holds is not.

use std::path::{Path, PathBuf};
use std::time::Duration;

use tracing::{info, warn};
use v8s_api::time::Time;
use v8s_apiserver::authn::{AgentToken, AgentTokens};
use v8s_apiserver::pki::read_private;
use v8s_apiserver::pki::retired::{Retired, of_secret};
use v8s_client::{JoinToken, TokenNodes};
use v8s_crypto::cert::{CaPin, TrustBundle};

use crate::Error;

/// How soon a change of the file holds.
const CHECK: Duration = Duration::from_secs(10);
/// Why a token is not taken from a file.
pub const GUESSABLE: &str = "the secret of a token in it can be guessed: only a token that \
                             `vibernetes token generate` made is safe";

pub struct AgentTokenFile {
    path: PathBuf,
    until: Option<Time>,
    tokens: Vec<JoinToken>,
    retired: Retired,
    accepted: AgentTokens,
}

/// The tokens of a file: any number, each followed by the nodes it is for and optionally
/// by the hash of the cluster's certificate authority, as in the token file of a node.
fn parse(text: &str) -> Result<Vec<JoinToken>, String> {
    let mut entries: Vec<String> = Vec::new();
    for word in text.split_ascii_whitespace() {
        match entries.last_mut() {
            Some(entry) if JoinToken::is_continuation(word) => {
                entry.push(' ');
                entry.push_str(word);
            }
            _ => entries.push(word.to_owned()),
        }
    }
    if entries.is_empty() {
        return Err("it is empty".to_owned());
    }
    let tokens: Vec<_> = entries
        .iter()
        .map(|entry| JoinToken::parse(entry))
        .collect::<Result<_, _>>()?;
    if tokens.iter().any(JoinToken::is_guessable) {
        return Err(GUESSABLE.to_owned());
    }
    if let Some(token) = tokens.iter().find(|token| token.nodes.is_none()) {
        return Err(format!(
            "it does not say which node the token {} is for: write node=<name> after it, or \
             node=* to let any machine join under any free name with it",
            token.parts().0
        ));
    }
    Ok(tokens)
}

fn read(path: &Path) -> Result<Vec<JoinToken>, Error> {
    let named = |reason: &str| format!("{}: {reason}", path.display());
    let bytes = read_private(path)?.ok_or_else(|| named("no such file"))?;
    let text = std::str::from_utf8(&bytes).map_err(|_| named("not text"))?;
    Ok(parse(text).map_err(|reason| named(&reason))?)
}

/// What the cluster remembers of a token that was in use.
pub fn digest(token: &JoinToken) -> String {
    of_secret(token.parts().1.as_bytes())
}

/// The digests of the tokens in the file at `path`; none while it cannot be read.
pub fn digests(path: &Path) -> Vec<String> {
    let tokens = read(path).unwrap_or_default();
    tokens.iter().map(digest).collect()
}

impl AgentTokenFile {
    /// Takes the tokens of the file at `path` as valid until `until`, without an end when
    /// there is none.
    ///
    /// # Errors
    /// When the file is missing, open to others, empty or holds anything else.
    pub fn open(path: PathBuf, until: Option<Time>) -> Result<Self, Error> {
        let tokens = read(&path).map_err(|error| format!("--agent-token-file: {error}"))?;
        let file = Self {
            path,
            until,
            tokens,
            retired: Retired::default(),
            accepted: AgentTokens::default(),
        };
        file.accept();
        Ok(file)
    }

    /// Takes nothing that `retired` lists, now or when the file changes.
    ///
    /// # Errors
    /// When the file holds such a token.
    pub fn without(mut self, retired: Retired) -> Result<Self, Error> {
        self.retired = retired;
        self.read()?;
        Ok(self)
    }

    fn read(&self) -> Result<Vec<JoinToken>, Error> {
        let tokens = read(&self.path)?;
        for token in &tokens {
            self.retired.check(&digest(token), &self.path)?;
        }
        Ok(tokens)
    }

    pub fn accepted(&self) -> AgentTokens {
        self.accepted.clone()
    }

    fn accept(&self) {
        let declared = |token| {
            let (id, secret) = JoinToken::parts(token);
            let nodes = token.nodes.as_ref().and_then(TokenNodes::names);
            AgentToken { id, secret, nodes }
        };
        let tokens: Vec<_> = self.tokens.iter().map(declared).collect();
        self.accepted.accept(&tokens, self.until);
    }

    /// Says when nodes that take a hash from this file will not trust this cluster.
    fn check_pins(&self, authorities: &TrustBundle) {
        let trusted = |pin: &CaPin| authorities.certificates().iter().any(|ca| pin.matches(ca));
        for token in &self.tokens {
            if token.pin.as_ref().is_some_and(|pin| !trusted(pin)) {
                warn!(
                    id = token.parts().0,
                    file = %self.path.display(),
                    "the hash after this token is not the one of the cluster's certificate \
                     authority: nodes that are given both do not join"
                );
            }
        }
    }

    /// Accepts what the file holds as it changes, and nothing while it cannot be read.
    pub async fn follow(mut self, authorities: &TrustBundle) {
        self.check_pins(authorities);
        let mut readable = true;
        loop {
            tokio::time::sleep(CHECK).await;
            match self.read() {
                Ok(tokens) if readable && tokens == self.tokens => continue,
                Ok(tokens) => {
                    self.tokens = tokens;
                    readable = true;
                    info!(
                        count = self.tokens.len(),
                        "the standing tokens nodes join with changed"
                    );
                    self.check_pins(authorities);
                }
                Err(_) if !readable => continue,
                Err(error) => {
                    self.tokens.clear();
                    readable = false;
                    warn!(%error, "no standing token lets a node join until the file is there");
                }
            }
            self.accept();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;
    use std::time::SystemTime;

    use v8s_apiserver::authn::TokenAuthenticator;

    use super::*;

    const ONE: &str = "abcdef.q7x2m9k4w8r5t1zp node=n1";
    const TWO: &str = "ghijkl.zk0v3t8a5wq1y6ne node=*";

    #[test]
    fn a_file_holds_one_token_or_several_and_nothing_else() {
        let pin = format!("sha384:{}", "0a".repeat(48));
        assert_eq!(parse(ONE).unwrap().len(), 1);
        let both = parse(&format!("{ONE} {pin}\n{TWO}\n{pin}\n")).unwrap();
        assert_eq!(both.len(), 2);
        assert!(both.iter().all(|token| token.pin.is_some()));
        for bad in [
            "",
            " \n",
            &pin,
            &format!("{ONE} x"),
            &format!("{ONE} {pin} {pin}"),
            "abcdef.0123456789abcdef",
            &format!("{ONE}\nabcdef.aaaaaaaaaaaaaaaa node=n1"),
            // Nobody gets a token for every name by leaving the name out.
            "abcdef.q7x2m9k4w8r5t1zp",
            &format!("abcdef.q7x2m9k4w8r5t1zp {pin}\n{TWO}"),
        ] {
            let error = parse(bad).unwrap_err();
            assert!(!error.contains("q7x2m9k4w8r5t1zp"), "{error}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_file_decides_which_tokens_are_accepted() {
        let path = std::env::temp_dir().join(format!("v8s-agent-token-{}", std::process::id()));
        let missing = AgentTokenFile::open(path.clone(), None).err().unwrap();
        assert!(missing.to_string().starts_with("--agent-token-file: "));
        let put = |text: &str, mode| {
            std::fs::write(&path, text).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        put("\n", 0o600);
        assert!(AgentTokenFile::open(path.clone(), None).is_err());
        put(ONE, 0o644);
        assert!(AgentTokenFile::open(path.clone(), None).is_err());
        put(ONE, 0o600);
        let pki = path.with_extension("pki");
        Retired::write(&pki, digests(&path)).unwrap();
        let retired = Retired::read(&pki).unwrap();
        std::fs::remove_dir_all(&pki).unwrap();
        let file = AgentTokenFile::open(path.clone(), None).unwrap();
        let refused = file.without(retired).err().unwrap().to_string();
        assert!(refused.contains(&path.display().to_string()), "{refused}");
        let file = AgentTokenFile::open(path.clone(), None).unwrap();
        let accepted = file.accepted();
        let accepts = |token: &str| {
            let token = token.split(' ').next().unwrap();
            let user = accepted.authenticate_token(token, SystemTime::now());
            user.unwrap().is_some()
        };
        assert!(accepts(ONE) && !accepts(TWO));
        let changes = async {
            put(&format!("{ONE}\n{TWO}\n"), 0o600);
            tokio::time::sleep(CHECK * 2).await;
            assert!(accepts(ONE) && accepts(TWO));
            put(TWO, 0o600);
            tokio::time::sleep(CHECK * 2).await;
            assert!(!accepts(ONE) && accepts(TWO));
            std::fs::remove_file(&path).unwrap();
            tokio::time::sleep(CHECK * 2).await;
            assert!(!accepts(TWO));
            put(TWO, 0o600);
            tokio::time::sleep(CHECK * 2).await;
            assert!(accepts(TWO));
        };
        let authorities = TrustBundle::new([]).unwrap();
        tokio::select! {
            () = file.follow(&authorities) => {}
            () = changes => {}
        }
        std::fs::remove_file(&path).unwrap();
    }
}
