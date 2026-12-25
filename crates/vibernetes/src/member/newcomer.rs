//! A server that was let in and is to become a voting member. It may ask for that within
//! the hour after it was let in; when that did not suffice it asks to be let in again,
//! with the same id and key, for as long as it takes.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use tracing::{info, warn};
use v8s_apiserver::pki::write_private;
use v8s_consensus::net::{ADMISSION, Net};
use v8s_consensus::tls::Tls;
use v8s_consensus::{Identity, KeyPin, Node, cluster};

use super::{Credential, Error, JOINING, KNOWN, decode_welcome};

/// How long it is tried before what stands in the way is told, and tried again.
const ATTEMPT: Duration = Duration::from_secs(300);

pub(super) struct Newcomer {
    pub(super) dir: PathBuf,
    pub(super) identity: Identity,
    pub(super) key: KeyPin,
    pub(super) advertise: String,
    pub(super) seed: String,
    /// Read again for each time the server asks to be let in.
    pub(super) token: Option<PathBuf>,
    pub(super) node: Node,
    pub(super) net: Arc<Net<Tls>>,
}

/// What the configuration this server holds says of it.
#[derive(PartialEq)]
enum Role {
    Unknown,
    Learner,
    Voter,
}

impl Newcomer {
    async fn role(&self) -> Role {
        let status = self.node.status().await;
        let own = status.and_then(|status| {
            let own = status.membership.members.get(&self.identity.node);
            own.map(|own| own.voter)
        });
        match own {
            Some(true) => Role::Voter,
            Some(false) => Role::Learner,
            None => Role::Unknown,
        }
    }

    /// Whether the members still take this server's request to be added: the file that
    /// says it is joining is as old as its being let in.
    fn is_let_in(&self) -> bool {
        let since = std::fs::metadata(self.dir.join(JOINING)).and_then(|file| file.modified());
        since.is_ok_and(|since| {
            let age = SystemTime::now().duration_since(since);
            age.is_ok_and(|age| age < ADMISSION)
        })
    }

    async fn ask_again(&self) -> Result<(), Error> {
        let token = self
            .token
            .as_deref()
            .ok_or("it was started without --join-token-file")?;
        let answer = Credential::load(token, &self.dir)?
            .ask(&self.seed, self.identity.node, self.key)
            .await?;
        let (cluster, members, _) =
            decode_welcome(&answer).ok_or("malformed answer to the join")?;
        if cluster != self.identity.cluster {
            return Err(format!(
                "{} belongs to another control plane than the one this server joined; join it \
                 with an empty data directory",
                self.seed
            )
            .into());
        }
        self.net.know(&members);
        write_private(&self.dir.join(KNOWN), &members.to_bytes())?;
        write_private(&self.dir.join(JOINING), self.seed.as_bytes())?;
        info!(seed = %self.seed, "let into the cluster again");
        Ok(())
    }

    /// Whether the token is one that lets this server in as often as it asks.
    fn may_ask_again(&self) -> bool {
        let token = self.token.as_deref();
        token.is_some_and(|token| {
            matches!(
                Credential::load(token, &self.dir),
                Ok(Credential::Standing(_))
            )
        })
    }

    /// Returns once this server votes.
    pub(super) async fn become_voter(&self) {
        let seeds = [self.seed.clone()];
        let mut failed = false;
        loop {
            // The removal of a member ends the word of every token before its hour is over.
            if (!self.is_let_in() || (failed && self.may_ask_again()))
                && self.role().await == Role::Unknown
                && let Err(error) = self.ask_again().await
            {
                warn!(
                    %error,
                    "this server was let in, did not become a member in time and is not let in \
                     again; put a new join token (`vibernetes member token` on a \
                     member) into the file of --join-token-file, which is read again"
                );
            }
            let id = self.identity.node;
            let asked = cluster::join(&*self.net, id, &self.advertise, self.key, &seeds, ATTEMPT);
            let Err(error) = asked.await else { break };
            if self.role().await == Role::Voter {
                break;
            }
            warn!(%error, "not a voting member yet; trying again");
            failed = true;
        }
        for done in [JOINING, KNOWN] {
            let _ = std::fs::remove_file(self.dir.join(done));
        }
        info!("joined the cluster as a voting member");
    }
}
