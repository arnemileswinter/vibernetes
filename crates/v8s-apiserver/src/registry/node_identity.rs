//! Which keys a node name belongs to: what makes a node certificate revocable.
//!
//! Every certificate that says `system:node:<name>` or `system:node-network:<name>`, and
//! every one a node serves with, counts only while the record of that name holds its key.
//! The first client certificate issued for a name puts the key there; from then on the
//! node itself adds keys as it renews, and nobody else gets a certificate for the name
//! until an operator allows it. The names of the servers of the control plane are kept
//! here too, with everything the servers are reached under.
//!
//! A record is no object of the API: no role, however wide, reads or changes one. It is
//! part of the replicated state, so every server decides alike, and a snapshot has it.

mod withdrawal;

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use v8s_api::meta::validation::is_dns1123_subdomain;
use v8s_api::status::Status;
use v8s_store::{Expect, Op, Range, Store, TxnError};

pub use self::withdrawal::{Withdrawal, withdrawn};
use super::{Registry, now, store_error};
use crate::authn::LookupError;
pub use crate::authz::node::{NODE_NETWORK_USER_PREFIX, NODE_USER_PREFIX};

const PREFIX: &[u8] = b"vibernetes/node/";
/// Keys a node holds at once in one role. A renewal adds one, and the one before it goes
/// when its certificate has expired, or when there are more than this.
const KEYS_PER_ROLE: usize = 8;
/// Names of which nothing was recorded that machines may take within [`NEW_FOR`] with
/// tokens for any name. Whoever has such a token could otherwise take names without end.
const MAX_NEW: usize = 256;
const NEW_FOR: i64 = 24 * 3600;
/// How long a record is kept at least after an operator changed it, in seconds: as long as
/// the longest token lives that it says has ended.
const CHANGE_KEPT: i64 = 366 * 24 * 3600;
/// Records dropped at most when a name is taken: more than one, so that they grow fewer.
const DROPPED_AT_ONCE: usize = 16;
/// Attempts at a change that others make at the same time.
const ATTEMPTS: u32 = 20;
const RETRY: Duration = Duration::from_millis(50);
/// Records written in one transaction when all are.
const BATCH: usize = 512;

/// What a certificate over a key lets its holder be.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum KeyRole {
    /// `system:node:<name>` towards the API server.
    Client,
    /// `system:node-network:<name>` towards the API server.
    Network,
    /// The node's own endpoint.
    Serving,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum State {
    /// The next machine that may join under the name gets it.
    #[default]
    Open,
    /// The name belongs to the keys of the record.
    Bound,
    /// Nobody is this node.
    Revoked,
    /// The node of a control-plane server: it is part of the server's process and has no
    /// client certificate.
    Server,
}

impl State {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Bound => "bound",
            Self::Revoked => "revoked",
            Self::Server => "server",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Key {
    role: KeyRole,
    /// Hexadecimal SHA-384 of the public key.
    pin: String,
    /// When the last certificate issued for it ends, in seconds since the epoch.
    until: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Record {
    state: State,
    /// Those of the holder, in the state [`State::Bound`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    keys: Vec<Key>,
    /// The host names and addresses in the holder's last serving certificate.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    serves: Vec<String>,
    /// What a server is reached under, in the state [`State::Server`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    names: Vec<String>,
    /// The same of a server that asked for a name another machine holds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    claim: Option<Vec<String>>,
    /// The pin of the key the server that has the name, or asked for it, made to serve
    /// its node with.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    serving: Option<String>,
    /// The [`ServerNode::member`] of the same server.
    #[serde(default)]
    member: u64,
    /// When an operator last took the name from its holder. What was asked for or issued
    /// up to then is the former holder's.
    #[serde(default)]
    since: i64,
    /// When a machine took the name, of which nothing was recorded, with a token for any;
    /// zero when it came by it otherwise.
    #[serde(default)]
    taken: i64,
}

/// A request for a certificate over a key, as far as the name's record decides it.
#[derive(Debug, Clone, Copy)]
pub struct KeyRequest<'a> {
    pub node: &'a str,
    pub role: KeyRole,
    /// SHA-384 of the public key.
    pub pin: &'a [u8],
    /// Whether the node itself asks, with a certificate it has.
    pub by_node: bool,
    /// When it was asked for, in seconds since the epoch.
    pub asked: i64,
    /// Whether the token it was asked for with is for certain nodes, this one among them.
    pub named: bool,
    /// The host names and addresses the certificate is to name.
    pub dns_names: &'a [String],
    pub ip_addresses: &'a [IpAddr],
}

/// Why a name's record refuses a certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    /// In CamelCase, for a condition.
    pub reason: &'static str,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// Nothing is recorded of the name: the first client certificate binds it.
    Unknown,
    /// The key is one of the node's, or may become one.
    Fits,
    Refused(Refusal),
}

/// A server of the control plane, as it claims the node name of its machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerNode {
    /// Every name and address it is reached under.
    pub names: Vec<String>,
    /// SHA-384 of the public key its node serves with.
    pub serving: [u8; 48],
    /// Its id among the servers of a replicated control plane; zero for one that runs
    /// alone.
    pub member: u64,
}

/// What became of a server's claim on its node name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Claim {
    Held,
    /// Another machine has joined under the name, or it is revoked. The claim is
    /// recorded; allowing the name gives it to the server. Or it is the name of another
    /// server that is a member, which keeps it.
    Taken,
}

/// Why an operator's change was not made.
#[derive(Debug, thiserror::Error)]
pub enum ChangeError {
    #[error("{0:?} is not a valid node name")]
    InvalidName(String),
    #[error(
        "{0:?} is the node of a control-plane server and has no identity but the server's: \
         remove the server with `vibernetes member remove`"
    )]
    Server(String),
    #[error("nothing is recorded of node {0:?}")]
    Unknown(String),
    #[error(
        "node {0:?} is revoked, or its record cannot be read: to forget it would give the name \
         free. If that is wanted, run `vibernetes node allow {0}`"
    )]
    NotFree(String),
    #[error("node {0:?} is registered: run `kubectl delete node {0}` first")]
    Registered(String),
    #[error("{}", .0.message)]
    Store(Status),
}

/// The record of one name, for a listing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listed {
    pub name: String,
    /// `None` when the record cannot be read: the name is nobody's then, until it is
    /// allowed or revoked.
    pub state: Option<State>,
    /// A server waits for the name.
    pub claimed: bool,
    /// Whether there is a Node object of the name.
    pub registered: bool,
    /// The keys of its client certificates, shortened.
    pub keys: Vec<String>,
    /// When an operator last revoked or allowed it, in seconds since the epoch.
    pub since: Option<i64>,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn valid_name(name: &str) -> bool {
    is_dns1123_subdomain(name).is_empty()
}

fn key_of(name: &str) -> Vec<u8> {
    [PREFIX, name.as_bytes()].concat()
}

fn not_joined(node: &str) -> Verdict {
    Verdict::Refused(Refusal {
        reason: "NodeNotJoined",
        message: format!("no machine has joined as node {node:?}"),
    })
}

impl Record {
    fn holds(&self, role: KeyRole, pin: &str) -> bool {
        self.keys
            .iter()
            .any(|key| key.role == role && key.pin == pin)
    }

    /// What was asked for before the name changed hands is not for the new holder. The
    /// clock counts whole seconds: in the one of the change, only who was the node before
    /// it is refused.
    fn is_outdated(&self, request: &KeyRequest<'_>) -> bool {
        self.since != 0
            && (request.asked < self.since || (request.by_node && request.asked == self.since))
    }

    fn verdict(&self, request: &KeyRequest<'_>) -> Verdict {
        let node = request.node;
        let refused = |reason, message| Verdict::Refused(Refusal { reason, message });
        match self.state {
            State::Revoked => refused(
                "NodeRevoked",
                format!(
                    "node {node:?} is revoked: it gets no certificate until an administrator \
                     runs `vibernetes node allow {node}` on a server"
                ),
            ),
            State::Server => refused(
                "NodeIsServer",
                format!(
                    "{node:?} is the node of a control-plane server: no other machine joins \
                     under its name. If that server was removed for good, `vibernetes node \
                     allow {node}` on another one frees the name"
                ),
            ),
            State::Open | State::Bound if self.is_outdated(request) => refused(
                "RequestOutdated",
                format!("asked for before node {node:?} was given to another machine"),
            ),
            State::Open if request.role == KeyRole::Client && !request.by_node => Verdict::Fits,
            State::Open => not_joined(node),
            State::Bound => {
                let first = request.role != KeyRole::Client
                    && !self.keys.iter().any(|key| key.role == request.role);
                if request.by_node || first || self.holds(request.role, &hex(request.pin)) {
                    return Verdict::Fits;
                }
                refused(
                    "NodeKeyMismatch",
                    format!(
                        "node {node:?} belongs to another key: another machine has joined under \
                         the name, or this one has lost the key it joined with. To give the name \
                         to the machine that asks now, run `vibernetes node allow {node}` on a \
                         server and join again"
                    ),
                )
            }
        }
    }

    /// Records the key of a certificate that ends at `until`.
    fn bind(&mut self, request: &KeyRequest<'_>, until: i64, now: i64) {
        if self.state == State::Open {
            self.keys.clear();
            self.serves.clear();
            self.state = State::Bound;
        }
        if request.role == KeyRole::Serving {
            let addresses = request.ip_addresses.iter().map(ToString::to_string);
            self.serves = request.dns_names.iter().cloned().chain(addresses).collect();
        }
        let (role, pin) = (request.role, hex(request.pin));
        let mut until = until;
        self.keys.retain(|key| {
            let same = key.role == role && key.pin == pin;
            if same {
                until = until.max(key.until);
            }
            !same && key.until >= now
        });
        let held = self.keys.iter().filter(|key| key.role == role).count();
        if held >= KEYS_PER_ROLE
            && let Some(oldest) = self.keys.iter().position(|key| key.role == role)
        {
            self.keys.remove(oldest);
        }
        self.keys.push(Key { role, pin, until });
    }
}

/// The records of all node names, in the registry's store.
#[derive(Clone, Copy)]
pub struct NodeIdentities<'a>(&'a Registry);

impl Registry {
    #[must_use]
    pub fn node_identities(&self) -> NodeIdentities<'_> {
        NodeIdentities(self)
    }
}

fn parse(name: &str, bytes: &[u8]) -> Result<Record, LookupError> {
    serde_json::from_slice(bytes)
        .map_err(|error| LookupError(format!("the record of node {name:?}: {error}")))
}

/// What to make of a record that cannot be read when its name is changed.
#[derive(Clone, Copy)]
enum Unreadable {
    Refuse,
    /// The change goes on as if there were none.
    Replace,
}

/// A name a node can have and its record, or why that cannot be read.
type Recorded = (String, Result<Record, LookupError>);

/// The records of all names a node can have.
fn all(store: &Store) -> Result<Vec<Recorded>, LookupError> {
    let page = store
        .range(Range {
            prefix: PREFIX,
            after: None,
            revision: None,
            limit: 0,
        })
        .map_err(|error| LookupError(format!("the records of nodes: {error}")))?;
    let records = page.items.iter().filter_map(|item| {
        let name = name_in(&item.key)?;
        Some((name.to_owned(), parse(name, &item.value.bytes)))
    });
    Ok(records.collect())
}

/// Whether the record says nothing but that the name is a server's. One that an operator
/// took from another machine before says of that one's tokens that they have ended.
fn is_only_a_servers(record: &Record, member: u64) -> bool {
    record.state == State::Server && record.member == member && record.since == 0
}

/// The record of a name that the server `member` goes by no more; `None` when the server
/// neither has the name nor waits for it.
fn given_up(record: Record, member: u64) -> Option<Record> {
    if record.member != member {
        return None;
    }
    if record.state == State::Server {
        return Some(Record {
            state: State::Revoked,
            since: now().unix(),
            ..Record::default()
        });
    }
    record.claim.is_some().then_some(Record {
        claim: None,
        serving: None,
        member: 0,
        ..record
    })
}

fn too_many(node: &str) -> Verdict {
    Verdict::Refused(Refusal {
        reason: "TooManyNewNodes",
        message: format!(
            "{MAX_NEW} machines have joined under new names within a day, with tokens for any \
             name. `vibernetes node allow {node}` on a server lets this one in all the same, \
             and a token made with `--node-name` is not limited so. If `vibernetes node list` \
             has names that are not yours, a join token was misused: delete it"
        ),
    })
}

/// The node name whose record has this key.
fn name_in(key: &[u8]) -> Option<&str> {
    let name = std::str::from_utf8(key.strip_prefix(PREFIX)?).ok()?;
    valid_name(name).then_some(name)
}

impl NodeIdentities<'_> {
    fn record(&self, name: &str) -> Result<Option<Record>, LookupError> {
        match self.0.store().get(&key_of(name)) {
            Some(value) => parse(name, &value.bytes).map(Some),
            None => Ok(None),
        }
    }

    fn is_registered(&self, name: &str) -> bool {
        self.0.stored("", "nodes", "", name).is_some()
    }

    /// Whether no other machine may take a name of which nothing is recorded with a token
    /// for any. Whether the names that were taken are those of Nodes does not matter: a
    /// machine that joined makes its own.
    fn is_full(&self) -> Result<bool, LookupError> {
        let since = now().unix() - NEW_FOR;
        let mut records = all(self.0.store())?;
        records.retain(|(_, record)| {
            let record = record.as_ref();
            record.is_ok_and(|record| record.state == State::Bound && record.taken > since)
        });
        Ok(records.len() >= MAX_NEW)
    }

    /// Drops records that say nothing any more: every certificate has ended, there is no
    /// Node, and the name does not count as a new one, which one with a certificate for
    /// minutes would otherwise soon not do. Where nodes come and go under ever new names
    /// the records would only grow.
    async fn drop_ended(&self) -> Result<(), Status> {
        let now = now().unix();
        let ended = |record: &Record| {
            record.state == State::Bound
                && record.keys.iter().all(|key| key.until < now)
                && record.taken <= now - NEW_FOR
                && record.since < now - CHANGE_KEPT
        };
        let records = all(self.0.store()).map_err(Status::internal_error)?;
        let names = records
            .into_iter()
            .filter(|(name, record)| record.as_ref().is_ok_and(ended) && !self.is_registered(name))
            .map(|(name, _)| name);
        for name in names.take(DROPPED_AT_ONCE) {
            self.drop_if(&name, ended).await?;
        }
        Ok(())
    }

    /// Whether `pin` is a key of the node in that role now. A name without a record has
    /// no key.
    ///
    /// # Errors
    /// When the record cannot be read; the key then counts for nothing.
    pub fn holds(&self, node: &str, role: KeyRole, pin: &[u8]) -> Result<bool, LookupError> {
        let record = self.record(node)?;
        Ok(record
            .is_some_and(|record| record.state == State::Bound && record.holds(role, &hex(pin))))
    }

    /// Whether a certificate over `pin`, issued by the kubelet authority for `node`, is
    /// shown by the node itself: it is one of its keys, or the one that the server whose
    /// node it is made for it.
    ///
    /// # Errors
    /// When the record cannot be read.
    pub fn serves(&self, node: &str, pin: &[u8]) -> Result<bool, LookupError> {
        let record = self.record(node)?;
        Ok(record.is_some_and(|record| match record.state {
            State::Server => record.serving.as_deref() == Some(&*hex(pin)),
            State::Bound => record.holds(KeyRole::Serving, &hex(pin)),
            State::Open | State::Revoked => false,
        }))
    }

    /// The host names and addresses in the last serving certificate the node has, while
    /// that is valid.
    ///
    /// # Errors
    /// When the record cannot be read.
    pub fn serves_under(&self, node: &str) -> Result<Vec<String>, LookupError> {
        let now = now().unix();
        let serves = |record: &Record| {
            let mut keys = record.keys.iter();
            record.state == State::Bound
                && keys.any(|key| key.role == KeyRole::Serving && key.until >= now)
        };
        let record = self.record(node)?.filter(serves);
        Ok(record.map(|record| record.serves).unwrap_or_default())
    }

    /// Whether what a machine was given as this node at `issued` no longer counts, be it
    /// a token or a request it has open.
    ///
    /// # Errors
    /// When the record cannot be read.
    pub fn is_withdrawn(&self, node: &str, issued: i64) -> Result<bool, LookupError> {
        let record = self.record(node)?;
        Ok(record.is_some_and(|record| {
            record.state == State::Revoked || (record.since != 0 && issued <= record.since)
        }))
    }

    /// What the record says of a request, changing nothing.
    ///
    /// # Errors
    /// When the record cannot be read.
    pub fn check(&self, request: &KeyRequest<'_>) -> Result<Verdict, LookupError> {
        Ok(match self.record(request.node)? {
            Some(record) => record.verdict(request),
            None if !request.named && self.is_full()? => too_many(request.node),
            None => Verdict::Unknown,
        })
    }

    /// The names and addresses of every server of the control plane that has started,
    /// and of those that wait for their node's name. Of a record that cannot be read it is
    /// the name alone.
    ///
    /// # Errors
    /// When the store cannot be read.
    pub fn server_names(&self) -> Result<Vec<String>, LookupError> {
        let mut names = BTreeSet::new();
        for (name, record) in all(self.0.store())? {
            let Ok(record) = record else {
                names.insert(name);
                continue;
            };
            if record.state == State::Server {
                names.insert(name);
            }
            names.extend(record.names);
            names.extend(record.claim.into_iter().flatten());
        }
        Ok(names.into_iter().collect())
    }

    /// # Errors
    /// When the store cannot be read.
    pub fn list(&self) -> Result<Vec<Listed>, LookupError> {
        let listed = |(name, record): (String, Result<Record, LookupError>)| {
            let registered = self.is_registered(&name);
            let Ok(record) = record else {
                return Listed {
                    name,
                    state: None,
                    claimed: false,
                    registered,
                    keys: Vec::new(),
                    since: None,
                };
            };
            let bound = record.state == State::Bound;
            let keys = record.keys.iter();
            Listed {
                name,
                state: Some(record.state),
                claimed: record.claim.is_some(),
                registered,
                keys: keys
                    .filter(|key| bound && key.role == KeyRole::Client)
                    .map(|key| key.pin.chars().take(16).collect())
                    .collect(),
                since: (record.since != 0).then_some(record.since),
            }
        };
        Ok(all(self.0.store())?.into_iter().map(listed).collect())
    }

    /// Changes the record of a name as `change` says, which sees the current one and is
    /// asked again when another server was faster. `None` leaves it as it is.
    async fn change<T>(
        &self,
        name: &str,
        unreadable: Unreadable,
        change: impl Fn(Option<Record>) -> (Option<Record>, T),
    ) -> Result<T, Status> {
        let key = key_of(name);
        let mut attempt = 0;
        loop {
            // A server that follows, or that led until a moment ago, may be behind.
            self.0.linearize().await?;
            let stored = self.0.store().get(&key);
            let expect = match &stored {
                Some(value) => Expect::ModRevision(value.mod_revision),
                None => Expect::Absent,
            };
            let record = match (
                stored.map(|value| parse(name, &value.bytes)).transpose(),
                unreadable,
            ) {
                (Ok(record), _) => record,
                (Err(_), Unreadable::Replace) => None,
                (Err(error), Unreadable::Refuse) => return Err(Status::internal_error(error)),
            };
            let (changed, outcome) = change(record);
            let Some(changed) = changed else {
                return Ok(outcome);
            };
            let put = Op::Put {
                key: key.clone().into(),
                value: serde_json::to_vec(&changed)
                    .map_err(Status::internal_error)?
                    .into(),
                revision_at: None,
                expect,
                ttl: None,
            };
            match self.0.commit(vec![put]).await {
                Ok(_) => return Ok(outcome),
                Err(TxnError::Conflict { .. }) if attempt < ATTEMPTS => {
                    attempt += 1;
                    tokio::time::sleep(RETRY).await;
                }
                Err(error) => return Err(store_error(&error)),
            }
        }
    }

    /// Drops the record of a name for as long as `may` says that it may go. Whoever
    /// changes it at the same time is first, and it stays.
    async fn drop_if(&self, name: &str, may: impl Fn(&Record) -> bool) -> Result<(), Status> {
        self.0.linearize().await?;
        let key = key_of(name);
        let Some(stored) = self.0.store().get(&key) else {
            return Ok(());
        };
        if !parse(name, &stored.bytes).is_ok_and(|record| may(&record)) {
            return Ok(());
        }
        let delete = Op::Delete {
            key: key.into(),
            last: None,
            revision_at: None,
            expect: Expect::ModRevision(stored.mod_revision),
        };
        match self.0.commit(vec![delete]).await {
            Ok(_) | Err(TxnError::Conflict { .. }) => Ok(()),
            Err(error) => Err(store_error(&error)),
        }
    }

    /// Records the key of a request whose certificate, valid until `until`, is issued
    /// next. Once this returns [`Verdict::Fits`], every server accepts the certificate,
    /// and none gives the name to another key.
    ///
    /// # Errors
    /// When the record cannot be read or written; no certificate may be issued then.
    pub async fn bind(&self, request: &KeyRequest<'_>, until: i64) -> Result<Verdict, Status> {
        if !valid_name(request.node) {
            return Ok(Verdict::Refused(Refusal {
                reason: "InvalidNodeName",
                message: format!("{:?} is not a valid node name", request.node),
            }));
        }
        let known = self.record(request.node).map_err(Status::internal_error)?;
        let is_new = known.is_none();
        let full = is_new && !request.named && self.is_full().map_err(Status::internal_error)?;
        if is_new && let Err(error) = self.drop_ended().await {
            tracing::warn!(%error, "cannot drop the records of nodes that are gone");
        }
        self.change(request.node, Unreadable::Refuse, |record| {
            if record.is_none() && request.role != KeyRole::Client {
                return (None, not_joined(request.node));
            }
            if record.is_none() && full {
                return (None, too_many(request.node));
            }
            // The first key binds a name of which nothing is recorded, whoever asks.
            let verdict = record
                .as_ref()
                .map_or(Verdict::Fits, |record| record.verdict(request));
            if verdict != Verdict::Fits {
                return (None, verdict);
            }
            let now = now().unix();
            let mut record = record.unwrap_or_else(|| Record {
                taken: if request.named { 0 } else { now },
                ..Record::default()
            });
            record.bind(request, until, now);
            (Some(record), Verdict::Fits)
        })
        .await
    }

    /// Makes `name` the node name of a server. It stays the server's while the server is
    /// down. Of a name the server had before nothing is recorded any more, so that nobody
    /// joins under it while its Node is there; one that an operator had given to the server
    /// is revoked, so that what its earlier holder has stays worth nothing. Nor does the
    /// server wait for another name any more. `servers` as for [`NodeIdentities::allow`].
    ///
    /// # Errors
    /// When a record cannot be read or written.
    pub async fn claim(
        &self,
        name: &str,
        server: &ServerNode,
        servers: &BTreeSet<u64>,
    ) -> Result<Claim, Status> {
        let claim = self.take(name, server, servers).await?;
        if claim == Claim::Held {
            for (other, record) in all(self.0.store()).map_err(Status::internal_error)? {
                let given_up = |record| given_up(record, server.member);
                let goes = |record: &Record| is_only_a_servers(record, server.member);
                if other == name {
                    continue;
                }
                if record.as_ref().is_ok_and(goes) {
                    self.drop_if(&other, goes).await?;
                } else if record.is_ok_and(|record| given_up(record).is_some()) {
                    let change = |record: Option<Record>| (record.and_then(given_up), ());
                    self.change(&other, Unreadable::Refuse, change).await?;
                }
            }
        }
        Ok(claim)
    }

    async fn take(
        &self,
        name: &str,
        server: &ServerNode,
        servers: &BTreeSet<u64>,
    ) -> Result<Claim, Status> {
        self.change(name, Unreadable::Refuse, |record| {
            let before = record.clone();
            let mut record = record.unwrap_or_default();
            if record.state == State::Server
                && record.member != server.member
                && servers.contains(&record.member)
            {
                return (None, Claim::Taken);
            }
            record.serving = Some(hex(&server.serving));
            record.member = server.member;
            let claim = match record.state {
                State::Open | State::Server => {
                    record.state = State::Server;
                    record.claim = None;
                    record.names.clone_from(&server.names);
                    Claim::Held
                }
                State::Bound | State::Revoked => {
                    record.claim = Some(server.names.clone());
                    Claim::Taken
                }
            };
            let record = Some(record);
            ((record != before).then_some(record).flatten(), claim)
        })
        .await
    }

    /// Ends the identity of a node on every server: its certificates, those it serves
    /// with included, and the tokens of its pods.
    ///
    /// # Errors
    /// When the name is no node name or a server's, or the record cannot be written.
    pub async fn revoke(&self, name: &str) -> Result<(), ChangeError> {
        if !valid_name(name) {
            return Err(ChangeError::InvalidName(name.to_owned()));
        }
        self.change(name, Unreadable::Replace, |record| {
            let mut record = record.unwrap_or_default();
            if record.state == State::Server {
                return (None, Err(ChangeError::Server(name.to_owned())));
            }
            record.state = State::Revoked;
            record.keys.clear();
            record.serves.clear();
            record.since = now().unix();
            (Some(record), Ok(()))
        })
        .await
        .map_err(ChangeError::Store)?
    }

    /// Gives a name free: the next machine that may join gets it, or the server that
    /// waits for it. Returns the state the name is in afterwards. `servers` are the
    /// [`ServerNode::member`]s of the control plane now; none of them loses its name.
    ///
    /// # Errors
    /// When the name is no node name or the server's of a member, or the record cannot be
    /// written.
    pub async fn allow(&self, name: &str, servers: &BTreeSet<u64>) -> Result<State, ChangeError> {
        if !valid_name(name) {
            return Err(ChangeError::InvalidName(name.to_owned()));
        }
        self.change(name, Unreadable::Replace, |record| {
            let record = record.unwrap_or_default();
            if record.state == State::Server && servers.contains(&record.member) {
                return (None, Err(ChangeError::Server(name.to_owned())));
            }
            let mut allowed = Record {
                since: now().unix(),
                ..Record::default()
            };
            if let Some(names) = record.claim {
                allowed.state = State::Server;
                allowed.names = names;
                allowed.serving = record.serving;
                allowed.member = record.member;
            }
            let state = allowed.state;
            (Some(allowed), Ok(state))
        })
        .await
        .map_err(ChangeError::Store)?
    }

    /// Drops what is recorded of a name under which no Node is registered: its holder is
    /// not that node any more, and the next machine that joins under the name gets it.
    /// Tokens of pods that ran there may count again, so there must be no such pods.
    /// `servers` as for [`NodeIdentities::allow`].
    ///
    /// # Errors
    /// When there is no such record, the name is a member's, revoked or that of a
    /// registered Node, or the record cannot be deleted.
    pub async fn forget(&self, name: &str, servers: &BTreeSet<u64>) -> Result<(), ChangeError> {
        if !valid_name(name) {
            return Err(ChangeError::InvalidName(name.to_owned()));
        }
        self.0.linearize().await.map_err(ChangeError::Store)?;
        let key = key_of(name);
        let Some(stored) = self.0.store().get(&key) else {
            return Err(ChangeError::Unknown(name.to_owned()));
        };
        match parse(name, &stored.bytes) {
            Ok(record) if record.state == State::Server && servers.contains(&record.member) => {
                return Err(ChangeError::Server(name.to_owned()));
            }
            Ok(record) if record.state != State::Revoked => {}
            _ => return Err(ChangeError::NotFree(name.to_owned())),
        }
        if self.is_registered(name) {
            return Err(ChangeError::Registered(name.to_owned()));
        }
        let delete = Op::Delete {
            key: key.into(),
            last: None,
            revision_at: None,
            expect: Expect::ModRevision(stored.mod_revision),
        };
        let deleted = self.0.commit(vec![delete]).await;
        deleted.map_err(|error| ChangeError::Store(store_error(&error)))?;
        Ok(())
    }

    /// Opens every bound name, for a control plane that starts with new authorities:
    /// every node joins it anew. What is revoked, or a server's, stays so. A record that
    /// cannot be read may have said either, so its name is revoked; what is recorded of
    /// anything but a node name is dropped. Nothing else writes the records meanwhile.
    ///
    /// # Errors
    /// When the records cannot be read or written.
    pub async fn start_over(&self) -> Result<(), Status> {
        let page = self
            .0
            .store()
            .range(Range {
                prefix: PREFIX,
                after: None,
                revision: None,
                limit: 0,
            })
            .map_err(Status::internal_error)?;
        let since = now().unix();
        let mut ops = Vec::new();
        for item in page.items {
            let Some(name) = name_in(&item.key) else {
                ops.push(Op::Delete {
                    key: item.key,
                    last: None,
                    revision_at: None,
                    expect: Expect::Any,
                });
                continue;
            };
            let state = match parse(name, &item.value.bytes).map(|record| record.state) {
                Ok(State::Revoked | State::Server) => continue,
                Ok(State::Open | State::Bound) => State::Open,
                Err(_) => State::Revoked,
            };
            let record = Record {
                state,
                since,
                ..Record::default()
            };
            ops.push(Op::Put {
                value: serde_json::to_vec(&record)
                    .map_err(Status::internal_error)?
                    .into(),
                key: item.key,
                revision_at: None,
                expect: Expect::Any,
                ttl: None,
            });
        }
        while !ops.is_empty() {
            let rest = ops.split_off(ops.len().min(BATCH));
            let batch = std::mem::replace(&mut ops, rest);
            self.0
                .commit(batch)
                .await
                .map_err(|error| store_error(&error))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use v8s_store::{Config, Memory};

    use super::*;

    type Pin = [u8; 48];

    const NOBODY: BTreeSet<u64> = BTreeSet::new();

    const ONE: &Pin = &[1; 48];
    const TWO: &Pin = &[2; 48];
    const THREE: &Pin = &[3; 48];

    fn server(names: &[&str], serving: &Pin) -> ServerNode {
        ServerNode {
            names: names.iter().map(|&name| name.to_owned()).collect(),
            serving: *serving,
            member: 7,
        }
    }

    fn registry() -> Registry {
        let config = Registry::store_config(Config::default());
        Registry::new(Store::open(Box::new(Memory::new()), config).unwrap())
    }

    fn joining<'a>(node: &'a str, pin: &'a Pin) -> KeyRequest<'a> {
        KeyRequest {
            node,
            role: KeyRole::Client,
            pin,
            by_node: false,
            asked: now().unix() + 1,
            named: false,
            dns_names: &[],
            ip_addresses: &[],
        }
    }

    fn renewing<'a>(node: &'a str, pin: &'a Pin) -> KeyRequest<'a> {
        KeyRequest {
            by_node: true,
            ..joining(node, pin)
        }
    }

    fn later() -> i64 {
        now().unix() + 3600
    }

    /// Asks for a certificate; the reason when it is refused.
    async fn refused(registry: &Registry, request: &KeyRequest<'_>) -> Option<&'static str> {
        let nodes = registry.node_identities();
        match nodes.bind(request, later()).await.unwrap() {
            Verdict::Refused(refusal) => Some(refusal.reason),
            Verdict::Fits => None,
            Verdict::Unknown => panic!("the name is still unknown"),
        }
    }

    #[tokio::test]
    async fn the_first_key_has_the_name_and_only_the_node_adds_another() {
        let registry = registry();
        let nodes = registry.node_identities();
        assert_eq!(nodes.check(&joining("n1", ONE)).unwrap(), Verdict::Unknown);
        assert!(!nodes.holds("n1", KeyRole::Client, ONE).unwrap());
        assert_eq!(refused(&registry, &joining("n1", ONE)).await, None);
        assert!(nodes.holds("n1", KeyRole::Client, ONE).unwrap());
        assert!(!nodes.holds("n1", KeyRole::Network, ONE).unwrap());
        assert!(!nodes.holds("n2", KeyRole::Client, ONE).unwrap());

        // Again with the same key, as a machine does whose certificate has expired.
        assert_eq!(refused(&registry, &joining("n1", ONE)).await, None);
        assert_eq!(
            refused(&registry, &joining("n1", TWO)).await,
            Some("NodeKeyMismatch")
        );
        assert!(!nodes.holds("n1", KeyRole::Client, TWO).unwrap());

        assert_eq!(refused(&registry, &renewing("n1", THREE)).await, None);
        assert!(nodes.holds("n1", KeyRole::Client, ONE).unwrap());
        assert!(nodes.holds("n1", KeyRole::Client, THREE).unwrap());
    }

    #[tokio::test]
    async fn the_other_roles_need_a_node_that_has_joined() {
        let registry = registry();
        let serving = KeyRequest {
            role: KeyRole::Serving,
            ..renewing("n1", TWO)
        };
        assert_eq!(refused(&registry, &serving).await, Some("NodeNotJoined"));
        assert_eq!(refused(&registry, &joining("n1", ONE)).await, None);
        assert_eq!(refused(&registry, &serving).await, None);
        let nodes = registry.node_identities();
        assert!(nodes.serves("n1", TWO).unwrap());
        assert!(!nodes.serves("n1", ONE).unwrap());
        assert!(!nodes.serves("n2", TWO).unwrap());
        assert!(!nodes.holds("n1", KeyRole::Client, TWO).unwrap());
    }

    #[tokio::test]
    async fn the_names_a_node_serves_under_are_those_of_its_last_certificate() {
        let registry = registry();
        let nodes = registry.node_identities();
        assert_eq!(refused(&registry, &joining("n1", ONE)).await, None);
        assert!(nodes.serves_under("n1").unwrap().is_empty());
        let names = ["n1".to_owned()];
        for address in ["10.0.0.1", "10.0.0.2"] {
            let serving = KeyRequest {
                role: KeyRole::Serving,
                dns_names: &names,
                ip_addresses: &[address.parse().unwrap()],
                ..renewing("n1", TWO)
            };
            assert_eq!(refused(&registry, &serving).await, None);
            assert_eq!(nodes.serves_under("n1").unwrap(), ["n1", address]);
        }
        // A renewal of the other kinds leaves them.
        assert_eq!(refused(&registry, &renewing("n1", THREE)).await, None);
        assert_eq!(nodes.serves_under("n1").unwrap(), ["n1", "10.0.0.2"]);
        nodes.revoke("n1").await.unwrap();
        assert!(nodes.serves_under("n1").unwrap().is_empty());
        nodes.allow("n1", &NOBODY).await.unwrap();
        assert_eq!(refused(&registry, &joining("n1", ONE)).await, None);
        assert!(nodes.serves_under("n1").unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_revoked_node_is_nobody_until_it_is_allowed() {
        let registry = registry();
        let nodes = registry.node_identities();
        assert_eq!(refused(&registry, &joining("n1", ONE)).await, None);
        assert!(!nodes.is_withdrawn("n1", now().unix()).unwrap());
        nodes.revoke("n1").await.unwrap();
        assert!(!nodes.holds("n1", KeyRole::Client, ONE).unwrap());
        assert!(nodes.is_withdrawn("n1", later()).unwrap());
        for request in [joining("n1", ONE), renewing("n1", ONE)] {
            assert_eq!(refused(&registry, &request).await, Some("NodeRevoked"));
        }

        assert_eq!(nodes.allow("n1", &NOBODY).await.unwrap(), State::Open);
        assert!(nodes.is_withdrawn("n1", now().unix() - 1).unwrap());
        assert!(!nodes.is_withdrawn("n1", later()).unwrap());
        // What the former machine left behind does not get the name back.
        let left = KeyRequest {
            asked: now().unix() - 10,
            ..joining("n1", ONE)
        };
        assert_eq!(refused(&registry, &left).await, Some("RequestOutdated"));
        assert_eq!(
            refused(&registry, &renewing("n1", ONE)).await,
            Some("NodeNotJoined")
        );
        assert_eq!(refused(&registry, &joining("n1", TWO)).await, None);
        assert_eq!(
            refused(&registry, &joining("n1", ONE)).await,
            Some("NodeKeyMismatch")
        );
    }

    #[tokio::test]
    async fn a_name_nobody_has_joined_under_can_be_revoked() {
        let registry = registry();
        registry.node_identities().revoke("n1").await.unwrap();
        assert_eq!(
            refused(&registry, &joining("n1", ONE)).await,
            Some("NodeRevoked")
        );
    }

    #[tokio::test]
    async fn a_servers_name_is_nobody_elses() {
        let registry = registry();
        let nodes = registry.node_identities();
        let first = server(&["10.0.0.1", "api.example"], ONE);
        assert_eq!(
            nodes.claim("s1", &first, &NOBODY).await.unwrap(),
            Claim::Held
        );
        assert_eq!(
            refused(&registry, &joining("s1", ONE)).await,
            Some("NodeIsServer")
        );
        let revoked = nodes.revoke("s1").await;
        assert!(matches!(revoked, Err(ChangeError::Server(_))));
        // Whoever signed a certificate for the server's node: only its own key is it.
        assert!(nodes.serves("s1", ONE).unwrap());
        assert!(!nodes.serves("s1", TWO).unwrap());
        assert_eq!(
            nodes.server_names().unwrap(),
            ["10.0.0.1", "api.example", "s1"]
        );
        // Started again, under another address and with another key.
        let again = server(&["api.example"], TWO);
        assert_eq!(
            nodes.claim("s1", &again, &NOBODY).await.unwrap(),
            Claim::Held
        );
        assert_eq!(nodes.server_names().unwrap(), ["api.example", "s1"]);
        assert!(nodes.serves("s1", TWO).unwrap());
        assert!(!nodes.serves("s1", ONE).unwrap());

        // It keeps the name for as long as it is a member.
        let kept = nodes.allow("s1", &BTreeSet::from([3, 7])).await;
        assert!(matches!(kept, Err(ChangeError::Server(_))));
        assert!(nodes.serves("s1", TWO).unwrap());
        let others = BTreeSet::from([3]);
        assert_eq!(nodes.allow("s1", &others).await.unwrap(), State::Open);
        assert!(nodes.server_names().unwrap().is_empty());
        assert!(!nodes.serves("s1", TWO).unwrap());
    }

    #[tokio::test]
    async fn two_servers_do_not_take_one_name_from_each_other() {
        let registry = registry();
        let nodes = registry.node_identities();
        let first = server(&["10.0.0.1"], ONE);
        let second = ServerNode {
            member: 8,
            ..server(&["10.0.0.2"], TWO)
        };
        let servers = BTreeSet::from([7, 8]);
        let claim = nodes.claim("s1", &first, &servers).await;
        assert_eq!(claim.unwrap(), Claim::Held);
        let claim = nodes.claim("s1", &second, &servers).await;
        assert_eq!(claim.unwrap(), Claim::Taken);
        assert!(nodes.serves("s1", ONE).unwrap());
        assert!(!nodes.serves("s1", TWO).unwrap());
        // One that takes the place of a server that was removed has its name.
        let claim = nodes.claim("s1", &second, &BTreeSet::from([8])).await;
        assert_eq!(claim.unwrap(), Claim::Held);
        assert!(nodes.serves("s1", TWO).unwrap());
    }

    #[tokio::test]
    async fn a_server_with_a_new_name_gives_the_old_one_up() {
        let registry = registry();
        let nodes = registry.node_identities();
        let (own, other) = (server(&["10.0.0.1"], ONE), server(&["10.0.0.2"], TWO));
        let other = ServerNode { member: 8, ..other };
        assert_eq!(
            nodes.claim("old", &own, &NOBODY).await.unwrap(),
            Claim::Held
        );
        assert_eq!(
            nodes.claim("s2", &other, &NOBODY).await.unwrap(),
            Claim::Held
        );
        assert_eq!(refused(&registry, &joining("taken", ONE)).await, None);

        // As long as it does not have the new one, it keeps the old one.
        assert_eq!(
            nodes.claim("taken", &own, &NOBODY).await.unwrap(),
            Claim::Taken
        );
        assert!(nodes.serves("old", ONE).unwrap());

        assert_eq!(
            nodes.claim("new", &own, &NOBODY).await.unwrap(),
            Claim::Held
        );
        assert_eq!(
            nodes.server_names().unwrap(),
            ["10.0.0.1", "10.0.0.2", "new", "s2"]
        );
        // Not open: whoever asks for it is told apart by whether there is a Node.
        assert!(nodes.record("old").unwrap().is_none());
        let asked = nodes.check(&joining("old", THREE)).unwrap();
        assert_eq!(asked, Verdict::Unknown);
        // Nor does a name it waited for become its own later.
        assert!(nodes.holds("taken", KeyRole::Client, ONE).unwrap());
        let allowed = nodes.allow("taken", &BTreeSet::from([7, 8])).await;
        assert_eq!(allowed.unwrap(), State::Open);

        // What the machine has that lost the name to the server does not count again.
        assert_eq!(refused(&registry, &joining("given", ONE)).await, None);
        assert_eq!(
            nodes.claim("given", &own, &NOBODY).await.unwrap(),
            Claim::Taken
        );
        nodes.allow("given", &NOBODY).await.unwrap();
        assert_eq!(
            nodes.claim("given", &own, &NOBODY).await.unwrap(),
            Claim::Held
        );
        assert_eq!(
            nodes.claim("new", &own, &NOBODY).await.unwrap(),
            Claim::Held
        );
        assert!(nodes.is_withdrawn("given", now().unix()).unwrap());
        assert_eq!(
            refused(&registry, &joining("given", THREE)).await,
            Some("NodeRevoked")
        );
    }

    #[tokio::test]
    async fn a_servers_node_without_a_recorded_key_is_not_believed() {
        let registry = registry();
        let put = Op::Put {
            key: key_of("s1").into(),
            value: br#"{"state":"server","names":["10.0.0.1"],"since":0}"#
                .to_vec()
                .into(),
            revision_at: None,
            expect: Expect::Any,
            ttl: None,
        };
        registry.commit(vec![put]).await.unwrap();
        let nodes = registry.node_identities();
        assert_eq!(nodes.server_names().unwrap(), ["10.0.0.1", "s1"]);
        assert!(!nodes.serves("s1", ONE).unwrap());
        let own = server(&["10.0.0.1"], ONE);
        assert_eq!(nodes.claim("s1", &own, &NOBODY).await.unwrap(), Claim::Held);
        assert!(nodes.serves("s1", ONE).unwrap());
    }

    #[tokio::test]
    async fn a_server_gets_a_taken_name_when_it_is_allowed() {
        let registry = registry();
        let nodes = registry.node_identities();
        assert_eq!(refused(&registry, &joining("s2", ONE)).await, None);
        let serving = KeyRequest {
            role: KeyRole::Serving,
            ..renewing("s2", TWO)
        };
        assert_eq!(refused(&registry, &serving).await, None);
        let own = server(&["10.0.0.2"], THREE);
        assert_eq!(
            nodes.claim("s2", &own, &NOBODY).await.unwrap(),
            Claim::Taken
        );
        assert!(nodes.holds("s2", KeyRole::Client, ONE).unwrap());
        assert!(nodes.serves("s2", TWO).unwrap());
        assert!(!nodes.serves("s2", THREE).unwrap());
        assert_eq!(nodes.server_names().unwrap(), ["10.0.0.2"]);
        assert_eq!(
            nodes.allow("s2", &BTreeSet::from([7])).await.unwrap(),
            State::Server
        );
        assert!(!nodes.holds("s2", KeyRole::Client, ONE).unwrap());
        assert!(nodes.serves("s2", THREE).unwrap());
        assert_eq!(nodes.claim("s2", &own, &NOBODY).await.unwrap(), Claim::Held);
        // The machine that had the name does not pass for the server's node.
        assert!(!nodes.serves("s2", TWO).unwrap());
        assert!(nodes.serves("s2", THREE).unwrap());
    }

    #[tokio::test]
    async fn keys_are_dropped_when_expired_or_too_many() {
        let registry = registry();
        let nodes = registry.node_identities();
        let ended = now().unix() - 1;
        let bound = nodes.bind(&joining("n1", &[0; 48]), ended).await.unwrap();
        assert_eq!(bound, Verdict::Fits);
        for pin in 1..=9 {
            let pin = [pin; 48];
            assert_eq!(refused(&registry, &renewing("n1", &pin)).await, None);
        }
        let held = |pin: u8| nodes.holds("n1", KeyRole::Client, &[pin; 48]).unwrap();
        assert!(!held(0) && !held(1));
        assert!((2..=9).all(held));
    }

    async fn damage(registry: &Registry, name: &str) {
        let put = Op::Put {
            key: key_of(name).into(),
            value: b"{".to_vec().into(),
            revision_at: None,
            expect: Expect::Any,
            ttl: None,
        };
        registry.commit(vec![put]).await.unwrap();
    }

    async fn write(registry: &Registry, name: &str, record: &Record) {
        let put = Op::Put {
            key: key_of(name).into(),
            value: serde_json::to_vec(record).unwrap().into(),
            revision_at: None,
            expect: Expect::Any,
            ttl: None,
        };
        registry.commit(vec![put]).await.unwrap();
    }

    /// Registers the Node `name`, or deletes it.
    async fn register(registry: &Registry, name: &str, there: bool) {
        let nodes = registry.catalog().served("", "nodes").unwrap();
        let key = nodes.key(None, name);
        let op = if there {
            Op::Put {
                key,
                value: b"{}".to_vec().into(),
                revision_at: None,
                expect: Expect::Any,
                ttl: None,
            }
        } else {
            Op::Delete {
                key,
                last: None,
                revision_at: None,
                expect: Expect::Any,
            }
        };
        registry.commit(vec![op]).await.unwrap();
    }

    #[tokio::test]
    async fn new_names_are_not_taken_without_end() {
        let registry = registry();
        let nodes = registry.node_identities();
        for n in 0..MAX_NEW {
            let name = format!("p{n}");
            assert_eq!(refused(&registry, &joining(&name, ONE)).await, None);
        }
        let full = Some("TooManyNewNodes");
        assert_eq!(refused(&registry, &joining("n1", ONE)).await, full);
        let checked = nodes.check(&joining("n1", ONE)).unwrap();
        assert!(matches!(checked, Verdict::Refused(_)));
        // To call itself a Node makes no room for another one.
        for name in ["p0", "p1"] {
            register(&registry, name, true).await;
        }
        assert_eq!(refused(&registry, &joining("n1", ONE)).await, full);

        // Who has a name keeps and renews it. What an operator allowed, or made a token
        // for by name, is let in.
        assert_eq!(refused(&registry, &renewing("p0", TWO)).await, None);
        nodes.allow("n2", &NOBODY).await.unwrap();
        assert_eq!(refused(&registry, &joining("n2", ONE)).await, None);
        let named = KeyRequest {
            named: true,
            ..joining("n3", ONE)
        };
        assert_eq!(nodes.check(&named).unwrap(), Verdict::Unknown);
        assert_eq!(refused(&registry, &named).await, None);
        assert_eq!(refused(&registry, &joining("n1", ONE)).await, full);

        // One that is forgotten makes room for one, and so does one of yesterday.
        nodes.forget("p2", &NOBODY).await.unwrap();
        assert_eq!(refused(&registry, &joining("n1", ONE)).await, None);
        assert_eq!(refused(&registry, &joining("n4", ONE)).await, full);
        let mut earlier = nodes.record("p3").unwrap().unwrap();
        earlier.taken -= NEW_FOR;
        write(&registry, "p3", &earlier).await;
        assert_eq!(refused(&registry, &joining("n4", ONE)).await, None);
        assert_eq!(refused(&registry, &joining("n5", ONE)).await, full);
    }

    #[tokio::test]
    async fn a_node_that_is_gone_for_good_leaves_no_record() {
        let registry = registry();
        let nodes = registry.node_identities();
        register(&registry, "off", true).await;
        for name in ["gone", "off", "young", "changed", "brief"] {
            assert_eq!(refused(&registry, &joining(name, ONE)).await, None);
            let mut record = nodes.record(name).unwrap().unwrap();
            if name != "brief" {
                record.taken -= NEW_FOR;
            }
            if name != "young" {
                record.keys[0].until = now().unix() - 1;
            }
            if name == "changed" {
                record.since = now().unix() - 60;
            }
            write(&registry, name, &record).await;
        }
        nodes.revoke("revoked").await.unwrap();
        assert_eq!(refused(&registry, &joining("next", ONE)).await, None);
        let names: Vec<_> = states(&registry)
            .into_iter()
            .map(|(name, _)| name)
            .collect();
        assert_eq!(
            names,
            ["brief", "changed", "next", "off", "revoked", "young"]
        );
    }

    #[tokio::test]
    async fn only_a_name_that_is_nobodys_any_more_is_forgotten() {
        let registry = registry();
        let nodes = registry.node_identities();
        assert_eq!(refused(&registry, &joining("n1", ONE)).await, None);
        register(&registry, "n1", true).await;
        let kept = nodes.forget("n1", &NOBODY).await;
        assert!(matches!(kept, Err(ChangeError::Registered(_))));
        register(&registry, "n1", false).await;
        nodes.forget("n1", &NOBODY).await.unwrap();
        assert!(!nodes.holds("n1", KeyRole::Client, ONE).unwrap());
        assert_eq!(refused(&registry, &joining("n1", TWO)).await, None);

        nodes.revoke("n2").await.unwrap();
        damage(&registry, "n3").await;
        for name in ["n2", "n3"] {
            let kept = nodes.forget(name, &NOBODY).await;
            assert!(matches!(kept, Err(ChangeError::NotFree(_))), "{name}");
        }
        nodes.claim("s1", &server(&[], ONE), &NOBODY).await.unwrap();
        let kept = nodes.forget("s1", &BTreeSet::from([7])).await;
        assert!(matches!(kept, Err(ChangeError::Server(_))));
        nodes.forget("s1", &NOBODY).await.unwrap();
        let unknown = nodes.forget("s1", &NOBODY).await;
        assert!(matches!(unknown, Err(ChangeError::Unknown(_))));
    }

    fn states(registry: &Registry) -> Vec<(String, Option<State>)> {
        let listed = registry.node_identities().list().unwrap();
        listed.into_iter().map(|n| (n.name, n.state)).collect()
    }

    #[tokio::test]
    async fn an_unreadable_record_holds_up_nobody_else() {
        let registry = registry();
        let nodes = registry.node_identities();
        let own = server(&["10.0.0.1"], ONE);
        nodes.claim("s1", &own, &NOBODY).await.unwrap();
        for name in ["n1", "n2"] {
            damage(&registry, name).await;
        }
        // What was under the name before stays kept from the others.
        assert_eq!(
            nodes.server_names().unwrap(),
            ["10.0.0.1", "n1", "n2", "s1"]
        );
        assert_eq!(
            states(&registry),
            [
                ("n1".to_owned(), None),
                ("n2".to_owned(), None),
                ("s1".to_owned(), Some(State::Server)),
            ]
        );
        // An operator decides whose the name is.
        nodes.revoke("n1").await.unwrap();
        assert_eq!(
            refused(&registry, &joining("n1", ONE)).await,
            Some("NodeRevoked")
        );
        assert_eq!(nodes.allow("n2", &NOBODY).await.unwrap(), State::Open);
        assert_eq!(refused(&registry, &joining("n2", ONE)).await, None);
    }

    #[tokio::test]
    async fn new_authorities_start_over_whatever_the_records_say() {
        let registry = registry();
        damage(&registry, "n1").await;
        for junk in ["", "N 1", "\u{1b}[2J"] {
            damage(&registry, junk).await;
        }
        for n in 0..BATCH {
            let record = Record {
                state: State::Bound,
                ..Record::default()
            };
            write(&registry, &format!("p{n}"), &record).await;
        }
        registry.node_identities().start_over().await.unwrap();
        let states = states(&registry);
        assert_eq!(states.len(), 1 + BATCH);
        assert_eq!(states[0], ("n1".to_owned(), Some(State::Revoked)));
        let mut others = states[1..].iter();
        assert!(others.all(|(_, state)| *state == Some(State::Open)));
        let left = registry.store().range(Range {
            prefix: PREFIX,
            ..Range::default()
        });
        assert_eq!(left.unwrap().items.len(), states.len());
    }

    #[tokio::test]
    async fn an_unreadable_record_lets_nobody_in() {
        let registry = registry();
        damage(&registry, "n1").await;
        let nodes = registry.node_identities();
        assert!(nodes.holds("n1", KeyRole::Client, ONE).is_err());
        assert!(nodes.check(&joining("n1", ONE)).is_err());
        assert!(nodes.bind(&joining("n1", ONE), later()).await.is_err());
        assert!(nodes.is_withdrawn("n1", 0).is_err());
    }

    #[tokio::test]
    async fn names_that_are_no_node_names_are_refused() {
        let registry = registry();
        let nodes = registry.node_identities();
        for name in ["", "N1", "*.example.org", "n1/../n2", "a b"] {
            assert_eq!(
                refused(&registry, &joining(name, ONE)).await,
                Some("InvalidNodeName"),
                "{name:?}"
            );
            assert!(nodes.revoke(name).await.is_err());
            assert!(nodes.allow(name, &NOBODY).await.is_err());
            assert!(nodes.forget(name, &NOBODY).await.is_err());
        }
    }

    #[tokio::test]
    async fn new_authorities_open_the_bound_names_and_no_other() {
        let registry = registry();
        let nodes = registry.node_identities();
        assert_eq!(refused(&registry, &joining("n1", ONE)).await, None);
        nodes.revoke("n2").await.unwrap();
        let own = server(&["10.0.0.1"], ONE);
        nodes.claim("s1", &own, &NOBODY).await.unwrap();
        nodes.start_over().await.unwrap();
        assert_eq!(
            states(&registry),
            [
                ("n1".to_owned(), Some(State::Open)),
                ("n2".to_owned(), Some(State::Revoked)),
                ("s1".to_owned(), Some(State::Server)),
            ]
        );
    }
}
