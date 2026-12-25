//! Encryption at rest: which stored objects are sealed, and with what.
//!
//! Without a configuration Secrets are sealed with the server's own key and everything else
//! is stored in the clear. An `EncryptionConfiguration` names other resources and other
//! keys, in the file itself or with a key management service. Whatever the configuration
//! says, a sealed value that nothing configured opens is an error and never passed on, and
//! Secrets stay sealed unless the configuration names them and wants them in the clear.

mod config;
mod kms;
mod metrics;

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use bytes::Bytes;
use tracing::{info, warn};
use v8s_crypto::seal::{self, Keyring, Sealed, SealingKey};
use v8s_crypto::secret::{self, SecretFileError};
use v8s_crypto::{ct, digest};
use v8s_store::{Expect, Op, Range, SealError, Sealer, Store, TxnError};

use self::config::{Entry, LocalKey, Provider, Scope};
use self::kms::{KmsError, MAX_OPENED, Plugin, Wrapped};
use crate::registry::{Catalog, StorageClass};

pub use self::config::ConfigError;
pub use self::metrics::METRICS;

/// How often the file is looked at.
const RELOAD_INTERVAL: Duration = Duration::from_secs(60);
/// How often the keys in use are compared with those the store knows of.
const ASSESS_INTERVAL: Duration = Duration::from_secs(10);
/// How long plugins have to become healthy, at the start and at a reload.
const PLUGIN_PATIENCE: Duration = Duration::from_secs(30);
const PLUGIN_POLL: Duration = Duration::from_millis(100);
/// Where every server tells the others the wrapped data keys it seals with once it leads.
/// They unwrap them at once: an outage of the service after a change of leader then keeps
/// nobody from going on.
pub(crate) const DATA_KEYS: &str = "vibernetes/kms/";
/// Of the keys told, how many of the newest are unwrapped. The rest of what a plugin keeps
/// is for those that values are read with.
const MAX_LEARNED: usize = MAX_OPENED / 2;
const DATA_KEY_TTL: Duration = Duration::from_secs(3 * 60 * 60);
const DATA_KEYS_TOLD_AGAIN: Duration = Duration::from_secs(60 * 60);
/// Reservations of node ports: no resource, so no migration would ever seal them anew.
const NODE_PORTS: &[u8] = b"/core/servicenodeports/";
/// Under it, by plural and group, what defines the resources that are not built in.
const DEFINITIONS: &str = "/apiextensions.k8s.io/customresourcedefinitions/";

#[derive(Debug, thiserror::Error)]
pub enum EncryptionError {
    #[error("encryption provider configuration {0}")]
    Read(#[from] SecretFileError),
    #[error("encryption provider configuration {path}: {source}")]
    Config { path: PathBuf, source: ConfigError },
    #[error("key {name:?} of provider {kind}: {source}")]
    Key {
        kind: &'static str,
        name: String,
        source: seal::SealError,
    },
    #[error("the keys named {name:?} of provider {kind} differ for one resource")]
    AmbiguousKey { kind: &'static str, name: String },
    #[error("KMS provider {provider}: {source}")]
    Plugin {
        provider: String,
        source: std::io::Error,
    },
    #[error("{0}")]
    Unhealthy(String),
    #[error("not every stored value opens: {0}")]
    Store(TxnError),
}

/// Why a stored value does not open.
#[derive(Debug, thiserror::Error)]
enum OpenFailure {
    #[error("it is stored in the clear, and its resource has no identity provider")]
    Clear,
    #[error(
        "it is sealed with the key {0:?}, which neither the data directory nor the encryption \
         provider configuration of its resource holds"
    )]
    UnknownKey(String),
    #[error(
        "it is sealed with KMS provider {0:?}, which the encryption provider configuration does \
         not name for its resource"
    )]
    UnknownProvider(String),
    #[error(transparent)]
    Seal(#[from] seal::SealError),
    #[error(transparent)]
    Kms(#[from] KmsError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Writes {
    /// With the server's own key.
    Builtin,
    /// With the first key of the ring.
    Local,
    /// With the first plugin.
    Plugin,
    Clear,
}

#[derive(Clone)]
struct Rule {
    writes: Writes,
    ring: Option<Arc<Keyring>>,
    plugins: Vec<Arc<Plugin>>,
    /// Whether values stored in the clear are read.
    clear: bool,
    /// Whether values sealed with the server's own key are read.
    builtin: bool,
}

/// What seals and opens the values of one store.
pub struct Rules {
    /// By the key prefix they are for; the first that matches decides.
    rules: Vec<(Bytes, Rule)>,
    /// What the configuration names.
    scopes: Vec<Scope>,
    builtin: Arc<Keyring>,
    plugins: Vec<Arc<Plugin>>,
}

impl Rules {
    /// Secrets sealed with `builtin`, everything else in the clear.
    #[must_use]
    pub fn builtin(builtin: Arc<Keyring>) -> Self {
        let mut rules = Self {
            rules: Vec::new(),
            scopes: Vec::new(),
            builtin,
            plugins: Vec::new(),
        };
        rules.keep_sealed();
        rules
    }

    fn configured(entries: Vec<Entry>, builtin: Arc<Keyring>) -> Result<Self, EncryptionError> {
        let mut plugins = Vec::new();
        let mut scopes: Vec<(Scope, Vec<Source>)> = Vec::new();
        for entry in entries {
            let mut sources = Vec::with_capacity(entry.providers.len());
            for provider in entry.providers {
                sources.push(match provider {
                    Provider::Local { kind, keys } => Source::Local {
                        kind,
                        keys: keys.into(),
                    },
                    Provider::Identity => Source::Clear,
                    Provider::Plugin(settings) => {
                        let provider = settings.name.clone();
                        let plugin = Plugin::start(settings)
                            .map_err(|source| EncryptionError::Plugin { provider, source })?;
                        plugins.push(Arc::clone(&plugin));
                        Source::Plugin(plugin)
                    }
                });
            }
            for scope in entry.scopes {
                match scopes.iter_mut().find(|(known, _)| *known == scope) {
                    Some((_, known)) => known.extend(sources.iter().cloned()),
                    None => scopes.push((scope, sources.clone())),
                }
            }
        }
        // Single resources sort before groups, and groups before everything.
        scopes.sort_by(|(a, _), (b, _)| a.cmp(b));
        let mut rules = Vec::with_capacity(scopes.len() + 1);
        for (scope, sources) in &scopes {
            rules.push((prefix(scope), Rule::of(sources)?));
        }
        let mut rules = Self {
            rules,
            scopes: scopes.into_iter().map(|(scope, _)| scope).collect(),
            builtin,
            plugins,
        };
        rules.keep_sealed();
        Ok(rules)
    }

    /// What the configuration names and nothing in `store` can be: a name nobody reports
    /// leaves in the clear what it was to seal.
    fn unknown(&self, store: &Store) -> Vec<String> {
        let mut stored: Vec<Bytes> = Catalog::builtin()
            .iter()
            .map(|info| Bytes::copy_from_slice(info.resource_prefix().as_bytes()))
            .collect();
        let definitions = store.range(Range {
            prefix: DEFINITIONS.as_bytes(),
            ..Range::default()
        });
        for definition in definitions.into_iter().flat_map(|page| page.items) {
            let name = std::str::from_utf8(&definition.key[DEFINITIONS.len()..]);
            if let Some((resource, group)) = name.ok().and_then(|name| name.split_once('.')) {
                stored.push(prefix(&Scope::Resource {
                    group: group.to_owned(),
                    resource: resource.to_owned(),
                }));
            }
        }
        let names_nothing = |scope: &&Scope| {
            let named = prefix(scope);
            !stored.iter().any(|prefix| prefix.starts_with(&named))
        };
        let unknown = self.scopes.iter().filter(names_nothing);
        unknown.map(ToString::to_string).collect()
    }

    /// Sees to it that what is sealed by default stays readable, and that it stays sealed
    /// unless it was named to be stored in the clear.
    fn keep_sealed(&mut self) {
        for prefix in Catalog::builtin().prefixes(StorageClass::Sealed) {
            let covering = self.rules.iter().find(|(at, _)| prefix.starts_with(at));
            let mut rule = match covering {
                Some((_, rule)) => rule.clone(),
                None => Rule {
                    writes: Writes::Builtin,
                    ring: None,
                    plugins: Vec::new(),
                    clear: false,
                    builtin: true,
                },
            };
            let named = covering.is_some_and(|(at, _)| *at == prefix);
            rule.builtin = true;
            if rule.writes == Writes::Clear {
                let resource = String::from_utf8_lossy(&prefix);
                if named {
                    warn!(
                        %resource,
                        "the encryption provider configuration has them written in the clear"
                    );
                } else {
                    warn!(
                        %resource,
                        "kept sealed with the server's own key: a wildcard does not store them in \
                         the clear, only their own name does"
                    );
                    rule.writes = Writes::Builtin;
                }
            }
            self.rules.insert(0, (prefix, rule));
        }
    }

    fn rule(&self, path: &[u8]) -> Option<&Rule> {
        if path.starts_with(NODE_PORTS) {
            return None;
        }
        self.rules
            .iter()
            .find(|(prefix, _)| path.starts_with(prefix))
            .map(|(_, rule)| rule)
    }

    fn health(&self) -> Result<(), KmsError> {
        self.plugins.iter().try_for_each(|plugin| plugin.health())
    }

    async fn healthy(&self) -> Result<(), EncryptionError> {
        let started = Instant::now();
        loop {
            match self.health() {
                Ok(()) => return Ok(()),
                Err(error) if started.elapsed() > PLUGIN_PATIENCE => {
                    return Err(EncryptionError::Unhealthy(error.to_string()));
                }
                Err(_) => tokio::time::sleep(PLUGIN_POLL).await,
            }
        }
    }

    /// The key every plugin has in use, once all of them have said it.
    fn key_ids(&self) -> Option<Vec<String>> {
        self.plugins.iter().map(|plugin| plugin.key_id()).collect()
    }

    fn data_keys(&self) -> Vec<Vec<u8>> {
        self.plugins
            .iter()
            .filter_map(|plugin| plugin.data_key())
            .collect()
    }

    /// Unwraps a data key another server told of. One of a provider that is not configured
    /// here is not for this server.
    fn learn(&self, key: &[u8]) -> Result<(), KmsError> {
        let wrapped = Wrapped::carried(key)?;
        let mut plugins = self.plugins.iter();
        match plugins.find(|plugin| plugin.name() == wrapped.provider) {
            Some(plugin) => plugin.learn(key, &wrapped),
            None => Ok(()),
        }
    }

    fn open_named(&self, rule: Option<&Rule>, path: &[u8], stored: &[u8]) -> Opened {
        let ring = rule.and_then(|rule| rule.ring.as_deref());
        let builtin = rule.is_some_and(|rule| rule.builtin);
        for ring in ring.into_iter().chain(builtin.then_some(&*self.builtin)) {
            match ring.open(path, stored) {
                Err(seal::SealError::UnknownKey) => {}
                opened => return Ok(opened?),
            }
        }
        let name = seal::key_id(stored).ok_or(seal::SealError::Malformed)?;
        Err(OpenFailure::UnknownKey(name.to_owned()))
    }

    fn open_wrapped(&self, rule: Option<&Rule>, path: &[u8], stored: &[u8]) -> Opened {
        let wrapped = Wrapped::of(stored)?;
        let mut plugins = rule.into_iter().flat_map(|rule| &rule.plugins);
        match plugins.find(|plugin| plugin.name() == wrapped.provider) {
            Some(plugin) => Ok(plugin.open(path, stored, &wrapped)?),
            None => Err(OpenFailure::UnknownProvider(wrapped.provider)),
        }
    }
}

type Opened = Result<Vec<u8>, OpenFailure>;

impl Sealer for Rules {
    fn seal(&self, path: &[u8], plaintext: &Bytes) -> Result<Bytes, SealError> {
        let Some(rule) = self.rule(path) else {
            return Ok(plaintext.clone());
        };
        let with = |ring: &Keyring| ring.seal(path, plaintext).map_err(SealError::new);
        let sealed = match (rule.writes, &rule.ring, rule.plugins.first()) {
            (Writes::Clear, ..) => return Ok(plaintext.clone()),
            (Writes::Local, Some(ring), _) => with(ring)?,
            (Writes::Plugin, _, Some(plugin)) => {
                plugin.seal(path, plaintext).map_err(SealError::new)?
            }
            _ => with(&self.builtin)?,
        };
        Ok(sealed.into())
    }

    fn open(&self, path: &[u8], stored: &Bytes) -> Result<Bytes, SealError> {
        let rule = self.rule(path);
        let opened = match Sealed::of(stored) {
            None if rule.is_none_or(|rule| rule.clear) => return Ok(stored.clone()),
            None => Err(OpenFailure::Clear),
            Some(Sealed::Named) => self.open_named(rule, path, stored),
            Some(Sealed::Wrapped) => self.open_wrapped(rule, path, stored),
        };
        opened.map(Bytes::from).map_err(|error| match error {
            OpenFailure::Kms(KmsError::Away { .. }) => SealError::away(error),
            _ => SealError::new(error),
        })
    }

    fn needs_reseal(&self, path: &[u8], stored: &[u8]) -> bool {
        let Some(rule) = self.rule(path) else {
            return false;
        };
        match (rule.writes, &rule.ring, rule.plugins.first()) {
            (Writes::Clear, ..) => Sealed::of(stored).is_some(),
            (Writes::Local, Some(ring), _) => ring.needs_reseal(stored),
            (Writes::Plugin, _, Some(plugin)) => Wrapped::of(stored).map_or(true, |wrapped| {
                wrapped.provider != plugin.name() || plugin.is_former(&wrapped)
            }),
            _ => self.builtin.needs_reseal(stored),
        }
    }
}

/// A provider of one entry, shared by the resources the entry names.
#[derive(Clone)]
enum Source {
    Local {
        kind: &'static str,
        keys: Arc<[LocalKey]>,
    },
    Plugin(Arc<Plugin>),
    Clear,
}

impl Rule {
    fn of(sources: &[Source]) -> Result<Self, EncryptionError> {
        let mut rule = Self {
            writes: match sources.first() {
                Some(Source::Local { .. }) => Writes::Local,
                Some(Source::Plugin(_)) => Writes::Plugin,
                Some(Source::Clear) | None => Writes::Clear,
            },
            ring: None,
            plugins: Vec::new(),
            clear: false,
            builtin: false,
        };
        let mut ring: Option<Keyring> = None;
        let mut taken: Vec<(&'static str, &LocalKey)> = Vec::new();
        for source in sources {
            match source {
                Source::Clear => rule.clear = true,
                Source::Plugin(plugin) => rule.plugins.push(Arc::clone(plugin)),
                Source::Local { kind, keys } => {
                    let kind = *kind;
                    for key in keys.iter() {
                        let known = taken
                            .iter()
                            .find(|(other, known)| *other == kind && known.name == key.name);
                        if let Some((_, known)) = known {
                            if ct::eq(&known.secret, &key.secret) {
                                continue;
                            }
                            return Err(EncryptionError::AmbiguousKey {
                                kind,
                                name: key.name.clone(),
                            });
                        }
                        taken.push((kind, key));
                        let failed = |source| EncryptionError::Key {
                            kind,
                            name: key.name.clone(),
                            source,
                        };
                        let id = format!("{kind}:{}", key.name);
                        let key = SealingKey::derived(&id, kind, &key.secret).map_err(failed)?;
                        ring = Some(match ring {
                            None => Keyring::new(key),
                            Some(ring) => ring.with_retired(key).map_err(failed)?,
                        });
                    }
                }
            }
        }
        rule.ring = ring.map(Arc::new);
        Ok(rule)
    }
}

/// Where the objects of a scope are stored.
fn prefix(scope: &Scope) -> Bytes {
    let stored = |group: &str| {
        if group.is_empty() {
            "core".to_owned()
        } else {
            group.to_owned()
        }
    };
    match scope {
        Scope::Resource { group, resource } => format!("/{}/{resource}/", stored(group)),
        Scope::Group(group) => format!("/{}/", stored(group)),
        Scope::All => "/".to_owned(),
    }
    .into()
}

/// What a server told the others of its data keys, and learned of theirs.
#[derive(Default)]
struct Exchange {
    told: Option<(Vec<Vec<u8>>, Instant)>,
    trouble: Option<String>,
    refused: Option<String>,
}

impl Exchange {
    async fn run(&mut self, store: &Store, rules: &Arc<Rules>) {
        let own = rules.data_keys();
        if own.is_empty() {
            return;
        }
        let trouble = learn(store, rules).await.err();
        if let Some(error) = &trouble
            && self.trouble != trouble
        {
            warn!(error, "a data key of another server is not unwrapped yet");
        }
        self.trouble = trouble;

        let recent = |(keys, at): &(Vec<Vec<u8>>, Instant)| {
            *keys == own && at.elapsed() < DATA_KEYS_TOLD_AGAIN
        };
        if self.told.as_ref().is_some_and(recent) {
            return;
        }
        let ops = own.iter().map(|key| Op::Put {
            key: format!("{DATA_KEYS}{}", kms::fingerprint(key)).into(),
            value: Bytes::copy_from_slice(key),
            revision_at: None,
            expect: Expect::Any,
            ttl: Some(DATA_KEY_TTL),
        });
        let committed = tokio::time::timeout(ASSESS_INTERVAL, store.commit(ops.collect()));
        let refused = match committed.await {
            Ok(Ok(_)) => {
                self.told = Some((own, Instant::now()));
                None
            }
            Ok(Err(error)) => Some(error.to_string()),
            Err(_) => Some("no answer in time".to_owned()),
        };
        if let Some(error) = &refused
            && self.refused != refused
        {
            warn!(error, "the other servers are not told the data keys in use");
        }
        self.refused = refused;
    }
}

async fn learn(store: &Store, rules: &Arc<Rules>) -> Result<(), String> {
    let told = store.range(Range {
        prefix: DATA_KEYS.as_bytes(),
        ..Range::default()
    });
    let mut told = told.map_err(|error| error.to_string())?.items;
    told.sort_unstable_by_key(|item| std::cmp::Reverse(item.value.mod_revision));
    told.truncate(MAX_LEARNED);
    let rules = Arc::clone(rules);
    // One that cannot be unwrapped keeps none of the others back.
    let learned = tokio::task::spawn_blocking(move || {
        told.iter()
            .map(|item| rules.learn(&item.value.bytes))
            .fold(Ok(()), Result::and)
    });
    let learned = learned.await.map_err(|error| error.to_string())?;
    learned.map_err(|error| error.to_string())
}

/// An encryption configuration in use.
pub struct Encryption {
    path: PathBuf,
    builtin: Arc<Keyring>,
    active: Mutex<Active>,
}

struct Active {
    rules: Arc<Rules>,
    /// Digest of the file the rules are from.
    digest: [u8; 32],
}

impl Encryption {
    /// Reads the configuration and starts to talk to the plugins it names. `builtin` is the
    /// server's own key.
    pub fn load(path: &Path, builtin: Arc<Keyring>) -> Result<Self, EncryptionError> {
        let (text, digest) = read(path)?;
        let active = Active {
            rules: rules(path, &text, &builtin)?,
            digest,
        };
        metrics::applied(&digest);
        Ok(Self {
            path: path.to_owned(),
            builtin,
            active: Mutex::new(active),
        })
    }

    fn active(&self) -> MutexGuard<'_, Active> {
        self.active.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn rules(&self) -> Arc<Rules> {
        Arc::clone(&self.active().rules)
    }

    /// What the store is to be opened with.
    #[must_use]
    pub fn sealer(&self) -> Arc<dyn Sealer> {
        self.rules()
    }

    #[must_use]
    pub fn uses_plugins(&self) -> bool {
        !self.active().rules.plugins.is_empty()
    }

    /// Whether every plugin in use last said that it is well.
    pub fn check(&self) -> Result<(), String> {
        self.rules().health().map_err(|error| error.to_string())
    }

    /// Returns once every plugin is healthy, or fails after a while. A store is not opened
    /// before: what a missing plugin sealed could not be read, and nothing be written.
    pub async fn ready(&self) -> Result<(), EncryptionError> {
        self.rules().healthy().await
    }

    /// Tells the store when a service exchanged its key, which leaves everything sealed
    /// before to be sealed anew, exchanges data keys with the other servers, and with
    /// `reload` takes up changes of the file. Never returns.
    pub async fn run(&self, store: &Store, reload: bool) {
        let mut assessed = None;
        let mut exchange = Exchange::default();
        let mut looked = Instant::now();
        self.report_unknown(store);
        let mut due = tokio::time::interval(ASSESS_INTERVAL);
        due.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            due.tick().await;
            if reload && looked.elapsed() >= RELOAD_INTERVAL {
                looked = Instant::now();
                match self.reload(store).await {
                    Ok(false) => {}
                    Ok(true) => {
                        metrics::reloaded(true);
                        let path = self.path.display();
                        info!(%path, "encryption provider configuration reloaded");
                        self.report_unknown(store);
                    }
                    Err(error) => {
                        metrics::reloaded(false);
                        warn!(
                            %error,
                            "the encryption provider configuration in use stays: the new one \
                             cannot be used"
                        );
                    }
                }
            }
            let rules = self.rules();
            exchange.run(store, &rules).await;
            let ids = rules.key_ids().filter(|ids| !ids.is_empty());
            if ids.is_none() || ids == assessed {
                continue;
            }
            match store.use_sealer(rules).await {
                Ok(stale) => {
                    if stale > 0 {
                        info!(
                            stale,
                            "stored values are not sealed with the key in use; writing them again, \
                             as a StorageVersionMigration does, re-encrypts them"
                        );
                    }
                    assessed = ids;
                }
                Err(error) => warn!(%error, "cannot tell which stored values to re-encrypt"),
            }
        }
    }

    fn report_unknown(&self, store: &Store) {
        for resource in self.rules().unknown(store) {
            warn!(
                resource,
                "the encryption provider configuration names a resource that is not served: \
                 nothing is sealed by it"
            );
        }
    }

    /// Takes up the file if it changed: whether it did.
    async fn reload(&self, store: &Store) -> Result<bool, EncryptionError> {
        let (text, digest) = read(&self.path)?;
        if digest == self.active().digest {
            return Ok(false);
        }
        let rules = rules(&self.path, &text, &self.builtin)?;
        rules.healthy().await?;
        let sealer = Arc::clone(&rules);
        store
            .use_sealer(sealer)
            .await
            .map_err(EncryptionError::Store)?;
        *self.active() = Active { rules, digest };
        metrics::applied(&digest);
        Ok(true)
    }
}

fn read(path: &Path) -> Result<(Vec<u8>, [u8; 32]), EncryptionError> {
    let text = secret::read_file(path)?;
    let digest = digest::sha256(&text);
    Ok((text, digest))
}

fn rules(path: &Path, text: &[u8], builtin: &Arc<Keyring>) -> Result<Arc<Rules>, EncryptionError> {
    let entries = config::parse(text).map_err(|source| EncryptionError::Config {
        path: path.to_owned(),
        source,
    })?;
    Rules::configured(entries, Arc::clone(builtin)).map(Arc::new)
}

#[cfg(test)]
mod tests;
