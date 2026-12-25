//! Data keys wrapped by a key management service, through a plugin that speaks KMS v2.
//!
//! The store seals and opens on threads of its own and waits for the answer. The plugin is
//! therefore spoken to on a thread that depends on none of them.

use std::collections::{BTreeMap, HashMap};
use std::sync::mpsc::{SyncSender, sync_channel};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use http::uri::PathAndQuery;
use prost::Message as _;
use tokio::sync::mpsc;
use tonic::client::Grpc;
use tonic::transport::{Channel, Endpoint};
use tonic::{Request, Status};
use tonic_prost::ProstCodec;
use tracing::{info, warn};
use v8s_crypto::seal::{DataKey, SealError, wrapped_key};
use v8s_crypto::{digest, random};

use super::config::{PluginSettings, is_fully_qualified};

const SERVICE: &str = "v2.KeyManagementService";
/// How long the plugin's last good word lets values be sealed with the key in use.
const WRITE_TTL: Duration = Duration::from_secs(180);
const POLL: Duration = Duration::from_secs(20);
const POLL_UNHEALTHY: Duration = Duration::from_secs(3);
/// How long opening a value waits for a plugin that does not answer. The store does nothing
/// else meanwhile; whoever can wait longer tries again.
const PATIENCE: Duration = Duration::from_secs(5);
const RETRY: Duration = Duration::from_millis(500);
const MAX_KEY_ID: usize = 1 << 10;
const MAX_WRAPPED_KEY: usize = 1 << 10;
const MAX_ANNOTATIONS: usize = 32 << 10;
/// Unwrapped keys kept. A server makes one at every start and for every key of the service.
pub(super) const MAX_OPENED: usize = 1024;
const MAX_WAITING: usize = 16;

/// The messages of `k8s.io/kms/apis/v2`.
mod proto {
    use std::collections::HashMap;

    #[derive(Clone, PartialEq, prost::Message)]
    pub struct StatusRequest {}

    #[derive(Clone, PartialEq, prost::Message)]
    pub struct StatusResponse {
        #[prost(string, tag = "1")]
        pub version: String,
        #[prost(string, tag = "2")]
        pub healthz: String,
        #[prost(string, tag = "3")]
        pub key_id: String,
    }

    #[derive(Clone, PartialEq, prost::Message)]
    pub struct DecryptRequest {
        #[prost(bytes = "vec", tag = "1")]
        pub ciphertext: Vec<u8>,
        #[prost(string, tag = "2")]
        pub uid: String,
        #[prost(string, tag = "3")]
        pub key_id: String,
        #[prost(map = "string, bytes", tag = "4")]
        pub annotations: HashMap<String, Vec<u8>>,
    }

    #[derive(Clone, PartialEq, prost::Message)]
    pub struct DecryptResponse {
        #[prost(bytes = "vec", tag = "1")]
        pub plaintext: Vec<u8>,
    }

    #[derive(Clone, PartialEq, prost::Message)]
    pub struct EncryptRequest {
        #[prost(bytes = "vec", tag = "1")]
        pub plaintext: Vec<u8>,
        #[prost(string, tag = "2")]
        pub uid: String,
    }

    #[derive(Clone, PartialEq, prost::Message)]
    pub struct EncryptResponse {
        #[prost(bytes = "vec", tag = "1")]
        pub ciphertext: Vec<u8>,
        #[prost(string, tag = "2")]
        pub key_id: String,
        #[prost(map = "string, bytes", tag = "3")]
        pub annotations: HashMap<String, Vec<u8>>,
    }
}

/// What an envelope carries for its data key to be recovered.
#[derive(Clone, PartialEq, prost::Message)]
pub(super) struct Wrapped {
    #[prost(string, tag = "1")]
    pub provider: String,
    #[prost(string, tag = "2")]
    key_id: String,
    #[prost(bytes = "vec", tag = "3")]
    ciphertext: Vec<u8>,
    #[prost(btree_map = "string, bytes", tag = "4")]
    annotations: BTreeMap<String, Vec<u8>>,
}

impl Wrapped {
    pub(super) fn of(envelope: &[u8]) -> Result<Self, SealError> {
        Self::carried(wrapped_key(envelope)?)
    }

    pub(super) fn carried(key: &[u8]) -> Result<Self, SealError> {
        Self::decode(key).map_err(|_| SealError::Malformed)
    }
}

#[derive(Debug, thiserror::Error)]
pub(super) enum KmsError {
    #[error("kmsv2 Provider {provider} is not healthy, error: {reason}")]
    Unhealthy { provider: String, reason: String },
    #[error("the KMS plugin of provider {provider} cannot unwrap the data key now: {reason}")]
    Away { provider: String, reason: String },
    #[error(transparent)]
    Seal(#[from] SealError),
}

struct Current {
    key: Arc<DataKey>,
    key_id: String,
    /// Not used for sealing from then on, unless the plugin says anew that it is in use.
    until: Instant,
}

struct State {
    current: Option<Current>,
    health: Result<(), String>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

enum Call {
    /// Ask for the status now.
    Probe(SyncSender<()>),
    Unwrap(Box<Wrapped>, SyncSender<Result<Vec<u8>, String>>),
}

/// Unwrapped keys by what they were wrapped as, and when they were unwrapped.
type OpenedKeys = HashMap<Vec<u8>, (Instant, Arc<DataKey>)>;

/// One configured plugin. Its thread ends when this is dropped.
pub(super) struct Plugin {
    settings: PluginSettings,
    calls: mpsc::Sender<Call>,
    state: Arc<Mutex<State>>,
    opened: Mutex<OpenedKeys>,
}

impl Plugin {
    pub(super) fn start(settings: PluginSettings) -> Result<Arc<Self>, std::io::Error> {
        let endpoint = Endpoint::from_shared(format!("unix://{}", settings.socket))
            .map_err(std::io::Error::other)?
            .connect_timeout(settings.timeout);
        let state = Arc::new(Mutex::new(State {
            current: None,
            health: Err("the plugin has not answered yet".to_owned()),
        }));
        let (calls, waiting) = mpsc::channel(MAX_WAITING);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let (known, configured) = (Arc::clone(&state), settings.clone());
        std::thread::Builder::new()
            .name("kms-plugin".into())
            .spawn(move || {
                runtime.block_on(async move {
                    let connection = Connection {
                        // Dialled on first use and again whenever the connection is lost.
                        channel: endpoint.connect_lazy(),
                        settings: configured,
                        state: known,
                    };
                    connection.run(waiting).await;
                });
            })?;
        Ok(Arc::new(Self {
            settings,
            calls,
            state,
            opened: Mutex::default(),
        }))
    }

    pub(super) fn name(&self) -> &str {
        &self.settings.name
    }

    /// The service's id of the key in use, once the plugin has said it.
    pub(super) fn key_id(&self) -> Option<String> {
        let state = lock(&self.state);
        state.current.as_ref().map(|current| current.key_id.clone())
    }

    /// The wrapped form of the data key in use.
    pub(super) fn data_key(&self) -> Option<Vec<u8>> {
        let state = lock(&self.state);
        let current = state.current.as_ref();
        current.map(|current| current.key.wrapped().to_vec())
    }

    pub(super) fn health(&self) -> Result<(), KmsError> {
        lock(&self.state)
            .health
            .clone()
            .map_err(|reason| self.unhealthy(reason))
    }

    fn unhealthy(&self, reason: String) -> KmsError {
        KmsError::Unhealthy {
            provider: self.settings.name.clone(),
            reason,
        }
    }

    /// Whether `wrapped` was made with another key of the service than the one in use.
    pub(super) fn is_former(&self, wrapped: &Wrapped) -> bool {
        lock(&self.state)
            .current
            .as_ref()
            .is_some_and(|current| current.key_id != wrapped.key_id)
    }

    pub(super) fn seal(&self, path: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, KmsError> {
        let key = match self.sealing_key() {
            Some(key) => key,
            None => {
                let (reply, done) = sync_channel(1);
                // Whatever becomes of the call, the state tells.
                if self.calls.try_send(Call::Probe(reply)).is_ok() {
                    let _ = done.recv_timeout(self.answer_time());
                }
                self.sealing_key().ok_or_else(|| {
                    let health = lock(&self.state).health.clone();
                    self.unhealthy(health.err().unwrap_or_else(|| "no data key".to_owned()))
                })?
            }
        };
        Ok(key.seal(path, plaintext)?)
    }

    fn sealing_key(&self) -> Option<Arc<DataKey>> {
        let state = lock(&self.state);
        let current = state.current.as_ref()?;
        (Instant::now() < current.until).then(|| Arc::clone(&current.key))
    }

    /// The two calls a probe makes, behind one call that is under way.
    fn answer_time(&self) -> Duration {
        self.settings
            .timeout
            .saturating_mul(3)
            .saturating_add(Duration::from_secs(1))
    }

    pub(super) fn open(
        &self,
        path: &[u8],
        envelope: &[u8],
        wrapped: &Wrapped,
    ) -> Result<Vec<u8>, KmsError> {
        let current = lock(&self.state)
            .current
            .as_ref()
            .map(|current| Arc::clone(&current.key));
        if let Some(key) = current {
            match key.open(path, envelope) {
                Err(SealError::UnknownKey) => {}
                outcome => return Ok(outcome?),
            }
        }
        let carried = wrapped_key(envelope)?;
        let known = lock(&self.opened).get(carried).cloned();
        if let Some(Ok(plaintext)) = known.map(|(_, key)| key.open(path, envelope)) {
            return Ok(plaintext);
        }
        // A value is given up only over a key the plugin has just handed out.
        let secret = self.unwrap(wrapped)?;
        Ok(self.keep(carried, &secret)?.open(path, envelope)?)
    }

    fn keep(&self, carried: &[u8], secret: &[u8]) -> Result<Arc<DataKey>, SealError> {
        let key = Arc::new(DataKey::new(secret, carried.to_vec())?);
        let mut opened = lock(&self.opened);
        if opened.len() >= MAX_OPENED && !opened.contains_key(carried) {
            let oldest = opened.iter().min_by_key(|(_, (since, _))| *since);
            if let Some(oldest) = oldest.map(|(carried, _)| carried.clone()) {
                opened.remove(&oldest);
            }
        }
        opened.insert(carried.to_vec(), (Instant::now(), Arc::clone(&key)));
        Ok(key)
    }

    /// Unwraps the data key of another server before there is a value to open with it.
    pub(super) fn learn(&self, carried: &[u8], wrapped: &Wrapped) -> Result<(), KmsError> {
        let known =
            self.data_key().as_deref() == Some(carried) || lock(&self.opened).contains_key(carried);
        if !known {
            self.health()?;
            let secret = self.ask(wrapped).map_err(|reason| self.away(reason))?;
            self.keep(carried, &secret)?;
        }
        Ok(())
    }

    fn away(&self, reason: String) -> KmsError {
        KmsError::Away {
            provider: self.settings.name.clone(),
            reason,
        }
    }

    fn ask(&self, wrapped: &Wrapped) -> Result<Vec<u8>, String> {
        let (reply, answer) = sync_channel(1);
        let call = Call::Unwrap(Box::new(wrapped.clone()), reply);
        self.calls
            .try_send(call)
            .map_err(|_| "too many calls are waiting".to_owned())?;
        answer
            .recv_timeout(self.answer_time())
            .unwrap_or_else(|_| Err("no answer in time".to_owned()))
    }

    /// Asks the plugin for the data key, again and again for a while. No failure of it says
    /// that the key is lost: a plugin that lost its access to the service refuses, too.
    fn unwrap(&self, wrapped: &Wrapped) -> Result<Vec<u8>, KmsError> {
        let started = Instant::now();
        loop {
            match self.ask(wrapped) {
                Ok(secret) => return Ok(secret),
                Err(_) if started.elapsed() < PATIENCE => std::thread::sleep(RETRY),
                Err(reason) => return Err(self.away(reason)),
            }
        }
    }
}

/// The side of the plugin's own thread.
struct Connection {
    channel: Channel,
    settings: PluginSettings,
    state: Arc<Mutex<State>>,
}

impl Connection {
    async fn run(self, mut waiting: mpsc::Receiver<Call>) {
        let mut due = tokio::time::Instant::now();
        loop {
            tokio::select! {
                call = waiting.recv() => match call {
                    None => return,
                    Some(Call::Probe(done)) => {
                        due = self.probe().await;
                        let _ = done.send(());
                    }
                    Some(Call::Unwrap(wrapped, reply)) => {
                        let _ = reply.send(self.decrypt(*wrapped).await);
                    }
                },
                () = tokio::time::sleep_until(due) => due = self.probe().await,
            }
        }
    }

    /// Finds out how the plugin is, and when to do so again.
    async fn probe(&self) -> tokio::time::Instant {
        let health = self.refresh().await;
        let mut state = lock(&self.state);
        let provider = &self.settings.name;
        match (&state.health, &health) {
            (Err(_), Ok(())) => info!(provider, "the KMS plugin is healthy"),
            (before, Err(reason)) if before != &health => {
                warn!(provider, reason, "the KMS plugin is not healthy");
            }
            _ => {}
        }
        let wait = if health.is_ok() { POLL } else { POLL_UNHEALTHY };
        state.health = health;
        tokio::time::Instant::now() + wait
    }

    /// Makes a data key for the key the service has in use now, if it is another than before.
    async fn refresh(&self) -> Result<(), String> {
        let status: proto::StatusResponse = self.call("Status", proto::StatusRequest {}).await?;
        check_status(&status)?;
        {
            let mut state = lock(&self.state);
            if let Some(current) = &mut state.current
                && current.key_id == status.key_id
            {
                current.until = Instant::now() + WRITE_TTL;
                return Ok(());
            }
        }
        let failed = |e: random::RandomError| e.to_string();
        let secret = random::bytes::<32>().map_err(failed)?;
        let request = proto::EncryptRequest {
            plaintext: secret.to_vec(),
            uid: random::uuid().map_err(failed)?,
        };
        let response: proto::EncryptResponse = self.call("Encrypt", request).await?;
        check_encrypted(&response, &status.key_id)?;
        let wrapped = Wrapped {
            provider: self.settings.name.clone(),
            key_id: response.key_id,
            ciphertext: response.ciphertext,
            annotations: response.annotations.into_iter().collect(),
        };
        let key = DataKey::new(&secret, wrapped.encode_to_vec()).map_err(|e| e.to_string())?;
        info!(
            provider = self.settings.name,
            key_id_hash = fingerprint(status.key_id.as_bytes()),
            "values are sealed with a new data key"
        );
        lock(&self.state).current = Some(Current {
            key: Arc::new(key),
            key_id: status.key_id,
            until: Instant::now() + WRITE_TTL,
        });
        Ok(())
    }

    async fn decrypt(&self, wrapped: Wrapped) -> Result<Vec<u8>, String> {
        let request = proto::DecryptRequest {
            ciphertext: wrapped.ciphertext,
            uid: random::uuid().map_err(|e| e.to_string())?,
            key_id: wrapped.key_id,
            annotations: wrapped.annotations.into_iter().collect(),
        };
        let response: proto::DecryptResponse = self.call("Decrypt", request).await?;
        Ok(response.plaintext)
    }

    async fn call<M, R>(&self, name: &str, message: M) -> Result<R, String>
    where
        M: prost::Message + 'static,
        R: prost::Message + Default + 'static,
    {
        let timeout = self.settings.timeout;
        let call = async {
            let mut grpc = Grpc::new(self.channel.clone());
            grpc.ready()
                .await
                .map_err(|error| Status::unavailable(error.to_string()))?;
            let path = PathAndQuery::try_from(format!("/{SERVICE}/{name}"))
                .map_err(|error| Status::internal(error.to_string()))?;
            let mut request = Request::new(message);
            request.set_timeout(timeout);
            grpc.unary(request, path, ProstCodec::<M, R>::default())
                .await
        };
        match tokio::time::timeout(timeout, call).await {
            Ok(Ok(response)) => Ok(response.into_inner()),
            Ok(Err(status)) => Err(format!("{name}: {:?}: {}", status.code(), status.message())),
            Err(_) => Err(format!("{name}: no answer within {timeout:?}")),
        }
    }
}

/// A key id is the service's business: logs tell one from another, no more.
pub(super) fn fingerprint(of: &[u8]) -> String {
    let digest = digest::sha256(of);
    let hex: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
    format!("sha256:{hex}")
}

fn check_key_id(key_id: &str) -> Result<(), String> {
    match key_id.len() {
        0 => Err("keyID is empty".to_owned()),
        size if size > MAX_KEY_ID => Err(format!(
            "keyID is {size} bytes, which exceeds the max size of {MAX_KEY_ID}"
        )),
        _ => Ok(()),
    }
}

fn check_status(status: &proto::StatusResponse) -> Result<(), String> {
    if status.healthz != "ok" {
        return Err(format!("got unexpected healthz status: {}", status.healthz));
    }
    if status.version != "v2" {
        return Err(format!(
            "expected KMSv2 API version v2, got {}",
            status.version
        ));
    }
    check_key_id(&status.key_id)
}

fn check_encrypted(response: &proto::EncryptResponse, key_id: &str) -> Result<(), String> {
    check_key_id(&response.key_id)?;
    if response.key_id != key_id {
        return Err("Encrypt used another key than Status names".to_owned());
    }
    match response.ciphertext.len() {
        0 => return Err("encrypted DEK source is empty".to_owned()),
        size if size > MAX_WRAPPED_KEY => {
            return Err(format!(
                "encrypted DEK source is {size} bytes, which exceeds the max size of \
                 {MAX_WRAPPED_KEY}"
            ));
        }
        _ => {}
    }
    let mut size = 0;
    for (name, value) in &response.annotations {
        if !is_fully_qualified(name) {
            return Err(format!(
                "annotation {name:?}: should be a domain with at least two segments separated by \
                 dots"
            ));
        }
        size += name.len() + value.len();
    }
    if size > MAX_ANNOTATIONS {
        return Err(format!(
            "total size of annotations is {size}, which exceeds the max size of {MAX_ANNOTATIONS}"
        ));
    }
    Ok(())
}

#[cfg(test)]
pub(super) mod fake {
    //! A KMS plugin whose service "wraps" by reversing, and whose key can be exchanged.

    use std::convert::Infallible;
    use std::path::{Path, PathBuf};

    use bytes::Bytes;
    use http::{HeaderMap, HeaderValue, Response};
    use http_body_util::{BodyExt as _, StreamBody};
    use hyper::body::Frame;
    use hyper_util::rt::{TokioExecutor, TokioIo};

    use super::*;

    pub(in crate::encryption) struct Fake {
        pub socket: PathBuf,
        pub key_id: Arc<Mutex<String>>,
        /// The names of the calls answered.
        pub calls: Arc<Mutex<Vec<String>>>,
        /// The gRPC status of every Decrypt.
        pub decrypts: Arc<Mutex<&'static str>>,
        stop: tokio::sync::watch::Sender<bool>,
        thread: Option<std::thread::JoinHandle<()>>,
    }

    impl Fake {
        /// Answers on `socket` from a thread of its own until it is dropped.
        pub(in crate::encryption) fn start(socket: &Path) -> Self {
            let _ = std::fs::remove_file(socket);
            let key_id = Arc::new(Mutex::new("key-1".to_owned()));
            let calls = Arc::new(Mutex::new(Vec::new()));
            let (stop, mut stopped) = tokio::sync::watch::channel(false);
            let (listening, ready) = sync_channel(1);
            let (key, seen, at) = (key_id.clone(), calls.clone(), socket.to_owned());
            let decrypts = Arc::new(Mutex::new("0"));
            let status = decrypts.clone();
            let thread = std::thread::spawn(move || {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                runtime.block_on(async move {
                    let listener = tokio::net::UnixListener::bind(&at).unwrap();
                    listening.send(()).unwrap();
                    loop {
                        let (stream, _) = tokio::select! {
                            accepted = listener.accept() => accepted.unwrap(),
                            _ = stopped.changed() => return,
                        };
                        let (key, seen) = (key.clone(), seen.clone());
                        let status = status.clone();
                        let service = hyper::service::service_fn(move |request| {
                            let status = *lock(&status);
                            answer(request, key.clone(), seen.clone(), status)
                        });
                        tokio::spawn(
                            hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                                .serve_connection(TokioIo::new(stream), service),
                        );
                    }
                });
            });
            ready.recv().unwrap();
            Self {
                socket: socket.to_owned(),
                key_id,
                calls,
                decrypts,
                stop,
                thread: Some(thread),
            }
        }

        pub(in crate::encryption) fn count(&self, name: &str) -> usize {
            lock(&self.calls)
                .iter()
                .filter(|call| *call == name)
                .count()
        }
    }

    impl Drop for Fake {
        fn drop(&mut self) {
            self.stop.send_replace(true);
            let _ = self.thread.take().map(std::thread::JoinHandle::join);
            let _ = std::fs::remove_file(&self.socket);
        }
    }

    fn reversed(bytes: &[u8]) -> Vec<u8> {
        bytes.iter().rev().copied().collect()
    }

    async fn answer(
        request: http::Request<hyper::body::Incoming>,
        key: Arc<Mutex<String>>,
        seen: Arc<Mutex<Vec<String>>>,
        decrypts: &'static str,
    ) -> Result<Response<impl hyper::body::Body<Data = Bytes, Error = Infallible>>, Infallible>
    {
        let name = request.uri().path().rsplit('/').next().unwrap().to_owned();
        let body = request.into_body().collect().await.unwrap().to_bytes();
        // One uncompressed message: a flag, its length and itself.
        let message = &body[5..];
        let key_id = lock(&key).clone();
        let mut status = "0";
        let reply = match &*name {
            "Status" => proto::StatusResponse {
                version: "v2".into(),
                healthz: "ok".into(),
                key_id,
            }
            .encode_to_vec(),
            "Encrypt" => {
                let request = proto::EncryptRequest::decode(message).unwrap();
                proto::EncryptResponse {
                    ciphertext: reversed(&request.plaintext),
                    annotations: HashMap::from([(
                        "key.kms.example.com".to_owned(),
                        key_id.clone().into_bytes(),
                    )]),
                    key_id,
                }
                .encode_to_vec()
            }
            "Decrypt" => {
                let request = proto::DecryptRequest::decode(message).unwrap();
                status = decrypts;
                if request.annotations["key.kms.example.com"] != request.key_id.as_bytes() {
                    status = "3";
                }
                proto::DecryptResponse {
                    plaintext: reversed(&request.ciphertext),
                }
                .encode_to_vec()
            }
            other => panic!("{other}"),
        };
        lock(&seen).push(name);
        let mut framed = vec![0];
        framed.extend_from_slice(&u32::try_from(reply.len()).unwrap().to_be_bytes());
        framed.extend_from_slice(&reply);
        let mut trailers = HeaderMap::new();
        trailers.insert("grpc-status", HeaderValue::from_static(status));
        let mut frames = std::collections::VecDeque::from([
            Frame::data(Bytes::from(framed)),
            Frame::trailers(trailers),
        ]);
        let frames = Frames(std::iter::from_fn(move || frames.pop_front()));
        let response = Response::builder().header("content-type", "application/grpc");
        Ok(response.body(StreamBody::new(frames)).unwrap())
    }

    struct Frames<I>(I);

    impl<I: Iterator<Item = Frame<Bytes>> + Unpin> futures_core::Stream for Frames<I> {
        type Item = Result<Frame<Bytes>, Infallible>;

        fn poll_next(
            mut self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Self::Item>> {
            std::task::Poll::Ready(self.0.next().map(Ok))
        }
    }

    pub(in crate::encryption) fn socket(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("v8s-kms-{name}-{}.sock", std::process::id()))
    }
}

#[cfg(test)]
mod tests {
    use super::fake::{Fake, socket};
    use super::*;

    fn plugin(fake: &Fake) -> Arc<Plugin> {
        Plugin::start(PluginSettings {
            name: "vault".into(),
            socket: fake.socket.to_str().unwrap().to_owned(),
            timeout: Duration::from_secs(3),
        })
        .unwrap()
    }

    fn open(plugin: &Plugin, path: &[u8], envelope: &[u8]) -> Result<Vec<u8>, KmsError> {
        plugin.open(path, envelope, &Wrapped::of(envelope)?)
    }

    #[test]
    fn one_data_key_seals_until_the_service_changes_its_key() {
        let fake = Fake::start(&socket("rotate"));
        let first = plugin(&fake);
        let old = first.seal(b"/core/secrets/a/b", b"hunter2").unwrap();
        let also = first.seal(b"/core/secrets/a/c", b"other").unwrap();
        assert!(first.health().is_ok());
        assert_eq!(first.key_id().as_deref(), Some("key-1"));
        assert_eq!(fake.count("Encrypt"), 1);
        assert!(!old.windows(7).any(|w| w == b"hunter2"));
        assert_eq!(
            open(&first, b"/core/secrets/a/b", &old).unwrap(),
            b"hunter2"
        );
        assert!(open(&first, b"/core/secrets/a/c", &old).is_err());
        assert_eq!(fake.count("Decrypt"), 0);
        assert!(!first.is_former(&Wrapped::of(&old).unwrap()));

        // Another process asks the service, once for each data key.
        *lock(&fake.key_id) = "key-2".to_owned();
        let second = plugin(&fake);
        assert_eq!(
            open(&second, b"/core/secrets/a/b", &old).unwrap(),
            b"hunter2"
        );
        assert_eq!(
            open(&second, b"/core/secrets/a/c", &also).unwrap(),
            b"other"
        );
        assert_eq!(fake.count("Decrypt"), 1);
        let new = second.seal(b"/core/secrets/a/b", b"hunter2").unwrap();
        assert!(second.is_former(&Wrapped::of(&old).unwrap()));
        assert!(!second.is_former(&Wrapped::of(&new).unwrap()));
    }

    #[test]
    fn nothing_is_sealed_without_the_plugin() {
        let at = socket("absent");
        let absent = Plugin::start(PluginSettings {
            name: "vault".into(),
            socket: at.to_str().unwrap().to_owned(),
            timeout: Duration::from_millis(200),
        })
        .unwrap();
        let error = absent.seal(b"p", b"value").unwrap_err().to_string();
        assert!(error.contains("vault is not healthy"), "{error}");
        assert!(absent.health().is_err() && absent.key_id().is_none());

        // It is dialled again once it is there.
        let _fake = Fake::start(&at);
        let started = Instant::now();
        while absent.seal(b"p", b"value").is_err() {
            assert!(started.elapsed() < Duration::from_secs(20));
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(absent.health().is_ok());
    }

    #[test]
    fn only_a_value_that_its_key_does_not_open_is_lost() {
        let at = socket("away");
        let fake = Fake::start(&at);
        let sealed = plugin(&fake).seal(b"p", b"value").unwrap();
        let other = plugin(&fake);
        // INVALID_ARGUMENT, PERMISSION_DENIED and INTERNAL.
        for status in ["3", "7", "13"] {
            *lock(&fake.decrypts) = status;
            let refused = open(&other, b"p", &sealed).unwrap_err();
            assert!(matches!(refused, KmsError::Away { .. }), "{refused}");
        }
        *lock(&fake.decrypts) = "0";
        assert_eq!(open(&other, b"p", &sealed).unwrap(), b"value");

        let third = plugin(&fake);
        let mut damaged = sealed.clone();
        *damaged.last_mut().unwrap() ^= 1;
        assert!(matches!(
            open(&third, b"p", &damaged),
            Err(KmsError::Seal(SealError::Unauthentic))
        ));
        let fourth = plugin(&fake);
        drop(fake);
        assert!(matches!(
            open(&fourth, b"p", &sealed),
            Err(KmsError::Away { .. })
        ));
        let _back = Fake::start(&at);
        assert_eq!(open(&fourth, b"p", &sealed).unwrap(), b"value");
    }

    #[test]
    fn a_kept_key_that_does_not_fit_is_asked_for_again() {
        let fake = Fake::start(&socket("kept"));
        let sealed = plugin(&fake).seal(b"p", b"value").unwrap();
        let other = plugin(&fake);
        other.keep(wrapped_key(&sealed).unwrap(), &[7; 32]).unwrap();
        for _ in 0..2 {
            assert_eq!(open(&other, b"p", &sealed).unwrap(), b"value");
        }
        assert_eq!(fake.count("Decrypt"), 1);
    }

    #[test]
    fn the_oldest_key_makes_room() {
        let fake = Fake::start(&socket("room"));
        let plugin = plugin(&fake);
        for key in 0..=MAX_OPENED {
            plugin.keep(&key.to_be_bytes(), &[7; 32]).unwrap();
            std::thread::sleep(Duration::from_micros(1));
        }
        let opened = lock(&plugin.opened);
        assert_eq!(opened.len(), MAX_OPENED);
        assert!(!opened.contains_key(&0usize.to_be_bytes()[..]));
        assert!(opened.contains_key(&1usize.to_be_bytes()[..]));
    }

    #[test]
    fn answers_are_checked() {
        let status = |version: &str, healthz: &str, key_id: &str| {
            check_status(&proto::StatusResponse {
                version: version.into(),
                healthz: healthz.into(),
                key_id: key_id.into(),
            })
        };
        assert!(status("v2", "ok", "k").is_ok());
        for (version, healthz, key_id) in [
            ("v1", "ok", "k"),
            ("v2beta1", "ok", "k"),
            ("v2", "", "k"),
            ("v2", "ok", ""),
            ("v2", "ok", &*"k".repeat(MAX_KEY_ID + 1)),
        ] {
            assert!(status(version, healthz, key_id).is_err());
        }

        let good = proto::EncryptResponse {
            ciphertext: vec![1],
            key_id: "k".into(),
            annotations: HashMap::from([("a.example.com".to_owned(), vec![1])]),
        };
        assert!(check_encrypted(&good, "k").is_ok());
        assert!(check_encrypted(&good, "other").is_err());
        let annotated = |name: &str, size| proto::EncryptResponse {
            annotations: HashMap::from([(name.to_owned(), vec![0; size])]),
            ..good.clone()
        };
        let sized = |size| proto::EncryptResponse {
            ciphertext: vec![0; size],
            ..good.clone()
        };
        for bad in [
            annotated("plain", 1),
            annotated("a.example.com", MAX_ANNOTATIONS),
            sized(0),
            sized(MAX_WRAPPED_KEY + 1),
        ] {
            assert!(check_encrypted(&bad, "k").is_err());
        }
    }
}
