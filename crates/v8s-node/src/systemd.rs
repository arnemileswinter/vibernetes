//! The calls the agent makes to systemd: slices with their limits, and whether the
//! machine is going down. They go to the socket `systemctl` uses as root, one connection
//! per call: systemd sends whoever stays connected there all of its signals, and a new
//! connection is all it takes after a restart of systemd.

#[cfg(test)]
pub(crate) mod fake;
mod message;

use std::io;
use std::path::PathBuf;
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use v8s_api::client::BoxFuture;

use self::message::{Incoming, Writer};
pub(crate) use self::message::{Property, Value};

const SOCKET: &str = "/run/systemd/private";
const MANAGER: &str = "org.freedesktop.systemd1.Manager";
/// systemd answers nobody while it reloads its units.
const ANSWER_WITHIN: Duration = Duration::from_secs(30);
/// systemd closes its socket for a moment when it starts itself anew.
const RECONNECTS: u32 = 5;
const FIRST_PAUSE: Duration = Duration::from_millis(100);
const LONGEST_GREETING: u64 = 512;
/// The name of a refusal to let the agent in at all.
const AUTHENTICATION: &str = "authentication";

#[derive(Debug, thiserror::Error)]
pub(crate) enum SystemdError {
    #[error("systemd cannot be reached at {socket}: {0}", socket = SOCKET)]
    Unreachable(#[from] io::Error),
    #[error("systemd did not answer within {} s", ANSWER_WITHIN.as_secs())]
    NoAnswer,
    #[error("systemd sent what is no answer in the D-Bus protocol")]
    Protocol,
    #[error("systemd refused: {message} ({name})")]
    Refused { name: String, message: String },
}

impl SystemdError {
    /// The unit exists already, with settings of its own or while a job for it runs.
    pub(crate) fn is_unit_exists(&self) -> bool {
        self.is_refusal("org.freedesktop.systemd1.UnitExists")
    }

    pub(crate) fn is_no_such_unit(&self) -> bool {
        self.is_refusal("org.freedesktop.systemd1.NoSuchUnit")
    }

    /// Whether systemd took the call and decided on it, so that another may fare better.
    pub(crate) fn is_answer(&self) -> bool {
        matches!(self, Self::Refused { name, .. } if name != AUTHENTICATION)
    }

    fn is_refusal(&self, reason: &str) -> bool {
        matches!(self, Self::Refused { name, .. } if name == reason)
    }
}

/// What the agent has systemd do with units. Everything set this way holds until the unit
/// is stopped or the machine goes down, through reloads and restarts of systemd.
pub(crate) trait ServiceManager: Send + Sync {
    /// Creates and starts a unit without a file. The answer comes before the start is
    /// through.
    fn start_transient_unit<'a>(
        &'a self,
        unit: &'a str,
        properties: &'a [Property<'a>],
    ) -> BoxFuture<'a, Result<(), SystemdError>>;

    fn set_unit_properties<'a>(
        &'a self,
        unit: &'a str,
        properties: &'a [Property<'a>],
    ) -> BoxFuture<'a, Result<(), SystemdError>>;

    /// Stops a unit. The answer comes before the stop is through.
    fn stop_unit<'a>(&'a self, unit: &'a str) -> BoxFuture<'a, Result<(), SystemdError>>;
}

pub(crate) struct Systemd {
    socket: PathBuf,
}

impl Systemd {
    pub(crate) fn new() -> Self {
        Self {
            socket: PathBuf::from(SOCKET),
        }
    }

    /// What systemd says of the machine as a whole: `running`, `degraded`, `stopping`...
    pub(crate) async fn state(&self) -> Result<String, SystemdError> {
        let mut body = Writer::default();
        body.text(MANAGER);
        body.text("SystemState");
        let call = message::call("org.freedesktop.DBus.Properties", "Get", "ss", &body);
        self.call(&call).await?.ok_or(SystemdError::Protocol)
    }

    /// Makes a call that may be made twice, and returns the text it is answered with.
    async fn call(&self, call: &[u8]) -> Result<Option<String>, SystemdError> {
        let mut pause = FIRST_PAUSE;
        for _ in 0..RECONNECTS {
            match self.attempt(call).await {
                Err(SystemdError::Unreachable(error)) => {
                    tracing::debug!(%error, "systemd is not reachable; trying again");
                    tokio::time::sleep(pause).await;
                    pause *= 2;
                }
                answered => return answered,
            }
        }
        self.attempt(call).await
    }

    async fn attempt(&self, call: &[u8]) -> Result<Option<String>, SystemdError> {
        tokio::time::timeout(ANSWER_WITHIN, self.exchange(call))
            .await
            .unwrap_or(Err(SystemdError::NoAnswer))
    }

    async fn exchange(&self, call: &[u8]) -> Result<Option<String>, SystemdError> {
        let mut stream = BufReader::new(UnixStream::connect(&self.socket).await?);
        // The user is named by the hexadecimal digits of the text of its number.
        let user: String = rustix::process::geteuid()
            .as_raw()
            .to_string()
            .bytes()
            .map(|digit| format!("{digit:02x}"))
            .collect();
        // The call waits for the greeting: systemd overlooks one that arrives together
        // with the end of the authentication.
        let authentication = format!("\0AUTH EXTERNAL {user}\r\nBEGIN\r\n");
        stream.write_all(authentication.as_bytes()).await?;
        let mut greeting = Vec::new();
        (&mut stream)
            .take(LONGEST_GREETING)
            .read_until(b'\n', &mut greeting)
            .await?;
        if greeting.is_empty() {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
        }
        if !greeting.starts_with(b"OK ") {
            return Err(SystemdError::Refused {
                name: AUTHENTICATION.to_owned(),
                message: String::from_utf8_lossy(greeting.trim_ascii()).into_owned(),
            });
        }
        stream.write_all(call).await?;
        loop {
            match message::read(&mut stream).await? {
                Incoming::Returned(text) => return Ok(text),
                Incoming::Failed { name, message } => {
                    return Err(SystemdError::Refused { name, message });
                }
                Incoming::Other => {}
            }
        }
    }
}

impl ServiceManager for Systemd {
    fn start_transient_unit<'a>(
        &'a self,
        unit: &'a str,
        properties: &'a [Property<'a>],
    ) -> BoxFuture<'a, Result<(), SystemdError>> {
        Box::pin(async move {
            let mut body = Writer::default();
            body.text(unit);
            body.text("replace");
            body.properties(properties);
            // The units to create along with it.
            body.no_structures();
            let signature = "ssa(sv)a(sa(sv))";
            let call = message::call(MANAGER, "StartTransientUnit", signature, &body);
            self.call(&call).await.map(|_| ())
        })
    }

    fn set_unit_properties<'a>(
        &'a self,
        unit: &'a str,
        properties: &'a [Property<'a>],
    ) -> BoxFuture<'a, Result<(), SystemdError>> {
        Box::pin(async move {
            let mut body = Writer::default();
            body.text(unit);
            // Until the machine goes down, not beyond.
            body.flag(true);
            body.properties(properties);
            let call = message::call(MANAGER, "SetUnitProperties", "sba(sv)", &body);
            self.call(&call).await.map(|_| ())
        })
    }

    fn stop_unit<'a>(&'a self, unit: &'a str) -> BoxFuture<'a, Result<(), SystemdError>> {
        Box::pin(async move {
            let mut body = Writer::default();
            body.text(unit);
            body.text("replace");
            let call = message::call(MANAGER, "StopUnit", "ss", &body);
            self.call(&call).await.map(|_| ())
        })
    }
}

#[cfg(test)]
mod tests {
    use tokio::net::UnixListener;

    use super::message::tests::from_systemd;
    use super::*;

    const RETURN: u8 = 2;
    const ERROR: u8 = 3;
    const SIGNAL: u8 = 4;

    fn listen(name: &str) -> (Systemd, UnixListener) {
        let socket = std::env::temp_dir().join(format!("v8s-sd-{}-{name}", std::process::id()));
        let _ = std::fs::remove_file(&socket);
        let listener = UnixListener::bind(&socket).unwrap();
        (Systemd { socket }, listener)
    }

    /// Takes one connection through the authentication and answers its call with
    /// `answers`, once the call has arrived.
    async fn serve(listener: &UnixListener, answers: &[Vec<u8>]) {
        let (stream, _) = listener.accept().await.unwrap();
        let mut stream = BufReader::new(stream);
        let mut line = Vec::new();
        stream.read_until(b'\n', &mut line).await.unwrap();
        assert!(line.starts_with(b"\0AUTH EXTERNAL 3"));
        line.clear();
        stream.read_until(b'\n', &mut line).await.unwrap();
        assert_eq!(line, b"BEGIN\r\n");
        assert!(
            stream.buffer().is_empty(),
            "the call waits for the greeting"
        );
        stream.write_all(b"OK 6ece96357dda45b1\r\n").await.unwrap();
        assert_eq!(message::read(&mut stream).await.unwrap(), Incoming::Other);
        for answer in answers {
            stream.write_all(answer).await.unwrap();
        }
    }

    #[tokio::test]
    async fn a_call_is_answered_among_signals() {
        let (systemd, listener) = listen("signals");
        let mut unit = Writer::default();
        unit.text("a.slice");
        let signal = from_systemd(SIGNAL, None, "s", &unit);
        let done = from_systemd(RETURN, None, "", &Writer::default());
        let answers = [signal.clone(), signal, done];
        let (stopped, ()) = tokio::join!(systemd.stop_unit("a.slice"), serve(&listener, &answers));
        stopped.unwrap();
        std::fs::remove_file(systemd.socket).unwrap();
    }

    #[tokio::test]
    async fn refusals_are_told_apart() {
        let (systemd, listener) = listen("refusals");
        for (name, exists, missing) in [
            ("org.freedesktop.systemd1.UnitExists", true, false),
            ("org.freedesktop.systemd1.NoSuchUnit", false, true),
            ("org.freedesktop.DBus.Error.AccessDenied", false, false),
        ] {
            let mut why = Writer::default();
            why.text("because");
            let refusal = [from_systemd(ERROR, Some(name), "s", &why)];
            let properties = [("TasksMax", Value::Number(5))];
            let (refused, ()) = tokio::join!(
                systemd.start_transient_unit("a.slice", &properties),
                serve(&listener, &refusal)
            );
            let error = refused.unwrap_err();
            assert_eq!(error.is_unit_exists(), exists);
            assert_eq!(error.is_no_such_unit(), missing);
            assert!(error.to_string().contains("because"));
        }
        std::fs::remove_file(systemd.socket).unwrap();
    }

    #[tokio::test]
    async fn a_lost_connection_is_made_again() {
        let (systemd, listener) = listen("reconnects");
        let done = [from_systemd(RETURN, None, "", &Writer::default())];
        let restarting = async {
            // One connection ends before the greeting, one before the answer.
            drop(listener.accept().await.unwrap());
            serve(&listener, &[]).await;
            serve(&listener, &done).await;
        };
        let properties = [("TasksMax", Value::Number(5))];
        let (set, ()) = tokio::join!(
            systemd.set_unit_properties("a.slice", &properties),
            restarting
        );
        set.unwrap();
        std::fs::remove_file(systemd.socket).unwrap();
    }
}
