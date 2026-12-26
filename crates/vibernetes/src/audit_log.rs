//! `--audit-policy-file`, `--audit-log-*` and `--audit-webhook-config-file`: what the API
//! server's audit log holds and where it goes.

use std::num::NonZeroU32;
use std::path::{Path, PathBuf};

use tracing::warn;
use v8s_apiserver::audit::{AuditConfig, AuditError, AuditLog, Policy};

use crate::flags::{Flag, FlagError};
use crate::{Error, exit};

pub const USAGE: &str = "
  --audit-policy-file=<file>        audit.k8s.io/v1 Policy saying what the audit log
                                    holds (default: who did what, for every request,
                                    and never a body)
  --audit-log-path=<file>           the audit log (default <data-dir>/audit.log); - for
                                    the standard output
  --audit-log-maxsize=<MiB>         size at which the audit log is rotated (default 64)
  --audit-log-maxbackup=<n>         how many rotated files stay (default 3)
  --audit-log-maxage=<days>         how long they stay at most (default 0: no limit)
  --audit-webhook-config-file=<file>
                                    kubeconfig of a webhook that gets the events besides";

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Flags {
    policy_file: Option<PathBuf>,
    path: Option<PathBuf>,
    max_size: Option<NonZeroU32>,
    max_backup: Option<NonZeroU32>,
    max_age: u32,
    webhook: Option<PathBuf>,
}

impl Flags {
    pub const NAMES: [&str; 6] = [
        "audit-policy-file",
        "audit-log-path",
        "audit-log-maxsize",
        "audit-log-maxbackup",
        "audit-log-maxage",
        "audit-webhook-config-file",
    ];

    /// Takes one of [`Self::NAMES`].
    pub fn take<I: Iterator<Item = String>>(&mut self, flag: Flag<'_, I>) -> Result<(), FlagError> {
        match flag.name() {
            "audit-policy-file" => self.policy_file = Some(flag.value()?.into()),
            "audit-log-path" => self.path = Some(flag.value()?.into()),
            "audit-log-maxsize" => self.max_size = Some(flag.parse()?),
            "audit-log-maxbackup" => self.max_backup = Some(flag.parse()?),
            "audit-log-maxage" => self.max_age = flag.parse()?,
            "audit-webhook-config-file" => self.webhook = Some(flag.value()?.into()),
            _ => return Err(flag.unknown()),
        }
        Ok(())
    }

    fn config(&self, data_dir: &Path) -> Result<AuditConfig, Error> {
        let path = self.path.clone();
        let mut config = AuditConfig::new(path.unwrap_or_else(|| data_dir.join("audit.log")));
        if let Some(file) = &self.policy_file {
            config.policy = Policy::load(file).map_err(exit::unusable)?;
            let exposed = config.policy.exposes();
            if !exposed.is_empty() {
                warn!(
                    resources = exposed.join(", "),
                    "the audit policy records objects that hold credentials"
                );
            }
        }
        if let Some(size) = self.max_size {
            config.max_file_bytes = u64::from(size.get()) << 20;
        }
        if let Some(backups) = self.max_backup {
            config.max_backups = backups.get();
        }
        config.max_age_days = self.max_age;
        config.webhook.clone_from(&self.webhook);
        Ok(config)
    }

    /// Opens the log, and what writes it out when it goes out of scope.
    pub fn open(&self, data_dir: &Path) -> Result<(AuditLog, Closing), Error> {
        let log = AuditLog::open(&self.config(data_dir)?).map_err(|error| match error {
            AuditError::Webhook(_) => exit::unusable(error),
            error => error.into(),
        })?;
        Ok((log.clone(), Closing(log)))
    }
}

/// Writes out what waits for the log when the server ends, whichever way it does.
pub struct Closing(AuditLog);

impl Drop for Closing {
    fn drop(&mut self) {
        let lost = self.0.close();
        if lost > 0 {
            warn!(events = lost, "the audit log lacks events");
        }
        let not_sent = self.0.not_sent();
        if not_sent > 0 {
            warn!(
                events = not_sent,
                "the audit webhook did not get all events"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::flags;

    fn parse(args: &[&str]) -> Result<Flags, FlagError> {
        let mut found = Flags::default();
        flags::parse(args.iter().map(ToString::to_string), |flag| {
            assert!(Flags::NAMES.contains(&flag.name()));
            found.take(flag)
        })?;
        Ok(found)
    }

    #[test]
    fn without_flags_the_log_is_beside_the_state() {
        let config = parse(&[]).unwrap().config(Path::new("/data")).unwrap();
        let path = PathBuf::from("/data/audit.log");
        assert_eq!(config, AuditConfig::new(path));
        assert_eq!(config.policy, Policy::default());
    }

    #[test]
    fn flags_place_and_bound_the_log() {
        let flags = parse(&[
            "--audit-log-path=/var/log/a",
            "--audit-log-maxsize=5",
            "--audit-log-maxbackup=9",
            "--audit-log-maxage=30",
            "--audit-webhook-config-file=/etc/audit",
        ]);
        let config = flags.unwrap().config(Path::new("/data")).unwrap();
        assert_eq!(config.path, PathBuf::from("/var/log/a"));
        assert_eq!(config.max_file_bytes, 5 << 20);
        assert_eq!((config.max_backups, config.max_age_days), (9, 30));
        assert_eq!(config.webhook, Some(PathBuf::from("/etc/audit")));
        for unbounded in ["--audit-log-maxsize=0", "--audit-log-maxbackup=0"] {
            assert!(parse(&[unbounded]).is_err(), "{unbounded}");
        }
    }

    #[test]
    fn a_policy_that_cannot_be_read_stops_the_server() {
        let flags = parse(&["--audit-policy-file=/nonexistent/policy"]).unwrap();
        let error = flags.config(Path::new("/data")).unwrap_err().to_string();
        assert!(error.contains("/nonexistent/policy"), "{error}");
    }

    #[test]
    fn a_webhook_that_cannot_be_used_stops_the_server_for_good() {
        let flags = parse(&["--audit-webhook-config-file=/nonexistent/webhook"]).unwrap();
        let Err(error) = flags.open(Path::new("/nonexistent")) else {
            panic!("opened")
        };
        assert_eq!(exit::code(&error), 2);
        assert!(error.to_string().contains("/nonexistent/webhook"));
    }
}
