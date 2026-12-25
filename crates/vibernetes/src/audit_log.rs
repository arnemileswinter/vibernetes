//! `--audit-policy-file` and `--audit-log-*`: what the API server's audit log holds and
//! where it goes.

use std::num::NonZeroU32;
use std::path::{Path, PathBuf};

use tracing::warn;
use v8s_apiserver::audit::{AuditConfig, AuditLog, Policy};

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
  --audit-log-maxage=<days>         how long they stay at most (default 0: no limit)";

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Flags {
    policy_file: Option<PathBuf>,
    path: Option<PathBuf>,
    max_size: Option<NonZeroU32>,
    max_backup: Option<NonZeroU32>,
    max_age: u32,
}

impl Flags {
    pub const NAMES: [&str; 5] = [
        "audit-policy-file",
        "audit-log-path",
        "audit-log-maxsize",
        "audit-log-maxbackup",
        "audit-log-maxage",
    ];

    /// Takes one of [`Self::NAMES`].
    pub fn take<I: Iterator<Item = String>>(&mut self, flag: Flag<'_, I>) -> Result<(), FlagError> {
        match flag.name() {
            "audit-policy-file" => self.policy_file = Some(flag.value()?.into()),
            "audit-log-path" => self.path = Some(flag.value()?.into()),
            "audit-log-maxsize" => self.max_size = Some(flag.parse()?),
            "audit-log-maxbackup" => self.max_backup = Some(flag.parse()?),
            "audit-log-maxage" => self.max_age = flag.parse()?,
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
                    "the audit policy writes objects that hold credentials to the audit log"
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
        Ok(config)
    }

    /// Opens the log, and what writes it out when it goes out of scope.
    pub fn open(&self, data_dir: &Path) -> Result<(AuditLog, Closing), Error> {
        let log = AuditLog::open(&self.config(data_dir)?)?;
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
        ]);
        let config = flags.unwrap().config(Path::new("/data")).unwrap();
        assert_eq!(config.path, PathBuf::from("/var/log/a"));
        assert_eq!(config.max_file_bytes, 5 << 20);
        assert_eq!((config.max_backups, config.max_age_days), (9, 30));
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
}
