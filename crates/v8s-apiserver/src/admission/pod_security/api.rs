//! Levels, versions and the namespace labels that select them.

use std::fmt;

use v8s_api::status::field::{Error, ErrorList, Path};
use v8s_api::value::Value;

const LABEL_PREFIX: &str = "pod-security.kubernetes.io/";
pub(super) const ENFORCE: &str = "enforce";
pub(super) const AUDIT: &str = "audit";
pub(super) const WARN: &str = "warn";

/// From least to most restrictive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum Level {
    #[default]
    Privileged,
    Baseline,
    Restricted,
}

impl Level {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Privileged => "privileged",
            Self::Baseline => "baseline",
            Self::Restricted => "restricted",
        }
    }

    pub(super) fn parse(level: &str) -> Result<Self, &'static str> {
        match level {
            "privileged" => Ok(Self::Privileged),
            "baseline" => Ok(Self::Baseline),
            "restricted" => Ok(Self::Restricted),
            _ => Err("must be one of privileged, baseline, restricted"),
        }
    }
}

/// The Kubernetes version whose definition of a level applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Version {
    #[default]
    Latest,
    /// `v1.<minor>`.
    Minor(u32),
}

impl Version {
    pub(super) fn parse(version: &str) -> Result<Self, &'static str> {
        const INVALID: &str = "must be \"latest\" or \"v1.x\"";
        if version == "latest" {
            return Ok(Self::Latest);
        }
        let minor = version.strip_prefix("v1.").ok_or(INVALID)?;
        let canonical = !minor.is_empty()
            && minor.bytes().all(|b| b.is_ascii_digit())
            && (minor.len() == 1 || !minor.starts_with('0'));
        if !canonical {
            return Err(INVALID);
        }
        minor.parse().map(Self::Minor).map_err(|_| INVALID)
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Latest => f.write_str("latest"),
            Self::Minor(minor) => write!(f, "v1.{minor}"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct LevelVersion {
    pub level: Level,
    pub version: Version,
}

impl LevelVersion {
    /// Whether both forbid the same: every version of privileged forbids nothing.
    fn equivalent(self, other: Self) -> bool {
        (self.level == Level::Privileged && other.level == Level::Privileged) || self == other
    }
}

impl fmt::Display for LevelVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.level.as_str(), self.version)
    }
}

/// What applies to the pods of one namespace.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Policy {
    /// Violations are refused.
    pub enforce: LevelVersion,
    /// Violations are recorded in the audit event.
    pub audit: LevelVersion,
    /// Violations are reported to the client as warnings.
    pub warn: LevelVersion,
}

impl Policy {
    pub(super) fn fully_privileged(&self) -> bool {
        [self.enforce, self.audit, self.warn]
            .iter()
            .all(|mode| mode.level == Level::Privileged)
    }

    pub(super) fn equivalent(&self, other: &Self) -> bool {
        self.enforce.equivalent(other.enforce)
            && self.audit.equivalent(other.audit)
            && self.warn.equivalent(other.warn)
    }
}

/// The value of a pod-security label of a namespace, `mode` being `enforce`,
/// `audit-version` and so on.
pub(super) fn label<'a>(namespace: &'a Value, mode: &str) -> Option<&'a str> {
    namespace
        .pointer("/metadata/labels")?
        .get(format!("{LABEL_PREFIX}{mode}"))?
        .as_str()
}

/// The policy the namespace's labels select over `defaults`, and what is wrong with
/// the labels. A bad enforce level counts as restricted, a bad audit or warn level as
/// privileged, a bad version as latest.
pub(super) fn policy_to_evaluate(namespace: &Value, defaults: Policy) -> (Policy, ErrorList) {
    let mut policy = defaults;
    let mut errors = ErrorList::new();
    let labels = Path::new("metadata").child("labels");
    let mut invalid = |mode: &str, value: &str, detail: &str| {
        errors.push(Error::invalid(
            &labels.key(&format!("{LABEL_PREFIX}{mode}")),
            value,
            detail,
        ));
    };
    let version = |mode: &str, target: &mut Version, invalid: &mut dyn FnMut(&str, &str, &str)| {
        let key = format!("{mode}-version");
        let Some(value) = label(namespace, &key) else {
            return false;
        };
        *target = Version::parse(value).unwrap_or_else(|detail| {
            invalid(&key, value, detail);
            Version::Latest
        });
        true
    };

    let mut has_enforce_level = false;
    if let Some(value) = label(namespace, ENFORCE) {
        policy.enforce.level = match Level::parse(value) {
            Ok(level) => {
                has_enforce_level = true;
                level
            }
            Err(detail) => {
                invalid(ENFORCE, value, detail);
                Level::Restricted
            }
        };
    }
    version(ENFORCE, &mut policy.enforce.version, &mut invalid);
    if let Some(value) = label(namespace, AUDIT) {
        policy.audit.level = Level::parse(value).unwrap_or_else(|detail| {
            invalid(AUDIT, value, detail);
            Level::Privileged
        });
    }
    version(AUDIT, &mut policy.audit.version, &mut invalid);
    let has_warn_level = label(namespace, WARN).is_some();
    if let Some(value) = label(namespace, WARN) {
        policy.warn.level = Level::parse(value).unwrap_or_else(|detail| {
            invalid(WARN, value, detail);
            Level::Privileged
        });
    }
    let has_warn_version = version(WARN, &mut policy.warn.version, &mut invalid);
    // Without a warn label of its own, a stricter enforce level also warns.
    if !has_warn_level && has_enforce_level && policy.enforce.level > policy.warn.level {
        policy.warn.level = policy.enforce.level;
        if !has_warn_version {
            policy.warn.version = policy.enforce.version;
        }
    }
    (policy, errors)
}
