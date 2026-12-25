//! What the process says when it ends: a code for whoever started it, and the usage of a
//! command that was asked for or misread.

use std::process::ExitCode;

use vibernetes::member::JoinFailure;
use vibernetes::replica::{self, Incomplete};

use crate::Error;
use crate::flags::FlagError;

/// Flags, or files they name, that cannot be used: a mistake on this machine. The units
/// start the process again after every other code.
const UNUSABLE: u8 = 2;
/// The cluster turned this machine away, until something changes there.
const REFUSED: u8 = 3;

/// The usage of a command, for somebody who asked for it.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
struct Help(String);

#[derive(Debug, thiserror::Error)]
#[error("{0}")]
struct Unusable(String);

#[derive(Debug, thiserror::Error)]
#[error("{0}")]
struct Refused(String);

/// What was given to start with is wrong or missing.
pub fn unusable(why: impl Into<Error>) -> Error {
    Unusable(why.into().to_string()).into()
}

/// The cluster does not take this machine as it is.
pub fn refused(why: impl Into<Error>) -> Error {
    Refused(why.into().to_string()).into()
}

/// Puts the usage of a command to an error about its command line, or in place of a
/// request for it. Any other error stays what it is.
pub fn with_usage(error: Error, usage: &str) -> Error {
    match error.downcast_ref::<FlagError>() {
        Some(FlagError::Help) => Help(usage.to_owned()).into(),
        Some(mistake) => unusable(format!("{mistake}\n{usage}")),
        None => error,
    }
}

/// The code the process ends with on `error`.
pub fn code(error: &Error) -> u8 {
    if error.is::<FlagError>() || error.is::<Unusable>() {
        return UNUSABLE;
    }
    // Starting again changes nothing about it, and nobody waits for this server.
    let mut cause: Option<&(dyn std::error::Error + 'static)> = Some(error.as_ref());
    while let Some(this) = cause {
        if this.is::<Incomplete>() {
            return UNUSABLE;
        }
        cause = this.source();
    }
    match error.downcast_ref::<JoinFailure>() {
        Some(
            JoinFailure::Token(_) | JoinFailure::Authority(_) | JoinFailure::OtherCluster { .. },
        ) => UNUSABLE,
        Some(JoinFailure::Refused { .. }) => REFUSED,
        None if error.is::<Refused>() => REFUSED,
        None => 1,
    }
}

/// Tells how the command ended.
pub fn tell(result: Result<(), Error>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) if error.is::<Help>() => {
            println!("{error}");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("vibernetes: {error}");
            ExitCode::from(code(&error))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failure_a_mistake_and_a_refusal_are_told_apart() {
        assert_eq!(code(&"the disk is full".into()), 1);
        assert_eq!(code(&unusable("no such file")), 2);
        assert_eq!(code(&FlagError::Unknown("x".into()).into()), 2);
        let mistake = with_usage(FlagError::Unknown("x".into()).into(), "usage: v");
        assert_eq!(code(&mistake), 2);
        assert_eq!(mistake.to_string(), "unknown flag --x\nusage: v");
        assert_eq!(code(&JoinFailure::Token("gone".into()).into()), 2);
        let elsewhere = JoinFailure::OtherCluster {
            seed: "192.0.2.1:6444".to_owned(),
            file: "ca.pem".into(),
        };
        assert_eq!(code(&elsewhere.into()), 2);
        assert_eq!(code(&refused("expired")), 3);
        let turned_away = JoinFailure::Refused {
            seed: "192.0.2.1:6444".to_owned(),
            reason: "no".to_owned(),
        };
        assert_eq!(code(&turned_away.into()), 3);
        let change = v8s_store::Change {
            revision: 7,
            key: "things/a".into(),
            value: None,
            last: None,
            ttl: None,
        };
        let batch = v8s_store::LogBatch {
            changes: vec![change],
        };
        let lacking = replica::Continuity::new(0, 0).follow(1, &batch);
        let lacking = v8s_consensus::MachineError::new(lacking.unwrap_err());
        assert_eq!(code(&v8s_consensus::StartError::from(lacking).into()), 2);
        // What is no mistake on the command line gets no usage.
        assert_eq!(with_usage("failed".into(), "usage").to_string(), "failed");
    }

    #[test]
    fn asking_for_help_is_no_mistake() {
        let help = with_usage(FlagError::Help.into(), "usage: v");
        assert!(help.is::<Help>());
        assert_eq!(help.to_string(), "usage: v");
    }
}
