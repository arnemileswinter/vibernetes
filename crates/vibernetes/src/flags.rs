//! Command-line flags: `--name=value`, `--name value`, or a bare `--name` for a switch.

use std::collections::BTreeMap;
use std::str::FromStr;
use std::sync::{Mutex, PoisonError};

use thiserror::Error;

/// Where every command keeps and looks for the state of this machine, unless `--data-dir`
/// names another place.
pub const DATA_DIR: &str = "/var/lib/vibernetes";

#[derive(Debug, Error, PartialEq, Eq)]
pub enum FlagError {
    /// No mistake: the usage is wanted.
    #[error("the usage was asked for")]
    Help,
    #[error("unknown command {0:?}")]
    Command(String),
    #[error("{0}")]
    Incomplete(&'static str),
    #[error("{path}: {reason}")]
    File { path: String, reason: String },
    #[error("{0}")]
    Exposed(String),
    #[error("unexpected argument {0:?}")]
    Positional(String),
    #[error("unknown flag --{0}")]
    Unknown(String),
    #[error("flag --{0} needs a value")]
    MissingValue(String),
    #[error("flag --{0} takes no value")]
    UnexpectedValue(String),
    #[error("flag --{name}: invalid value {value:?}: {reason}")]
    Invalid {
        name: String,
        value: String,
        reason: String,
    },
}

static GIVEN: Mutex<BTreeMap<String, String>> = Mutex::new(BTreeMap::new());

fn record(name: &str, value: &str) {
    GIVEN
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert(name.to_owned(), value.to_owned());
}

/// The flags this process was given, with their values. No flag takes a secret: those
/// are read from the files flags name.
pub fn given() -> BTreeMap<String, String> {
    GIVEN.lock().unwrap_or_else(PoisonError::into_inner).clone()
}

/// One flag as it is being read; the handler says whether it takes a value.
pub struct Flag<'a, I> {
    name: String,
    inline: Option<String>,
    rest: &'a mut I,
}

impl<I: Iterator<Item = String>> Flag<'_, I> {
    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn value(self) -> Result<String, FlagError> {
        match self.inline.or_else(|| self.rest.next()) {
            Some(value) => {
                record(&self.name, &value);
                Ok(value)
            }
            None => Err(FlagError::MissingValue(self.name)),
        }
    }

    pub fn parse<T: FromStr<Err: std::fmt::Display>>(self) -> Result<T, FlagError> {
        let name = self.name.clone();
        let value = self.value()?;
        value.parse().map_err(|e: T::Err| FlagError::Invalid {
            name,
            reason: e.to_string(),
            value,
        })
    }

    pub fn switch(self) -> Result<bool, FlagError> {
        let on = match self.inline.as_deref() {
            None | Some("true") => true,
            Some("false") => false,
            Some(_) => return Err(FlagError::UnexpectedValue(self.name)),
        };
        record(&self.name, if on { "true" } else { "false" });
        Ok(on)
    }

    pub fn unknown(self) -> FlagError {
        FlagError::Unknown(self.name)
    }
}

fn asks_for_help(arg: &str) -> bool {
    matches!(arg, "--help" | "-h")
}

/// The command that comes next.
pub fn command(args: &mut impl Iterator<Item = String>) -> Result<String, FlagError> {
    args.next()
        .filter(|command| command != "help" && !asks_for_help(command))
        .ok_or(FlagError::Help)
}

/// The argument that comes next and is no flag; `missing` says what it is to be.
pub fn argument(
    args: &mut impl Iterator<Item = String>,
    missing: &'static str,
) -> Result<String, FlagError> {
    match args.next() {
        Some(arg) if asks_for_help(&arg) => Err(FlagError::Help),
        Some(arg) if !arg.starts_with("--") => Ok(arg),
        _ => Err(FlagError::Incomplete(missing)),
    }
}

/// Calls `handle` for each flag of `args`. `--help` and `-h` end it wherever they are
/// not the value of a flag.
pub fn parse<I: Iterator<Item = String>>(
    mut args: I,
    mut handle: impl FnMut(Flag<'_, I>) -> Result<(), FlagError>,
) -> Result<(), FlagError> {
    while let Some(arg) = args.next() {
        if asks_for_help(&arg) {
            return Err(FlagError::Help);
        }
        let Some(flag) = arg.strip_prefix("--").filter(|flag| !flag.is_empty()) else {
            return Err(FlagError::Positional(arg));
        };
        let (name, inline) = match flag.split_once('=') {
            Some((name, value)) => (name.to_owned(), Some(value.to_owned())),
            None => (flag.to_owned(), None),
        };
        handle(Flag {
            name,
            inline,
            rest: &mut args,
        })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(args: &[&str]) -> Result<(u16, Vec<String>, bool), FlagError> {
        let (mut port, mut names, mut on) = (0, Vec::new(), false);
        parse(args.iter().map(ToString::to_string), |flag| {
            match flag.name() {
                "port" => port = flag.parse()?,
                "name" => names.push(flag.value()?),
                "on" => on = flag.switch()?,
                _ => return Err(flag.unknown()),
            }
            Ok(())
        })?;
        Ok((port, names, on))
    }

    #[test]
    fn values_follow_an_equals_sign_or_a_space() {
        let read = read(&["--port=1", "--name", "a", "--name=b=c", "--on"]).unwrap();
        assert_eq!(read, (1, vec!["a".to_owned(), "b=c".to_owned()], true));
        assert_eq!(read_on("--on=false"), Ok(false));
    }

    fn read_on(arg: &str) -> Result<bool, FlagError> {
        read(&[arg]).map(|(_, _, on)| on)
    }

    #[test]
    fn help_is_found_in_any_position_but_as_a_value() {
        for args in [
            &["--help"][..],
            &["-h"],
            &["--port=1", "--on", "--help"],
            &["--name", "a", "-h", "--nope"],
        ] {
            assert_eq!(read(args), Err(FlagError::Help), "{args:?}");
        }
        let named = read(&["--name", "--help", "--name=-h"]).unwrap();
        assert_eq!(named.1, ["--help", "-h"]);

        let args = |args: &[&str]| {
            let args: Vec<String> = args.iter().map(ToString::to_string).collect();
            args.into_iter()
        };
        for asking in [&["help"][..], &["--help"], &["-h", "list"], &[]] {
            assert_eq!(command(&mut args(asking)), Err(FlagError::Help));
        }
        assert_eq!(command(&mut args(&["list"])).as_deref(), Ok("list"));
        assert_eq!(argument(&mut args(&["a"]), "a file").as_deref(), Ok("a"));
        let missing = Err(FlagError::Incomplete("a file"));
        assert_eq!(argument(&mut args(&["-h"]), "a file"), Err(FlagError::Help));
        assert_eq!(argument(&mut args(&["--on"]), "a file"), missing);
        assert_eq!(argument(&mut args(&[]), "a file"), missing);
    }

    #[test]
    fn mistakes_are_named() {
        assert_eq!(read(&["--nope"]), Err(FlagError::Unknown("nope".into())));
        assert_eq!(read(&["x"]), Err(FlagError::Positional("x".into())));
        assert_eq!(
            read(&["--name"]),
            Err(FlagError::MissingValue("name".into()))
        );
        assert_eq!(
            read_on("--on=maybe"),
            Err(FlagError::UnexpectedValue("on".into()))
        );
        assert!(matches!(
            read(&["--port=x"]),
            Err(FlagError::Invalid { .. })
        ));
    }
}
