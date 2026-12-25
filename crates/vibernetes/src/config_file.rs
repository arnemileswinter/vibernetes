//! `--config`: a YAML file with the names of flags as keys. What the command line gives
//! as well counts instead of what the file says, a list as a whole.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::vec::IntoIter;

use serde_json::Value;
use v8s_api::patch::yaml;
use v8s_crypto::secret::{self, SecretFileError};

use crate::flags::{self, Flag, FlagError};

const NAME: &str = "config";

fn scalar(value: &Value) -> Result<String, &'static str> {
    match value {
        Value::String(text) => Ok(text.clone()),
        Value::Bool(on) => Ok(on.to_string()),
        Value::Number(number) if number.is_f64() => Err("is a decimal number: put it in quotes"),
        Value::Number(number) => Ok(number.to_string()),
        Value::Null => Err("has no value"),
        Value::Array(_) | Value::Object(_) => Err("is neither a value nor a list of values"),
    }
}

fn has_several_documents(text: &str) -> bool {
    text.lines()
        .skip_while(|line| line.trim().is_empty() || line.starts_with(['#', '%']))
        .skip(1)
        .any(|line| line.trim_end() == "---" || line.starts_with("--- "))
}

/// The settings of a file in the form of a command line, each with its name.
fn settings(text: &[u8]) -> Result<Vec<(String, String)>, String> {
    let value = yaml::to_value(text).map_err(|error| format!("not YAML: {error}"))?;
    if let Some(twice) = yaml::duplicate_keys(text).first() {
        return Err(twice.clone());
    }
    if has_several_documents(&String::from_utf8_lossy(text)) {
        return Err("it holds more than one document".to_owned());
    }
    let keys = match value {
        Value::Null => return Ok(Vec::new()),
        Value::Object(keys) => keys,
        _ => return Err("it is not a map of flag names to values".to_owned()),
    };
    let mut settings = Vec::new();
    for (name, value) in keys {
        let is_name = name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if !is_name || name.is_empty() || name.starts_with('-') {
            return Err(format!(
                "{name:?} is not the name of a flag, which is written without the leading dashes"
            ));
        }
        let values = match &value {
            Value::Array(values) => values.iter().map(scalar).collect(),
            one => scalar(one).map(|one| vec![one]),
        };
        let values: Vec<String> = values.map_err(|reason| format!("{name} {reason}"))?;
        settings.extend(
            values
                .into_iter()
                .map(|value| (name.clone(), format!("--{name}={value}"))),
        );
    }
    Ok(settings)
}

/// Reads the options of a command from `args` and from the file `--config` names in
/// them: `set` takes one flag into the options, which begin as `defaults`.
///
/// # Errors
/// About a flag, or about the file: it cannot be read, or holds what is no flag.
pub fn parse<T>(
    args: impl Iterator<Item = String>,
    defaults: impl Fn() -> T,
    mut set: impl FnMut(&mut T, Flag<'_, IntoIter<String>>) -> Result<(), FlagError>,
) -> Result<T, FlagError> {
    let args: Vec<String> = args.collect();
    let mut file = None::<PathBuf>;
    let mut given = BTreeSet::new();
    let mut options = defaults();
    flags::parse(args.clone().into_iter(), |flag| {
        if flag.name() == NAME {
            file = Some(flag.value()?.into());
            return Ok(());
        }
        given.insert(flag.name().to_owned());
        set(&mut options, flag)
    })?;
    let Some(file) = file else {
        return Ok(options);
    };

    let wrong = |reason: String| FlagError::File {
        path: file.display().to_string(),
        reason,
    };
    let text = secret::read_trusted(&file).map_err(|error| match error {
        SecretFileError::Io { source, .. } => wrong(source.to_string()),
        error => FlagError::Exposed(error.to_string()),
    })?;
    let from_file: Vec<String> = settings(&text)
        .map_err(wrong)?
        .into_iter()
        .filter(|(name, _)| !given.contains(name))
        .map(|(_, flag)| flag)
        .collect();
    let mut options = defaults();
    flags::parse(from_file.into_iter(), |flag| set(&mut options, flag))
        .map_err(|mistake| wrong(mistake.to_string()))?;
    flags::parse(args.into_iter(), |flag| {
        if flag.name() == NAME {
            return flag.value().map(drop);
        }
        set(&mut options, flag)
    })?;
    Ok(options)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, Default, PartialEq)]
    struct Options {
        port: u16,
        names: Vec<String>,
        ready: bool,
    }

    fn read(file: &str, args: &[&str]) -> Result<Options, FlagError> {
        let mark: [u8; 8] = v8s_crypto::random::bytes().unwrap();
        let path = std::env::temp_dir().join(format!("v8s-config-{}", u64::from_le_bytes(mark)));
        std::fs::write(&path, file).unwrap();
        let config = format!("--config={}", path.display());
        let args = args.iter().map(ToString::to_string).chain([config]);
        let read = parse(args, Options::default, |options, flag| {
            match flag.name() {
                "port" => options.port = flag.parse()?,
                "name" => options.names.push(flag.value()?),
                "ready" => options.ready = flag.switch()?,
                _ => return Err(flag.unknown()),
            }
            Ok(())
        });
        std::fs::remove_file(&path).unwrap();
        read
    }

    #[test]
    fn keys_are_flags_and_lists_repeat_them() {
        let file = "# a node\n---\nport: 7000\nname:\n  - a\n  - b=c\n  - '7'\nready: true\n";
        let options = read(file, &[]).unwrap();
        assert_eq!(
            options,
            Options {
                port: 7000,
                names: vec!["a".to_owned(), "b=c".to_owned(), "7".to_owned()],
                ready: true,
            }
        );
        assert_eq!(read("name: one\n", &[]).unwrap().names, ["one"]);
        assert_eq!(
            read("# nothing yet\n", &["--port=1"]).unwrap(),
            Options {
                port: 1,
                ..Options::default()
            }
        );
    }

    #[test]
    fn the_command_line_counts_instead_of_the_file() {
        let file = "port: 7000\nname: [a, b]\nready: true\n";
        let options = read(file, &["--name", "c", "--ready=false"]).unwrap();
        assert_eq!(
            options,
            Options {
                port: 7000,
                names: vec!["c".to_owned()],
                ready: false,
            }
        );
    }

    #[test]
    fn what_is_no_setting_is_an_error_that_names_the_file() {
        for (file, reason) in [
            ("nope: 1\n", "unknown flag --nope"),
            ("config: /other\n", "unknown flag --config"),
            ("help: true\n", "unknown flag --help"),
            ("--port: 1\n", "without the leading dashes"),
            ("port=1: 2\n", "without the leading dashes"),
            ("port: x\n", "flag --port: invalid value \"x\""),
            ("port:\n", "port has no value"),
            ("name: 1.10\n", "put it in quotes"),
            ("name: {a: b}\n", "neither a value nor a list"),
            ("name: [[a]]\n", "neither a value nor a list"),
            ("port: 1\nport: 2\n", "already set"),
            ("port: 1\n---\nport: 2\n", "more than one document"),
            ("- port\n", "not a map"),
            ("port: [\n", "not YAML"),
        ] {
            let error = read(file, &[]).unwrap_err();
            assert!(matches!(error, FlagError::File { .. }), "{file:?}");
            let said = error.to_string();
            assert!(said.contains("v8s-config-"), "{said}");
            assert!(said.contains(reason), "{file:?}: {said}");
        }
        let missing = ["--config=/nonexistent/config.yaml".to_owned()];
        let error = parse(missing.into_iter(), || (), |(), flag| Err(flag.unknown()));
        assert!(matches!(error, Err(FlagError::File { .. })));
    }

    #[test]
    fn help_is_given_whatever_the_file_holds() {
        assert_eq!(read("nope: 1\n", &["--help"]), Err(FlagError::Help));
    }
}
