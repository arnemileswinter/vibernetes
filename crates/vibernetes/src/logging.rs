//! The one subscriber of the process: lines on standard error, at the levels the
//! operator picks, for everything or per part of the program.

use std::str::FromStr;

use tracing::{Level, Subscriber};
use tracing_subscriber::Layer;
use tracing_subscriber::filter::Targets;
use tracing_subscriber::fmt::MakeWriter;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::registry::LookupSpan;
use tracing_subscriber::util::SubscriberInitExt;

use crate::Error;

/// The variable that sets the levels when no flag does.
const VARIABLE: &str = "V8S_LOG";

/// How a line is written.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Format {
    #[default]
    Text,
    /// One JSON object per line.
    Json,
}

impl FromStr for Format {
    type Err = &'static str;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        match name {
            "text" => Ok(Self::Text),
            "json" => Ok(Self::Json),
            _ => Err("one of text, json"),
        }
    }
}

fn level(name: &str) -> Result<Level, Error> {
    name.parse()
        .map_err(|_| format!("log level {name:?}: one of error, warn, info, debug, trace").into())
}

/// What `--log-level` or else the environment asks to be logged: a level for everything,
/// `<target>=<level>` for what a module and those below it log, or several of these with
/// commas between. `info` for whatever is not named.
///
/// # Errors
/// When a part is neither.
pub fn filter(flag: Option<&str>, environment: Option<&str>) -> Result<Targets, Error> {
    let asked = flag.or(environment).unwrap_or_default();
    let mut targets = Targets::new().with_default(Level::INFO);
    for part in asked.split(',').map(str::trim) {
        targets = match part.split_once('=') {
            None if part.is_empty() => targets,
            None => targets.with_default(level(part)?),
            Some((target, name)) if !target.trim().is_empty() => {
                targets.with_target(target.trim(), level(name.trim())?)
            }
            Some(_) => {
                return Err(format!("log filter {part:?}: <level> or <target>=<level>").into());
            }
        };
    }
    Ok(targets)
}

fn lines<S, W>(format: Format, writer: W) -> Box<dyn Layer<S> + Send + Sync>
where
    S: Subscriber + for<'a> LookupSpan<'a>,
    W: for<'a> MakeWriter<'a> + Send + Sync + 'static,
{
    let lines = tracing_subscriber::fmt::layer()
        .with_writer(writer)
        .with_ansi(false);
    match format {
        Format::Text => lines.boxed(),
        Format::Json => lines.json().boxed(),
    }
}

/// Starts logging for the process.
///
/// # Errors
/// When what is asked to be logged does not parse.
pub fn init(flag: Option<&str>, format: Format) -> Result<(), Error> {
    let environment = std::env::var(VARIABLE).ok();
    tracing_subscriber::registry()
        .with(filter(flag, environment.as_deref())?)
        .with(lines(format, std::io::stderr))
        .init();
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io::{self, Write};
    use std::sync::{Arc, Mutex};

    use super::*;

    #[derive(Clone, Default)]
    struct Written(Arc<Mutex<Vec<u8>>>);

    impl Write for Written {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().write(bytes)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn json_is_one_object_per_event() {
        let written = Written::default();
        let writer = written.clone();
        let lines = lines(Format::Json, move || writer.clone());
        let subscriber = tracing_subscriber::registry().with(lines);
        tracing::subscriber::with_default(subscriber, || {
            tracing::warn!(node = "n1", tries = 2, "two\nlines and a \"quote\"");
            tracing::info!("next");
        });
        let written = String::from_utf8(written.0.lock().unwrap().clone()).unwrap();
        let events: Vec<serde_json::Value> = written
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0]["level"], "WARN");
        assert_eq!(events[0]["target"], module_path!());
        assert!(events[0]["timestamp"].is_string());
        assert_eq!(
            events[0]["fields"],
            serde_json::json!({"message": "two\nlines and a \"quote\"", "node": "n1", "tries": 2})
        );
        assert_eq!(events[1]["fields"]["message"], "next");
    }

    #[test]
    fn a_format_is_text_or_json() {
        assert_eq!("json".parse(), Ok(Format::Json));
        assert_eq!("text".parse(), Ok(Format::Text));
        assert!("JSON ".parse::<Format>().is_err());
        assert_eq!(Format::default(), Format::Text);
    }

    #[test]
    fn the_flag_wins_over_the_environment_and_info_is_the_default() {
        let logs = |flag, environment, level: Level| {
            filter(flag, environment)
                .unwrap()
                .would_enable("v8s_store::writer", &level)
        };
        assert!(logs(None, None, Level::INFO));
        assert!(!logs(None, None, Level::DEBUG));
        assert!(logs(None, Some("debug"), Level::DEBUG));
        assert!(logs(Some("WARN"), Some("debug"), Level::WARN));
        assert!(!logs(Some("WARN"), Some("debug"), Level::INFO));
        let refused = filter(Some("loud"), None).unwrap_err().to_string();
        assert!(
            refused.contains("loud") && refused.contains("trace"),
            "{refused}"
        );
    }

    #[test]
    fn a_target_has_its_own_level_and_the_rest_keeps_the_general_one() {
        let asked = "warn, v8s_store=debug,v8s_consensus::net = trace";
        let logged = filter(None, Some(asked)).unwrap();
        assert!(logged.would_enable("v8s_store", &Level::DEBUG));
        assert!(logged.would_enable("v8s_store::writer", &Level::DEBUG));
        assert!(!logged.would_enable("v8s_store::writer", &Level::TRACE));
        assert!(logged.would_enable("v8s_consensus::net", &Level::TRACE));
        assert!(!logged.would_enable("v8s_consensus::node", &Level::INFO));
        assert!(logged.would_enable("v8s_apiserver", &Level::WARN));
        // Without a general level the rest stays at info.
        let only = filter(Some("v8s_store=error"), None).unwrap();
        assert!(only.would_enable("v8s_node", &Level::INFO));
        assert!(!only.would_enable("v8s_store", &Level::WARN));

        for wrong in ["=debug", "v8s_store=loud", "v8s_store="] {
            assert!(filter(Some(wrong), None).is_err(), "{wrong}");
        }
    }
}
