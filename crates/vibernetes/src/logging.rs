//! The one subscriber of the process: lines on standard error, at the levels the
//! operator picks, for everything or per part of the program.

use tracing::Level;
use tracing_subscriber::filter::Targets;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

use crate::Error;

/// The variable that sets the levels when no flag does.
const VARIABLE: &str = "V8S_LOG";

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

/// Starts logging for the process.
///
/// # Errors
/// When what is asked to be logged does not parse.
pub fn init(flag: Option<&str>) -> Result<(), Error> {
    let environment = std::env::var(VARIABLE).ok();
    let lines = tracing_subscriber::fmt::layer()
        .with_writer(std::io::stderr)
        .with_ansi(false);
    tracing_subscriber::registry()
        .with(filter(flag, environment.as_deref())?)
        .with(lines)
        .init();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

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
