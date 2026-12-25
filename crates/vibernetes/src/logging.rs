//! The one subscriber of the process: lines on standard error, at a level the operator
//! picks.

use tracing::Level;

use crate::Error;

/// The variable that sets the level when no flag does.
const VARIABLE: &str = "V8S_LOG";

/// The level `--log-level` or else the environment asks for; `info` when neither does.
///
/// # Errors
/// When the name is no level.
pub fn level(flag: Option<&str>, environment: Option<&str>) -> Result<Level, Error> {
    match flag.or(environment) {
        None | Some("") => Ok(Level::INFO),
        Some(name) => name.parse().map_err(|_| {
            format!("log level {name:?}: one of error, warn, info, debug, trace").into()
        }),
    }
}

/// Starts logging for the process.
///
/// # Errors
/// When the level asked for is none.
pub fn init(flag: Option<&str>) -> Result<(), Error> {
    let environment = std::env::var(VARIABLE).ok();
    tracing_subscriber::fmt()
        .with_max_level(level(flag, environment.as_deref())?)
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .init();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_flag_wins_over_the_environment_and_info_is_the_default() {
        assert_eq!(level(None, None).unwrap(), Level::INFO);
        assert_eq!(level(None, Some("debug")).unwrap(), Level::DEBUG);
        assert_eq!(level(Some("WARN"), Some("debug")).unwrap(), Level::WARN);
        let refused = level(Some("loud"), None).unwrap_err().to_string();
        assert!(
            refused.contains("loud") && refused.contains("trace"),
            "{refused}"
        );
    }
}
