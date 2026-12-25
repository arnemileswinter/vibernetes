//! The scheduler's configuration, from the file of `--scheduler-config`.

use std::path::Path;

use v8s_scheduler::Configuration;

use crate::Error;

pub fn read(path: Option<&Path>) -> Result<Configuration, Error> {
    let Some(path) = path else {
        return Ok(Configuration::default());
    };
    let refused = |reason: String| format!("--scheduler-config: {}: {reason}", path.display());
    let text = std::fs::read(path).map_err(|error| refused(error.to_string()))?;
    let configuration = Configuration::parse(&text).map_err(|error| refused(error.to_string()))?;
    Ok(configuration)
}
