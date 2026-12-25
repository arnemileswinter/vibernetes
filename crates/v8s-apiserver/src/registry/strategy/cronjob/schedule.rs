//! Whether a cron schedule is one the CronJob controller can run: five fields or a
//! descriptor, optionally led by a time zone.

use std::path::PathBuf;

struct Bounds {
    min: u64,
    max: u64,
    names: &'static [&'static str],
    /// The number the first name stands for.
    first: u64,
}

const MINUTES: Bounds = Bounds {
    min: 0,
    max: 59,
    names: &[],
    first: 0,
};
const HOURS: Bounds = Bounds {
    min: 0,
    max: 23,
    names: &[],
    first: 0,
};
const DAYS_OF_MONTH: Bounds = Bounds {
    min: 1,
    max: 31,
    names: &[],
    first: 0,
};
const MONTHS: Bounds = Bounds {
    min: 1,
    max: 12,
    names: &[
        "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
    ],
    first: 1,
};
const DAYS_OF_WEEK: Bounds = Bounds {
    min: 0,
    max: 6,
    names: &["sun", "mon", "tue", "wed", "thu", "fri", "sat"],
    first: 0,
};
const DESCRIPTORS: [&str; 7] = [
    "@yearly",
    "@annually",
    "@monthly",
    "@weekly",
    "@daily",
    "@midnight",
    "@hourly",
];
const ZONE_DIRECTORIES: [&str; 4] = [
    "/usr/share/zoneinfo",
    "/usr/share/lib/zoneinfo",
    "/usr/lib/locale/TZ",
    "/etc/zoneinfo",
];

/// Accepts the name of a time zone the host's zone database holds.
pub(super) fn load_location(name: &str) -> Result<(), String> {
    let configured = std::env::var_os("ZONEINFO").map(PathBuf::from);
    let directories = configured
        .into_iter()
        .chain(ZONE_DIRECTORIES.iter().map(PathBuf::from));
    load_location_from(name, directories)
}

pub(super) fn load_location_from(
    name: &str,
    mut directories: impl Iterator<Item = PathBuf>,
) -> Result<(), String> {
    if name.is_empty() || name == "UTC" || name == "Local" {
        return Ok(());
    }
    if name.contains("..") || name.starts_with('/') || name.starts_with('\\') {
        return Err("time: invalid location name".to_owned());
    }
    let known = directories.any(|directory| {
        std::fs::read(directory.join(name)).is_ok_and(|bytes| bytes.starts_with(b"TZif"))
    });
    if known {
        Ok(())
    } else {
        Err(format!("unknown time zone {name}"))
    }
}

fn parse_number(text: &str, expression: &str) -> Result<u64, String> {
    let number: i64 = text.parse().map_err(|_| {
        let reason = if !text.is_empty()
            && text
                .strip_prefix(['+', '-'])
                .unwrap_or(text)
                .bytes()
                .all(|b| b.is_ascii_digit())
        {
            "value out of range"
        } else {
            "invalid syntax"
        };
        format!("failed to parse int from {text}: strconv.Atoi: parsing {text:?}: {reason}")
    })?;
    u64::try_from(number)
        .map_err(|_| format!("negative number ({number}) not allowed: {expression}"))
}

fn parse_number_or_name(text: &str, bounds: &Bounds, expression: &str) -> Result<u64, String> {
    let lowered = text.to_ascii_lowercase();
    match bounds.names.iter().position(|name| *name == lowered) {
        Some(position) => Ok(bounds.first + position as u64),
        None => parse_number(text, expression),
    }
}

fn check_range(expression: &str, bounds: &Bounds) -> Result<(), String> {
    let parts: Vec<&str> = expression.split('/').collect();
    let limits: Vec<&str> = parts[0].split('-').collect();
    let (start, mut end) = if limits[0] == "*" || limits[0] == "?" {
        (bounds.min, bounds.max)
    } else {
        let start = parse_number_or_name(limits[0], bounds, expression)?;
        match limits.len() {
            1 => (start, start),
            2 => (start, parse_number_or_name(limits[1], bounds, expression)?),
            _ => return Err(format!("too many hyphens: {expression}")),
        }
    };
    let step = match parts.len() {
        1 => 1,
        2 => {
            let step = parse_number(parts[1], expression)?;
            if limits.len() == 1 {
                end = bounds.max;
            }
            step
        }
        _ => return Err(format!("too many slashes: {expression}")),
    };
    if start < bounds.min {
        return Err(format!(
            "beginning of range ({start}) below minimum ({}): {expression}",
            bounds.min
        ));
    }
    if end > bounds.max {
        return Err(format!(
            "end of range ({end}) above maximum ({}): {expression}",
            bounds.max
        ));
    }
    if start > end {
        return Err(format!(
            "beginning of range ({start}) beyond end of range ({end}): {expression}"
        ));
    }
    if step == 0 {
        return Err(format!(
            "step of range should be a positive number: {expression}"
        ));
    }
    Ok(())
}

fn check_field(field: &str, bounds: &Bounds) -> Result<(), String> {
    field
        .split(',')
        .filter(|range| !range.is_empty())
        .try_for_each(|range| check_range(range, bounds))
}

/// A Go duration: one or more decimal numbers, each with a unit.
fn check_duration(text: &str) -> Result<(), String> {
    const UNITS: [&str; 7] = ["ns", "us", "µs", "μs", "ms", "s", "m"];
    let invalid = || format!("time: invalid duration {text:?}");
    let mut rest = text.strip_prefix(['+', '-']).unwrap_or(text);
    if rest == "0" {
        return Ok(());
    }
    if rest.is_empty() {
        return Err(invalid());
    }
    while !rest.is_empty() {
        let digits = rest.len() - rest.trim_start_matches(|c: char| c.is_ascii_digit()).len();
        let mut after = &rest[digits..];
        let mut fraction = 0;
        if let Some(tail) = after.strip_prefix('.') {
            fraction = tail.len() - tail.trim_start_matches(|c: char| c.is_ascii_digit()).len();
            after = &tail[fraction..];
        }
        if digits == 0 && fraction == 0 {
            return Err(invalid());
        }
        let unit_length = after
            .find(|c: char| c == '.' || c.is_ascii_digit())
            .unwrap_or(after.len());
        let unit = &after[..unit_length];
        if unit.is_empty() {
            return Err(format!("time: missing unit in duration {text:?}"));
        }
        if unit != "h" && !UNITS.contains(&unit) {
            return Err(format!("time: unknown unit {unit:?} in duration {text:?}"));
        }
        rest = &after[unit_length..];
    }
    Ok(())
}

/// Checks a schedule in the standard five-field format, with descriptors such as
/// `@hourly` and `@every 5m`.
pub(super) fn parse(schedule: &str) -> Result<(), String> {
    if schedule.is_empty() {
        return Err("empty spec string".to_owned());
    }
    let mut spec = schedule;
    if spec.starts_with("TZ=") || spec.starts_with("CRON_TZ=") {
        let equals = spec.find('=').map_or(0, |at| at + 1);
        let Some(space) = spec.find(' ') else {
            return Err(format!(
                "invalid schedule format: runtime error: slice bounds out of range [{equals}:-1]"
            ));
        };
        let zone = &spec[equals..space];
        load_location(zone).map_err(|error| format!("provided bad location {zone}: {error}"))?;
        spec = spec[space..].trim();
    }
    if spec.starts_with('@') {
        if DESCRIPTORS.contains(&spec) {
            return Ok(());
        }
        return match spec.strip_prefix("@every ") {
            Some(duration) => check_duration(duration)
                .map_err(|error| format!("failed to parse duration {spec}: {error}")),
            None => Err(format!("unrecognized descriptor: {spec}")),
        };
    }
    let fields: Vec<&str> = spec.split_whitespace().collect();
    if fields.len() != 5 {
        return Err(format!(
            "expected exactly 5 fields, found {}: [{}]",
            fields.len(),
            fields.join(" ")
        ));
    }
    let bounds = [&MINUTES, &HOURS, &DAYS_OF_MONTH, &MONTHS, &DAYS_OF_WEEK];
    fields
        .iter()
        .zip(bounds)
        .try_for_each(|(field, bounds)| check_field(field, bounds))
}
