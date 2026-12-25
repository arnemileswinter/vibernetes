//! Cron schedules: the standard five fields, the `@` descriptors and `@every`.
//!
//! A day matches when day-of-month and day-of-week both match, unless both are restricted;
//! then either suffices. Times are civil times of the schedule's zone: an hour the zone skips
//! does not run, an hour it repeats runs twice.

use std::sync::Arc;

use k8s_openapi::jiff::Timestamp;

use super::zone::{Civil, Zone, Zones};

/// Set in a field given as `*` or `?`.
const STAR: u64 = 1 << 63;

/// What [`Schedule::next`] returns when a schedule never fires: 0001-01-01T00:00:00Z.
pub(super) const NEVER: Timestamp = Timestamp::constant(-62_135_596_800, 0);

struct Bounds {
    min: u64,
    max: u64,
    names: &'static [&'static str],
}

const MINUTES: Bounds = Bounds {
    min: 0,
    max: 59,
    names: &[],
};
const HOURS: Bounds = Bounds {
    min: 0,
    max: 23,
    names: &[],
};
const DAYS_OF_MONTH: Bounds = Bounds {
    min: 1,
    max: 31,
    names: &[],
};
const MONTHS: Bounds = Bounds {
    min: 1,
    max: 12,
    names: &[
        "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
    ],
};
const DAYS_OF_WEEK: Bounds = Bounds {
    min: 0,
    max: 6,
    names: &["sun", "mon", "tue", "wed", "thu", "fri", "sat"],
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Fields {
    minute: u64,
    hour: u64,
    day_of_month: u64,
    month: u64,
    day_of_week: u64,
    zone: Arc<Zone>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Schedule {
    Fields(Fields),
    /// Every so many seconds.
    Every(i64),
}

fn atoi(text: &str) -> Result<u64, String> {
    let failed = |why: &str| {
        format!("failed to parse int from {text}: strconv.Atoi: parsing {text:?}: {why}")
    };
    let digits = text.strip_prefix(['+', '-']).unwrap_or(text);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(failed("invalid syntax"));
    }
    let number: i64 = text.parse().map_err(|_| failed("value out of range"))?;
    u64::try_from(number).map_err(|_| format!("negative number ({number}) not allowed: {text}"))
}

fn int_or_name(text: &str, bounds: &Bounds) -> Result<u64, String> {
    let lower = text.to_ascii_lowercase();
    match bounds.names.iter().position(|name| *name == lower) {
        Some(index) => Ok(index as u64 + bounds.min),
        None => atoi(text),
    }
}

fn bits(min: u64, max: u64, step: u64) -> u64 {
    (min..=max)
        .step_by(usize::try_from(step).unwrap_or(usize::MAX))
        .fold(0, |bits, i| bits | 1 << i)
}

const fn all(bounds: &Bounds) -> u64 {
    (u64::MAX >> (63 - bounds.max)) & (u64::MAX << bounds.min) | STAR
}

/// `number | number-number | * | ?`, each optionally followed by `/step`.
fn range(expr: &str, bounds: &Bounds) -> Result<u64, String> {
    let range_and_step: Vec<&str> = expr.split('/').collect();
    let low_and_high: Vec<&str> = range_and_step[0].split('-').collect();
    let mut extra = 0;
    let (start, mut end) = if matches!(low_and_high[0], "*" | "?") {
        extra = STAR;
        (bounds.min, bounds.max)
    } else {
        let start = int_or_name(low_and_high[0], bounds)?;
        match low_and_high.len() {
            1 => (start, start),
            2 => (start, int_or_name(low_and_high[1], bounds)?),
            _ => return Err(format!("too many hyphens: {expr}")),
        }
    };
    let step = match range_and_step.len() {
        1 => 1,
        2 => {
            let step = atoi(range_and_step[1])?;
            // `n/step` runs from n to the end of the range.
            if low_and_high.len() == 1 {
                end = bounds.max;
            }
            if step > 1 {
                extra = 0;
            }
            step
        }
        _ => return Err(format!("too many slashes: {expr}")),
    };
    if start < bounds.min {
        return Err(format!(
            "beginning of range ({start}) below minimum ({}): {expr}",
            bounds.min
        ));
    }
    if end > bounds.max {
        return Err(format!(
            "end of range ({end}) above maximum ({}): {expr}",
            bounds.max
        ));
    }
    if start > end {
        return Err(format!(
            "beginning of range ({start}) beyond end of range ({end}): {expr}"
        ));
    }
    if step == 0 {
        return Err(format!("step of range should be a positive number: {expr}"));
    }
    Ok(bits(start, end, step) | extra)
}

fn field(field: &str, bounds: &Bounds) -> Result<u64, String> {
    field
        .split(',')
        .filter(|expr| !expr.is_empty())
        .try_fold(0, |bits, expr| Ok(bits | range(expr, bounds)?))
}

/// A duration the way Go writes one, such as `1h30m` or `1.5s`, in nanoseconds.
fn duration(text: &str) -> Result<i128, String> {
    const UNITS: [(&str, f64); 8] = [
        ("ns", 1.0),
        ("us", 1e3),
        ("µs", 1e3),
        ("μs", 1e3),
        ("ms", 1e6),
        ("s", 1e9),
        ("m", 60e9),
        ("h", 3600e9),
    ];
    let invalid = || format!("time: invalid duration {text:?}");
    let (negative, mut rest) = match text.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, text.strip_prefix('+').unwrap_or(text)),
    };
    if rest == "0" {
        return Ok(0);
    }
    if rest.is_empty() {
        return Err(invalid());
    }
    let mut total = 0.0_f64;
    while !rest.is_empty() {
        let number = rest
            .find(|c: char| c != '.' && !c.is_ascii_digit())
            .unwrap_or(rest.len());
        let (value, tail) = rest.split_at(number);
        if value.is_empty() || value == "." || value.matches('.').count() > 1 {
            return Err(invalid());
        }
        let value: f64 = format!("0{value}").parse().map_err(|_| invalid())?;
        let unit_len = tail
            .find(|c: char| c == '.' || c.is_ascii_digit())
            .unwrap_or(tail.len());
        let (unit, tail) = tail.split_at(unit_len);
        if unit.is_empty() {
            return Err(format!("time: missing unit in duration {text:?}"));
        }
        let scale = UNITS
            .iter()
            .find(|(name, _)| *name == unit)
            .map(|(_, scale)| *scale)
            .ok_or_else(|| format!("time: unknown unit {unit:?} in duration {text:?}"))?;
        total += value * scale;
        if total > i64::MAX as f64 {
            return Err(invalid());
        }
        rest = tail;
    }
    #[expect(
        clippy::cast_possible_truncation,
        reason = "bounded by i64::MAX just above"
    )]
    let nanos = total as i128;
    Ok(if negative { -nanos } else { nanos })
}

fn descriptor(descriptor: &str, zone: Arc<Zone>) -> Result<Schedule, String> {
    let first = |bounds: &Bounds| 1 << bounds.min;
    let (hour, day_of_month, month, day_of_week) = match descriptor {
        "@yearly" | "@annually" => (
            first(&HOURS),
            first(&DAYS_OF_MONTH),
            first(&MONTHS),
            all(&DAYS_OF_WEEK),
        ),
        "@monthly" => (
            first(&HOURS),
            first(&DAYS_OF_MONTH),
            all(&MONTHS),
            all(&DAYS_OF_WEEK),
        ),
        "@weekly" => (
            first(&HOURS),
            all(&DAYS_OF_MONTH),
            all(&MONTHS),
            first(&DAYS_OF_WEEK),
        ),
        "@daily" | "@midnight" => (
            first(&HOURS),
            all(&DAYS_OF_MONTH),
            all(&MONTHS),
            all(&DAYS_OF_WEEK),
        ),
        "@hourly" => (
            all(&HOURS),
            all(&DAYS_OF_MONTH),
            all(&MONTHS),
            all(&DAYS_OF_WEEK),
        ),
        _ => {
            let Some(every) = descriptor.strip_prefix("@every ") else {
                return Err(format!("unrecognized descriptor: {descriptor}"));
            };
            let nanos = duration(every)
                .map_err(|error| format!("failed to parse duration {descriptor}: {error}"))?;
            let seconds = i64::try_from(nanos / 1_000_000_000).unwrap_or(i64::MAX);
            return Ok(Schedule::Every(seconds.max(1)));
        }
    };
    Ok(Schedule::Fields(Fields {
        minute: first(&MINUTES),
        hour,
        day_of_month,
        month,
        day_of_week,
        zone,
    }))
}

impl Schedule {
    /// Parses a schedule, optionally prefixed with `TZ=<zone> ` or `CRON_TZ=<zone> `; without
    /// the prefix the schedule runs on local time.
    pub(super) fn parse(spec: &str, zones: &Zones) -> Result<Self, String> {
        if spec.is_empty() {
            return Err("empty spec string".into());
        }
        let mut spec = spec;
        let mut zone = None;
        if spec.starts_with("TZ=") || spec.starts_with("CRON_TZ=") {
            let (assignment, rest) = spec
                .split_once(' ')
                .ok_or("invalid schedule format: time zone without a schedule")?;
            let name = assignment.split_once('=').map_or("", |(_, name)| name);
            zone = Some(
                zones
                    .load(name)
                    .map_err(|error| format!("provided bad location {name}: {error}"))?,
            );
            spec = rest.trim();
        }
        let zone = zone.unwrap_or_else(|| zones.local());
        if spec.starts_with('@') {
            return descriptor(spec, zone);
        }
        let fields: Vec<&str> = spec.split_whitespace().collect();
        let &[minute, hour, day_of_month, month, day_of_week] = fields.as_slice() else {
            return Err(format!(
                "expected exactly 5 fields, found {}: [{}]",
                fields.len(),
                fields.join(" ")
            ));
        };
        Ok(Self::Fields(Fields {
            minute: field(minute, &MINUTES)?,
            hour: field(hour, &HOURS)?,
            day_of_month: field(day_of_month, &DAYS_OF_MONTH)?,
            month: field(month, &MONTHS)?,
            day_of_week: field(day_of_week, &DAYS_OF_WEEK)?,
            zone,
        }))
    }

    /// The first activation after `after`, or [`NEVER`].
    ///
    /// Every instant the calendar arithmetic of this module and of the zones works on
    /// comes in here, as a `Timestamp`: within ten thousand years of the epoch, with
    /// zone offsets of 32 bits and a search that gives up five years on. None of it
    /// can leave 64 bits, so it is written unchecked.
    pub(super) fn next(&self, after: Timestamp) -> Timestamp {
        let second = after.as_second() - i64::from(after.subsec_nanosecond() < 0);
        let next = match self {
            Self::Fields(fields) => fields.next(second),
            Self::Every(delay) => second.checked_add(*delay),
        };
        next.and_then(|second| Timestamp::from_second(second).ok())
            .unwrap_or(NEVER)
    }
}

const fn has(bits: u64, value: i64) -> bool {
    1 << value & bits != 0
}

impl Fields {
    fn day_matches(&self, civil: &Civil) -> bool {
        let of_month = has(self.day_of_month, civil.day);
        let of_week = has(self.day_of_week, civil.weekday);
        if self.day_of_month & STAR != 0 || self.day_of_week & STAR != 0 {
            of_month && of_week
        } else {
            of_month || of_week
        }
    }

    /// Walks forward from the second after `after`, one field at a time from the month down,
    /// starting over whenever a field wraps into the next larger unit.
    fn next(&self, after: i64) -> Option<i64> {
        let zone = &*self.zone;
        let mut t = after + 1;
        // Lower fields are zeroed the first time any field is advanced.
        let mut advanced = false;
        let year_limit = zone.civil(t).year + 5;
        'wrap: loop {
            let mut c = zone.civil(t);
            if c.year > year_limit {
                return None;
            }
            while !has(self.month, c.month) {
                if !advanced {
                    advanced = true;
                    t = zone.instant(c.year, c.month, 1, (0, 0, 0));
                    c = zone.civil(t);
                }
                t = zone.instant(c.year, c.month + 1, c.day, (c.hour, c.minute, c.second));
                c = zone.civil(t);
                if c.month == 1 {
                    continue 'wrap;
                }
            }
            while !self.day_matches(&c) {
                if !advanced {
                    advanced = true;
                    t = zone.instant(c.year, c.month, c.day, (0, 0, 0));
                    c = zone.civil(t);
                }
                t = zone.instant(c.year, c.month, c.day + 1, (c.hour, c.minute, c.second));
                c = zone.civil(t);
                // Where midnight does not exist the day starts at the nearest hour.
                if c.hour != 0 {
                    if c.hour > 12 {
                        t += (24 - c.hour) * 3600;
                    } else {
                        t -= c.hour * 3600;
                    }
                    c = zone.civil(t);
                }
                if c.day == 1 {
                    continue 'wrap;
                }
            }
            while !has(self.hour, c.hour) {
                if !advanced {
                    advanced = true;
                    t = zone.instant(c.year, c.month, c.day, (c.hour, 0, 0));
                }
                t += 3600;
                c = zone.civil(t);
                if c.hour == 0 {
                    continue 'wrap;
                }
            }
            while !has(self.minute, c.minute) {
                if !advanced {
                    advanced = true;
                    t -= t.rem_euclid(60);
                }
                t += 60;
                c = zone.civil(t);
                if c.minute == 0 {
                    continue 'wrap;
                }
            }
            if c.second != 0 {
                advanced = true;
                t += 60 - c.second;
                continue 'wrap;
            }
            return Some(t);
        }
    }
}

#[cfg(test)]
mod tests;
