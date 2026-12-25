//! Civil time in the zone of a schedule.
//!
//! A [`Zone`] answers one question, the UTC offset in force at an instant; civil time is
//! derived from it.

use std::fmt::Write as _;
use std::io::Read as _;
use std::path::Path;

use k8s_openapi::jiff::Timestamp;
use k8s_openapi::jiff::tz::TimeZone;
use v8s_api::timezone::{self, TimeZoneError};

const DAY: i64 = 86_400;
/// No zone file comes near this.
const MAX_FILE: u64 = 1 << 20;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Zone(TimeZone);

/// Broken-down time in some zone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Civil {
    pub(super) year: i64,
    pub(super) month: i64,
    pub(super) day: i64,
    pub(super) hour: i64,
    pub(super) minute: i64,
    pub(super) second: i64,
    /// 0 is Sunday.
    pub(super) weekday: i64,
}

/// Days from 1970-01-01 to the given proleptic Gregorian date.
const fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let year_of_era = y.rem_euclid(400);
    let day_of_year = (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

const fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let day_of_era = z.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let mp = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = year_of_era + era * 400 + if month <= 2 { 1 } else { 0 };
    (year, month, day)
}

const fn weekday(days: i64) -> i64 {
    (days + 4).rem_euclid(7)
}

impl Civil {
    const fn of(local: i64) -> Self {
        let days = local.div_euclid(DAY);
        let second_of_day = local.rem_euclid(DAY);
        let (year, month, day) = civil_from_days(days);
        Self {
            year,
            month,
            day,
            hour: second_of_day / 3600,
            minute: second_of_day % 3600 / 60,
            second: second_of_day % 60,
            weekday: weekday(days),
        }
    }
}

impl Zone {
    /// Seconds east of UTC at `instant`, in seconds since the Unix epoch.
    pub(super) fn offset(&self, instant: i64) -> i32 {
        let bounds = (Timestamp::MIN.as_second(), Timestamp::MAX.as_second());
        let instant = instant.clamp(bounds.0, bounds.1);
        // Within the bounds every second is a timestamp.
        Timestamp::from_second(instant).map_or(0, |at| self.0.to_offset(at).seconds())
    }

    pub(super) fn civil(&self, instant: i64) -> Civil {
        Civil::of(instant + i64::from(self.offset(instant)))
    }

    /// The instant of a civil time. Month, day and the clock fields may lie outside their
    /// range and carry over. A time the zone skips or repeats resolves to one of the two
    /// candidates, the one found by reading the civil time as UTC first.
    pub(super) fn instant(&self, year: i64, month: i64, day: i64, clock: (i64, i64, i64)) -> i64 {
        let year = year + (month - 1).div_euclid(12);
        let month = (month - 1).rem_euclid(12) + 1;
        let (hour, minute, second) = clock;
        let local =
            (days_from_civil(year, month, 1) + day - 1) * DAY + hour * 3600 + minute * 60 + second;
        let guess = local - i64::from(self.offset(local));
        local - i64::from(self.offset(guess))
    }

    /// `instant` in this zone as RFC 3339, to the second.
    pub(super) fn rfc3339(&self, instant: i64) -> String {
        let offset = self.offset(instant);
        let c = Civil::of(instant + i64::from(offset));
        let mut text = format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
            c.year, c.month, c.day, c.hour, c.minute, c.second
        );
        if offset == 0 {
            text.push('Z');
        } else {
            let sign = if offset < 0 { '-' } else { '+' };
            let minutes = offset.unsigned_abs() / 60;
            // Writing to a String does not fail.
            let _ = write!(text, "{sign}{:02}:{:02}", minutes / 60, minutes % 60);
        }
        text
    }
}

/// `instant` in UTC as RFC 1123 with a numeric zone.
pub(super) fn rfc1123z(instant: i64) -> String {
    const DAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let c = Civil::of(instant);
    let name = |names: &[&'static str], index: i64| {
        usize::try_from(index)
            .ok()
            .and_then(|index| names.get(index).copied())
            .unwrap_or_default()
    };
    format!(
        "{}, {:02} {} {:04} {:02}:{:02}:{:02} +0000",
        name(&DAYS, c.weekday),
        c.day,
        name(&MONTHS, c.month - 1),
        c.year,
        c.hour,
        c.minute,
        c.second
    )
}

/// The zones schedules name, and the one of those that name none.
pub(super) struct Zones {
    local: Zone,
}

fn read(path: &Path) -> Option<TimeZone> {
    let mut data = Vec::new();
    std::fs::File::open(path)
        .ok()?
        .take(MAX_FILE)
        .read_to_end(&mut data)
        .ok()?;
    TimeZone::tzif("Local", &data).ok()
}

/// The zone a value of the variable `TZ` stands for.
fn from_variable(value: &str) -> Option<TimeZone> {
    let name = value.strip_prefix(':').unwrap_or(value);
    if name.starts_with('/') {
        read(Path::new(name))
    } else {
        timezone::load(name).ok()
    }
}

impl Zones {
    /// The local zone is the one `TZ` or `/etc/localtime` set for this machine; without
    /// either it is UTC.
    pub(super) fn system() -> Self {
        let local = match std::env::var("TZ") {
            Err(std::env::VarError::NotPresent) => read(Path::new("/etc/localtime")),
            Err(std::env::VarError::NotUnicode(_)) => None,
            Ok(value) => from_variable(&value),
        };
        Self::with_local(local.unwrap_or(TimeZone::UTC))
    }

    pub(super) fn with_local(local: TimeZone) -> Self {
        Self { local: Zone(local) }
    }

    pub(super) fn local(&self) -> Zone {
        self.local.clone()
    }

    /// The zone of an IANA name. The empty name is UTC, `Local` the local zone.
    pub(super) fn load(&self, name: &str) -> Result<Zone, TimeZoneError> {
        if name == "Local" {
            return Ok(self.local());
        }
        timezone::load(name).map(Zone)
    }
}

#[cfg(test)]
pub(crate) mod tests;
