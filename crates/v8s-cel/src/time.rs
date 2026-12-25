//! Timestamps and durations as CEL defines them.

use std::fmt;
use std::str::FromStr;

const NANOS: i64 = 1_000_000_000;
/// 0001-01-01T00:00:00Z and 9999-12-31T23:59:59Z.
const MIN_SECS: i64 = -62_135_596_800;
const MAX_SECS: i64 = 253_402_300_799;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Timestamp {
    secs: i64,
    nanos: u32,
}

/// Signed nanoseconds, with the range of Go's `time.Duration`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Duration(pub(crate) i64);

/// Days since the Unix epoch of a proleptic Gregorian date.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(month <= 2), month, day)
}

fn is_leap(year: i64) -> bool {
    year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)
}

fn digits(text: &[u8], count: usize) -> Option<(i64, &[u8])> {
    let (head, rest) = text.split_at_checked(count)?;
    let mut value = 0;
    for b in head {
        if !b.is_ascii_digit() {
            return None;
        }
        value = value * 10 + i64::from(b - b'0');
    }
    Some((value, rest))
}

fn expect(text: &[u8], byte: u8) -> Option<&[u8]> {
    (text.first() == Some(&byte)).then(|| &text[1..])
}

/// An offset from UTC in seconds, from `Z`, `UTC` or `[+-]HH:MM`.
pub(crate) fn parse_zone(zone: &str) -> Option<i64> {
    if zone == "UTC" || zone == "Z" || zone.is_empty() {
        return Some(0);
    }
    let (sign, rest) = match zone.as_bytes().first()? {
        b'+' => (1, &zone.as_bytes()[1..]),
        b'-' => (-1, &zone.as_bytes()[1..]),
        _ => (1, zone.as_bytes()),
    };
    let (hours, rest) = digits(rest, 2)?;
    let rest = expect(rest, b':')?;
    let (minutes, rest) = digits(rest, 2)?;
    (rest.is_empty() && hours < 24 && minutes < 60).then_some(sign * (hours * 3600 + minutes * 60))
}

/// The offset from UTC in seconds that `zone` has at `at`: a fixed offset as
/// [`parse_zone`] reads it, or the name of a zone of the IANA time zone database.
pub(crate) fn zone_offset(zone: &str, at: Timestamp) -> Option<i64> {
    if let Some(offset) = parse_zone(zone) {
        return Some(offset);
    }
    let zone = jiff::tz::TimeZone::get(zone).ok()?;
    let at = jiff::Timestamp::from_second(at.unix()).ok()?;
    Some(i64::from(zone.to_offset(at).seconds()))
}

impl Timestamp {
    pub(crate) fn new(secs: i64, nanos: i64) -> Option<Self> {
        let secs = secs.checked_add(nanos.div_euclid(NANOS))?;
        let nanos = u32::try_from(nanos.rem_euclid(NANOS)).ok()?;
        (MIN_SECS..=MAX_SECS)
            .contains(&secs)
            .then_some(Self { secs, nanos })
    }

    pub(crate) fn unix(self) -> i64 {
        self.secs
    }

    pub(crate) fn add(self, duration: Duration) -> Option<Self> {
        Self::new(
            self.secs.checked_add(duration.0.div_euclid(NANOS))?,
            i64::from(self.nanos) + duration.0.rem_euclid(NANOS),
        )
    }

    pub(crate) fn since(self, other: Self) -> Option<Duration> {
        let secs = self.secs.checked_sub(other.secs)?;
        secs.checked_mul(NANOS)?
            .checked_add(i64::from(self.nanos) - i64::from(other.nanos))
            .map(Duration)
    }

    /// Date and time of day at an offset: year, month (1-based), day, hour, minute,
    /// second, day of week (Sunday is 0), day of year (0-based).
    pub(crate) fn fields(self, offset: i64) -> [i64; 8] {
        let local = self.secs + offset;
        let days = local.div_euclid(86_400);
        let rem = local.rem_euclid(86_400);
        let (year, month, day) = civil_from_days(days);
        let weekday = (days + 4).rem_euclid(7);
        let yday = days - days_from_civil(year, 1, 1);
        [
            year,
            month,
            day,
            rem / 3600,
            rem % 3600 / 60,
            rem % 60,
            weekday,
            yday,
        ]
    }

    pub(crate) fn millis(self) -> i64 {
        i64::from(self.nanos / 1_000_000)
    }
}

impl FromStr for Timestamp {
    type Err = ();

    fn from_str(text: &str) -> Result<Self, ()> {
        let parse = || -> Option<Self> {
            let t = text.as_bytes();
            let (year, t) = digits(t, 4)?;
            let t = expect(t, b'-')?;
            let (month, t) = digits(t, 2)?;
            let t = expect(t, b'-')?;
            let (day, t) = digits(t, 2)?;
            let t = match t.first()? {
                b'T' | b't' => &t[1..],
                _ => return None,
            };
            let (hour, t) = digits(t, 2)?;
            let t = expect(t, b':')?;
            let (minute, t) = digits(t, 2)?;
            let t = expect(t, b':')?;
            let (second, mut t) = digits(t, 2)?;
            let month_days = [
                31,
                28 + i64::from(is_leap(year)),
                31,
                30,
                31,
                30,
                31,
                31,
                30,
                31,
                30,
                31,
            ];
            if !(1..=12).contains(&month)
                || day < 1
                || day > month_days[usize::try_from(month - 1).ok()?]
                || hour > 23
                || minute > 59
                || second > 59
            {
                return None;
            }
            let mut nanos = 0i64;
            if let Some(rest) = expect(t, b'.') {
                let count = rest.iter().take_while(|b| b.is_ascii_digit()).count();
                if count == 0 {
                    return None;
                }
                for (index, b) in rest[..count].iter().enumerate() {
                    if index < 9 {
                        nanos += i64::from(b - b'0') * 10i64.pow(8 - u32::try_from(index).ok()?);
                    }
                }
                t = &rest[count..];
            }
            let offset = match t {
                b"Z" | b"z" => 0,
                _ => {
                    let zone = std::str::from_utf8(t).ok()?;
                    if !zone.starts_with(['+', '-']) {
                        return None;
                    }
                    parse_zone(zone)?
                }
            };
            let secs =
                days_from_civil(year, month, day) * 86_400 + hour * 3600 + minute * 60 + second
                    - offset;
            Self::new(secs, nanos)
        };
        parse().ok_or(())
    }
}

impl fmt::Display for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [year, month, day, hour, minute, second, ..] = self.fields(0);
        write!(
            f,
            "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}"
        )?;
        if self.nanos != 0 {
            let fraction = format!("{:09}", self.nanos);
            write!(f, ".{}", fraction.trim_end_matches('0'))?;
        }
        f.write_str("Z")
    }
}

impl Duration {
    pub(crate) fn nanos(self) -> i64 {
        self.0
    }
}

impl FromStr for Duration {
    type Err = ();

    fn from_str(text: &str) -> Result<Self, ()> {
        text.parse::<v8s_api::time::Duration>()
            .map(|d| Self(d.nanos()))
            .map_err(|_| ())
    }
}

/// Seconds with an `s` suffix and no trailing zeros, as CEL converts a duration to a string.
impl fmt::Display for Duration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let sign = if self.0 < 0 { "-" } else { "" };
        let abs = self.0.unsigned_abs();
        let (secs, nanos) = (abs / 1_000_000_000, abs % 1_000_000_000);
        if nanos == 0 {
            write!(f, "{sign}{secs}s")
        } else {
            let fraction = format!("{nanos:09}");
            write!(f, "{sign}{secs}.{}s", fraction.trim_end_matches('0'))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamps_round_trip() {
        for (text, canonical) in [
            ("2023-01-02T03:04:05Z", "2023-01-02T03:04:05Z"),
            ("2023-01-02T03:04:05.120Z", "2023-01-02T03:04:05.12Z"),
            ("2023-01-02T03:04:05+02:00", "2023-01-02T01:04:05Z"),
            ("0001-01-01T00:00:00Z", "0001-01-01T00:00:00Z"),
            (
                "9999-12-31T23:59:59.999999999Z",
                "9999-12-31T23:59:59.999999999Z",
            ),
            ("2024-02-29T00:00:00Z", "2024-02-29T00:00:00Z"),
        ] {
            assert_eq!(text.parse::<Timestamp>().unwrap().to_string(), canonical);
        }
        for bad in [
            "2023-02-29T00:00:00Z",
            "2023-01-02",
            "2023-01-02T03:04:05",
            "x",
        ] {
            assert!(bad.parse::<Timestamp>().is_err(), "{bad}");
        }
    }

    #[test]
    fn fields_follow_the_calendar() {
        let t: Timestamp = "2023-12-25T12:30:45.123Z".parse().unwrap();
        assert_eq!(t.fields(0), [2023, 12, 25, 12, 30, 45, 1, 358]);
        assert_eq!(t.fields(-13 * 3600)[2], 24);
        assert_eq!(t.millis(), 123);
    }

    #[test]
    fn durations_print_as_seconds() {
        assert_eq!("1h".parse::<Duration>().unwrap().to_string(), "3600s");
        assert_eq!("1500ms".parse::<Duration>().unwrap().to_string(), "1.5s");
        assert_eq!(
            "-1ns".parse::<Duration>().unwrap().to_string(),
            "-0.000000001s"
        );
    }
}
