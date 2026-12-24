//! `metav1.Time`, `metav1.MicroTime` and `metav1.Duration` with the wire formats upstream uses.
//!
//! Nothing here reads a clock; callers pass the current time in.

use core::fmt;
use core::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TimeError {
    #[error("parsing time \"{0}\": not in RFC 3339 format")]
    Format(Box<str>),
    #[error("parsing time \"{value}\": {field} out of range")]
    Range {
        value: Box<str>,
        field: &'static str,
    },
    #[error("time: invalid duration \"{0}\"")]
    InvalidDuration(Box<str>),
    #[error("time: missing unit in duration \"{0}\"")]
    MissingUnit(Box<str>),
    #[error("time: unknown unit \"{unit}\" in duration \"{value}\"")]
    UnknownUnit { unit: Box<str>, value: Box<str> },
}

/// A point in time with whole-second resolution, serialised as RFC 3339 in UTC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Time(i64);

impl Time {
    #[must_use]
    pub const fn from_unix(secs: i64) -> Self {
        Self(secs)
    }

    #[must_use]
    pub const fn unix(self) -> i64 {
        self.0
    }
}

impl fmt::Display for Time {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_date_time(f, self.0)?;
        f.write_str("Z")
    }
}

impl FromStr for Time {
    type Err = TimeError;

    /// Accepts what Go's `time.Parse(time.RFC3339, s)` accepts; a fractional second is dropped.
    fn from_str(s: &str) -> Result<Self, TimeError> {
        parse_rfc3339(s, Fraction::Optional).map(|(secs, _)| Self(secs))
    }
}

/// A point in time with microsecond resolution, serialised with exactly six fractional digits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MicroTime {
    secs: i64,
    micros: u32,
}

impl MicroTime {
    /// `nanos` beyond one second carry into `secs`; precision below a microsecond is dropped.
    #[must_use]
    pub const fn from_unix(secs: i64, nanos: u32) -> Self {
        Self {
            secs: secs.saturating_add((nanos / 1_000_000_000) as i64),
            micros: nanos % 1_000_000_000 / 1_000,
        }
    }

    #[must_use]
    pub const fn unix(self) -> i64 {
        self.secs
    }

    /// Nanoseconds within the second, always a multiple of 1000.
    #[must_use]
    pub const fn subsec_nanos(self) -> u32 {
        self.micros * 1_000
    }

    #[must_use]
    pub const fn time(self) -> Time {
        Time(self.secs)
    }
}

impl From<Time> for MicroTime {
    fn from(t: Time) -> Self {
        Self {
            secs: t.0,
            micros: 0,
        }
    }
}

impl fmt::Display for MicroTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_date_time(f, self.secs)?;
        write!(f, ".{:06}Z", self.micros)
    }
}

impl FromStr for MicroTime {
    type Err = TimeError;

    /// Accepts what Go's `time.Parse("2006-01-02T15:04:05.000000Z07:00", s)` accepts: the
    /// fraction is mandatory and has exactly six digits.
    fn from_str(s: &str) -> Result<Self, TimeError> {
        parse_rfc3339(s, Fraction::Micros).map(|(secs, nanos)| Self {
            secs,
            micros: nanos / 1_000,
        })
    }
}

/// A signed span of time in nanoseconds, formatted and parsed like Go's `time.Duration`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Duration(i64);

impl Duration {
    #[must_use]
    pub const fn from_nanos(nanos: i64) -> Self {
        Self(nanos)
    }

    /// Saturates at the representable range, about ±292 years.
    #[must_use]
    pub const fn from_secs(secs: i64) -> Self {
        Self(secs.saturating_mul(NANOS_PER_SEC as i64))
    }

    #[must_use]
    pub const fn nanos(self) -> i64 {
        self.0
    }

    /// `None` for a negative duration.
    #[must_use]
    pub fn to_std(self) -> Option<core::time::Duration> {
        u64::try_from(self.0)
            .ok()
            .map(core::time::Duration::from_nanos)
    }
}

impl TryFrom<core::time::Duration> for Duration {
    type Error = core::num::TryFromIntError;

    fn try_from(d: core::time::Duration) -> Result<Self, Self::Error> {
        i64::try_from(d.as_nanos()).map(Self)
    }
}

const NANOS_PER_SEC: u64 = 1_000_000_000;

impl fmt::Display for Duration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let u = self.0.unsigned_abs();
        if u == 0 {
            return f.write_str("0s");
        }
        if self.0 < 0 {
            f.write_str("-")?;
        }
        if u < NANOS_PER_SEC {
            let (unit, scale) = if u < 1_000 {
                ("ns", 1)
            } else if u < 1_000_000 {
                ("µs", 1_000)
            } else {
                ("ms", 1_000_000)
            };
            write!(f, "{}", u / scale)?;
            write_fraction(f, u % scale, scale)?;
            return f.write_str(unit);
        }
        let secs = u / NANOS_PER_SEC;
        let (hours, minutes) = (secs / 3600, secs / 60 % 60);
        if hours > 0 {
            write!(f, "{hours}h")?;
        }
        if secs >= 60 {
            write!(f, "{minutes}m")?;
        }
        write!(f, "{}", secs % 60)?;
        write_fraction(f, u % NANOS_PER_SEC, NANOS_PER_SEC)?;
        f.write_str("s")
    }
}

/// Writes `.ddd` for `rem / scale` without trailing zeros; nothing when `rem` is zero.
fn write_fraction(f: &mut fmt::Formatter<'_>, mut rem: u64, mut scale: u64) -> fmt::Result {
    if rem == 0 {
        return Ok(());
    }
    f.write_str(".")?;
    while rem > 0 {
        scale /= 10;
        write!(f, "{}", rem / scale)?;
        rem %= scale;
    }
    Ok(())
}

const LIMIT: u64 = 1 << 63;

impl FromStr for Duration {
    type Err = TimeError;

    fn from_str(orig: &str) -> Result<Self, TimeError> {
        let invalid = || TimeError::InvalidDuration(orig.into());
        let (neg, mut s) = match orig.as_bytes().first() {
            Some(b'-') => (true, &orig[1..]),
            Some(b'+') => (false, &orig[1..]),
            _ => (false, orig),
        };
        if s == "0" {
            return Ok(Self(0));
        }
        if s.is_empty() {
            return Err(invalid());
        }
        let mut total: u64 = 0;
        while !s.is_empty() {
            let bytes = s.as_bytes();
            let int_len = bytes.iter().take_while(|b| b.is_ascii_digit()).count();
            let mut v: u64 = 0;
            for &b in &bytes[..int_len] {
                if v > LIMIT / 10 {
                    return Err(invalid());
                }
                v = v * 10 + u64::from(b - b'0');
                if v > LIMIT {
                    return Err(invalid());
                }
            }
            s = &s[int_len..];
            let mut frac: u64 = 0;
            let mut frac_scale: f64 = 1.0;
            let mut frac_len = 0;
            if let Some(rest) = s.strip_prefix('.') {
                let bytes = rest.as_bytes();
                frac_len = bytes.iter().take_while(|b| b.is_ascii_digit()).count();
                for &b in &bytes[..frac_len] {
                    if frac > (LIMIT - 1) / 10 {
                        break;
                    }
                    frac = frac * 10 + u64::from(b - b'0');
                    frac_scale *= 10.0;
                }
                s = &rest[frac_len..];
            }
            if int_len == 0 && frac_len == 0 {
                return Err(invalid());
            }
            let unit_len = s
                .bytes()
                .take_while(|b| *b != b'.' && !b.is_ascii_digit())
                .count();
            if unit_len == 0 {
                return Err(TimeError::MissingUnit(orig.into()));
            }
            let unit_name = &s[..unit_len];
            s = &s[unit_len..];
            let unit: u64 = match unit_name {
                "ns" => 1,
                "us" | "µs" | "μs" => 1_000,
                "ms" => 1_000_000,
                "s" => NANOS_PER_SEC,
                "m" => 60 * NANOS_PER_SEC,
                "h" => 3600 * NANOS_PER_SEC,
                _ => {
                    return Err(TimeError::UnknownUnit {
                        unit: unit_name.into(),
                        value: orig.into(),
                    });
                }
            };
            if v > LIMIT / unit {
                return Err(invalid());
            }
            v *= unit;
            if frac > 0 {
                #[expect(
                    clippy::cast_precision_loss,
                    clippy::cast_possible_truncation,
                    clippy::cast_sign_loss,
                    reason = "Go computes the fractional part in float64 and truncates"
                )]
                let add = (frac as f64 * (unit as f64 / frac_scale)) as u64;
                v = v
                    .checked_add(add)
                    .filter(|v| *v <= LIMIT)
                    .ok_or_else(invalid)?;
            }
            total = total
                .checked_add(v)
                .filter(|t| *t <= LIMIT)
                .ok_or_else(invalid)?;
        }
        if neg {
            return Ok(Self(0i64.wrapping_sub_unsigned(total)));
        }
        i64::try_from(total).map(Self).map_err(|_| invalid())
    }
}

macro_rules! string_serde {
    ($ty:ty, $expecting:literal) => {
        impl Serialize for $ty {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.collect_str(self)
            }
        }

        impl<'de> Deserialize<'de> for $ty {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                struct Visitor;
                impl de::Visitor<'_> for Visitor {
                    type Value = $ty;

                    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                        f.write_str($expecting)
                    }

                    fn visit_str<E: de::Error>(self, v: &str) -> Result<$ty, E> {
                        v.parse().map_err(E::custom)
                    }
                }
                deserializer.deserialize_str(Visitor)
            }
        }
    };
}

string_serde!(Time, "an RFC 3339 timestamp");
string_serde!(MicroTime, "an RFC 3339 timestamp with microseconds");
string_serde!(Duration, "a duration string");

const SECS_PER_DAY: i64 = 86_400;

fn write_date_time(f: &mut fmt::Formatter<'_>, secs: i64) -> fmt::Result {
    let days = secs.div_euclid(SECS_PER_DAY);
    let rem = secs.rem_euclid(SECS_PER_DAY);
    let (year, month, day) = civil_from_days(days);
    write!(
        f,
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}",
        rem / 3600,
        rem / 60 % 60,
        rem % 60
    )
}

/// Days since 1970-01-01 for a proleptic Gregorian date.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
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
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Fraction {
    /// Any number of digits after `.` or `,`, or none.
    Optional,
    /// Exactly `.` and six digits.
    Micros,
}

struct Cursor<'a> {
    rest: &'a [u8],
}

impl Cursor<'_> {
    fn digits(&mut self, min: usize, max: usize) -> Option<i64> {
        let n = self
            .rest
            .iter()
            .take(max)
            .take_while(|b| b.is_ascii_digit())
            .count();
        if n < min {
            return None;
        }
        let (head, tail) = self.rest.split_at(n);
        self.rest = tail;
        Some(head.iter().fold(0, |acc, b| acc * 10 + i64::from(b - b'0')))
    }

    fn literal(&mut self, byte: u8) -> Option<()> {
        let (first, tail) = self.rest.split_first()?;
        (*first == byte).then(|| self.rest = tail)
    }
}

fn parse_rfc3339(s: &str, fraction: Fraction) -> Result<(i64, u32), TimeError> {
    let format = || TimeError::Format(s.into());
    let range = |field| TimeError::Range {
        value: s.into(),
        field,
    };
    let mut c = Cursor { rest: s.as_bytes() };

    let year = c.digits(4, 4).ok_or_else(format)?;
    c.literal(b'-').ok_or_else(format)?;
    let month = c.digits(2, 2).ok_or_else(format)?;
    c.literal(b'-').ok_or_else(format)?;
    let day = c.digits(2, 2).ok_or_else(format)?;
    c.literal(b'T').ok_or_else(format)?;
    // Go's parser takes a one-digit hour for the "15" layout element.
    let hour = c.digits(1, 2).ok_or_else(format)?;
    c.literal(b':').ok_or_else(format)?;
    let minute = c.digits(2, 2).ok_or_else(format)?;
    c.literal(b':').ok_or_else(format)?;
    let second = c.digits(2, 2).ok_or_else(format)?;

    if !(1..=12).contains(&month) {
        return Err(range("month"));
    }
    if hour >= 24 {
        return Err(range("hour"));
    }
    if minute >= 60 {
        return Err(range("minute"));
    }
    if second >= 60 {
        return Err(range("second"));
    }

    let mut nanos: u32 = 0;
    let has_fraction = match fraction {
        Fraction::Micros => c.rest.first() == Some(&b'.'),
        Fraction::Optional => {
            matches!(c.rest, [b'.' | b',', d, ..] if d.is_ascii_digit())
        }
    };
    if has_fraction {
        c.rest = &c.rest[1..];
        let n = c.rest.iter().take_while(|b| b.is_ascii_digit()).count();
        if fraction == Fraction::Micros && n < 6 {
            return Err(format());
        }
        let take = if fraction == Fraction::Micros { 6 } else { n };
        let mut scale = 100_000_000;
        for b in c.rest.iter().take(take.min(9)) {
            nanos += u32::from(b - b'0') * scale;
            scale /= 10;
        }
        c.rest = &c.rest[take..];
    } else if fraction == Fraction::Micros {
        return Err(format());
    }

    let offset = if c.literal(b'Z').is_some() {
        0
    } else {
        let sign = match c.rest.first() {
            Some(b'+') => 1,
            Some(b'-') => -1,
            _ => return Err(format()),
        };
        c.rest = &c.rest[1..];
        let hours = c.digits(2, 2).ok_or_else(format)?;
        c.literal(b':').ok_or_else(format)?;
        let minutes = c.digits(2, 2).ok_or_else(format)?;
        if hours > 24 {
            return Err(range("time zone offset hour"));
        }
        if minutes > 60 {
            return Err(range("time zone offset minute"));
        }
        sign * (hours * 3600 + minutes * 60)
    };
    if !c.rest.is_empty() {
        return Err(format());
    }
    if day < 1 || day > days_in_month(year, month) {
        return Err(range("day"));
    }

    let secs =
        days_from_civil(year, month, day) * SECS_PER_DAY + hour * 3600 + minute * 60 + second
            - offset;
    Ok((secs, nanos))
}

#[cfg(test)]
mod tests {
    use super::*;

    const T1998: i64 = 894_344_705; // 1998-05-05T05:05:05Z

    #[test]
    fn time_formats_as_rfc3339_utc() {
        assert_eq!(Time::from_unix(T1998).to_string(), "1998-05-05T05:05:05Z");
        assert_eq!(Time::from_unix(0).to_string(), "1970-01-01T00:00:00Z");
        assert_eq!(Time::from_unix(-1).to_string(), "1969-12-31T23:59:59Z");
        assert_eq!(
            Time::from_unix(1_136_214_245).to_string(),
            "2006-01-02T15:04:05Z"
        );
        assert_eq!(
            Time::from_unix(951_782_400).to_string(),
            "2000-02-29T00:00:00Z"
        );
        assert_eq!(
            Time::from_unix(253_402_300_799).to_string(),
            "9999-12-31T23:59:59Z"
        );
        assert_eq!(
            Time::from_unix(-62_135_596_800).to_string(),
            "0001-01-01T00:00:00Z"
        );
    }

    #[test]
    fn time_parses_what_go_parses() {
        let ok = [
            ("1998-05-05T05:05:05Z", T1998),
            ("1998-05-05T05:05:05.123456789Z", T1998),
            ("1998-05-05T05:05:05,5Z", T1998),
            ("1998-05-05T5:05:05Z", T1998),
            ("1998-05-05T07:05:05+02:00", T1998),
            ("1998-05-04T21:35:05.999-07:30", T1998),
            ("1970-01-01T00:00:00+00:00", 0),
            ("1969-12-31T23:59:59.9Z", -1),
            ("2000-02-29T00:00:00Z", 951_782_400),
            ("0001-01-01T00:00:00Z", -62_135_596_800),
        ];
        for (input, want) in ok {
            assert_eq!(input.parse::<Time>(), Ok(Time::from_unix(want)), "{input}");
        }
        let format = [
            "",
            "1998-05-05",
            "1998-05-05t05:05:05Z",
            "1998-05-05 05:05:05Z",
            "1998-05-05T05:05:05",
            "1998-05-05T05:05:05z",
            "1998-05-05T05:05:05Z ",
            "1998-05-05T05:05:05.Z",
            "1998-05-05T05:05:05+0200",
            "1998-05-05T05:05:05+02",
            "98-05-05T05:05:05Z",
            "1998-5-05T05:05:05Z",
            "1998-05-05T05:5:05Z",
        ];
        for input in format {
            assert_eq!(
                input.parse::<Time>(),
                Err(TimeError::Format(input.into())),
                "{input}"
            );
        }
        let range = [
            ("1998-13-05T05:05:05Z", "month"),
            ("1998-00-05T05:05:05Z", "month"),
            ("1998-02-29T05:05:05Z", "day"),
            ("1900-02-29T05:05:05Z", "day"),
            ("1998-04-31T05:05:05Z", "day"),
            ("1998-05-00T05:05:05Z", "day"),
            ("1998-05-05T24:05:05Z", "hour"),
            ("1998-05-05T05:60:05Z", "minute"),
            ("1998-05-05T05:05:60Z", "second"),
            ("1998-05-05T05:05:05+25:00", "time zone offset hour"),
            ("1998-05-05T05:05:05+02:61", "time zone offset minute"),
        ];
        for (input, field) in range {
            assert_eq!(
                input.parse::<Time>(),
                Err(TimeError::Range {
                    value: input.into(),
                    field
                }),
                "{input}"
            );
        }
    }

    #[test]
    fn time_round_trips_across_the_calendar() {
        // Every 100 000 s plus a prime step crosses month, year, leap and century borders.
        let mut secs = -62_135_596_800_i64;
        while secs < 253_402_300_799 {
            let t = Time::from_unix(secs);
            assert_eq!(t.to_string().parse::<Time>(), Ok(t));
            secs += 8_640_000 + 7_919;
        }
    }

    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct TimeHolder {
        t: Option<Time>,
    }

    #[test]
    fn time_json() {
        let some = TimeHolder {
            t: Some(Time::from_unix(T1998)),
        };
        assert_eq!(
            serde_json::to_string(&some).unwrap(),
            r#"{"t":"1998-05-05T05:05:05Z"}"#
        );
        assert_eq!(
            serde_json::to_string(&TimeHolder { t: None }).unwrap(),
            r#"{"t":null}"#
        );
        for (input, want) in [
            (r#"{"t":null}"#, None),
            (
                r#"{"t":"1998-05-05T05:05:05Z"}"#,
                Some(Time::from_unix(T1998)),
            ),
            (
                r#"{"t":"1998-05-05T05:05:05.123456789Z"}"#,
                Some(Time::from_unix(T1998)),
            ),
        ] {
            assert_eq!(
                serde_json::from_str::<TimeHolder>(input).unwrap().t,
                want,
                "{input}"
            );
        }
        assert!(serde_json::from_str::<TimeHolder>(r#"{"t":"yesterday"}"#).is_err());
        assert!(serde_json::from_str::<TimeHolder>(r#"{"t":5}"#).is_err());
    }

    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct MicroTimeHolder {
        t: Option<MicroTime>,
    }

    #[test]
    fn micro_time_json() {
        for nanos in [0, 50] {
            let holder = MicroTimeHolder {
                t: Some(MicroTime::from_unix(T1998, nanos)),
            };
            assert_eq!(
                serde_json::to_string(&holder).unwrap(),
                r#"{"t":"1998-05-05T05:05:05.000000Z"}"#
            );
        }
        assert_eq!(
            serde_json::to_string(&MicroTimeHolder { t: None }).unwrap(),
            r#"{"t":null}"#
        );
        assert_eq!(
            serde_json::from_str::<MicroTimeHolder>(r#"{"t":"1998-05-05T05:05:05.000000Z"}"#)
                .unwrap()
                .t,
            Some(MicroTime::from_unix(T1998, 0))
        );
        assert_eq!(
            serde_json::from_str::<MicroTimeHolder>(r#"{"t":null}"#)
                .unwrap()
                .t,
            None
        );
    }

    #[test]
    fn micro_time_format_and_parse() {
        let t = MicroTime::from_unix(T1998, 123_456_789);
        assert_eq!(t.to_string(), "1998-05-05T05:05:05.123456Z");
        assert_eq!(t.subsec_nanos(), 123_456_000);
        assert_eq!(t.time(), Time::from_unix(T1998));
        assert_eq!("1998-05-05T05:05:05.123456Z".parse(), Ok(t));
        assert_eq!("1998-05-05T07:05:05.123456+02:00".parse(), Ok(t));
        assert_eq!(MicroTime::from_unix(1, 2_000_000_000).unix(), 3);
        assert_eq!(
            MicroTime::from(Time::from_unix(7)),
            MicroTime::from_unix(7, 0)
        );
        assert!(MicroTime::from_unix(1, 999_999_999) < MicroTime::from_unix(2, 0));
        for input in [
            "1998-05-05T05:05:05Z",
            "1998-05-05T05:05:05.12345Z",
            "1998-05-05T05:05:05.1234567Z",
            "1998-05-05T05:05:05,123456Z",
        ] {
            assert_eq!(
                input.parse::<MicroTime>(),
                Err(TimeError::Format(input.into())),
                "{input}"
            );
        }
    }

    const NS: i64 = 1;
    const US: i64 = 1_000;
    const MS: i64 = 1_000_000;
    const S: i64 = 1_000_000_000;
    const M: i64 = 60 * S;
    const H: i64 = 60 * M;

    #[test]
    fn duration_formats_like_go() {
        let cases = [
            ("0s", 0),
            ("1ns", NS),
            ("1.1µs", 1100 * NS),
            ("2.2ms", 2200 * US),
            ("3.3s", 3300 * MS),
            ("4m5s", 4 * M + 5 * S),
            ("4m5.001s", 4 * M + 5001 * MS),
            ("5h6m7.001s", 5 * H + 6 * M + 7001 * MS),
            ("8m0.000000001s", 8 * M + NS),
            ("2562047h47m16.854775807s", i64::MAX),
            ("-2562047h47m16.854775808s", i64::MIN),
            ("5s", 5 * S),
            ("2m0s", 2 * M),
            ("1h0m0.003s", H + 3 * MS),
            ("1h0m0s", H),
            ("-1.5ms", -1500 * US),
            ("999ns", 999),
            ("100ms", 100 * MS),
        ];
        for (want, nanos) in cases {
            assert_eq!(Duration::from_nanos(nanos).to_string(), want);
        }
    }

    #[test]
    fn duration_parses_like_go() {
        let cases = [
            ("0", 0),
            ("5s", 5 * S),
            ("30s", 30 * S),
            ("1478s", 1478 * S),
            ("-5s", -5 * S),
            ("+5s", 5 * S),
            ("-0", 0),
            ("+0", 0),
            ("5.0s", 5 * S),
            ("5.6s", 5 * S + 600 * MS),
            ("5.s", 5 * S),
            (".5s", 500 * MS),
            ("1.0s", S),
            ("1.00s", S),
            ("1.004s", S + 4 * MS),
            ("1.0040s", S + 4 * MS),
            ("100.00100s", 100 * S + MS),
            ("10ns", 10),
            ("11us", 11 * US),
            ("12µs", 12 * US),
            ("12μs", 12 * US),
            ("13ms", 13 * MS),
            ("14s", 14 * S),
            ("15m", 15 * M),
            ("16h", 16 * H),
            ("3h30m", 3 * H + 30 * M),
            ("10.5s4m", 4 * M + 10 * S + 500 * MS),
            ("-2m3.4s", -(2 * M + 3 * S + 400 * MS)),
            ("1h2m3s4ms5us6ns", H + 2 * M + 3 * S + 4 * MS + 5 * US + 6),
            ("39h9m14.425s", 39 * H + 9 * M + 14 * S + 425 * MS),
            ("52763797000ns", 52_763_797_000),
            ("0.3333333333333333333h", 20 * M),
            ("9007199254740993ns", (1 << 53) + 1),
            ("9223372036854775807ns", i64::MAX),
            ("9223372036854775.807us", i64::MAX),
            ("9223372036s854ms775us807ns", i64::MAX),
            ("-9223372036854775808ns", i64::MIN),
            ("-9223372036854775.808us", i64::MIN),
            ("-9223372036s854ms775us808ns", i64::MIN),
            ("-2562047h47m16.854775808s", i64::MIN),
            ("0.100000000000000000000h", 6 * M),
            ("0.830103483285477580700h", 49 * M + 48 * S + 372_539_827),
            ("2m", 2 * M),
            ("1h0.003s", H + 3 * MS),
        ];
        for (input, nanos) in cases {
            assert_eq!(input.parse(), Ok(Duration::from_nanos(nanos)), "{input}");
        }
        for input in [
            "",
            "3",
            "-",
            "s",
            ".",
            "-.",
            ".s",
            "+.s",
            "3000000h",
            "9223372036854775808ns",
            "9223372036854775.808us",
            "9223372036854ms775us808ns",
            "-9223372036854775809ns",
        ] {
            assert!(input.parse::<Duration>().is_err(), "{input}");
        }
        assert_eq!(
            "".parse::<Duration>().unwrap_err().to_string(),
            "time: invalid duration \"\""
        );
        assert_eq!(
            "3".parse::<Duration>().unwrap_err().to_string(),
            "time: missing unit in duration \"3\""
        );
        assert_eq!(
            "1d".parse::<Duration>().unwrap_err().to_string(),
            "time: unknown unit \"d\" in duration \"1d\""
        );
        assert_eq!(
            "1\u{2212}s".parse::<Duration>().unwrap_err().to_string(),
            "time: unknown unit \"\u{2212}s\" in duration \"1\u{2212}s\""
        );
    }

    #[test]
    fn duration_json_and_std() {
        #[derive(Debug, PartialEq, Serialize, Deserialize)]
        struct Holder {
            d: Duration,
        }
        for (nanos, json) in [
            (5 * S, r#"{"d":"5s"}"#),
            (2 * M, r#"{"d":"2m0s"}"#),
            (H + 3 * MS, r#"{"d":"1h0m0.003s"}"#),
        ] {
            let holder = Holder {
                d: Duration::from_nanos(nanos),
            };
            assert_eq!(serde_json::to_string(&holder).unwrap(), json);
            assert_eq!(serde_json::from_str::<Holder>(json).unwrap(), holder);
        }
        assert_eq!(
            serde_json::from_str::<Holder>(r#"{"d":"0s"}"#)
                .unwrap()
                .d
                .nanos(),
            0
        );
        assert!(serde_json::from_str::<Holder>(r#"{"d":"5"}"#).is_err());

        assert_eq!(
            Duration::from_secs(90).to_std(),
            Some(core::time::Duration::from_secs(90))
        );
        assert_eq!(Duration::from_nanos(-1).to_std(), None);
        assert_eq!(
            Duration::try_from(core::time::Duration::from_millis(1500)),
            Ok(Duration::from_nanos(1500 * MS))
        );
        assert!(Duration::try_from(core::time::Duration::from_secs(u64::MAX)).is_err());
        assert_eq!(Duration::from_secs(i64::MAX).nanos(), i64::MAX);
    }
}
