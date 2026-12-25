//! Time zones, read from the system's zoneinfo files.
//!
//! A [`Zone`] answers one question, the UTC offset in force at an instant; civil time is
//! derived from it. UTC needs no file.

use std::fmt::Write as _;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

const DAY: i64 = 86_400;
/// No zoneinfo file comes near this.
const MAX_FILE: u64 = 1 << 20;
/// Where zoneinfo lives, after `$TZDIR` and `$ZONEINFO`.
const SYSTEM_DIRS: [&str; 4] = [
    "/usr/share/zoneinfo",
    "/usr/share/lib/zoneinfo",
    "/usr/lib/locale/TZ",
    "/etc/zoneinfo",
];

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(super) enum ZoneError {
    #[error("time: invalid location name")]
    InvalidName,
    #[error("unknown time zone {0}")]
    Unknown(String),
    #[error("malformed time zone information")]
    Malformed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LocalType {
    offset: i32,
    dst: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RuleDay {
    /// 1 to 365; February 29 is never counted.
    Julian(i64),
    /// 0 to 365; February 29 is counted.
    ZeroBased(i64),
    /// Month, week (5 is the last), weekday (0 is Sunday).
    MonthWeekDay(i64, i64, i64),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Change {
    day: RuleDay,
    /// Seconds after local midnight.
    time: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Daylight {
    offset: i32,
    start: Change,
    end: Change,
}

/// The rule for instants after the last listed transition: a POSIX `TZ` value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Rule {
    standard: i32,
    daylight: Option<Daylight>,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Zone {
    /// The instant a local type takes effect and its index in `types`, ascending.
    transitions: Vec<(i64, u8)>,
    types: Vec<LocalType>,
    rule: Option<Rule>,
}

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

const fn is_leap(year: i64) -> bool {
    year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)
}

const fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        2 if is_leap(year) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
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

impl Change {
    /// Seconds from the start of `year` in UTC to this change, for a zone at `offset` until
    /// then.
    fn second_of_year(self, year: i64, offset: i32) -> i64 {
        let day = match self.day {
            RuleDay::Julian(day) => day - 1 + i64::from(is_leap(year) && day >= 60),
            RuleDay::ZeroBased(day) => day,
            RuleDay::MonthWeekDay(month, week, wanted) => {
                let first = days_from_civil(year, month, 1);
                let mut day = (wanted - weekday(first)).rem_euclid(7);
                for _ in 1..week {
                    if day + 7 >= days_in_month(year, month) {
                        break;
                    }
                    day += 7;
                }
                first + day - days_from_civil(year, 1, 1)
            }
        };
        day * DAY + self.time - i64::from(offset)
    }
}

impl Rule {
    fn offset(&self, instant: i64) -> i32 {
        let Some(daylight) = self.daylight else {
            return self.standard;
        };
        let (year, _, _) = civil_from_days(instant.div_euclid(DAY));
        let second_of_year = instant - days_from_civil(year, 1, 1) * DAY;
        let start = daylight.start.second_of_year(year, self.standard);
        let end = daylight.end.second_of_year(year, daylight.offset);
        // Where summer spans the turn of the year the two halves trade places.
        let (start, end, outside, inside) = if end < start {
            (end, start, daylight.offset, self.standard)
        } else {
            (start, end, self.standard, daylight.offset)
        };
        if second_of_year < start || second_of_year >= end {
            outside
        } else {
            inside
        }
    }
}

struct Cursor<'a>(&'a [u8]);

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, tail) = self.0.split_at_checked(n)?;
        self.0 = tail;
        Some(head)
    }

    fn peek(&self) -> Option<u8> {
        self.0.first().copied()
    }

    fn eat(&mut self, byte: u8) -> bool {
        let found = self.peek() == Some(byte);
        if found {
            self.0 = &self.0[1..];
        }
        found
    }

    fn number(&mut self, max: i64) -> Option<i64> {
        let digits = self.0.iter().take_while(|b| b.is_ascii_digit()).count();
        let text = std::str::from_utf8(self.take(digits)?).ok()?;
        text.parse().ok().filter(|n| *n <= max)
    }

    fn name(&mut self) -> Option<()> {
        if self.eat(b'<') {
            let len = self.0.iter().position(|b| *b == b'>')?;
            self.take(len + 1)?;
            return Some(());
        }
        let len = self
            .0
            .iter()
            .take_while(|b| !matches!(b, b'0'..=b'9' | b',' | b'-' | b'+'))
            .count();
        self.take(len)?;
        (len >= 3).then_some(())
    }

    /// `[+-]hh[:mm[:ss]]` in seconds.
    fn time(&mut self) -> Option<i64> {
        let negative = if self.eat(b'-') {
            true
        } else {
            self.eat(b'+');
            false
        };
        let mut seconds = self.number(24 * 7)? * 3600;
        if self.eat(b':') {
            seconds += self.number(59)? * 60;
            if self.eat(b':') {
                seconds += self.number(59)?;
            }
        }
        Some(if negative { -seconds } else { seconds })
    }

    fn change(&mut self) -> Option<Change> {
        let day = if self.eat(b'J') {
            RuleDay::Julian(self.number(365).filter(|day| *day >= 1)?)
        } else if self.eat(b'M') {
            let month = self.number(12).filter(|month| *month >= 1)?;
            self.eat(b'.').then_some(())?;
            let week = self.number(5).filter(|week| *week >= 1)?;
            self.eat(b'.').then_some(())?;
            RuleDay::MonthWeekDay(month, week, self.number(6)?)
        } else {
            RuleDay::ZeroBased(self.number(365)?)
        };
        let time = if self.eat(b'/') { self.time()? } else { 7200 };
        Some(Change { day, time })
    }
}

impl Rule {
    fn parse(text: &[u8]) -> Option<Self> {
        let mut cursor = Cursor(text);
        cursor.name()?;
        let standard = i32::try_from(-cursor.time()?).ok()?;
        if cursor.0.is_empty() {
            return Some(Self {
                standard,
                daylight: None,
            });
        }
        cursor.name()?;
        let offset = if cursor.0.is_empty() || cursor.peek() == Some(b',') {
            standard + 3600
        } else {
            i32::try_from(-cursor.time()?).ok()?
        };
        if cursor.0.is_empty() {
            cursor = Cursor(b",M3.2.0,M11.1.0");
        }
        if !cursor.eat(b',') && !cursor.eat(b';') {
            return None;
        }
        let start = cursor.change()?;
        cursor.eat(b',').then_some(())?;
        let end = cursor.change()?;
        cursor.0.is_empty().then_some(Self {
            standard,
            daylight: Some(Daylight { offset, start, end }),
        })
    }
}

fn be_u32(bytes: &[u8]) -> Option<usize> {
    usize::try_from(u32::from_be_bytes(bytes.try_into().ok()?)).ok()
}

struct Header {
    version: u8,
    utc_indicators: usize,
    standard_indicators: usize,
    leaps: usize,
    times: usize,
    types: usize,
    characters: usize,
}

impl Header {
    fn read(cursor: &mut Cursor<'_>) -> Option<Self> {
        if cursor.take(4)? != b"TZif" {
            return None;
        }
        let version = cursor.take(16)?[0];
        let mut count = || be_u32(cursor.take(4)?);
        Some(Self {
            version,
            utc_indicators: count()?,
            standard_indicators: count()?,
            leaps: count()?,
            times: count()?,
            types: count()?,
            characters: count()?,
        })
    }

    /// The length of the block that follows, with times and leap seconds `width` bytes wide.
    fn body(&self, width: usize) -> Option<usize> {
        self.times
            .checked_mul(width + 1)?
            .checked_add(self.types.checked_mul(6)?)?
            .checked_add(self.characters)?
            .checked_add(self.leaps.checked_mul(width + 4)?)?
            .checked_add(self.standard_indicators)?
            .checked_add(self.utc_indicators)
    }
}

impl Zone {
    pub(super) fn utc() -> Self {
        Self {
            transitions: Vec::new(),
            types: vec![LocalType {
                offset: 0,
                dst: false,
            }],
            rule: None,
        }
    }

    /// Reads the TZif format of RFC 8536.
    pub(super) fn from_tzif(data: &[u8]) -> Result<Self, ZoneError> {
        Self::read(data).ok_or(ZoneError::Malformed)
    }

    fn read(data: &[u8]) -> Option<Self> {
        let mut cursor = Cursor(data);
        let mut header = Header::read(&mut cursor)?;
        let wide = header.version != 0;
        if wide {
            cursor.take(header.body(4)?)?;
            header = Header::read(&mut cursor)?;
        }
        let width = if wide { 8 } else { 4 };
        let times = cursor.take(header.times.checked_mul(width)?)?;
        let indices = cursor.take(header.times)?;
        let types: Vec<LocalType> = cursor
            .take(header.types.checked_mul(6)?)?
            .as_chunks::<6>()
            .0
            .iter()
            .map(|&[a, b, c, d, dst, _]| LocalType {
                offset: i32::from_be_bytes([a, b, c, d]),
                dst: dst != 0,
            })
            .collect();
        if types.is_empty()
            || indices
                .iter()
                .any(|index| usize::from(*index) >= types.len())
        {
            return None;
        }
        let transitions = times
            .chunks_exact(width)
            .zip(indices)
            .map(|(time, index)| {
                let at = if wide {
                    i64::from_be_bytes(time.try_into().ok()?)
                } else {
                    i64::from(i32::from_be_bytes(time.try_into().ok()?))
                };
                Some((at, *index))
            })
            .collect::<Option<_>>()?;
        let rest = header
            .leaps
            .checked_mul(width + 4)?
            .checked_add(header.characters)?
            .checked_add(header.standard_indicators)?
            .checked_add(header.utc_indicators)?;
        cursor.take(rest)?;
        let rule = match cursor.0 {
            [b'\n', rule @ .., b'\n'] if !rule.is_empty() => Rule::parse(rule),
            _ => None,
        };
        Some(Self {
            transitions,
            types,
            rule,
        })
    }

    /// The type in force before the first transition.
    fn first_type(&self) -> LocalType {
        let first_used = self.transitions.iter().any(|(_, index)| *index == 0);
        let standard_before = |end: usize| self.types[..end].iter().rev().find(|t| !t.dst);
        let chosen = if !first_used {
            None
        } else if let Some((_, index)) = self.transitions.first()
            && self.types[usize::from(*index)].dst
        {
            standard_before(usize::from(*index))
        } else {
            None
        };
        chosen
            .or_else(|| {
                first_used
                    .then(|| self.types.iter().find(|t| !t.dst))
                    .flatten()
            })
            .copied()
            .unwrap_or(self.types[0])
    }

    /// Seconds east of UTC at `instant`, in seconds since the Unix epoch.
    pub(super) fn offset(&self, instant: i64) -> i32 {
        let passed = self.transitions.partition_point(|(at, _)| *at <= instant);
        let index = match passed.checked_sub(1) {
            Some(last) => usize::from(self.transitions[last].1),
            None if self.transitions.is_empty() => 0,
            None => return self.first_type().offset,
        };
        if passed == self.transitions.len()
            && let Some(rule) = &self.rule
        {
            return rule.offset(instant);
        }
        self.types[index].offset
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

/// The zones this process can name.
pub(super) struct Zones {
    dirs: Vec<PathBuf>,
    local: Arc<Zone>,
}

fn read_file(path: &Path) -> Option<Vec<u8>> {
    let mut data = Vec::new();
    std::fs::File::open(path)
        .ok()?
        .take(MAX_FILE)
        .read_to_end(&mut data)
        .ok()?;
    Some(data)
}

impl Zones {
    /// The zoneinfo of this machine, and its local zone the way `TZ` and `/etc/localtime`
    /// set it. A machine without either runs on UTC.
    pub(super) fn system() -> Self {
        let dirs = ["TZDIR", "ZONEINFO"]
            .iter()
            .filter_map(|name| std::env::var_os(name).filter(|dir| !dir.is_empty()))
            .map(PathBuf::from)
            .chain(SYSTEM_DIRS.iter().map(PathBuf::from))
            .collect();
        let mut zones = Self::new(dirs);
        let local = match std::env::var("TZ") {
            Err(std::env::VarError::NotPresent) => read_file(Path::new("/etc/localtime"))
                .and_then(|data| Zone::from_tzif(&data).ok())
                .map(Arc::new),
            Err(std::env::VarError::NotUnicode(_)) => None,
            Ok(name) => {
                let name = name.strip_prefix(':').unwrap_or(&name);
                if name.starts_with('/') {
                    read_file(Path::new(name))
                        .and_then(|data| Zone::from_tzif(&data).ok())
                        .map(Arc::new)
                } else {
                    zones.load(name).ok()
                }
            }
        };
        if let Some(local) = local {
            zones.local = local;
        }
        zones
    }

    /// Zones from the given directories; the local zone is UTC.
    pub(super) fn new(dirs: Vec<PathBuf>) -> Self {
        Self {
            dirs,
            local: Arc::new(Zone::utc()),
        }
    }

    pub(super) fn local(&self) -> Arc<Zone> {
        self.local.clone()
    }

    /// The zone of an IANA name. The empty name and `UTC` are UTC, `Local` is the local zone.
    pub(super) fn load(&self, name: &str) -> Result<Arc<Zone>, ZoneError> {
        match name {
            "" | "UTC" => return Ok(Arc::new(Zone::utc())),
            "Local" => return Ok(self.local()),
            _ => {}
        }
        if name.contains("..") || name.starts_with(['/', '\\']) {
            return Err(ZoneError::InvalidName);
        }
        let data = self
            .dirs
            .iter()
            .find_map(|dir| read_file(&dir.join(name)))
            .ok_or_else(|| ZoneError::Unknown(name.to_owned()))?;
        Zone::from_tzif(&data).map(Arc::new)
    }
}

#[cfg(test)]
pub(crate) mod tests;
