//! The snapshots a server saves by itself: on a schedule, into a directory of its own,
//! keeping the newest few.
//!
//! A snapshot is what `vibernetes snapshot save` writes, asked of this same server: the
//! API state without the keys. Every server of a replicated control plane saves its own.

use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tracing::{info, warn};
use v8s_apiserver::metrics;
use v8s_crypto::random;
use vibernetes::backup;

use crate::{Error, private};

/// What [`Schedule::default`] is, as a flag would say it.
#[cfg(test)]
const DEFAULT_SCHEDULE: &str = "0 */12 * * *";
pub const DEFAULT_RETENTION: NonZeroUsize = match NonZeroUsize::new(5) {
    Some(five) => five,
    None => NonZeroUsize::MIN,
};
/// Where the snapshots go under the data directory unless a flag names another place.
pub const DIRECTORY: &str = "snapshots";
/// The longest a server waits after a scheduled time, in seconds.
const SPREAD: u64 = 600;
/// How far ahead the next time of a schedule is looked for, in minutes: a date that
/// exists only in leap years comes within eight years.
const HORIZON: u64 = 9 * 366 * 1440;

pub struct Settings {
    pub data_dir: PathBuf,
    pub dir: PathBuf,
    pub schedule: Schedule,
    pub retention: NonZeroUsize,
}

/// When to save, as cron writes it: minute, hour, day of month, month, day of week, in
/// UTC. Each is `*`, a number, a range `a-b`, or a list of these, each with `/step`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Schedule {
    minutes: u64,
    hours: u64,
    days: u64,
    months: u64,
    weekdays: u64,
    /// Whether the field names days at all. When both do, a day of either kind counts.
    any_day: bool,
    any_weekday: bool,
}

fn field(text: &str, name: &str, lowest: u32, highest: u32) -> Result<u64, String> {
    let wrong =
        || format!("{name} {text:?}: *, a number from {lowest} to {highest}, a-b, a list, /step");
    let number = |digits: &str| {
        let number = digits.parse::<u32>().ok();
        number
            .filter(|number| (lowest..=highest).contains(number))
            .ok_or_else(wrong)
    };
    let mut values = 0;
    for part in text.split(',') {
        let (range, step) = match part.split_once('/') {
            Some((range, step)) => {
                let step = step.parse::<usize>().ok().filter(|step| *step > 0);
                (range, Some(step.ok_or_else(wrong)?))
            }
            None => (part, None),
        };
        let (first, last) = match range.split_once('-') {
            _ if range == "*" => (lowest, highest),
            Some((first, last)) => (number(first)?, number(last)?),
            // With a step, one number is where to start.
            None if step.is_some() => (number(range)?, highest),
            None => (number(range)?, number(range)?),
        };
        if first > last {
            return Err(wrong());
        }
        for value in (first..=last).step_by(step.unwrap_or(1)) {
            values |= 1 << value;
        }
    }
    Ok(values)
}

fn has(values: u64, value: u64) -> bool {
    (values >> value) & 1 == 1
}

/// Year, month and day of the day `days` after 1 January 1970.
fn date(days: u64) -> (u64, u64, u64) {
    let shifted = days + 719_468;
    let (era, day_of_era) = (shifted / 146_097, shifted % 146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted_month + 2) / 5 + 1;
    let month = if shifted_month < 10 {
        shifted_month + 3
    } else {
        shifted_month - 9
    };
    let year = year_of_era + era * 400 + u64::from(month <= 2);
    (year, month, day)
}

/// At midnight and at noon of every day.
impl Default for Schedule {
    fn default() -> Self {
        Self {
            minutes: 1,
            hours: 1 | (1 << 12),
            days: 0xffff_fffe,
            months: 0x1ffe,
            weekdays: 0x7f,
            any_day: true,
            any_weekday: true,
        }
    }
}

impl FromStr for Schedule {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        let fields: Vec<&str> = text.split_whitespace().collect();
        let [minute, hour, day, month, weekday] = fields[..] else {
            return Err("five fields: minute hour day-of-month month day-of-week".to_owned());
        };
        // Sunday is 0 and 7.
        let weekdays = field(weekday, "day of week", 0, 7)?;
        let schedule = Self {
            minutes: field(minute, "minute", 0, 59)?,
            hours: field(hour, "hour", 0, 23)?,
            days: field(day, "day of month", 1, 31)?,
            months: field(month, "month", 1, 12)?,
            weekdays: (weekdays | (weekdays >> 7)) & 0x7f,
            any_day: day.starts_with('*'),
            any_weekday: weekday.starts_with('*'),
        };
        if schedule.next(0).is_none() {
            return Err("names a date that never comes".to_owned());
        }
        Ok(schedule)
    }
}

impl Schedule {
    fn on_day(&self, month: u64, day: u64, weekday: u64) -> bool {
        let (of_month, of_week) = (has(self.days, day), has(self.weekdays, weekday));
        has(self.months, month)
            && match (self.any_day, self.any_weekday) {
                (true, true) => true,
                (false, true) => of_month,
                (true, false) => of_week,
                (false, false) => of_month || of_week,
            }
    }

    /// The first scheduled time after `after`, both in seconds since 1970.
    pub fn next(&self, after: u64) -> Option<u64> {
        let mut minute = after / 60 + 1;
        let end = minute + HORIZON;
        while minute < end {
            let (day_number, of_day) = (minute / 1440, minute % 1440);
            let (_, month, day) = date(day_number);
            // 1 January 1970 was a Thursday.
            if !self.on_day(month, day, (day_number + 4) % 7) {
                minute = (day_number + 1) * 1440;
            } else if !has(self.hours, of_day / 60) {
                minute = (minute / 60 + 1) * 60;
            } else if has(self.minutes, of_day % 60) {
                return Some(minute * 60);
            } else {
                minute += 1;
            }
        }
        None
    }

    /// How long to wait after the time `due`, at random: the servers of a control plane
    /// have one schedule, and their disks are not all to fill at once.
    fn spread(&self, due: u64) -> u64 {
        let gap = self.next(due).map_or(0, |next| next - due);
        let drawn = random::bytes().map_or(0, u16::from_le_bytes);
        u64::from(drawn) % (gap / 10).clamp(1, SPREAD)
    }
}

/// The name of the snapshot saved at `at` seconds since 1970. The names sort by time.
fn name(at: u64) -> String {
    let (year, month, day) = date(at / 86_400);
    let (hour, minute, second) = (at % 86_400 / 3600, at % 3600 / 60, at % 60);
    format!("{year:04}{month:02}{day:02}T{hour:02}{minute:02}{second:02}Z.snap")
}

/// Whether [`name`] made this name.
fn is_scheduled(name: &str) -> bool {
    let Some(stamp) = name.strip_suffix(".snap") else {
        return false;
    };
    stamp.len() == 16
        && stamp.bytes().enumerate().all(|(at, byte)| match at {
            8 => byte == b'T',
            15 => byte == b'Z',
            _ => byte.is_ascii_digit(),
        })
}

/// Removes all but the newest `keep` scheduled snapshots of `dir`. Other files stay. Returns
/// how many went.
fn prune(dir: &Path, keep: usize) -> std::io::Result<usize> {
    let mut snapshots = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        if is_scheduled(&name) {
            snapshots.push(name);
        }
    }
    snapshots.sort_unstable_by(|a, b| b.cmp(a));
    let old = snapshots.split_off(keep.min(snapshots.len()));
    for name in &old {
        std::fs::remove_file(dir.join(name))?;
    }
    Ok(old.len())
}

fn seconds(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Saves one snapshot of the server on `settings.data_dir` and returns its file, its
/// length and how many older ones went. As many as are to be kept stay until a new one is
/// there, also when that finds no room.
fn save(settings: &Settings, now: SystemTime) -> Result<(PathBuf, u64, usize), Error> {
    private::directory(&settings.dir)?;
    let file = settings.dir.join(name(seconds(now)));
    let excess = prune(&settings.dir, settings.retention.get())?;
    backup::make_room(&settings.data_dir, &settings.dir)?;
    let bytes = backup::save(&settings.data_dir, &file)?;
    let removed = prune(&settings.dir, settings.retention.get())?;
    Ok((file, bytes, excess + removed))
}

/// Saves a snapshot at every time of the schedule, for as long as it is polled.
pub async fn run(settings: Arc<Settings>) {
    loop {
        let Some(due) = settings.schedule.next(seconds(SystemTime::now())) else {
            return;
        };
        let due = due + settings.schedule.spread(due);
        // The clock may be set while this waits: it is read again every minute.
        loop {
            let now = seconds(SystemTime::now());
            if now >= due {
                break;
            }
            tokio::time::sleep(Duration::from_secs((due - now).min(60))).await;
        }
        let saving = settings.clone();
        let saved = tokio::task::spawn_blocking(move || save(&saving, SystemTime::now()));
        match saved.await {
            Ok(Ok((file, bytes, removed))) => {
                info!(file = %file.display(), bytes, removed, "saved a scheduled snapshot");
                metrics::snapshot_saved(SystemTime::now());
            }
            Ok(Err(error)) => {
                warn!(%error, "could not save a scheduled snapshot");
                metrics::snapshot_failed();
            }
            Err(error) => {
                warn!(%error, "saving a scheduled snapshot ended abnormally");
                metrics::snapshot_failed();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: u64 = 86_400;
    /// 1 March 2024, 00:00 UTC, a Friday.
    const MARCH_2024: u64 = 19_783 * DAY;

    fn schedule(text: &str) -> Schedule {
        text.parse().unwrap()
    }

    #[test]
    fn days_since_1970_are_dates() {
        assert_eq!(date(0), (1970, 1, 1));
        assert_eq!(date(59), (1970, 3, 1));
        assert_eq!(date(11_016), (2000, 2, 29));
        assert_eq!(date(19_782), (2024, 2, 29));
        assert_eq!(date(19_783), (2024, 3, 1));
        assert_eq!(date(20_088), (2024, 12, 31));
        assert_eq!(
            name(MARCH_2024 + 13 * 3600 + 5 * 60 + 9),
            "20240301T130509Z.snap"
        );
    }

    #[test]
    fn the_default_is_midnight_and_noon() {
        let twice = schedule(DEFAULT_SCHEDULE);
        assert_eq!(twice, Schedule::default());
        assert_eq!(twice.next(MARCH_2024), Some(MARCH_2024 + 12 * 3600));
        assert_eq!(
            twice.next(MARCH_2024 + 12 * 3600 - 1),
            Some(MARCH_2024 + 12 * 3600)
        );
        assert_eq!(twice.next(MARCH_2024 + 12 * 3600), Some(MARCH_2024 + DAY));
        assert_eq!(
            twice.next(MARCH_2024 + 12 * 3600 + 59),
            Some(MARCH_2024 + DAY)
        );
    }

    #[test]
    fn the_wait_after_a_time_ends_long_before_the_next() {
        for (text, longest) in [(DEFAULT_SCHEDULE, SPREAD), ("* * * * *", 6)] {
            let schedule = schedule(text);
            assert!((0..1000).all(|_| schedule.spread(MARCH_2024) < longest));
        }
    }

    #[test]
    fn fields_are_numbers_ranges_lists_and_steps() {
        let at = |text: &str, after: u64| schedule(text).next(after).unwrap() - MARCH_2024;
        assert_eq!(at("*/15 * * * *", MARCH_2024 + 60), 15 * 60);
        assert_eq!(at("5,35 9-17 * * *", MARCH_2024), 9 * 3600 + 5 * 60);
        assert_eq!(
            at("5,35 9-17 * * *", MARCH_2024 + 17 * 3600 + 35 * 60),
            DAY + 9 * 3600 + 300
        );
        assert_eq!(
            at("30 20/2 * * *", MARCH_2024 + 21 * 3600),
            22 * 3600 + 30 * 60
        );
        // Days of the month, months, and days of the week; Sunday is 0 and 7.
        assert_eq!(at("0 0 15 * *", MARCH_2024), 14 * DAY);
        assert_eq!(at("0 0 1 1 *", MARCH_2024), 306 * DAY);
        assert_eq!(at("0 3 * * 0", MARCH_2024), 2 * DAY + 3 * 3600);
        assert_eq!(at("0 3 * * 7", MARCH_2024), 2 * DAY + 3 * 3600);
        assert_eq!(at("0 0 * * 1-5", MARCH_2024), 3 * DAY);
        // With both kinds of day named, either counts.
        assert_eq!(at("0 0 15 * 0", MARCH_2024), 2 * DAY);
        // A day that only leap years have.
        assert_eq!(
            date(schedule("0 0 29 2 *").next(MARCH_2024).unwrap() / DAY),
            (2028, 2, 29)
        );
    }

    #[test]
    fn what_is_no_schedule_is_refused() {
        for wrong in [
            "",
            "0 */12 * *",
            "0 */12 * * * *",
            "60 * * * *",
            "* 24 * * *",
            "* * 0 * *",
            "* * * 13 *",
            "* * * * 8",
            "*/0 * * * *",
            "5-1 * * * *",
            "a * * * *",
            "0 0 31 2 *",
            "@daily",
        ] {
            assert!(wrong.parse::<Schedule>().is_err(), "{wrong}");
        }
    }

    #[test]
    fn the_newest_snapshots_stay_and_other_files_are_left_alone() {
        let dir = std::env::temp_dir().join(format!("v8s-snapshot-prune-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let names = [
            "20240301T000000Z.snap",
            "20240301T120000Z.snap",
            "20240302T000000Z.snap",
            "20231231T120000Z.snap",
            "by-hand.snap",
            "20240302T000000Z.snap.0011223344556677.partial",
        ];
        for name in names {
            std::fs::write(dir.join(name), b"x").unwrap();
        }
        assert!(is_scheduled(names[0]) && !is_scheduled(names[4]) && !is_scheduled(names[5]));

        assert_eq!(prune(&dir, 2).unwrap(), 2);
        let mut left: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        left.sort();
        assert_eq!(left, [names[1], names[2], names[5], names[4]]);
        assert_eq!(prune(&dir, 2).unwrap(), 0);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
