//! Time zones by the names of the IANA database, which is part of this program: none has
//! to be installed on the machine.

use jiff::tz::{TimeZone, TimeZoneDatabase};

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TimeZoneError {
    #[error("time: invalid location name")]
    InvalidName,
    #[error("unknown time zone {0}")]
    Unknown(String),
}

/// The zone of an IANA name, which is told by its letters and their case. The empty name
/// is UTC.
///
/// # Errors
/// When there is no zone of that name.
pub fn load(name: &str) -> Result<TimeZone, TimeZoneError> {
    if name.is_empty() {
        return Ok(TimeZone::UTC);
    }
    if name.contains("..") || name.starts_with(['/', '\\']) {
        return Err(TimeZoneError::InvalidName);
    }
    // The database finds names whatever their case.
    TimeZoneDatabase::bundled()
        .get(name)
        .ok()
        .filter(|zone| zone.iana_name() == Some(name))
        .ok_or_else(|| TimeZoneError::Unknown(name.to_owned()))
}

#[cfg(test)]
mod tests {
    use jiff::Timestamp;

    use super::*;

    fn offset(zone: &TimeZone, at: i64) -> i32 {
        zone.to_offset(Timestamp::from_second(at).unwrap())
            .seconds()
    }

    #[test]
    fn zones_are_found_without_a_database_on_the_machine() {
        // 2024-01-15 and 2024-07-15.
        let (january, july) = (1_705_276_800, 1_721_001_600);
        for (name, winter, summer) in [
            ("", 0, 0),
            ("UTC", 0, 0),
            ("Etc/UTC", 0, 0),
            ("Etc/GMT+5", -18_000, -18_000),
            ("America/New_York", -18_000, -14_400),
            ("Europe/Rome", 3_600, 7_200),
            ("Asia/Kolkata", 19_800, 19_800),
            ("Asia/Calcutta", 19_800, 19_800),
            ("US/Pacific", -28_800, -25_200),
        ] {
            let zone = load(name).unwrap();
            assert_eq!(offset(&zone, january), winter, "{name}");
            assert_eq!(offset(&zone, july), summer, "{name}");
        }
    }

    #[test]
    fn names_that_are_none_are_refused() {
        for name in [
            "Mars/Olympus_Mons",
            "bad timezone",
            "europe/rome",
            "utc",
            "Local",
            "Etc/Unknown",
            "Europe",
            "Europe/Rome ",
        ] {
            assert_eq!(
                load(name).unwrap_err().to_string(),
                format!("unknown time zone {name}")
            );
        }
        for name in ["../Europe/Rome", "/etc/localtime", "a/../b", "\\x"] {
            assert_eq!(load(name), Err(TimeZoneError::InvalidName), "{name}");
        }
    }
}
