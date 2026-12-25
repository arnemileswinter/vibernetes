use super::*;

/// Zones of a machine that runs on UTC.
pub(crate) fn utc_zones() -> Zones {
    Zones::with_local(TimeZone::UTC)
}

fn utc() -> Zone {
    Zone(TimeZone::UTC)
}

fn zone(name: &str) -> Zone {
    Zone(timezone::load(name).unwrap())
}

#[test]
fn utc_has_no_offset() {
    let utc = self::utc();
    assert_eq!(utc.offset(0), 0);
    assert_eq!(utc.offset(i64::MAX / 2), 0);
    assert_eq!(utc.rfc3339(1_463_652_060), "2016-05-19T10:01:00Z");
}

#[test]
fn offsets_follow_the_listed_transitions() {
    let zone = self::zone("America/New_York");
    // 2012-03-11T07:00:00Z, the start of daylight saving time.
    assert_eq!(zone.offset(1_331_449_199), -18_000);
    assert_eq!(zone.offset(1_331_449_200), -14_400);
    assert_eq!(zone.offset(2_000_000_000), -14_400);
    // Local mean time before the first transition.
    assert_eq!(zone.offset(-5_000_000_000), -17_762);

    let zone = self::zone("America/Sao_Paulo");
    assert_eq!(zone.offset(1_541_300_000), -10_800);
    assert_eq!(zone.offset(1_541_300_400), -7_200);
    assert_eq!(zone.offset(1_900_000_000), -10_800);
}

#[test]
fn the_footer_rule_covers_the_time_after_the_last_transition() {
    let zone = self::zone("America/New_York");
    // 2100-07-20 and 2100-12-25.
    assert_eq!(zone.offset(4_119_724_800), -14_400);
    assert_eq!(zone.offset(4_133_376_000), -18_000);
}

#[test]
fn an_instant_no_timestamp_reaches_has_the_offset_of_the_last_that_does() {
    let zone = self::zone("Asia/Kolkata");
    assert_eq!(zone.offset(i64::MAX), 19_800);
    assert_eq!(self::zone("America/New_York").offset(i64::MIN), -17_762);
}

#[test]
fn schedules_without_a_zone_run_on_the_local_one() {
    let rome = timezone::load("Europe/Rome").unwrap();
    let zones = Zones::with_local(rome.clone());
    assert_eq!(zones.local(), Zone(rome.clone()));
    assert_eq!(zones.load("Local"), Ok(Zone(rome)));
    assert_eq!(zones.load(""), Ok(utc()));
    assert_eq!(zones.load("UTC"), Ok(utc()));
    assert_eq!(
        zones.load("local"),
        Err(TimeZoneError::Unknown("local".to_owned()))
    );
}

#[test]
fn the_variable_names_a_zone_or_a_file() {
    let rome = timezone::load("Europe/Rome").ok();
    assert_eq!(from_variable("Europe/Rome"), rome);
    assert_eq!(from_variable(":Europe/Rome"), rome);
    assert_eq!(from_variable(""), Some(TimeZone::UTC));
    assert_eq!(from_variable("Nowhere"), None);
    assert_eq!(from_variable("/no/such/file"), None);
    // The tests run in the directory of the crate; its manifest is no zone file.
    let manifest = concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml");
    assert_eq!(from_variable(manifest), None);
}

#[test]
fn civil_time_round_trips_and_carries() {
    let utc = self::utc();
    let c = utc.civil(1_463_652_061);
    assert_eq!(
        (
            c.year, c.month, c.day, c.hour, c.minute, c.second, c.weekday
        ),
        (2016, 5, 19, 10, 1, 1, 4)
    );
    assert_eq!(utc.instant(2016, 5, 19, (10, 1, 1)), 1_463_652_061);
    assert_eq!(utc.instant(2015, 17, 19, (10, 1, 1)), 1_463_652_061);
    // January 31 plus one month is March 2 in a leap year.
    assert_eq!(
        utc.instant(2016, 2, 31, (0, 0, 0)),
        utc.instant(2016, 3, 2, (0, 0, 0))
    );
    assert_eq!(
        utc.instant(2016, 12, 32, (0, 0, 0)),
        utc.instant(2017, 1, 1, (0, 0, 0))
    );
    let c = utc.civil(-62_135_596_800);
    assert_eq!((c.year, c.month, c.day, c.weekday), (1, 1, 1, 1));
    let c = utc.civil(-1);
    assert_eq!(
        (c.year, c.month, c.day, c.hour, c.second),
        (1969, 12, 31, 23, 59)
    );
}

#[test]
fn skipped_and_repeated_civil_times_resolve() {
    let zone = self::zone("America/New_York");
    // 02:30 does not exist on 2012-03-11; it resolves to 01:30 standard time.
    assert_eq!(zone.instant(2012, 3, 11, (2, 30, 0)), 1_331_447_400);
    assert_eq!(zone.instant(2012, 3, 11, (3, 0, 0)), 1_331_449_200);
    // 01:30 happens twice on 2012-11-04; the first, in daylight time, is taken.
    assert_eq!(zone.instant(2012, 11, 4, (1, 30, 0)), 1_352_007_000);
    assert_eq!(zone.rfc3339(1_352_007_000), "2012-11-04T01:30:00-04:00");
    assert_eq!(zone.rfc3339(1_352_010_600), "2012-11-04T01:30:00-05:00");
}

#[test]
fn times_format_for_events_and_annotations() {
    assert_eq!(rfc1123z(1_463_652_000), "Thu, 19 May 2016 10:00:00 +0000");
    assert_eq!(rfc1123z(0), "Thu, 01 Jan 1970 00:00:00 +0000");
}
