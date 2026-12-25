use super::*;

const NEW_YORK: &[u8] = include_bytes!("../fixtures/America/New_York");

/// The zones of the fixture directory: `America/New_York` and `America/Sao_Paulo`.
pub(crate) fn fixture_zones() -> Zones {
    Zones::new(vec![PathBuf::from(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/src/cronjob/fixtures"
    ))])
}

/// A version 2 file without transitions: one local type and the rule in the footer.
fn footer_only(offset: i32, rule: &str) -> Vec<u8> {
    let header = |version: u8, types: u32, characters: u32| {
        let mut bytes = b"TZif".to_vec();
        bytes.push(version);
        bytes.extend([0; 15]);
        for count in [0, 0, 0, 0, types, characters] {
            bytes.extend(count.to_be_bytes());
        }
        bytes
    };
    let mut bytes = header(b'2', 0, 0);
    bytes.extend(header(b'2', 1, 4));
    bytes.extend(offset.to_be_bytes());
    bytes.extend([0, 0]);
    bytes.extend(b"STD\0");
    bytes.push(b'\n');
    bytes.extend(rule.as_bytes());
    bytes.push(b'\n');
    bytes
}

#[test]
fn utc_has_no_offset() {
    let utc = Zone::utc();
    assert_eq!(utc.offset(0), 0);
    assert_eq!(utc.offset(i64::MAX / 2), 0);
    assert_eq!(utc.rfc3339(1_463_652_060), "2016-05-19T10:01:00Z");
}

#[test]
fn offsets_follow_the_listed_transitions() {
    let zone = Zone::from_tzif(NEW_YORK).unwrap();
    // 2012-03-11T07:00:00Z, the start of daylight saving time.
    assert_eq!(zone.offset(1_331_449_199), -18_000);
    assert_eq!(zone.offset(1_331_449_200), -14_400);
    assert_eq!(zone.offset(2_000_000_000), -14_400);
    // Local mean time before the first transition.
    assert_eq!(zone.offset(-5_000_000_000), -17_762);

    let zone = fixture_zones().load("America/Sao_Paulo").unwrap();
    assert_eq!(zone.offset(1_541_300_000), -10_800);
    assert_eq!(zone.offset(1_541_300_400), -7_200);
    assert_eq!(zone.offset(1_900_000_000), -10_800);
}

#[test]
fn the_footer_rule_covers_the_time_after_the_last_transition() {
    let zone = Zone::from_tzif(NEW_YORK).unwrap();
    // 2100-07-20 and 2100-12-25.
    assert_eq!(zone.offset(4_119_724_800), -14_400);
    assert_eq!(zone.offset(4_133_376_000), -18_000);

    let zone = Zone::from_tzif(&footer_only(-18_000, "EST5EDT,M3.2.0,M11.1.0")).unwrap();
    assert_eq!(zone.offset(1_331_449_199), -18_000);
    assert_eq!(zone.offset(1_331_449_200), -14_400);
    // 2012-11-04T06:00:00Z, back to standard time.
    assert_eq!(zone.offset(1_352_008_799), -14_400);
    assert_eq!(zone.offset(1_352_008_800), -18_000);
}

#[test]
fn rules_parse_and_apply() {
    let offset = |rule: &str, instant: i64| Rule::parse(rule.as_bytes()).unwrap().offset(instant);
    // 2024-01-15T00:00:00Z and 2024-07-15T00:00:00Z.
    let (january, july) = (1_705_276_800, 1_721_001_600);
    assert_eq!(offset("<+03>-3", january), 10_800);
    assert_eq!(offset("CET-1CEST,M3.5.0,M10.5.0/3", january), 3_600);
    assert_eq!(offset("CET-1CEST,M3.5.0,M10.5.0/3", july), 7_200);
    assert_eq!(offset("CET-1CEST", july), 7_200);
    // Summer spans the turn of the year.
    assert_eq!(offset("AEST-10AEDT,M10.1.0,M4.1.0/3", january), 39_600);
    assert_eq!(offset("AEST-10AEDT,M10.1.0,M4.1.0/3", july), 36_000);
    assert_eq!(offset("NST3:30NDT,M3.2.0,M11.1.0", july), -9_000);
    // Day 60 is March 1 in every year; day 59 counted from zero is February 29 in a leap one.
    assert_eq!(offset("XXX0YYY,J60/0,J300", 1_709_251_199), 0);
    assert_eq!(offset("XXX0YYY,J60/0,J300", 1_709_251_200), 3_600);
    assert_eq!(offset("XXX0YYY,59/0,J300", 1_709_164_800), 3_600);
    // The last Sunday of March 2024 is the 31st, at 01:00 UTC.
    assert_eq!(offset("CET-1CEST,M3.5.0,M10.5.0/3", 1_711_846_799), 3_600);
    assert_eq!(offset("CET-1CEST,M3.5.0,M10.5.0/3", 1_711_846_800), 7_200);

    for bad in [
        "",
        "AB3",
        "EST5EDT,M13.1.0,M11.1.0",
        "EST5EDT,M3.2.0",
        "EST5EDT,M3.2.0,M11.1.0x",
        "EST",
        "EST5EDT,J0,J5",
    ] {
        assert_eq!(Rule::parse(bad.as_bytes()), None, "{bad}");
    }
}

#[test]
fn malformed_files_are_refused() {
    assert_eq!(Zone::from_tzif(b""), Err(ZoneError::Malformed));
    assert_eq!(Zone::from_tzif(b"TZis2"), Err(ZoneError::Malformed));
    assert_eq!(Zone::from_tzif(&NEW_YORK[..200]), Err(ZoneError::Malformed));
    let mut no_types = footer_only(0, "UTC0");
    no_types[44 + 39] = 0;
    assert_eq!(Zone::from_tzif(&no_types), Err(ZoneError::Malformed));
    // A broken footer leaves the listed data in force.
    let zone = Zone::from_tzif(&footer_only(3_600, "nonsense")).unwrap();
    assert_eq!(zone.offset(0), 3_600);
}

#[test]
fn zones_load_by_name() {
    let zones = fixture_zones();
    assert_eq!(*zones.load("").unwrap(), Zone::utc());
    assert_eq!(*zones.load("UTC").unwrap(), Zone::utc());
    assert_eq!(*zones.load("Local").unwrap(), Zone::utc());
    assert_eq!(zones.load("America/New_York").unwrap().offset(0), -18_000);
    assert_eq!(
        zones.load("bad timezone").unwrap_err().to_string(),
        "unknown time zone bad timezone"
    );
    for name in [
        "../America/New_York",
        "/etc/localtime",
        "America/../America/New_York",
        "\\x",
    ] {
        assert_eq!(zones.load(name), Err(ZoneError::InvalidName), "{name}");
    }
    assert_eq!(
        Zones::new(Vec::new()).load("America/New_York"),
        Err(ZoneError::Unknown("America/New_York".into()))
    );
}

#[test]
fn civil_time_round_trips_and_carries() {
    let utc = Zone::utc();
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
    let zone = Zone::from_tzif(NEW_YORK).unwrap();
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
