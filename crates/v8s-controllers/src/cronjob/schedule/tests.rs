use super::*;
use crate::cronjob::zone::tests::fixture_zones;

fn at(time: &str) -> Timestamp {
    time.parse().unwrap()
}

fn parse(spec: &str) -> Result<Schedule, String> {
    Schedule::parse(spec, &fixture_zones())
}

fn fields(schedule: Schedule) -> Fields {
    match schedule {
        Schedule::Fields(fields) => fields,
        Schedule::Every(_) => panic!("not a field schedule"),
    }
}

#[test]
fn ranges() {
    let cases: [(&str, u64, u64, Result<u64, &str>); 20] = [
        ("5", 0, 7, Ok(1 << 5)),
        ("0", 0, 7, Ok(1 << 0)),
        ("7", 0, 7, Ok(1 << 7)),
        ("5-5", 0, 7, Ok(1 << 5)),
        ("5-6", 0, 7, Ok(1 << 5 | 1 << 6)),
        ("5-7", 0, 7, Ok(1 << 5 | 1 << 6 | 1 << 7)),
        ("5-6/2", 0, 7, Ok(1 << 5)),
        ("5-7/2", 0, 7, Ok(1 << 5 | 1 << 7)),
        ("5-7/1", 0, 7, Ok(1 << 5 | 1 << 6 | 1 << 7)),
        ("*", 1, 3, Ok(1 << 1 | 1 << 2 | 1 << 3 | STAR)),
        ("*/2", 1, 3, Ok(1 << 1 | 1 << 3)),
        ("5--5", 0, 0, Err("too many hyphens")),
        ("jan-x", 0, 0, Err("failed to parse int from")),
        ("2-x", 1, 5, Err("failed to parse int from")),
        ("*/-12", 0, 0, Err("negative number")),
        ("*//2", 0, 0, Err("too many slashes")),
        ("1", 3, 5, Err("below minimum")),
        ("6", 3, 5, Err("above maximum")),
        ("5-3", 3, 5, Err("beyond end of range")),
        ("*/0", 0, 0, Err("should be a positive number")),
    ];
    for (expr, min, max, want) in cases {
        let bounds = Bounds {
            min,
            max,
            names: &[],
        };
        match (range(expr, &bounds), want) {
            (Ok(got), Ok(want)) => assert_eq!(got, want, "{expr}"),
            (Err(got), Err(want)) => assert!(got.contains(want), "{expr}: {got}"),
            (got, want) => panic!("{expr}: got {got:?}, want {want:?}"),
        }
    }
}

#[test]
fn lists() {
    let bounds = Bounds {
        min: 0,
        max: 7,
        names: &[],
    };
    for (expr, want) in [
        ("5", 1 << 5),
        ("5,6", 1 << 5 | 1 << 6),
        ("5,6,7", 1 << 5 | 1 << 6 | 1 << 7),
        ("1,5-7/2,3", 1 << 1 | 1 << 5 | 1 << 7 | 1 << 3),
    ] {
        assert_eq!(field(expr, &bounds), Ok(want), "{expr}");
    }
}

#[test]
fn every_value_of_a_field() {
    for bounds in [&MINUTES, &HOURS, &DAYS_OF_MONTH, &MONTHS, &DAYS_OF_WEEK] {
        let want = bits(bounds.min, bounds.max, 1) | STAR;
        assert_eq!(all(bounds), want);
        assert_eq!(field("*", bounds), Ok(want));
        assert_eq!(field("?", bounds), Ok(want));
    }
    assert_eq!(bits(0, 8, 4), 1 << 0 | 1 << 4 | 1 << 8);
    assert_eq!(bits(1, 5, 2), 1 << 1 | 1 << 3 | 1 << 5);
}

#[test]
fn names_of_months_and_weekdays() {
    let schedule = fields(parse("0 0 1 JAN-mar,Dec Mon-FRI/2").unwrap());
    assert_eq!(schedule.month, 1 << 1 | 1 << 2 | 1 << 3 | 1 << 12);
    assert_eq!(schedule.day_of_week, 1 << 1 | 1 << 3 | 1 << 5);
    assert!(
        parse("0 0 1 mon *")
            .unwrap_err()
            .contains("failed to parse int from mon")
    );
}

#[test]
fn standard_specs() {
    let utc = fixture_zones().local();
    assert_eq!(
        parse("5 * * * *"),
        Ok(Schedule::Fields(Fields {
            minute: 1 << 5,
            hour: all(&HOURS),
            day_of_month: all(&DAYS_OF_MONTH),
            month: all(&MONTHS),
            day_of_week: all(&DAYS_OF_WEEK),
            zone: utc.clone(),
        }))
    );
    assert_eq!(parse("@every 5m"), Ok(Schedule::Every(300)));
    assert_eq!(parse("@every 1h30m10.9s"), Ok(Schedule::Every(5410)));
    assert_eq!(parse("@every 15ms"), Ok(Schedule::Every(1)));
    assert_eq!(parse("@every -5m"), Ok(Schedule::Every(1)));
    assert_eq!(parse("@midnight"), parse("0 0 * * *"));
    assert_eq!(parse("@daily"), parse("0 0 * * *"));
    assert_eq!(parse("@hourly"), parse("0 * * * *"));
    assert_eq!(fields(parse("@weekly").unwrap()).day_of_week, 1);
    assert_eq!(fields(parse("@monthly").unwrap()).day_of_month, 1 << 1);
    assert_eq!(parse("@yearly"), parse("@annually"));
    assert_eq!(fields(parse("@yearly").unwrap()).month, 1 << 1);
    assert_eq!(parse("TZ=UTC  5 * * * *"), parse("5 * * * *"));
    assert_eq!(
        fields(parse("CRON_TZ=America/New_York 5 * * * *").unwrap()).zone,
        fixture_zones().load("America/New_York").unwrap()
    );
}

#[test]
fn parse_errors() {
    for (spec, want) in [
        (
            "5 j * * *",
            "failed to parse int from j: strconv.Atoi: parsing \"j\": invalid syntax",
        ),
        ("* * * *", "expected exactly 5 fields, found 4: [* * * *]"),
        (
            "* * * * * *",
            "expected exactly 5 fields, found 6: [* * * * * *]",
        ),
        (
            "obvious error schedule",
            "expected exactly 5 fields, found 3",
        ),
        (
            "@every Xm",
            "failed to parse duration @every Xm: time: invalid duration \"Xm\"",
        ),
        ("@every 5", "time: missing unit in duration \"5\""),
        ("@every 5x", "time: unknown unit \"x\" in duration \"5x\""),
        ("@unrecognized", "unrecognized descriptor: @unrecognized"),
        ("", "empty spec string"),
        ("TZ=0", "invalid schedule format"),
        (
            "TZ=Mars/Olympus 0 * * * *",
            "provided bad location Mars/Olympus: unknown time zone Mars/Olympus",
        ),
        ("60 * * * *", "end of range (60) above maximum (59): 60"),
        ("* * 0 * *", "beginning of range (0) below minimum (1): 0"),
        ("* * * 99999999999999999999 *", "value out of range"),
    ] {
        let error = parse(spec).unwrap_err();
        assert!(error.contains(want), "{spec}: {error}");
    }
}

#[test]
fn next_activation() {
    let cases = [
        // Simple cases.
        (
            "2012-07-09T14:45:00Z",
            "0/15 * * * *",
            "2012-07-09T15:00:00Z",
        ),
        (
            "2012-07-09T14:59:00Z",
            "0/15 * * * *",
            "2012-07-09T15:00:00Z",
        ),
        (
            "2012-07-09T14:59:59Z",
            "0/15 * * * *",
            "2012-07-09T15:00:00Z",
        ),
        (
            "2012-07-09T14:59:59.5Z",
            "0/15 * * * *",
            "2012-07-09T15:00:00Z",
        ),
        (
            "2012-07-09T14:00:00Z",
            "0/15 * * * *",
            "2012-07-09T14:15:00Z",
        ),
        // Around hours.
        (
            "2012-07-09T15:45:00Z",
            "20-35/15 * * * *",
            "2012-07-09T16:20:00Z",
        ),
        // Around days.
        (
            "2012-07-09T23:46:00Z",
            "*/15 * * * *",
            "2012-07-10T00:00:00Z",
        ),
        (
            "2012-07-09T23:45:00Z",
            "20-35/15 * * * *",
            "2012-07-10T00:20:00Z",
        ),
        (
            "2012-07-09T23:35:51Z",
            "20-35/15 1/2 * * *",
            "2012-07-10T01:20:00Z",
        ),
        (
            "2012-07-09T23:35:51Z",
            "20-35/15 10-12 * * *",
            "2012-07-10T10:20:00Z",
        ),
        (
            "2012-07-09T23:35:51Z",
            "20-35/15 1/2 */2 * *",
            "2012-07-11T01:20:00Z",
        ),
        (
            "2012-07-09T23:35:51Z",
            "20-35/15 * 9-20 * *",
            "2012-07-10T00:20:00Z",
        ),
        (
            "2012-07-09T23:35:51Z",
            "20-35/15 * 9-20 Jul *",
            "2012-07-10T00:20:00Z",
        ),
        // Around months.
        (
            "2012-07-09T23:35:00Z",
            "0 0 9 Apr-Oct ?",
            "2012-08-09T00:00:00Z",
        ),
        (
            "2012-07-09T23:35:00Z",
            "0 0 */5 Apr,Aug,Oct Mon",
            "2012-08-01T00:00:00Z",
        ),
        (
            "2012-07-09T23:35:00Z",
            "0 0 */5 Oct Mon",
            "2012-10-01T00:00:00Z",
        ),
        // Around years.
        (
            "2012-07-09T23:35:00Z",
            "0 0 * Feb Mon",
            "2013-02-04T00:00:00Z",
        ),
        (
            "2012-07-09T23:35:00Z",
            "0 0 * Feb Mon/2",
            "2013-02-01T00:00:00Z",
        ),
        // Around minute, hour, day, month and year.
        ("2012-12-31T23:59:45Z", "* * * * *", "2013-01-01T00:00:00Z"),
        // Leap year.
        (
            "2012-07-09T23:35:00Z",
            "0 0 29 Feb ?",
            "2016-02-29T00:00:00Z",
        ),
        // Either day field suffices when both are restricted.
        (
            "2012-07-09T23:35:00Z",
            "0 0 13 * Fri",
            "2012-07-13T00:00:00Z",
        ),
        (
            "2012-07-13T00:00:00Z",
            "0 0 13 * Fri",
            "2012-07-20T00:00:00Z",
        ),
        (
            "2012-07-27T00:00:00Z",
            "0 0 13 * Fri",
            "2012-08-03T00:00:00Z",
        ),
        (
            "2012-08-10T00:00:00Z",
            "0 0 13 * Fri",
            "2012-08-13T00:00:00Z",
        ),
        // Clocks go forward: 2am EST becomes 3am EDT.
        (
            "2012-03-11T00:00:00-05:00",
            "TZ=America/New_York 30 2 11 Mar ?",
            "2013-03-11T02:30:00-04:00",
        ),
        // Hourly.
        (
            "2012-03-11T00:00:00-05:00",
            "TZ=America/New_York 0 * * * ?",
            "2012-03-11T01:00:00-05:00",
        ),
        (
            "2012-03-11T01:00:00-05:00",
            "TZ=America/New_York 0 * * * ?",
            "2012-03-11T03:00:00-04:00",
        ),
        (
            "2012-03-11T03:00:00-04:00",
            "TZ=America/New_York 0 * * * ?",
            "2012-03-11T04:00:00-04:00",
        ),
        (
            "2012-03-11T04:00:00-04:00",
            "TZ=America/New_York 0 * * * ?",
            "2012-03-11T05:00:00-04:00",
        ),
        (
            "2012-03-11T00:00:00-05:00",
            "CRON_TZ=America/New_York 0 * * * ?",
            "2012-03-11T01:00:00-05:00",
        ),
        (
            "2012-03-11T01:00:00-05:00",
            "CRON_TZ=America/New_York 0 * * * ?",
            "2012-03-11T03:00:00-04:00",
        ),
        // Nightly at 1am.
        (
            "2012-03-11T00:00:00-05:00",
            "TZ=America/New_York 0 1 * * ?",
            "2012-03-11T01:00:00-05:00",
        ),
        (
            "2012-03-11T01:00:00-05:00",
            "TZ=America/New_York 0 1 * * ?",
            "2012-03-12T01:00:00-04:00",
        ),
        // Nightly at 2am: skipped.
        (
            "2012-03-11T00:00:00-05:00",
            "TZ=America/New_York 0 2 * * ?",
            "2012-03-12T02:00:00-04:00",
        ),
        // Clocks go back: 2am EDT becomes 1am EST.
        (
            "2012-11-04T00:00:00-04:00",
            "TZ=America/New_York 30 2 04 Nov ?",
            "2012-11-04T02:30:00-05:00",
        ),
        (
            "2012-11-04T01:45:00-04:00",
            "TZ=America/New_York 30 1 04 Nov ?",
            "2012-11-04T01:30:00-05:00",
        ),
        // Hourly.
        (
            "2012-11-04T00:00:00-04:00",
            "TZ=America/New_York 0 * * * ?",
            "2012-11-04T01:00:00-04:00",
        ),
        (
            "2012-11-04T01:00:00-04:00",
            "TZ=America/New_York 0 * * * ?",
            "2012-11-04T01:00:00-05:00",
        ),
        (
            "2012-11-04T01:00:00-05:00",
            "TZ=America/New_York 0 * * * ?",
            "2012-11-04T02:00:00-05:00",
        ),
        // Nightly at 1am: runs twice.
        (
            "2012-11-04T00:00:00-04:00",
            "TZ=America/New_York 0 1 * * ?",
            "2012-11-04T01:00:00-04:00",
        ),
        (
            "2012-11-04T01:00:00-04:00",
            "TZ=America/New_York 0 1 * * ?",
            "2012-11-04T01:00:00-05:00",
        ),
        (
            "2012-11-04T01:00:00-05:00",
            "TZ=America/New_York 0 1 * * ?",
            "2012-11-05T01:00:00-05:00",
        ),
        // Nightly at 2am.
        (
            "2012-11-04T00:00:00-04:00",
            "TZ=America/New_York 0 2 * * ?",
            "2012-11-04T02:00:00-05:00",
        ),
        (
            "2012-11-04T02:00:00-05:00",
            "TZ=America/New_York 0 2 * * ?",
            "2012-11-05T02:00:00-05:00",
        ),
        // Nightly at 3am.
        (
            "2012-11-04T00:00:00-04:00",
            "TZ=America/New_York 0 3 * * ?",
            "2012-11-04T03:00:00-05:00",
        ),
        (
            "2012-11-04T03:00:00-05:00",
            "TZ=America/New_York 0 3 * * ?",
            "2012-11-05T03:00:00-05:00",
        ),
        // Monthly.
        (
            "2012-11-04T00:00:00-04:00",
            "TZ=America/New_York 0 3 3 * ?",
            "2012-12-03T03:00:00-05:00",
        ),
        // Midnight does not exist on the day the clocks go forward.
        (
            "2018-10-17T05:00:00-04:00",
            "TZ=America/Sao_Paulo 0 9 10 * ?",
            "2018-11-10T06:00:00-05:00",
        ),
        (
            "2018-02-14T05:00:00-05:00",
            "TZ=America/Sao_Paulo 0 9 22 * ?",
            "2018-02-22T07:00:00-05:00",
        ),
        (
            "2018-11-03T12:00:00-03:00",
            "TZ=America/Sao_Paulo 0 0 * * ?",
            "2018-11-05T00:00:00-02:00",
        ),
    ];
    for (time, spec, want) in cases {
        let schedule = parse(spec).unwrap();
        assert_eq!(schedule.next(at(time)), at(want), "{spec} after {time}");
    }
}

#[test]
fn unsatisfiable_schedules_never_fire() {
    for spec in ["0 0 30 Feb ?", "0 0 31 Apr ?", "59 23 31 2 *", ", * * * *"] {
        let schedule = parse(spec).unwrap();
        assert_eq!(schedule.next(at("2012-07-09T23:35:00Z")), NEVER, "{spec}");
        assert_eq!(schedule.next(NEVER), NEVER, "{spec}");
    }
}

#[test]
fn constant_delay() {
    let cases = [
        ("2012-07-09T14:45:00Z", "15m50ns", "2012-07-09T15:00:00Z"),
        ("2012-07-09T14:59:00Z", "15m", "2012-07-09T15:14:00Z"),
        ("2012-07-09T14:59:59Z", "15m", "2012-07-09T15:14:59Z"),
        ("2012-07-09T15:45:00Z", "35m", "2012-07-09T16:20:00Z"),
        ("2012-07-09T23:46:00Z", "14m", "2012-07-10T00:00:00Z"),
        ("2012-07-09T23:45:00Z", "35m", "2012-07-10T00:20:00Z"),
        ("2012-07-09T23:35:51Z", "44m24s", "2012-07-10T00:20:15Z"),
        ("2012-07-09T23:35:51Z", "25h44m24s", "2012-07-11T01:20:15Z"),
        ("2012-07-09T23:35:00Z", "2184h25m", "2012-10-09T00:00:00Z"),
        ("2012-12-31T23:59:45Z", "15s", "2013-01-01T00:00:00Z"),
        // A delay below one second is one second.
        ("2012-07-09T14:45:00Z", "15ms", "2012-07-09T14:45:01Z"),
        // The fraction of the starting second is dropped.
        ("2012-07-09T14:45:00.005Z", "15m", "2012-07-09T15:00:00Z"),
        (
            "2012-07-09T14:45:00.005Z",
            "15m50ns",
            "2012-07-09T15:00:00Z",
        ),
    ];
    for (time, delay, want) in cases {
        let schedule = parse(&format!("@every {delay}")).unwrap();
        assert_eq!(schedule.next(at(time)), at(want), "{delay} after {time}");
    }
}
