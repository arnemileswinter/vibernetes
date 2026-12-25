use super::*;

fn describe(q: &Quantity) -> String {
    format!(
        "{q} {:?} {} {} {} {} {} {}",
        q.format(),
        q.sign(),
        q.value(),
        q.milli_value(),
        q.scaled_value(NANO),
        q.scaled_value(MEGA),
        q.scaled_value(EXA)
    )
}

fn parse(s: &str) -> Quantity {
    s.parse().unwrap_or_else(|e| panic!("{s}: {e}"))
}

/// Results recorded from upstream's implementation. Each line is tab-separated:
/// `p input result`, `b a b cmp sum difference negated-a`, `r input scale exact result`,
/// where a result is `string format sign value milli nano mega exa` or `ERR kind`.
#[test]
fn matches_upstream_vectors() {
    let mut failures = Vec::new();
    let mut lines = 0;
    let mut check = |line: &str, got: String, want: &str| {
        if got != want {
            failures.push(format!("{line}\n   got: {got}"));
        }
    };
    for line in include_str!("testdata/vectors.tsv").lines() {
        lines += 1;
        let f: Vec<&str> = line.split('\t').collect();
        match f[0] {
            "p" => {
                let got = match f[1].parse::<Quantity>() {
                    Ok(q) => describe(&q),
                    Err(QuantityError::FormatWrong) => "ERR format".into(),
                    Err(QuantityError::Numeric) => "ERR numeric".into(),
                    Err(QuantityError::Suffix) => "ERR suffix".into(),
                };
                check(line, got, f[2]);
            }
            "b" => {
                let (a, b) = (parse(f[1]), parse(f[2]));
                check(line, (a.cmp(&b) as i8).to_string(), f[3]);
                let mut sum = a.clone();
                sum.add(&b);
                check(line, describe(&sum), f[4]);
                let mut difference = a.clone();
                difference.sub(&b);
                check(line, describe(&difference), f[5]);
                let mut negated = a.clone();
                negated.neg();
                check(line, describe(&negated), f[6]);
            }
            "r" => {
                let mut q = parse(f[1]);
                let exact = q.round_up(f[2].parse().unwrap());
                check(line, exact.to_string(), f[3]);
                check(line, describe(&q), f[4]);
            }
            other => panic!("unknown vector kind {other}"),
        }
    }
    assert!(lines > 1000, "vector file is truncated");
    assert!(
        failures.is_empty(),
        "{} mismatches:\n{}",
        failures.len(),
        failures[..failures.len().min(40)].join("\n")
    );
}

#[test]
fn error_texts() {
    assert_eq!(
        "".parse::<Quantity>().unwrap_err().to_string(),
        "quantities must match the regular expression \
         '^([+-]?[0-9.]+)([eEinumkKMGTP]*[-+]?[0-9]*)$'"
    );
    assert_eq!("1.1.M".parse::<Quantity>(), Err(QuantityError::FormatWrong));
    assert_eq!(
        "1Mk".parse::<Quantity>().unwrap_err().to_string(),
        "unable to parse quantity's suffix"
    );
    let digits = "1".repeat(30);
    assert_eq!(
        format!(".e{digits}")
            .parse::<Quantity>()
            .unwrap_err()
            .to_string(),
        "unable to parse quantity's suffix"
    );
    assert_eq!(
        QuantityError::Numeric.to_string(),
        "unable to parse numeric part of quantity"
    );
}

#[test]
fn spelling_is_kept_only_where_upstream_keeps_it() {
    for (input, want) in [
        ("1.500", "1.500"),
        ("+5", "+5"),
        ("12E3", "12E3"),
        ("01Ki", "01Ki"),
        ("1.5", "1500m"),
        ("1000m", "1"),
        ("0.5Gi", "512Mi"),
        ("1024Mi", "1Gi"),
        ("100Ki", "100Ki"),
    ] {
        assert_eq!(parse(input).to_string(), want, "{input}");
    }
    let mut q = parse("1.500");
    q.add(&Quantity::default());
    assert_eq!(q.to_string(), "1500m");
    let mut q = parse("+5");
    q.neg();
    assert_eq!(q.to_string(), "-5");
    let mut q = parse("1.500");
    assert!(q.round_up(MILLI));
    assert_eq!(q.to_string(), "1.500");
    assert!(!q.round_up(0));
    assert_eq!(q.to_string(), "2");
}

#[test]
fn constructors_and_accessors() {
    let q = Quantity::new(1 << 30, Format::BinarySI);
    assert_eq!(q.to_string(), "1Gi");
    assert_eq!(q.value(), 1 << 30);
    assert_eq!(q.format(), Format::BinarySI);

    let q = Quantity::new_milli(1500, Format::DecimalSI);
    assert_eq!(q.to_string(), "1500m");
    assert_eq!(
        (q.value(), q.milli_value(), q.scaled_value(MICRO)),
        (2, 1500, 1_500_000)
    );

    assert_eq!(Quantity::new_scaled(5, KILO).to_string(), "5k");
    assert_eq!(Quantity::new_scaled(5, GIGA).scaled_value(TERA), 1);
    assert_eq!(Quantity::new_scaled(1, PETA).value(), 1_000_000_000_000_000);
    assert_eq!(Quantity::new(12, Format::DecimalExponent).to_string(), "12");
    assert_eq!(
        Quantity::new(12_000, Format::DecimalExponent).to_string(),
        "12e3"
    );

    let zero = Quantity::default();
    assert!(zero.is_zero());
    assert_eq!((zero.sign(), zero.to_string().as_str()), (0, "0"));
    assert_eq!(Quantity::new_milli(-1, Format::DecimalSI).value(), -1);
    assert_eq!(
        Quantity::new(i64::MAX, Format::DecimalSI).milli_value(),
        i64::MAX
    );
}

#[test]
fn zero_takes_the_format_of_what_is_added() {
    let mut q = Quantity::default();
    q.add(&parse("1Ki"));
    assert_eq!(
        (q.to_string().as_str(), q.format()),
        ("1Ki", Format::BinarySI)
    );
    let mut q = Quantity::default();
    q.sub(&parse("1e3"));
    assert_eq!(
        (q.to_string().as_str(), q.format()),
        ("-1e3", Format::DecimalExponent)
    );
    let mut q = parse("1Ki");
    q.add(&parse("1e3"));
    assert_eq!(
        (q.to_string().as_str(), q.format()),
        ("2024", Format::BinarySI)
    );
}

#[test]
fn ordering_is_numeric() {
    assert_eq!(parse("1"), parse("1000m"));
    assert_eq!(parse("1Ki"), parse("1024"));
    assert_ne!(parse("1Ki"), parse("1k"));
    assert!(parse("999m") < parse("1"));
    assert!(parse("-1e30") < parse("1n"));
    assert!(parse("1e30") > parse("9223372036854775807"));
    assert_eq!(parse("1500m").cmp_i64(1), Ordering::Greater);
    assert_eq!(parse("1500m").cmp_i64(2), Ordering::Less);
    assert_eq!(parse("1e30").cmp_i64(i64::MAX), Ordering::Greater);
    assert_eq!(parse("2").cmp_i64(2), Ordering::Equal);
    let mut sorted = ["1Gi", "100m", "1", "1e30", "-1"].map(parse);
    sorted.sort();
    assert_eq!(
        sorted.map(|q| q.to_string()),
        ["-1", "100m", "1", "1Gi", "1e30"]
    );
}

#[test]
fn approximate_float() {
    for (input, want) in [
        ("0", 0.0),
        ("1500m", 1.5),
        ("1Gi", 1_073_741_824.0),
        ("-250m", -0.25),
        ("1e30", 1e30),
        ("123456789012345678901234567890", 1.234_567_890_123_456_8e29),
        ("1e400", f64::INFINITY),
    ] {
        assert_eq!(parse(input).as_approximate_f64(), want, "{input}");
    }
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
struct Holder {
    q: Quantity,
}

#[test]
fn json() {
    for (json, want) in [
        (r#"{"q":"1.5"}"#, "1500m"),
        (r#"{"q":" 100m "}"#, "100m"),
        (r#"{"q":"1Ki"}"#, "1Ki"),
        (r#"{"q":1}"#, "1"),
        (r#"{"q":-5}"#, "-5"),
        (r#"{"q":1.5}"#, "1500m"),
        (r#"{"q":18446744073709551615}"#, "18446744073709551615"),
        (r#"{"q":null}"#, "0"),
    ] {
        let holder: Holder = serde_json::from_str(json).unwrap();
        assert_eq!(holder.q.to_string(), want, "{json}");
        assert_eq!(
            serde_json::to_string(&holder).unwrap(),
            format!(r#"{{"q":"{want}"}}"#)
        );
    }
    for json in [
        r#"{"q":""}"#,
        r#"{"q":"1 Ki"}"#,
        r#"{"q":true}"#,
        r#"{"q":[]}"#,
        r#"{"q":"x"}"#,
    ] {
        assert!(serde_json::from_str::<Holder>(json).is_err(), "{json}");
    }
    assert_eq!(
        serde_json::from_str::<Holder>(r#"{"q":"1Mk"}"#)
            .unwrap_err()
            .to_string(),
        "unable to parse quantity's suffix at line 1 column 10"
    );
}

#[test]
fn multiplication_is_exact() {
    for (x, y, product) in [
        ("2", "3", "6"),
        ("500Mi", "1.5", "750Mi"),
        ("4", "250m", "1"),
        ("3", "100m", "300m"),
        ("-2", "1500m", "-3"),
        (
            "9223372036854775807",
            "9223372036854775807",
            "85070591730234615847396907784232501249",
        ),
        ("7", "0", "0"),
    ] {
        let mut q = parse(x);
        q.mul(&parse(y));
        assert_eq!(q, parse(product), "{x} * {y}");
    }
    let mut q = parse("3");
    q.mul(&parse("100m"));
    assert_eq!(q.milli_value(), 300);
}
