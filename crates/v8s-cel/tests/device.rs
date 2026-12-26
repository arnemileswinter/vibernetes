//! Device selectors of dynamic resource allocation.

#![allow(clippy::expect_used, reason = "test helpers fail by panicking")]

use v8s_api::quantity::Quantity;
use v8s_cel::device::{Attribute, Device, SELECTOR_COST_LIMIT, check, env, is_version};

fn device() -> Device {
    let mut device = Device::new("dra.example.com", true);
    device.attribute("dra.example.com", "model", Attribute::String("a100"));
    device.attribute("dra.example.com", "index", Attribute::Int(3));
    device.attribute("dra.example.com", "healthy", Attribute::Bool(true));
    device.attribute(
        "dra.example.com",
        "firmware",
        Attribute::Version("1.2.3-beta"),
    );
    device.attribute("other.example", "broken", Attribute::Version("1.2"));
    let numa: [i64; 2] = [0, 1];
    device.attribute("resource.kubernetes.io", "numa", Attribute::Ints(&numa));
    let versions = [Box::from("1.0.0"), Box::from("2.0.0")];
    device.attribute("dra.example.com", "apis", Attribute::Versions(&versions));
    let memory: Quantity = "16Gi".parse().expect("quantity");
    device.capacity("dra.example.com", "memory", &memory);
    device
}

fn eval(expression: &str) -> Result<bool, String> {
    let program = env().compile(expression).map_err(|e| e.message)?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    device()
        .matches(&program, deadline)
        .map_err(|e| e.to_string())
}

#[test]
fn selectors_see_the_device() {
    for expression in [
        r#"device.driver == "dra.example.com""#,
        "device.allowMultipleAllocations",
        r#"device.attributes["dra.example.com"].model == "a100""#,
        r#"device.attributes["dra.example.com"].index > 2 && device.attributes["dra.example.com"].healthy"#,
        r#"device.attributes["dra.example.com"].firmware.isLessThan(semver("1.2.3"))"#,
        r#"device.attributes["dra.example.com"].apis.exists(v, v.major() == 2)"#,
        r#"1 in device.attributes["resource.kubernetes.io"].numa"#,
        r#"device.capacity["dra.example.com"].memory.isGreaterThan(quantity("8Gi"))"#,
        r#"device.capacity["dra.example.com"].memory.compareTo(quantity("16Gi")) == 0"#,
        r#"cel.bind(a, device.attributes["dra.example.com"], a.model == "a100" && a.index == 3)"#,
        r#"!("unknown.example" in device.attributes)"#,
        r#"!has(device.attributes["unknown.example"].model)"#,
        r#"device.attributes["unknown.example"].?model.orValue("none") == "none""#,
        r#"!("broken" in device.attributes["other.example"])"#,
    ] {
        assert_eq!(eval(expression), Ok(true), "{expression}");
    }
}

#[test]
fn a_missing_attribute_fails_on_its_name() {
    assert_eq!(
        eval(r#"device.attributes["unknown.example"].model == "x""#),
        Err("no such key: model".to_owned())
    );
    assert_eq!(
        eval(r#"device.capacity["dra.example.com"].cores.isGreaterThan(quantity("1"))"#),
        Err("no such key: cores".to_owned())
    );
}

#[test]
fn a_selector_must_be_boolean_and_cheap() {
    assert_eq!(
        eval("device.driver"),
        Err("CEL result of type string could not be converted to bool".to_owned())
    );
    assert!(eval("device.unknown").is_err());
    let costly = "[1,2,3,4,5,6,7,8,9,10].all(a, [1,2,3,4,5,6,7,8,9,10].all(b, \
                  [1,2,3,4,5,6,7,8,9,10].all(c, [1,2,3,4,5,6,7,8,9,10].all(d, \
                  [1,2,3,4,5,6,7,8,9,10].all(e, [1,2,3,4,5,6,7,8,9,10].all(f, a + b + c + d + e + f > 0))))))";
    assert_eq!(
        eval(costly),
        Err("operation cancelled: actual cost limit exceeded".to_owned())
    );
}

#[test]
fn a_selector_that_asks_for_too_much_fails_by_itself() {
    let mut shared = "'%s'.format([v29]) == ''".to_owned();
    for level in (1..30).rev() {
        let within = level - 1;
        shared = format!("cel.bind(v{level}, [v{within}, v{within}], {shared})");
    }
    assert!(eval(&format!("cel.bind(v0, ['x', 'x'], {shared})")).is_err());
    assert_eq!(eval("'%.70000f'.format([1.0]) == ''"), Ok(false));
    let error = eval("device.driver.matches('(a{1000}){15}')").expect_err("refused");
    assert!(error.contains("invalid repeat count"), "{error}");
}

#[test]
fn versions_are_semantic_versions() {
    assert!(is_version("1.2.3-rc.1+build5"));
    assert!(!is_version("1.2"));
    assert!(!is_version("01.2.3"));
}

#[test]
fn a_selector_is_checked_against_the_fields_of_a_device_before_it_is_stored() {
    for expression in [
        r#"device.attributes["dra.example.com"].apis.exists(v, v.major() == 2)"#,
        r#"cel.bind(a, device.attributes["dra.example.com"], a.model == "a100")"#,
        r#"device.attributes.all(domain, domain in device.capacity)"#,
        r#"device.capacity["dra.example.com"].memory.isGreaterThan(quantity("8Gi"))"#,
        r#"device.capacity["dra.example.com"].memory == quantity("8Gi")"#,
    ] {
        let cost = check(expression).expect(expression);
        assert!(cost < SELECTOR_COST_LIMIT, "{expression}: {cost}");
    }
    let unknown = check("device.model == 'a100'").expect_err("no such field");
    assert!(unknown.contains("undefined field 'model'"));
    assert!(check(r#"device.attributes["dra.example.com"].healthy"#).is_ok());
    assert_eq!(
        check("device.driver"),
        Err("must evaluate to bool or the unknown type, not string".to_owned())
    );
    assert!(check("device.driver == 1").is_err());
    let costly = "device.attributes.all(a, device.attributes.all(b, device.attributes.all(c, \
                  device.attributes.all(d, a != b && c != d))))";
    assert!(check(costly).expect("compiles") > SELECTOR_COST_LIMIT);
}
