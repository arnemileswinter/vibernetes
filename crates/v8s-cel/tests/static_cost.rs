//! The worst-case estimate, against the tables of the estimator it has to agree with:
//! `TestCostEstimation` of the apiextensions API server (v1.38), the estimates in
//! `apiserver/pkg/cel/library/cost_test.go` (v1.38) and cel-go's `checker/cost_test.go`
//! at cost model version 0. Only the upper bound is compared; cases that need a size
//! estimator other than the schema of `self` are left out.

#![allow(clippy::expect_used, reason = "test helpers fail by panicking")]

use serde_json::{Value as Json, json};
use v8s_api::schema::OwnedSchema;
use v8s_cel::{Env, Type};

/// What a rule on a value of the schema costs at most.
fn rule_cost(schema: &Json, rule: &str) -> u64 {
    let owned = OwnedSchema::from_openapi(schema).expect("schema");
    Env::new()
        .variable("self", Type::Schema(owned.root()))
        .variable("oldSelf", Type::Schema(owned.root()))
        .check(rule)
        .unwrap_or_else(|error| panic!("{rule}: {error:?}"))
        .max_cost()
}

/// What an expression without variables costs at most.
fn literal_cost(expression: &str) -> u64 {
    let env = Env::new().authorizer(true);
    let program = match env.check(expression) {
        // Rules may not mix types in a list; the table of the sets library does.
        Err(error) if expression.contains("sets.") && error.message.contains("expected type") => {
            env.compile(expression)
        }
        checked => checked,
    };
    program
        .unwrap_or_else(|error| panic!("{expression}: {error:?}"))
        .max_cost()
}

/// The item of a list or map: a JSON type, a string format, or `int-or-string`.
fn item(kind: &str) -> Json {
    match kind {
        "duration" | "date" | "date-time" => json!({"type": "string", "format": kind}),
        "int-or-string" => json!({"x-kubernetes-int-or-string": true}),
        other => json!({"type": other}),
    }
}

fn bounded(mut schema: Json, key: &str, max: Option<u64>) -> Json {
    if let Some(max) = max {
        schema[key] = json!(max);
    }
    schema
}

fn array(items: &Json, max: Option<u64>) -> Json {
    bounded(json!({"type": "array", "items": items}), "maxItems", max)
}

fn map(values: &Json, max: Option<u64>) -> Json {
    bounded(
        json!({"type": "object", "additionalProperties": values}),
        "maxProperties",
        max,
    )
}

fn string(max: Option<u64>) -> Json {
    bounded(json!({"type": "string"}), "maxLength", max)
}

fn bytes(max: Option<u64>) -> Json {
    bounded(
        json!({"type": "string", "format": "byte"}),
        "maxLength",
        max,
    )
}

fn object() -> Json {
    json!({
        "type": "object",
        "required": ["required"],
        "properties": {
            "required": {"type": "string"},
            "optional": {"type": "string"},
        },
    })
}

type Generator = Box<dyn Fn(Option<u64>) -> Json>;

fn array_of(kind: &'static str) -> Generator {
    Box::new(move |max| array(&item(kind), max))
}

fn map_of(kind: &'static str) -> Generator {
    Box::new(move |max| map(&item(kind), max))
}

fn map_of_custom(values: fn() -> Json) -> Generator {
    Box::new(move |max| map(&values(), max))
}

fn strings() -> Generator {
    Box::new(string)
}

/// An object with the fixed properties and a string `str` that takes the bound.
fn with_string(fixed: Json) -> Generator {
    Box::new(move |max| {
        let mut schema = fixed.clone();
        schema["properties"]["str"] = string(max);
        schema
    })
}

/// A schema, a rule on it, the cost without any bound, a bound, and the cost with
/// it. A cost of zero is one the table does not state.
struct Case {
    schema: Generator,
    rule: &'static str,
    unbounded: u64,
    max: u64,
    bounded: u64,
}

fn case(schema: Generator, rule: &'static str, unbounded: u64, max: u64, bounded: u64) -> Case {
    Case {
        schema,
        rule,
        unbounded,
        max,
        bounded,
    }
}

fn schema_cases() -> Vec<Case> {
    vec![
        case(array_of("number"), "self.all(x, true)", 4_718_591, 10, 32),
        case(array_of("string"), "self.all(x, true)", 3_145_727, 20, 62),
        case(array_of("boolean"), "self.all(x, true)", 1_887_437, 5, 17),
        case(
            Box::new(|max| array(&array(&item("number"), None), max)),
            "self.all(x, true)",
            3_145_727,
            100,
            302,
        ),
        case(
            Box::new(|max| array(&object(), max)),
            "self.all(x, true)",
            555_128,
            50,
            152,
        ),
        case(map_of("number"), "self.all(x, true)", 1_348_169, 10, 32),
        case(map_of("string"), "self.all(x, true)", 1_179_647, 3, 11),
        case(map_of("boolean"), "self.all(x, true)", 943_718, 100, 302),
        // The table states no cost for presence tests. The test itself is free and its
        // operand is charged, which is one step for `self`.
        case(map_of("number"), "has(self.x)", 1, 100, 1),
        case(map_of("string"), "has(self.x)", 1, 550, 1),
        case(map_of("boolean"), "has(self.x)", 1, 1024, 1),
        case(map_of("int-or-string"), "has(self.x)", 1, 5000, 1),
        case(map_of_custom(object), "has(self.x)", 1, 9001, 1),
        case(
            map_of_custom(|| map(&item("number"), None)),
            "has(self.x)",
            1,
            101,
            1,
        ),
        case(
            map_of_custom(|| array(&item("number"), None)),
            "has(self.x)",
            1,
            40000,
            1,
        ),
        case(map_of("duration"), "has(self.x)", 1, 256, 1),
        case(map_of("date"), "has(self.x)", 1, 65536, 1),
        case(map_of("date-time"), "has(self.x)", 1, 490, 1),
        case(strings(), "self.contains('test')", 314_574, 10, 5),
        case(strings(), "self.startsWith('test')", 2, 15, 2),
        case(strings(), "self.endsWith('test')", 2, 30, 2),
        case(
            strings(),
            r#"size(self + "hello") > size("hello")"#,
            314_578,
            4,
            7,
        ),
        case(array_of("number"), "self[1] == 0.0", 2, 5000, 2),
        case(
            array_of("string"),
            "self[1] == self[1]",
            314_577,
            8,
            314_577,
        ),
        case(
            array_of("number"),
            "self.all(x, self.all(y, true))",
            0,
            10,
            352,
        ),
        case(
            array_of("number"),
            "self.all(x, self.all(y, self.all(z, true)))",
            0,
            10,
            3552,
        ),
        case(strings(), r#"self.matches("x")"#, 314_574, 50, 22),
        case(
            strings(),
            r#""".matches("(((((((((())))))))))[0-9]")"#,
            7,
            10,
            7,
        ),
        case(strings(), r#"self.matches("")"#, 1, 100, 1),
        case(
            Box::new(|max| map(&string(max), max)),
            "self.all(x, x.contains(self[x]))",
            2_752_507,
            10,
            72,
        ),
        case(array_of("number"), "self[3] == 0.0", 2, 0, 2),
        case(map_of("number"), r#"self["x"] == 0.0"#, 2, 0, 2),
        case(strings(), r#"self == "x""#, 2, 0, 1),
        case(Box::new(bytes), r#"self == b"x""#, 2, 0, 1),
        case(
            array_of("number"),
            "self.all(x, x == 0.0)",
            6_291_454,
            3 * 1024 * 2048,
            25_165_826,
        ),
        case(
            Box::new(|max| array(&map(&bounded(object(), "maxProperties", max), max), max)),
            r#"self.all(x, x["y"].required == "z")"#,
            7_340_027,
            10,
            72,
        ),
        case(
            Box::new(|max| array(&map(&object(), max), None)),
            r#"self.all(x, x["y"].required == "z")"#,
            7_340_027,
            10,
            7_340_027,
        ),
        case(
            array_of("int-or-string"),
            "self.all(x, true)",
            4_718_591,
            10,
            32,
        ),
        case(array_of("int-or-string"), "self[0] == 5", 3, 10, 3),
        case(array_of("boolean"), "self[0] == false", 2, 25, 2),
        case(
            Box::new(|max| array(&object(), max)),
            "self[0] == null",
            2,
            422,
            2,
        ),
        case(
            Box::new(|max| array(&array(&item("number"), None), max)),
            "self[0][0] == -1.0",
            3,
            51,
            3,
        ),
        case(
            Box::new(|max| array(&map(&item("number"), None), max)),
            "self.all(x, x.y == 25.2)",
            6_291_452,
            12,
            74,
        ),
        case(
            Box::new(|max| array(&map(&item("number"), None), max)),
            "self[0].x > 2.0",
            4,
            3000,
            4,
        ),
        case(array_of("duration"), "self.all(x, true)", 2_359_295, 5, 17),
        case(array_of("duration"), "self[0].getHours() == 2", 4, 525, 4),
        case(array_of("date"), "self.all(x, true)", 725_936, 15, 47),
        case(array_of("date"), "self[2].getDayOfMonth() == 13", 4, 42, 4),
        case(array_of("date-time"), "self.all(x, true)", 428_963, 25, 77),
        case(
            array_of("date-time"),
            "self[2].getMinutes() == 45",
            4,
            99,
            4,
        ),
        case(
            map_of("int-or-string"),
            "self.all(x, true)",
            1_348_169,
            15,
            47,
        ),
        case(map_of_custom(object), "self.all(x, true)", 428_963, 20, 62),
        case(
            map_of_custom(|| map(&item("number"), None)),
            "self.all(x, true)",
            1_179_647,
            10,
            32,
        ),
        case(
            map_of_custom(|| array(&item("number"), None)),
            "self.all(x, true)",
            1_179_647,
            25,
            77,
        ),
        case(map_of("duration"), "self.all(x, true)", 1_048_577, 5, 17),
        case(map_of("date"), "self.all(x, true)", 524_288, 10, 32),
        case(map_of("date-time"), "self.all(x, true)", 349_526, 25, 77),
        case(strings(), "self.find('[0-9]+') == ''", 629_147, 10, 11),
        case(
            Box::new(|max| array(&string(max), max)),
            "self.join(' ') == 'aa bb'",
            329_853_068_905,
            10,
            43,
        ),
        case(
            Box::new(|max| array(&string(max), max)),
            "self.isSorted() == true",
            329_854_432_052,
            10,
            52,
        ),
        case(
            with_string(json!({
                "type": "object",
                "properties": {
                    "before": {"type": "string", "maxLength": 2},
                    "after": {"type": "string", "maxLength": 4},
                },
            })),
            "self.str.replace(self.before, self.after) == 'does not matter'",
            629_154,
            4,
            12,
        ),
        case(
            Box::new(|max| {
                json!({
                    "type": "object",
                    "properties": {"str": string(max), "separator": string(max)},
                })
            }),
            "self.str.split(self.separator) == []",
            629_160,
            10,
            22,
        ),
        case(strings(), "self.lowerAscii() == 'lower!'", 314_575, 10, 6),
        case(map_of("integer"), "oldSelf.size() == self.size()", 5, 10, 5),
        case(map_of("date-time"), r#"self["a"] == self["b"]"#, 8, 7, 8),
        case(map_of("duration"), r#"self["c"] == self["d"]"#, 8, 42, 8),
        case(
            Box::new(|max| {
                bounded(
                    json!({"type": "string", "enum": ["A", "B", "C", "LongValue"]}),
                    "maxLength",
                    max,
                )
            }),
            "self.contains('A')",
            2,
            1000,
            401,
        ),
        case(
            Box::new(|max| bounded(item("int-or-string"), "maxLength", max)),
            "isQuantity(self)",
            314_574,
            20,
            9,
        ),
    ]
}

#[test]
fn rules_cost_what_the_api_server_table_says() {
    let mut wrong = Vec::new();
    for case in schema_cases() {
        let unbounded = rule_cost(&(case.schema)(None), case.rule);
        if case.unbounded != 0 && unbounded != case.unbounded {
            wrong.push(format!(
                "{}: {unbounded} without a bound, the table has {}",
                case.rule, case.unbounded
            ));
        }
        let bounded = rule_cost(&(case.schema)(Some(case.max)), case.rule);
        if bounded != case.bounded {
            wrong.push(format!(
                "{}: {bounded} with a bound of {}, the table has {}",
                case.rule, case.max, case.bounded
            ));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn nested_loops_over_unbounded_lists_exceed_the_limit_of_a_rule() {
    const LIMIT: u64 = 100_000_000;
    let schema = array(&item("number"), None);
    for rule in [
        "self.all(x, self.all(y, true))",
        "self.all(x, self.all(y, self.all(z, true)))",
    ] {
        let cost = rule_cost(&schema, rule);
        assert!(cost > LIMIT, "{rule}: {cost}");
    }
}

/// `expression`, and the upper bound of its estimate.
const LIBRARY: &[(&str, u64)] = &[
    ("'ABCDEFGHIJ abcdefghij'.lowerAscii()", 3),
    (
        "'ABCDEFGHIJ abcdefghij'.lowerAscii() == 'abcdefghij ABCDEFGHIJ'.lowerAscii()",
        9,
    ),
    ("'ABCDEFGHIJ abcdefghij'.upperAscii()", 3),
    (
        "'ABCDEFGHIJ abcdefghij'.upperAscii() == 'abcdefghij ABCDEFGHIJ'.upperAscii()",
        9,
    ),
    ("strings.quote('ABCDEFGHIJ abcdefghij')", 3),
    (
        "strings.quote('ABCDEFGHIJ abcdefghij') == strings.quote('ABCDEFGHIJ abcdefghij')",
        11,
    ),
    ("'abc 123 def 123'.replace('123', '456')", 3),
    ("'abc 123 def 123'.replace('', 'x')", 3),
    ("'abc 123 def 123'.replace('123', '')", 3),
    ("'abc 123 def 123'.replace('123', '456', 1)", 3),
    ("'abc 123 def 123'.split(' ')", 3),
    ("'abc 123 def 123'.split(' ', 1)", 3),
    ("'abc 123 def 123'.substring(5)", 2),
    ("'abc 123 def 123'.substring(5, 8)", 2),
    ("'  abc 123 def 123  '.trim()", 2),
    ("'abc 123 def 123'.find('123')", 2),
    ("'abc 123 def 123'.findAll('123')", 2),
    ("'abc 123 def 123'.findAll('123', 1)", 2),
    ("authorizer.path('/healthz')", 2),
    (
        "authorizer.group('apps').resource('deployments').subresource('status').namespace('test').name('backend')",
        6,
    ),
    (
        "authorizer.group('').resource('pods').fieldSelector('spec.nodeName=example-node-name.fully.qualified.domain.name.example.com')",
        1821,
    ),
    (
        "authorizer.group('').resource('pods').labelSelector('spec.nodeName=example-node-name.fully.qualified.domain.name.example.com')",
        1821,
    ),
    (
        "authorizer.path('/healthz').check('get').allowed()",
        350_003,
    ),
    (
        "authorizer.group('apps').resource('deployments').subresource('status').namespace('test').name('backend').check('create').allowed()",
        350_007,
    ),
    (
        "authorizer.group('apps').resource('deployments').subresource('status').namespace('test').name('backend').check('create').errored()",
        350_007,
    ),
    (
        "authorizer.group('apps').resource('deployments').subresource('status').namespace('test').name('backend').check('create').error()",
        350_007,
    ),
    (r#"quantity("12Mi")"#, 1),
    (r#"isQuantity("20")"#, 1),
    (r#"isQuantity("20M")"#, 1),
    (r#"quantity("200M") == quantity("200M")"#, 3),
    (
        r#"quantity("200M") == quantity("0.2G") && quantity("0.2G") == quantity("200M")"#,
        6,
    ),
    (
        r#"quantity("2M") == quantity("0.002G") && quantity("2000k") == quantity("2M") && quantity("0.002G") == quantity("2000k")"#,
        9,
    ),
    (r#"quantity("50M").isLessThan(quantity("50Mi"))"#, 3),
    (r#"quantity("50Mi").isGreaterThan(quantity("50M"))"#, 3),
    (r#"quantity("200M").compareTo(quantity("0.2G")) > 0"#, 4),
    (
        r#"quantity("50k").add(quantity("20")) == quantity("50.02k")"#,
        5,
    ),
    (
        r#"quantity("50k").sub(quantity("20")) == quantity("49.98k")"#,
        5,
    ),
    (r#"quantity("50k").sub(20) == quantity("49980")"#, 4),
    (
        r#"quantity("50k").add(20).sub(quantity("100k")).asInteger() > 0"#,
        6,
    ),
    (
        r#"quantity("50k").add(20).sub(quantity("100k")).sub(-50000).asInteger() > 0"#,
        7,
    ),
    (r#"quantity("50k").asInteger() > 0"#, 3),
    (r#"quantity("50").isInteger()"#, 2),
    (r#"quantity("50.703k").asApproximateFloat() > 0.0"#, 3),
    (r#"format.named("dns1123subdomain")"#, 1),
    (
        r#"format.named("dns1123Subdomain").value().validate("my-name")"#,
        34,
    ),
    (
        r#"format.named("dns1123Label").value().validate("my-name")"#,
        34,
    ),
    (
        r#"format.named("dns1123Label").value() == format.named("dns1123Label").value()"#,
        11,
    ),
    ("sets.contains([], [])", 21),
    ("sets.contains([1], [])", 21),
    ("sets.contains([1], [1])", 22),
    ("sets.contains([1], [1, 1])", 23),
    ("sets.contains([1, 1], [1])", 23),
    ("sets.contains([2, 1], [1])", 23),
    ("sets.contains([1, 2, 3, 4], [2, 3])", 29),
    ("sets.contains([1], [1.0, 1])", 23),
    ("sets.contains([1, 2], [2u, 2.0])", 25),
    ("sets.contains([1, 2u], [2, 2.0])", 25),
    ("sets.contains([1, 2.0, 3u], [1.0, 2u, 3])", 30),
    ("sets.contains([[1], [2, 3]], [[2, 3.0]])", 53),
    ("!sets.contains([1], [2])", 23),
    ("!sets.contains([1], [1, 2])", 24),
    (r#"!sets.contains([1], ["1", 1])"#, 24),
    ("!sets.contains([1], [1.1, 1u])", 24),
    ("sets.equivalent([], [])", 21),
    ("sets.equivalent([1], [1])", 23),
    ("sets.equivalent([1], [1, 1])", 25),
    ("sets.equivalent([1, 1], [1])", 25),
    ("sets.equivalent([1], [1u, 1.0])", 25),
    ("sets.equivalent([1, 2, 3], [3u, 2.0, 1])", 39),
    ("sets.equivalent([[1.0], [2, 3]], [[1], [2, 3.0]])", 69),
    ("!sets.equivalent([2, 1], [1])", 26),
    ("!sets.equivalent([1], [1, 2])", 26),
    ("!sets.equivalent([1, 2], [2u, 2, 2.0])", 34),
    ("!sets.equivalent([1, 2], [1u, 2, 2.3])", 34),
    ("sets.intersects([1], [1])", 22),
    ("sets.intersects([1], [1, 1])", 23),
    ("sets.intersects([1, 1], [1])", 23),
    ("sets.intersects([2, 1], [1])", 23),
    ("sets.intersects([1], [1, 2])", 23),
    ("sets.intersects([1], [1.0, 2])", 23),
    ("sets.intersects([1, 2], [2u, 2, 2.0])", 27),
    ("sets.intersects([1, 2], [1u, 2, 2.3])", 27),
    ("sets.intersects([[1], [2, 3]], [[1, 2], [2, 3.0]])", 65),
    ("!sets.intersects([], [])", 22),
    ("!sets.intersects([1], [])", 22),
    ("!sets.intersects([1], [2])", 23),
    (r#"!sets.intersects([1], ["1", 2])"#, 24),
    ("!sets.intersects([1], [1.1, 2u])", 24),
    (r#"semver("1.0.0")"#, 1),
    (r#"semver("1234.56789012345.67890123456789")"#, 4),
    (r#"isSemver("1.0.0")"#, 1),
    (r#"isSemver("1234.56789012345.67890123456789")"#, 4),
    (r#"semver("1.2.3").major()"#, 2),
    (r#"semver("1.2.3").minor()"#, 2),
    (r#"semver("1.2.3").patch()"#, 2),
    (r#"semver("1.0.0").isLessThan(semver("1.1.0"))"#, 3),
    (r#"semver("1.1.0").isGreaterThan(semver("1.0.0"))"#, 3),
    (r#"semver("1.0.0").compareTo(semver("1.2.3"))"#, 3),
    ("{'a': 1, 'b': 2}.all(k, v, v > 0)", 41),
    ("{'a': 1, 'b': 2}.exists(k, v, v > 0)", 43),
    ("{'a': 1, 'b': 2}.existsOne(k, v, v > 0)", 40),
    ("{'a': 1, 'b': 2}.transformMap(k, v, v + 1)", 71),
    ("{'a': 1, 'b': 2}.transformMap(k, v, v < 5, v + 1)", 75),
    ("{'a': 1, 'b': 2}.transformMapEntry(k, v, {k: v + 1})", 131),
    (
        "{'a': 1, 'b': 2}.transformMapEntry(k, v, v < 5, {k: v + 1})",
        135,
    ),
    ("[1, 2].all(i, v, v > 0)", 21),
    ("[1, 2].exists(i, v, v > 0)", 23),
    ("[1, 2].existsOne(i, v, v > 0)", 20),
    ("[1, 2].transformList(i, v, v + 1)", 49),
    ("[1, 2].transformList(i, v, v < 5, v + 1)", 53),
];

/// Cases of cel-go's own table that need no variables.
const LANGUAGE: &[(&str, u64)] = &[
    (r#""Hello World!""#, 0),
    ("[1, 2, 3]", 10),
    (r#"{"a": 1, "b": 2, "c": 3}"#, 30),
    ("[1, 2, 3].all(x, true)", 20),
    ("'123'.matches('[0-9]')", 2),
    ("true || false", 0),
    ("true && false", 0),
    ("1 < 2", 1),
    ("1 <= 2", 1),
    ("1 == 2", 1),
    ("2 > 1", 1),
    ("2 >= 1", 1),
    ("2 in [1, 2, 3]", 13),
    ("1 + 1", 1),
    ("1 - 1", 1),
    ("1 / 1", 1),
    ("1 * 1", 1),
    ("1 % 1", 1),
    ("true ? 1 : 2", 0),
    (r#"size("123")"#, 1),
    (r#"size(b"123")"#, 1),
    ("string(1)", 1),
    ("((5 != 6) == (1 == 2)) == ((3 <= 4) == (9 != 9))", 7),
    ("[1,2,3,4,5].filter(x, x % 2 == 0)", 101),
    ("[1,2,3,4,5].map(x, x)", 86),
    ("[1,2,3,4,5].map(x, x).filter(x, x % 2 == 0)", 177),
    ("[1,2,3,4,5].map(x, x).exists(x, x == 5) == true", 118),
    ("[1,2,3,4,5].map(x, x).map(x, x)", 162),
    ("[1,2,3,4,5].map(x, x)[4]", 87),
    ("[[1,2],[1,2],[1,2],[1,2],[1,2]][4]", 61),
    (
        "{'a': [1,2], 'b': [1,2], 'c': [1,2], 'd': [1,2], 'e': [1,2]}.b",
        81,
    ),
    (
        "[[1, 1], [2, 2], [3, 3], [4, 4], [5, 5]].all(y, y.all(y, y == 1))",
        136,
    ),
    ("[1,2,3,4,5].map(x, [x, x]).all(y, y.all(y, y == 1))", 217),
    (
        r#"["a", "ab", "abc", "abcd", "abcde"].map(x, [x, x]).all(y, y.all(y, y.startsWith('a')))"#,
        217,
    ),
    ("[1,2,3,4,5].map(x, x).map(x, x) + [1]", 173),
    ("[1,2,3].all(i, i in [1,2,3].map(j, j + j))", 230),
    ("dyn([1,2,3]).all(i, i in dyn([1,2,3]).map(j, j + j))", 234),
    ("{'hello': 'hi'}['hello'] != {'hello': 'bye'}['hello']", 63),
    ("['hello', 'hi'][0] != ['hello', 'bye'][1]", 23),
    ("type(1)", 1),
];

#[test]
fn expressions_cost_what_the_library_and_language_tables_say() {
    let wrong: Vec<String> = LIBRARY
        .iter()
        .chain(LANGUAGE)
        .filter_map(|(expression, expected)| {
            let cost = literal_cost(expression);
            (cost != *expected).then(|| format!("{expression}: {cost}, the table has {expected}"))
        })
        .collect();
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// What the API server estimates (v1.38), run on these rules: where the schema gives a
/// value no type, and for the results of functions.
const TYPED: &[(&str, u64)] = &[
    ("self.either == 'a'", 3),
    ("self.either == self.long", 314_577),
    ("self.either == self.either", 314_577),
    ("self.short == self.either", 8),
    ("self.either != 5", 3),
    ("self.either < self.either", 314_577),
    ("self.short < self.either", 8),
    ("self.short < 'abc'", 3),
    ("self.short < 5", 3),
    ("self.either + self.either == 'ab'", 629_151),
    ("self.short + self.short == 'ab'", 12),
    ("self.short + 'a' == 'ab'", 7),
    ("self.short + 1 == 2", 4),
    ("(self.short + self.short).size() < 5", 13),
    ("(self.short + self.either).startsWith(self.long)", 629_155),
    ("self.text.startsWith(self.either)", 314_577),
    ("self.either.matches('[0-9]+%')", 629_148),
    ("self.short.contains(self.text)", 36),
    ("string(self.either) == 'a'", 314_576),
    ("string(self.short) == 'a'", 7),
    ("string(self.count) == self.text", 13),
    ("string(self.count).matches('^[0-9]+$')", u64::MAX),
    ("string(self.when).contains('T')", u64::MAX),
    ("string(self.data) == 'a'", 6),
    ("bytes(self.either) == b'a'", 314_576),
    ("bytes(self.short).size() < 5", 8),
    ("bytes(self.text) == self.data", 15),
    ("int(self.either) < 5", 4),
    (
        "type(self.either) == string ? self.either.matches('^[0-9]+%$') : self.either > 5",
        943_725,
    ),
    ("type(self.when) == google.protobuf.Timestamp", 4),
    ("type(self.short) == int", 4),
    ("self.short in self.eithers", 9),
    ("self.short in ['a', 'b']", 14),
    ("'a' in self.byKey", 3),
    ("'a' in self.short", 34),
    ("'a' in dyn(self.texts)", 7),
    ("'a' in self.either", 3_145_728),
    ("self.eithers.all(x, x == 'a')", 28),
    ("self.eithers.all(x, x == self.long)", 53),
    ("self.eithers.exists(x, x in ['a', 'b'])", 88),
    ("self.eithers.map(x, x).size() > 0", 80),
    ("self.eithers.map(x, string(x)).all(y, y == self.long)", 129),
    (
        "self.eithers.map(x, [x]).all(l, l.all(y, y == self.long))",
        154,
    ),
    ("self.eithers.filter(x, x == 1).all(y, y == self.long)", 119),
    ("self.byKey.all(k, self.byKey[k] == self.long)", 68),
    ("self.byKey.all(k, k == self.long)", 33),
    ("self.byKey['a'] == self.long", 9),
    ("self.byKey.a == self.long", 314_578),
    ("self.eithers[0] == self.long", 9),
    ("self.short.all(x, x == 'a')", 163),
    ("self.either.all(x, x == 'a')", 15_728_633),
    ("self.either.exists(x, true)", 12_582_907),
    ("self.short[0] == 'a'", 4),
    ("self.short.a == 'a'", 4),
    ("self.short.a.b.c == 'a'", 6),
    ("self.either['a'] == self.long", 314_578),
    ("dyn(self.text) == self.long", 13),
    ("dyn(self.texts).all(x, x == self.long)", 28),
    ("dyn(self.texts)[0] == self.long", 6),
    ("dyn(self.count) == 5", 3),
    ("self.texts.map(x, dyn(x)).all(y, y == self.long)", 94),
    (
        "self.texts.map(x, {'k': x}).all(m, m.k == self.long)",
        1_258_506,
    ),
    (
        "self.texts.map(x, {'k': x}).all(m, m['k'] == self.long)",
        1_258_506,
    ),
    (
        "(self.count > 1 ? dyn(self.text) : dyn(1)) == self.long",
        16,
    ),
    (
        "(self.count > 1 ? self.short : self.either) == self.long",
        314_580,
    ),
    ("(self.count > 1 ? self.text : 'abc') == self.long", 15),
    ("self.texts.isSorted()", 22),
    ("self.numbers.isSorted()", 6),
    ("self.numbers.sum() == self.numbers.max()", 13),
    ("self.texts.max() == self.long", 314_597),
    ("self.texts.indexOf('a') == 1", 23),
    ("self.text.indexOf('a') == 1", 11),
    ("self.short.indexOf('a') == 1", 7),
    ("self.short.lastIndexOf('a') == 1", 7),
    ("self.texts.join(',') == self.long", 32),
    ("self.texts.join() == self.long", 30),
    ("self.nested.all(l, l.join(',') == self.long)", 105),
    ("self.nested.flatten().size() < 5", 18),
    ("self.nested.flatten().all(x, x == self.long)", 35),
    ("self.texts.distinct().size() < 5", 47),
    ("self.numbers.distinct().size() < 5", 47),
    ("self.texts.sort() == self.texts", 50),
    ("self.numbers.sort() == self.numbers", 48),
    ("self.texts.sortBy(x, x.size())[0] == self.long", 127),
    ("self.texts.reverse()[0] == self.long", 20),
    ("self.texts.slice(1, 2)[0] == self.long", 17),
    ("self.texts.slice(1, 2).size() == 1", 16),
    ("lists.range(3).all(i, self.texts[i] == self.long)", 54),
    ("self.text.lowerAscii() == self.long", 20),
    ("self.short.lowerAscii() == self.long", 12),
    ("self.text.replace('a', 'bcd') == self.long", 44),
    ("self.short.replace('%', '') == self.long", 15),
    ("self.text.split(',').all(x, x == self.long)", 499),
    ("self.text.split(',', 2)[1] == self.long", 21),
    ("self.short.split(',').all(x, x == self.long)", 202),
    ("self.text.substring(1).trim() == self.long", 28),
    ("self.text.find('[a-z]+') == self.long", 30),
    ("self.text.findAll('[a-z]+').all(x, x == self.long)", 501),
    ("self.text.charAt(1) == self.long", 314_578),
    ("self.text.format([self.short]) == self.long", 314_597),
    ("'%s'.format([self.short]) == self.long", 314_588),
    ("quantity(self.text).isLessThan(quantity(self.short))", 17),
    ("quantity(self.text) == quantity('1')", 12),
    ("quantity(self.short).asInteger() < 5", 8),
    ("isQuantity(self.short)", 6),
    ("semver(self.text) == semver('1.0.0')", 12),
    ("ip(self.text) == ip('10.0.0.1')", 12),
    ("ip(self.short).family() == 4", 8),
    ("cidr(self.text).containsIP(self.short)", 20),
    ("cidr(self.text).containsIP(self.text)", 24),
    ("cidr(self.text).containsIP(ip(self.text))", 24),
    ("cidr(self.text).containsCIDR(self.short)", 23),
    ("cidr(self.text).containsCIDR(cidr(self.text))", 27),
    ("cidr(self.text).ip() == ip('10.0.0.1')", 13),
    ("cidr(self.text).masked() == cidr('10.0.0.0/8')", 13),
    ("string(ip(self.text)) == self.long", 314_586),
    ("url(self.text).getHost() == self.long", 21),
    ("url(self.text) == url(self.short)", 20),
    ("url(self.text).getQuery().all(k, k == self.long)", 492),
    ("url(self.text).getQuery()['a'].all(v, v == self.long)", 13),
    ("!format.dns1123Label().validate(self.text).hasValue()", 261),
    (
        "format.dns1123Label().validate(self.text).value() == ['a']",
        271,
    ),
    ("format.dns1123Label() == format.dns1123Label()", 9),
    ("format.named('uuid').hasValue()", 2),
    ("sets.contains(self.texts, ['a', 'b'])", 21),
    ("self.?text.orValue('') == self.long", 314_578),
    ("self.?short.orValue('') == self.long", 314_578),
    ("self.?count.orValue(1) == 1", 4),
    ("self.texts[?0].orValue('') == self.long", 314_579),
    ("self.?text.hasValue()", 3),
    ("optional.of(self.text).value() == self.long", 314_579),
    ("optional.of(self.count).value() == 5", 5),
    ("optional.none().hasValue()", 2),
    (
        "self.?text.optMap(x, x + 'a').orValue('') == self.long",
        u64::MAX,
    ),
    ("self.texts.all(i, x, x == self.long)", 43),
    ("self.eithers.all(i, x, x == self.long)", 53),
    ("self.eithers.all(i, x, i < 5)", 28),
    ("self.byKey.all(k, v, v == self.long)", 53),
    ("self.byKey.all(k, v, k == self.long)", 33),
    (
        "self.byKey.transformList(k, v, v).all(x, x == self.long)",
        109,
    ),
    (
        "self.byKey.transformMap(k, v, v).all(k, k == self.long)",
        84,
    ),
    ("self.byKey.transformMap(k, v, v).a == self.long", 314_629),
    ("has(self.open.size)", 2),
    ("self.open.size < 5", 4),
    ("self.open == self.open", 4),
    ("self.when < timestamp('2020-01-01T00:00:00Z')", 4),
    ("self.when.getFullYear() < 5", 4),
    ("string(self.when.getFullYear()) == self.long", 314_579),
    ("duration(self.text) < duration('1h')", 5),
    ("timestamp(self.short) < self.when", 6),
    ("self.data == b'abc'", 3),
    ("self.data.size() < 5", 4),
    ("self.data + b'abc' == self.data", 11),
    ("self.texts + ['a'] == self.texts", 16),
    ("(self.texts + ['a']).all(x, x == self.long)", 44),
    ("(['a'] + ['bc']).all(x, x == self.long)", 34),
    ("self.eithers + self.eithers == self.eithers", 8),
    ("self.short.size() < 5", 4),
    ("size(self.either) < 5", 4),
    ("self.either.size() < 5", 4),
    ("double(self.either.replace('%', '')) < 0.5", 629_150),
    ("has(self.either)", 1),
    ("self.short.value == 5", 4),
    ("self.nested[0][0] == self.long", 10),
    ("self.nested.map(l, l[0]).all(x, x == self.long)", 74),
    ("self.nested.map(l, l).all(l, l.all(x, x == self.long))", 68),
    ("null == self.either", 3),
    ("self.either == null", 3),
    ("-self.either < 5", 4),
    ("!self.either", 3),
    ("self.either && self.short", 4),
    ("self.either ? true : false", 2),
    ("self.either * 2 < 5", 4),
    ("self.either - self.either < 5", 6),
    ("self.either % 2 == 0", 4),
    ("strings.quote(self.text) == self.long", 29),
    ("self.short.startsWith('a') || self.short.endsWith('b')", 6),
    ("self.text.upperAscii().trim().size() < 5", 20),
    ("(has(self.open.size) ? self.open : self.open).size < 5", 6),
    ("has((self.count > 1 ? self.open : self.open).size)", 5),
    ("self.byKey.map(k, k).all(k, k == self.long)", 109),
    (
        "self.byKey.map(k, self.byKey[k]).all(v, v == self.long)",
        124,
    ),
    ("self.byKey == {'a': 1}", 33),
    ("self.text > self.long", 12),
    ("dyn([1, 2]).all(x, x < 5)", 22),
    ("dyn({'a': self.text}).all(k, k == self.long)", 40),
    ("dyn({'a': self.text}).a == self.long", 314_609),
    ("dyn([[self.text]]).all(l, l.all(x, x == self.long))", 29),
    ("dyn(self.nested).all(l, l.all(x, x == self.long))", 19),
];

#[test]
fn rules_cost_what_the_api_server_says_whatever_is_known_of_their_types() {
    let either = |max: Option<u64>| bounded(item("int-or-string"), "maxLength", max);
    let schema = json!({"type": "object", "properties": {
        "either": either(None),
        "short": either(Some(8)),
        "eithers": array(&either(Some(8)), Some(5)),
        "byKey": map(&either(Some(8)), Some(5)),
        "text": string(Some(20)),
        "long": string(None),
        "texts": array(&string(Some(8)), Some(4)),
        "numbers": array(&item("integer"), Some(4)),
        "nested": array(&array(&string(Some(8)), Some(4)), Some(3)),
        "data": bytes(Some(30)),
        "when": item("date-time"),
        "open": {"type": "object", "x-kubernetes-preserve-unknown-fields": true,
            "properties": {"size": item("integer")}},
        "count": item("integer"),
    }});
    let wrong: Vec<String> = TYPED
        .iter()
        .filter_map(|(rule, expected)| {
            let cost = rule_cost(&schema, rule);
            (cost != *expected).then(|| format!("{rule}: {cost}, upstream has {expected}"))
        })
        .collect();
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Without a type check the estimate takes the smaller reading, so that a stored rule is
/// not refused for what is not known of it.
#[test]
fn an_unchecked_rule_costs_no_more_than_a_checked_one() {
    let either = bounded(item("int-or-string"), "maxLength", Some(8));
    let schema = array(&either, Some(4));
    let owned = OwnedSchema::from_openapi(&schema).expect("schema");
    for rule in [
        "self.all(x, x == 'a')",
        "self.exists(x, x in ['a', 'b'])",
        "self.map(x, x).size() > 0",
        "self[0] == 'a'",
        "string(self[0]) + 'a' == self[1] + self[2]",
    ] {
        let env = Env::new().variable("self", Type::Schema(owned.root()));
        let unchecked = env.compile(rule).expect("compiles").max_cost();
        let checked = env.check(rule).expect("checks").max_cost();
        assert!(unchecked <= checked, "{rule}: {unchecked} > {checked}");
    }
}
