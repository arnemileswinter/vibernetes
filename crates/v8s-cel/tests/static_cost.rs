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
        .compile(rule)
        .unwrap_or_else(|error| panic!("{rule}: {error:?}"))
        .max_cost()
}

/// What an expression without variables costs at most.
fn literal_cost(expression: &str) -> u64 {
    Env::new()
        .authorizer(true)
        .compile(expression)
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

/// Where the schema gives no type the estimate takes the smaller reading, so it is
/// never above the one for the same data with a type.
#[test]
fn untyped_values_cost_no_more_than_typed_ones() {
    let typed = array(&string(Some(8)), Some(4));
    let untyped = array(
        &bounded(item("int-or-string"), "maxLength", Some(8)),
        Some(4),
    );
    for rule in [
        "self.all(x, x == 'a')",
        "self.exists(x, x in ['a', 'b'])",
        "self.map(x, x).size() > 0",
        "self[0] == 'a'",
    ] {
        let (known, unknown) = (rule_cost(&typed, rule), rule_cost(&untyped, rule));
        assert!(unknown <= known, "{rule}: {unknown} > {known}");
    }
}
