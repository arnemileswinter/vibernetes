//! The language itself: operators, macros, errors, variables, cost and limits.

#![allow(clippy::expect_used, reason = "test helpers fail by panicking")]

mod common;

use std::time::{Duration, Instant};

use common::{all_errors, all_true, eval};
use serde_json::json;
use v8s_cel::{
    Activation, Budget, Env, EvalError, LazyVariables, MATCH_CONDITIONS_BUDGET, PER_CALL_LIMIT,
    Type, Value,
};

const TRUE: &[&str] = &[
    "1 + 2 * 3 == 7",
    "7 / 2 == 3 && 7 % 2 == 1 && -7 / 2 == -3",
    "1u + 2u == 3u",
    "1.5 + 1.5 == 3.0",
    "1 == 1.0 && 1u == 1 && 2 > 1.5 && 1u < 2",
    "'a' + 'b' == 'ab'",
    "[1, 2] + [3] == [1, 2, 3]",
    "b'ab' + b'c' == b'abc'",
    "size('héllo') == 5 && 'héllo'.size() == 5",
    "size([1, 2]) == 2 && size({'a': 1}) == 1 && size(b'abc') == 3",
    "'hello'.contains('ell') && 'hello'.startsWith('he') && 'hello'.endsWith('lo')",
    "'hello'.matches('^h.*o$') && matches('abc', 'b')",
    "2 in [1, 2] && !(3 in [1, 2]) && 'a' in {'a': 1}",
    "{'a': 1}['a'] == 1 && [1, 2][1] == 2",
    "{1: 'x'}[1] == 'x' && {1: 'x'}[1u] == 'x'",
    "true ? 1 == 1 : 1 / 0 == 0",
    "false && 1 / 0 == 0 || true",
    "1 / 0 == 0 || true",
    "!(1 / 0 == 0 && false)",
    "[1, 2, 3].all(x, x > 0)",
    "[1, 2, 3].exists(x, x == 2)",
    "[1, 2, 3].exists_one(x, x > 2)",
    "[1, 2, 3].map(x, x * 2) == [2, 4, 6]",
    "[1, 2, 3].map(x, x > 1, x * 2) == [4, 6]",
    "[1, 2, 3].filter(x, x % 2 == 1) == [1, 3]",
    "{'a': 1, 'b': 2}.all(k, k in ['a', 'b'])",
    "{'a': 1, 'b': 2}.map(k, k) == ['a', 'b']",
    "[1, 0].exists(x, 1 / x == 1)",
    "has({'a': 1}.a) && !has({'a': 1}.b)",
    "int('42') == 42 && int(3.9) == 3 && int(7u) == 7",
    "uint('42') == 42u && double('1.5') == 1.5 && double(2) == 2.0",
    "string(42) == '42' && string(1.5) == '1.5' && string(true) == 'true'",
    "string(b'abc') == 'abc' && bytes('abc') == b'abc'",
    "bool('true') && !bool('false')",
    "type(1) == int && type('a') == string && type(1.0) == double && type(1u) == uint",
    "type([]) == list && type({}) == map && type(null) == null_type && type(true) == bool",
    "type(type(1)) == type",
    "dyn(1) == 1",
    "timestamp('2024-02-29T12:30:45Z').getFullYear() == 2024",
    "timestamp('2024-02-29T12:30:45Z').getMonth() == 1",
    "timestamp('2024-02-29T12:30:45Z').getDayOfMonth() == 28",
    "timestamp('2024-02-29T12:30:45Z').getDate() == 29",
    "timestamp('2024-02-29T12:30:45Z').getDayOfWeek() == 4",
    "timestamp('2024-02-29T12:30:45Z').getDayOfYear() == 59",
    "timestamp('2024-02-29T12:30:45Z').getHours() == 12",
    "timestamp('2024-02-29T23:30:45Z').getHours('+02:00') == 1",
    "timestamp('2024-07-01T12:00:00Z').getHours('Europe/Berlin') == 14",
    "timestamp('2024-01-01T12:00:00Z').getHours('Europe/Berlin') == 13",
    "timestamp('2024-03-10T12:00:00Z').getHours('America/New_York') == 8",
    "timestamp('2024-02-29T23:30:45Z').getDayOfMonth('Asia/Tokyo') == 0",
    "timestamp('2024-02-29T12:30:45.250Z').getMilliseconds('Europe/Berlin') == 250",
    "timestamp('2024-02-29T12:30:45.250Z').getMilliseconds() == 250",
    "timestamp('2024-01-01T00:00:00Z') + duration('24h') == timestamp('2024-01-02T00:00:00Z')",
    "timestamp('2024-01-02T00:00:00Z') - timestamp('2024-01-01T00:00:00Z') == duration('24h')",
    "timestamp('2024-01-01T00:00:00Z') < timestamp('2024-01-02T00:00:00Z')",
    "duration('1h30m').getMinutes() == 90 && duration('90s').getSeconds() == 90",
    "duration('1h') + duration('30m') == duration('90m')",
    "string(duration('1h')) == '3600s'",
    "string(timestamp('2024-01-01T00:00:00Z')) == '2024-01-01T00:00:00Z'",
    "type(timestamp('2024-01-01T00:00:00Z')) == google.protobuf.Timestamp",
    "[1, 2, 3].all(i, v, v == i + 1)",
    "{'a': 1}.all(k, v, k == 'a' && v == 1)",
    "[1, 2].exists(i, v, i == 1 && v == 2)",
    "[1, 2].existsOne(i, v, v == 2)",
    "[1, 2].transformList(i, v, i + v) == [1, 3]",
    "[1, 2].transformList(i, v, v > 1, i + v) == [3]",
    "[1, 2].transformMap(i, v, v * 2) == {0: 2, 1: 4}",
    "{'a': 1}.transformMap(k, v, v + 1) == {'a': 2}",
    "{'a': 1}.transformMapEntry(k, v, {v: k}) == {1: 'a'}",
    "9223372036854775807 > 0 && -9223372036854775808 < 0",
    "0x10 == 16 && 1e3 == 1000.0",
    "'\\u00e9' == 'é' && r'\\n'.size() == 2",
    "[[1, 2], [3]].map(x, x.size()) == [2, 1]",
    "[1, 2, 3].map(x, [1, 2].map(y, x * y)) == [[1, 2], [2, 4], [3, 6]]",
    "null == null && 1 != null && [] != null",
    "{'a': [1, {'b': 2}]} == {'a': [1, {'b': 2.0}]}",
];

#[test]
fn expressions_that_hold() {
    all_true(TRUE);
}

const ERRORS: &[(&str, &str)] = &[
    ("1 / 0", "division by zero"),
    ("1 % 0", "modulus by zero"),
    ("9223372036854775807 + 1", "integer overflow"),
    ("-9223372036854775807 - 2", "integer overflow"),
    ("9223372036854775807 * 2", "integer overflow"),
    ("0u - 1u", "unsigned integer overflow"),
    ("{'a': 1}.b", "no such key: b"),
    ("{'a': 1}['b']", "no such key: b"),
    ("[1][1]", "index out of bounds: 1"),
    ("[1][-1]", "index out of bounds: -1"),
    ("1 + 'a'", "no such overload"),
    ("'a'.size(1)", "found no matching overload for 'size'"),
    ("int('x')", "strconv.ParseInt"),
    (
        "x",
        "compile: ERROR: <input>:1:1: undeclared reference to 'x' (in container '')",
    ),
    ("1 + y.z", "undeclared reference to 'y'"),
    ("foo(1)", "undeclared reference to 'foo' (in container '')"),
    (
        "'a'.bar()",
        "undeclared reference to 'bar' (in container '')",
    ),
    ("1 +", "compile: ERROR: <input>:1:4: Syntax error"),
    ("{1: 2, 1: 3}", "Failed with repeated key"),
    ("[1, 2].map(x, y)", "undeclared reference to 'y'"),
    ("1 / 0 == 0 || false", "division by zero"),
    ("1 / 0 == 0 && true", "division by zero"),
    ("[1, 2].all(x, 1 / 0 == x)", "division by zero"),
    ("cel.bind(x, 1, x)", "compile:"),
    ("Object{a: 1}", "undeclared reference to 'Object'"),
    (
        "authorizer.group('').resource('pods').check('get').allowed()",
        "undeclared reference to 'authorizer'",
    ),
    ("jsonpatch.escapeKey('a/b')", "undeclared reference to"),
    ("timestamp('yesterday')", "invalid timestamp"),
    ("duration('1 fortnight')", "invalid duration"),
    ("'abc'.matches('(')", "Illegal regex"),
    ("1.size()", "no such overload"),
    ("true ? 1 : ", "compile:"),
];

#[test]
fn expressions_that_fail() {
    all_errors(ERRORS);
}

fn object() -> Value {
    Value::from_json(&json!({
        "metadata": {"name": "web", "labels": {"app": "web", "tier": "front"}},
        "spec": {"replicas": 3, "ratio": 0.5, "containers": [
            {"name": "a", "image": "registry.example/a:1"},
            {"name": "b", "image": "other.example/b:2"},
        ]},
    }))
}

fn policy_env() -> Env<'static> {
    Env::new()
        .variable("object", Type::Dyn)
        .variable("oldObject", Type::Dyn)
        .variable("request", Type::Dyn)
}

#[track_caller]
fn with_object(expr: &str) -> Result<Value, EvalError> {
    let program = policy_env().compile(expr).expect("compiles");
    let activation = Activation::new()
        .bind("object", object())
        .bind("oldObject", Value::Null)
        .bind("request", Value::from_json(&json!({"operation": "CREATE"})));
    program.eval(&activation, &mut Budget::new(PER_CALL_LIMIT))
}

#[test]
fn variables_are_json() {
    for expr in [
        "object.spec.replicas <= 5",
        "object.spec.replicas == 3 && object.spec.ratio == 0.5",
        "object.metadata.labels['app'] == 'web'",
        "object.spec.containers.all(c, c.image.startsWith('registry.example/')) == false",
        "object.spec.containers.exists(c, c.name == 'b')",
        "has(object.metadata.labels) && !has(object.metadata.annotations)",
        "oldObject == null && request.operation == 'CREATE'",
        "object.?metadata.?annotations.orValue({}) == {}",
        "object.metadata.?labels.?app.orValue('') == 'web'",
        "object.metadata.labels[?'missing'].orValue('none') == 'none'",
        "object.spec.containers.map(c, c.name).join(',') == 'a,b'",
        "!has(object.spec.missing) || object.spec.missing > 1",
    ] {
        assert_eq!(with_object(expr), Ok(Value::Bool(true)), "{expr}");
    }
    assert_eq!(
        with_object("object.metadata.annotations['x']").map_err(|e| e.to_string()),
        Err("no such key: annotations".to_owned())
    );
    assert_eq!(
        with_object("object.spec.containers[5].name").map_err(|e| e.to_string()),
        Err("index out of bounds: 5".to_owned())
    );
    assert_eq!(
        with_object("object.spec.containers.map(c, c.name)").map(|v| v.to_json().ok()),
        Ok(Some(json!(["a", "b"])))
    );
}

#[test]
fn lazy_variables_run_once_and_fail_at_use() {
    let env = policy_env().lazy_variables("variables", ["count", "broken", "double"]);
    let count = env
        .compile("object.spec.containers.size()")
        .expect("compiles");
    let broken = env.compile("object.spec.missing > 1").expect("compiles");
    let double = env.compile("variables.count * 2").expect("compiles");
    let variables =
        LazyVariables::new([("count", &count), ("broken", &broken), ("double", &double)]);
    let activation = Activation::new()
        .bind("object", object())
        .bind_lazy("variables", &variables);

    let mut budget = Budget::new(PER_CALL_LIMIT);
    let twice = env
        .compile("variables.double == 4 && variables.count == 2")
        .expect("compiles");
    assert_eq!(twice.eval(&activation, &mut budget), Ok(Value::Bool(true)));
    let first = PER_CALL_LIMIT - budget.remaining();
    let mut budget = Budget::new(PER_CALL_LIMIT);
    assert_eq!(twice.eval(&activation, &mut budget), Ok(Value::Bool(true)));
    assert!(
        PER_CALL_LIMIT - budget.remaining() < first,
        "the second use is cached"
    );

    let unused = env.compile("true || variables.broken").expect("compiles");
    assert_eq!(unused.eval(&activation, &mut budget), Ok(Value::Bool(true)));
    let used = env.compile("variables.broken").expect("compiles");
    assert_eq!(
        used.eval(&activation, &mut budget)
            .map_err(|e| e.to_string()),
        Err("no such key: missing".to_owned())
    );
    assert!(env.compile("variables.unknown").is_err());
}

#[test]
fn schema_typed_variables() {
    let tables = v8s_api::schema::Tables::builtin();
    let pod = tables.kind("", "v1", "Pod").expect("pod schema");
    let env = Env::new().variable("object", Type::Schema(pod));
    let error = env
        .compile("object.spec.nope == 1")
        .expect_err("unknown field");
    assert!(error.message.contains("undefined field 'nope'"), "{error}");
    let error = env
        .compile("object.spec.containers[0].imagee")
        .expect_err("unknown field");
    assert!(
        error.message.contains("undefined field 'imagee'"),
        "{error}"
    );

    let json = json!({
        "metadata": {"name": "p", "creationTimestamp": "2024-01-01T00:00:00Z"},
        "spec": {"containers": [{"name": "c", "resources": {"limits": {"memory": "1Gi"}}}],
                 "terminationGracePeriodSeconds": 30},
    });
    let activation = Activation::new().bind("object", Value::from_json_typed(&json, pod));
    for expr in [
        "object.metadata.creationTimestamp < timestamp('2025-01-01T00:00:00Z')",
        "object.metadata.creationTimestamp.getFullYear() == 2024",
        "object.spec.containers[0].name == 'c'",
        "quantity(object.spec.containers[0].resources.limits['memory']).isGreaterThan(quantity('1M'))",
        "object.spec.terminationGracePeriodSeconds == 30",
    ] {
        let program = env
            .compile(expr)
            .unwrap_or_else(|error| panic!("{expr}: {error}"));
        assert_eq!(
            program.eval(&activation, &mut Budget::new(PER_CALL_LIMIT)),
            Ok(Value::Bool(true)),
            "{expr}"
        );
    }
}

#[test]
fn bind_is_opt_in() {
    let env = Env::new().bindings(true);
    assert_eq!(
        common::eval_in(&env, "cel.bind(x, 20, x + x + 2)"),
        Ok(Value::Int(42))
    );
}

#[test]
fn mutation_builds_objects_and_patches() {
    let env = policy_env().mutation(true);
    let program = env
        .compile(
            "Object{spec: Object.spec{replicas: object.spec.replicas + 1, ?paused: optional.none()}}",
        )
        .expect("compiles");
    let activation = Activation::new().bind("object", object());
    let value = program
        .eval(&activation, &mut Budget::new(PER_CALL_LIMIT))
        .expect("evaluates");
    assert_eq!(value.to_json().ok(), Some(json!({"spec": {"replicas": 4}})));

    let program = env
        .compile(
            "[JSONPatch{op: 'add', path: '/metadata/labels/' + jsonpatch.escapeKey('a/b~c'), value: 'x'}]",
        )
        .expect("compiles");
    let value = program
        .eval(&activation, &mut Budget::new(PER_CALL_LIMIT))
        .expect("evaluates");
    assert_eq!(
        value.to_json().ok(),
        Some(json!([{"op": "add", "path": "/metadata/labels/a~1b~0c", "value": "x"}]))
    );
    assert!(env.compile("JSONPatch{verb: 'add'}").is_err());
    assert!(env.compile("Pod{spec: 1}").is_err());
}

#[test]
fn cost_is_charged_and_limited() {
    let program = policy_env()
        .compile("object.spec.containers.all(c, c.image.startsWith('registry.example/'))")
        .expect("compiles");
    let activation = Activation::new().bind("object", object());
    let mut budget = Budget::new(MATCH_CONDITIONS_BUDGET);
    program.eval(&activation, &mut budget).expect("evaluates");
    let spent = MATCH_CONDITIONS_BUDGET - budget.remaining();
    assert!((5..100).contains(&spent), "spent {spent}");

    let mut small = Budget::new(spent - 1);
    assert_eq!(
        program.eval(&activation, &mut small),
        Err(EvalError::BudgetExhausted)
    );
    assert_eq!(small.remaining(), 0);

    let mut per_call = Budget::new(MATCH_CONDITIONS_BUDGET).with_per_call_limit(3);
    assert_eq!(
        program
            .eval(&activation, &mut per_call)
            .map_err(|e| e.to_string()),
        Err("operation cancelled: actual cost limit exceeded".to_owned())
    );
}

#[test]
fn hostile_expressions_are_stopped() {
    let env = Env::new().variable("object", Type::Dyn);
    let activation = Activation::new().bind("object", object());
    for expr in [
        "lists.range(1000).all(a, lists.range(1000).all(b, lists.range(1000).all(c, a + b + c >= 0)))",
        "lists.range(100000).map(x, lists.range(100000)).size() > 0",
        "lists.range(1000).map(a, lists.range(1000).map(b, 'xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx' + string(b))).size() > 0",
        "[1,2,3,4,5,6,7,8,9,10].map(a, [1,2,3,4,5,6,7,8,9,10].map(b, [1,2,3,4,5,6,7,8,9,10].map(c, [1,2,3,4,5,6,7,8,9,10].map(d, [1,2,3,4,5,6,7,8,9,10].map(e, [1,2,3,4,5,6,7,8,9,10].map(f, a)))))).size() > 0",
    ] {
        let program = env.compile(expr).expect("compiles");
        let started = Instant::now();
        let result = program.eval(&activation, &mut Budget::new(PER_CALL_LIMIT));
        assert!(
            matches!(result, Err(ref error) if error.is_fatal()),
            "{expr}: {result:?}"
        );
        assert!(started.elapsed() < Duration::from_secs(5), "{expr}");
    }

    // Doubling a string twenty-five times asks for a gigabyte at a cost of a few hundred.
    let mut doubling = "'0123456789abcdef0123456789abcdef'".to_owned();
    for _ in 0..25 {
        doubling = format!("[{doubling}].map(s, s + s)[0]");
    }
    let program = env.compile(&doubling).expect("compiles");
    let result = program.eval(&activation, &mut Budget::new(PER_CALL_LIMIT));
    assert!(
        matches!(result, Err(ref error) if error.is_fatal()),
        "{result:?}"
    );

    let expired = Budget::new(PER_CALL_LIMIT).with_deadline(Instant::now());
    let program = env
        .compile("lists.range(10000).all(x, x >= 0)")
        .expect("compiles");
    assert_eq!(
        program.eval(&activation, &mut expired.clone()),
        Err(EvalError::DeadlineExceeded)
    );
}

#[test]
fn long_and_deep_sources_are_refused() {
    let env = Env::new();
    let long = format!("'{}' == ''", "x".repeat(v8s_cel::MAX_EXPRESSION_LENGTH));
    assert!(env.compile(&long).is_err());
    let chain = vec!["1"; 4000].join(" + ");
    assert!(env.compile(&chain).is_err());
    let nested = format!("{}1{}", "(".repeat(2000), ")".repeat(2000));
    assert!(env.compile(&nested).is_err());
    let lists = format!("{}{}", "[".repeat(2000), "]".repeat(2000));
    assert!(env.compile(&lists).is_err());
    let wide = format!("[{}].size() == 3000", vec!["1"; 3000].join(","));
    assert_eq!(eval(&wide), Ok(Value::Bool(true)));
}

#[test]
fn deep_nesting_ends_in_an_error_not_in_a_crash() {
    let env = Env::new();
    for depth in [10, 20, 30, 40, 45] {
        let mut nested = "true".to_owned();
        for _ in 0..depth {
            nested = format!("[1].all(x, {nested})");
        }
        let program = env.compile(&nested).expect("compiles");
        let result = std::thread::Builder::new()
            .stack_size(512 * 1024)
            .spawn(move || program.eval(&Activation::new(), &mut Budget::new(PER_CALL_LIMIT)))
            .expect("spawns")
            .join()
            .expect("does not crash");
        assert!(
            matches!(
                result,
                Ok(Value::Bool(true)) | Err(EvalError::NestingLimitExceeded)
            ),
            "{depth}: {result:?}"
        );
    }
}

#[test]
fn programs_are_shareable() {
    fn shareable<T: Send + Sync + 'static>() {}
    shareable::<v8s_cel::Program>();
    shareable::<Env<'static>>();
}

#[test]
fn an_unknown_time_zone_is_an_error() {
    assert_eq!(
        eval("timestamp('2024-01-01T00:00:00Z').getHours('Mars/Olympus')"),
        Err("unknown time zone Mars/Olympus".to_owned())
    );
}

#[test]
fn the_worst_case_cost_follows_the_declared_bounds() {
    let schema = |tags: serde_json::Value| {
        v8s_api::schema::OwnedSchema::from_openapi(&json!({
            "type": "object",
            "properties": {
                "name": {"type": "string", "maxLength": 10},
                "tags": tags,
            },
        }))
        .expect("schema")
    };
    let bounded = schema(json!({
        "type": "array",
        "maxItems": 5,
        "items": {"type": "string", "maxLength": 4},
    }));
    let cost = |owned: &v8s_api::schema::OwnedSchema, source: &str| {
        Env::new()
            .variable("self", Type::Schema(owned.root()))
            .compile(source)
            .expect("compiles")
            .max_cost()
    };
    // Two steps to the field, and three characters compared.
    assert_eq!(cost(&bounded, "self.name == 'abc'"), 3);
    assert_eq!(cost(&bounded, "'a' + 'b'"), 1);
    let pairwise = "self.tags.all(a, self.tags.exists(b, a == b))";
    assert!(
        cost(&bounded, pairwise) < 1_000,
        "{}",
        cost(&bounded, pairwise)
    );
    let unbounded = schema(json!({"type": "array", "items": {"type": "string"}}));
    assert!(cost(&unbounded, pairwise) > 100_000_000_000);
    assert!(cost(&unbounded, "self.tags.all(a, a.size() < 9)") < 10_000_000);

    assert_eq!(
        v8s_cel::max_cardinality(bounded.root()),
        3 * 1024 * 1024 / 3
    );
}
