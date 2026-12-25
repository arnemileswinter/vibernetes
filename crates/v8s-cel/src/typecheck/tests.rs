//! The table of cel-go's `TestCheck` (v0.33.4), without the rows about what no expression
//! of the API can hold: wrapper, `Any` and enumeration types, containers and functions
//! declared by a caller. Messages are declared here with the fields the rows select, and
//! where a row constructs one, `JSONPatch` stands for it.

use super::*;
use crate::types::Sig;
use crate::types::Sig::{Dyn, Hidden, List, Map, Object, Optional};
use crate::{Env, MAX_DEPTH, engine, refusal};

const NESTED: Sig = Object(
    "google.expr.proto3.test.TestAllTypes.NestedMessage",
    &[("bb", Sig::Int)],
);
const MESSAGE: Sig = Object(
    "google.expr.proto3.test.TestAllTypes",
    &[
        ("single_int32", Sig::Int),
        ("single_int64", Sig::Int),
        ("single_value", Dyn),
        ("single_struct", Map(&Sig::String, &Dyn)),
        ("repeated_int32", List(&Sig::Int)),
        ("repeated_int64", List(&Sig::Int)),
        ("repeated_nested_message", List(&NESTED)),
        ("map_int64_nested_type", Map(&Sig::Int, &NESTED)),
        ("map_string_string", Map(&Sig::String, &Sig::String)),
        ("single_nested_message", NESTED),
        (
            "nestedgroup",
            Object(
                "google.expr.proto2.test.TestAllTypes.NestedGroup",
                &[("nested_id", Sig::Int)],
            ),
        ),
    ],
);
const STRINGS: Sig = Map(&Sig::String, &Sig::String);
const ANY: Sig = Map(&Sig::String, &Dyn);

type Variables<'v> = &'v [(&'v str, Sig)];

/// The type, or the `ERROR` lines without what they all begin with.
fn check(variables: Variables<'_>, source: &str) -> Result<String, Vec<String>> {
    let mut env = Env::new().mutation(true);
    for (name, sig) in variables {
        env.declare_as(name, *sig);
    }
    let parsed = engine::Parser::new(false).parse(source, MAX_DEPTH).unwrap();
    TypeChecker::new(&env.variables, env.libraries, env.mutation)
        .check(&parsed.root)
        .map(|(ty, _)| ty.to_string())
        .map_err(|problems| {
            let error = refusal(&parsed, source, &problems);
            let lines = error.message.lines();
            lines
                .filter_map(|line| line.strip_prefix("ERROR: <input>:"))
                .map(str::to_owned)
                .collect()
        })
}

#[test]
fn literals_and_operators() {
    for (source, ty) in [
        (r#""A""#, "string"),
        ("12", "int"),
        ("12u", "uint"),
        ("true", "bool"),
        ("false", "bool"),
        ("12.23", "double"),
        ("null", "null"),
        (r#"b"ABC""#, "bytes"),
        ("[]", "list(dyn)"),
        ("[1]", "list(int)"),
        (r#"[1, "A"]"#, "list(dyn)"),
        ("quantity('1')", "kubernetes.Quantity"),
        ("'A'.lowerAscii()", "string"),
        ("1 + 2", "int"),
        ("[1] + [2]", "list(int)"),
        ("[] + [1,2,3,] + [4]", "list(int)"),
        ("[1, 2u] + []", "list(dyn)"),
        ("{1:2u, 2:3u}", "map(int, uint)"),
        (r#"{"a":1, "b":2}.a"#, "int"),
        ("{1:2u, 2u:3}", "map(dyn, dyn)"),
        ("JSONPatch{op: 'add', path: '/a'}", "JSONPatch"),
        (r#"int(1u) + int(uint("1"))"#, "int"),
        ("false && !true || false ? 2 : 3", "int"),
        (r#"b"abc" + b"def""#, "bytes"),
        ("1.0 + 2.0 * 3.0 - 1.0 / 2.20202 != 66.6", "bool"),
        ("null == null && null != null", "bool"),
        ("1 == 1 && 2 != 1", "bool"),
        ("1 + 2 * 3 - 1 / 2 == 6 % 1", "bool"),
        (r#""abc" + "def""#, "string"),
        ("1u + 2u * 3u - 1u / 2u == 6u % 1u", "bool"),
        ("size([] + [1])", "int"),
        (".kubernetes.Quantity", "type(kubernetes.Quantity)"),
        ("kubernetes.Quantity", "type(kubernetes.Quantity)"),
        ("list == type([1]) && map == type({1:2u})", "bool"),
        ("1 in [1, 2, 3]", "bool"),
        ("1 in dyn([1, 2, 3])", "bool"),
        ("type(null) == null_type", "bool"),
        ("type(type) == type", "bool"),
        (
            "([[[1]], [[2]], [[3]]][0][0] + [2, 3, {'four': {'five': 'six'}}])[3]",
            "dyn",
        ),
        ("[1] + [dyn('string')]", "list(dyn)"),
        ("[dyn('string')] + [1]", "list(dyn)"),
        ("jsonpatch.escapeKey('hello')", "string"),
        ("{}", "map(dyn, dyn)"),
        ("optional.of([1, 2, 3])", "optional_type(list(int))"),
        ("optional.of([1, 2]) == optional.of([2, 1])", "bool"),
        (
            "1 <= 1.0 && 1u <= 1.0 && 1.0 <= 1 && 1.0 <= 1u && 1 <= 1u && 1u <= 1",
            "bool",
        ),
        (
            "1 < 1.0 && 1u < 1.0 && 1.0 < 1 && 1.0 < 1u && 1 < 1u && 1u < 1",
            "bool",
        ),
        (
            "1 > 1.0 && 1u > 1.0 && 1.0 > 1 && 1.0 > 1u && 1 > 1u && 1u > 1",
            "bool",
        ),
        (
            "1 >= 1.0 && 1u >= 1.0 && 1.0 >= 1 && 1.0 >= 1u && 1 >= 1u && 1u >= 1",
            "bool",
        ),
        ("[1].map(x, [x, x]).map(x, [x, x])", "list(list(list(int)))"),
        ("[{}.map(c,c,c)]+[{}.map(c,c,c)]", "list(list(bool))"),
        ("{?'key': {'a': 'b'}.?value}", "map(string, string)"),
        ("{?'key': {'a': 'b'}.?value}.key", "string"),
        ("JSONPatch{?op: {}.?i}", "JSONPatch"),
        ("JSONPatch{?op: {'i': 'add'}.?i}.op", "string"),
        ("{}.map(c,[c,type(c)])", "list(list(dyn))"),
        ("[{'z': 0}].exists(y, y.z == 0)", "bool"),
    ] {
        assert_eq!(check(&[], source).as_deref(), Ok(ty), "{source}");
    }
}

#[test]
fn variables() {
    let scalars: Variables<'_> = &[
        ("is", Sig::String),
        ("ii", Sig::Int),
        ("iu", Sig::Uint),
        ("iz", Sig::Bool),
        ("ib", Sig::Bytes),
        ("id", Sig::Double),
        ("ix", Sig::Null),
    ];
    let message: Variables<'_> = &[("x", MESSAGE)];
    let messages: Variables<'_> = &[("x", List(&MESSAGE))];
    let json: Variables<'_> = &[("x", ANY), ("y", List(&Dyn)), ("z", Dyn)];
    let strings: Variables<'_> = &[("a", STRINGS)];
    let optional: Variables<'_> = &[("a", Optional(&STRINGS))];
    let optional_dyn: Variables<'_> = &[("a", Optional(&Dyn))];
    let rows: &[(Variables<'_>, &str, &str)] = &[
        (scalars, "is", "string"),
        (scalars, "ii", "int"),
        (scalars, "iu", "uint"),
        (scalars, "iz", "bool"),
        (scalars, "id", "double"),
        (scalars, "ix", "null"),
        (scalars, "ib", "bytes"),
        (scalars, "1 + ii", "int"),
        (&[("x", List(&Sig::Int))], "size(x) == x.size()", "bool"),
        (
            message,
            "x.single_value + 1 / x.single_struct.y == 23",
            "bool",
        ),
        (message, "x.single_value[23] + x.single_struct['y']", "dyn"),
        (
            json,
            "x[\"claims\"][\"groups\"][0].name == \"dummy\"\n\
             && x.claims[\"exp\"] == y[1].time\n\
             && x.claims.structured == {'key': z}\n\
             && z == 1.0",
            "bool",
        ),
        (messages, "(x + x)[1].single_int32 == size(x)", "bool"),
        (message, "x.repeated_int64[x.single_int32] == 23", "bool"),
        (message, "size(x.map_int64_nested_type) == 0", "bool"),
        (
            message,
            "x.repeated_int64.map(x, double(x))",
            "list(double)",
        ),
        (
            message,
            "x.repeated_int64.map(x, x > 0, double(x))",
            "list(double)",
        ),
        (
            &[("x", Map(&Sig::String, &MESSAGE))],
            r#"x["a"].single_int32 == 23"#,
            "bool",
        ),
        (
            message,
            "x.single_nested_message.bb == 43 && has(x.single_nested_message)",
            "bool",
        ),
        (message, "x.single_nested_message != null", "bool"),
        (
            message,
            "x.repeated_int64.all(e, e > 0) && x.repeated_int64.exists(e, e < 0) \
             && x.repeated_int64.exists_one(e, e == 0)",
            "bool",
        ),
        (&[("lists", Dyn)], "lists.filter(x, x > 1.5)", "list(dyn)"),
        (
            &[("container.x", MESSAGE)],
            "container.x",
            "google.expr.proto3.test.TestAllTypes",
        ),
        (
            &[("args", ANY)],
            r#"args.user["myextension"].customAttributes.filter(x, x.name == "hobbies")"#,
            "list(dyn)",
        ),
        (&[("a", Sig::T)], "a.b + 1 == a[0]", "bool"),
        (
            message,
            "!has(x.single_int64) && !has(x.repeated_int32) && !has(x.map_string_string)",
            "bool",
        ),
        (
            message,
            "x.repeated_nested_message",
            "list(google.expr.proto3.test.TestAllTypes.NestedMessage)",
        ),
        (
            &[("x", Optional(&List(&Sig::T)))],
            "optional.of([1, 2]) == x",
            "bool",
        ),
        (
            &[("values", List(&STRINGS))],
            r#"values.filter(i, i.content != "").map(i, i.content)"#,
            "list(string)",
        ),
        (message, "type(x.nestedgroup.nested_id) == int", "bool"),
        (strings, "a.?b", "optional_type(string)"),
        (strings, "type(a.?b) == optional_type", "bool"),
        (optional, "a.b", "optional_type(string)"),
        (optional_dyn, "a.dynamic", "optional_type(dyn)"),
        (optional_dyn, "has(a.dynamic)", "bool"),
        (&[("a", Optional(&ANY))], "has(a.?b.c)", "bool"),
        (optional, "{?'nested': a.b}", "map(string, string)"),
        (
            &[("a", Optional(&Sig::String)), ("b", Optional(&Sig::String))],
            "[?a, ?b, 'world']",
            "list(string)",
        ),
        (message, "x == null || null == x", "bool"),
        (
            &[("x", Map(&Sig::String, &Sig::Int))],
            "[{'y': 0}].exists(x, x.y == 0)",
            "bool",
        ),
        (&[("x", Sig::Int)], "[0].exists(x, x != .x)", "bool"),
        (
            &[("y.z", Sig::Int)],
            "[{'z': 0}].exists(y, .y.z == y.z)",
            "bool",
        ),
    ];
    for (variables, source, ty) in rows {
        assert_eq!(check(variables, source).as_deref(), Ok(*ty), "{source}");
    }
}

#[test]
fn refusals() {
    const TEST: &str = "google.expr.proto3.test.TestAllTypes";
    let message: Variables<'_> = &[("x", MESSAGE)];
    let undeclared = |place: &str, name: &str| format!("{place}: undeclared reference to '{name}'");
    let no_overload = |place: &str, function: &str, types: &str| {
        format!("{place}: found no matching overload for '{function}' applied to '({types})'")
    };
    let hidden = "google.expr.proto3.test.Proto2Message";
    let rows: &[(Variables<'_>, &str, Vec<String>)] = &[
        (&[], "foo", vec![undeclared("1:1", "foo")]),
        (
            &[],
            "JSONPatch{op: 1u}",
            vec![
                "1:13: expected type of field 'op' is 'string' but provided type is 'uint'".into(),
            ],
        ),
        (
            &[],
            "JSONPatch{op: 'add', undefined: 2}",
            vec!["1:31: undefined field 'undefined'".into()],
        ),
        (
            &[("x", Hidden("google.expr.proto3.test.Proto2Message"))],
            "x.single_int32 != null",
            vec![format!("1:2: unexpected failed resolution of '{hidden}'")],
        ),
        (
            &[("x", List(&MESSAGE)), ("y", List(&Sig::Int))],
            "x + y",
            vec![no_overload(
                "1:3",
                "_+_",
                &format!("list({TEST}), list(int)"),
            )],
        ),
        (
            &[("x", List(&MESSAGE))],
            "x[1u]",
            vec![no_overload("1:2", "_[_]", &format!("list({TEST}), uint"))],
        ),
        (
            &[("x", Sig::Bool)],
            "x.all(y, y == true)",
            vec![
                "1:1: expression of type 'bool' cannot be range of a comprehension (must be \
                 list, map, or dynamic)"
                    .into(),
            ],
        ),
        (
            &[("x", Map(&Sig::String, &MESSAGE))],
            "x[2].single_int32 == 23",
            vec![no_overload(
                "1:2",
                "_[_]",
                &format!("map(string, {TEST}), int"),
            )],
        ),
        (
            message,
            "x.single_nested_message.undefined == x.undefined && has(x.single_int32) \
             && has(x.repeated_int32)",
            vec![
                "1:24: undefined field 'undefined'".into(),
                "1:39: undefined field 'undefined'".into(),
            ],
        ),
        (
            message,
            "x.single_int64 != null",
            vec![no_overload("1:16", "_!=_", "int, null")],
        ),
        (
            message,
            "x.repeated_int64.exists(y, y > 10) && y < 5",
            vec![undeclared("1:39", "y")],
        ),
        (
            message,
            "x.all(e, 0)",
            vec![
                format!(
                    "1:1: expression of type '{TEST}' cannot be range of a comprehension (must \
                     be list, map, or dynamic)"
                ),
                "1:10: expected type 'bool' but found 'int'".into(),
            ],
        ),
        (&[], "1 + x", vec![undeclared("1:5", "x")]),
        (
            &[],
            "[].map(x, [].map(y, x in y && y in x))",
            vec![no_overload("1:33", "@in", "list(dyn), dyn")],
        ),
        (
            &[],
            "int{}",
            vec!["1:4: 'int' is not a message type".into()],
        ),
        (&[], "Msg{}", vec![undeclared("1:4", "Msg")]),
        (&[], "fun()", vec![undeclared("1:4", "fun")]),
        (&[], "'string'.fun()", vec![undeclared("1:13", "fun")]),
        (
            &[],
            "[].length",
            vec!["1:3: type 'list(_var0)' does not support field selection".into()],
        ),
        (
            &[],
            "{?'key': 'hi'}",
            vec!["1:10: expected type 'optional_type(string)' but found 'string'".into()],
        ),
        (
            &[],
            "[?'value']",
            vec!["1:3: expected type 'optional_type(string)' but found 'string'".into()],
        ),
        (
            &[],
            "JSONPatch{?op: 'add'}",
            vec!["1:16: expected type 'optional_type(string)' but found 'string'".into()],
        ),
        (&[], "undef", vec![undeclared("1:1", "undef")]),
        (&[], "undef()", vec![undeclared("1:6", "undef")]),
        (
            &[("NotAMessage", Sig::Int)],
            "NotAMessage{}",
            vec![undeclared("1:12", "NotAMessage")],
        ),
    ];
    for (variables, source, problems) in rows {
        assert_eq!(check(variables, source).as_ref(), Err(problems), "{source}");
    }
}

#[test]
fn a_scalar_is_not_compared_with_null() {
    let int: Variables<'_> = &[("x", Sig::Int)];
    assert!(check(int, "x == null").is_err());
    assert_eq!(check(int, "dyn(x) == null").as_deref(), Ok("bool"));
}

#[test]
fn a_type_that_doubles_with_every_step_ends() {
    let source = format!("[1]{}", ".map(x, {x: x})".repeat(40));
    let program = Env::new().check(&source).unwrap();
    assert!(!program.result_type().is("dyn"));
}
