//! Expressions whose cost says little about the work they make. Each has to end after a
//! counted number of steps, or with a bounded result.

#![allow(clippy::expect_used, reason = "test helpers fail by panicking")]

use std::sync::Arc;

use v8s_api::value::MAX_DEPTH;
use v8s_cel::{
    Activation, Budget, Env, EvalError, LazyVariables, List, ListKind, NotJson, PER_CALL_LIMIT,
    Type, Value,
};

fn eval_with(text: &str, expression: &str) -> Result<Value, EvalError> {
    let env = Env::new().bindings(true).variable("text", Type::Dyn);
    let program = env.compile(expression).expect(expression);
    let activation = Activation::new().bind("text", Value::string(text));
    program.eval(&activation, &mut Budget::new(PER_CALL_LIMIT))
}

fn eval(expression: &str) -> Result<Value, EvalError> {
    eval_with("", expression)
}

/// Binds `z` to a list of a few dozen bytes that is a billion strings when written out.
fn doubled(body: &str) -> String {
    let mut expression = format!("cel.bind(z, v29, {body})");
    for level in (1..30).rev() {
        let within = level - 1;
        expression = format!("cel.bind(v{level}, [v{within}, v{within}], {expression})");
    }
    format!("cel.bind(v0, ['x', 'x'], {expression})")
}

#[test]
fn a_list_that_shares_its_parts_is_walked_within_the_limit() {
    for body in [
        "z == z",
        "z != z",
        "z in [z]",
        "[z].indexOf(z) == 0",
        "[z].lastIndexOf(z) == 0",
        "[z].includes(z)",
        "[z, z].distinct().size() == 1",
        "z.flatten(40).size() > 0",
        "z.sum() == 0",
        "sets.contains([z], [z])",
        "sets.equivalent([z], [z])",
        "sets.intersects([z], [z])",
        "{'a': z} == {'a': z}",
        "optional.of(z) == optional.of(z)",
        "'%s'.format([z]) == ''",
        "'%s'.format([{'a': z}]) == ''",
    ] {
        assert!(
            matches!(
                eval(&doubled(body)),
                Err(EvalError::WorkLimitExceeded | EvalError::MemoryLimitExceeded)
            ),
            "{body}"
        );
    }
}

#[test]
fn a_list_that_shares_its_parts_leaves_an_evaluation_as_it_is() {
    let value = eval(&doubled("z")).expect("building it is cheap");
    assert!(!value.equals(&value));
    assert_eq!(value.to_json(), Err(NotJson::TooLarge));
    let nested = |levels| {
        let list = |inner, _| Value::List(Arc::new(List::new(vec![inner], ListKind::Atomic)));
        (0..levels).fold(Value::Int(1), list)
    };
    assert!(nested(MAX_DEPTH).to_json().is_ok());
    assert_eq!(nested(MAX_DEPTH + 1).to_json(), Err(NotJson::TooDeep));
}

#[test]
fn a_precision_has_no_limit_but_memory() {
    for expression in [
        "'%.70000f'.format([1.0]).size() == 70002",
        "'%.70000e'.format([1.0]).size() == 70006",
        "'%.2000f'.format([double('1e308')]).size() == 2310",
        "'%.1200f'.format([0.1]).startsWith('0.1000000000000000055511151231257827')",
        "'%.1200f'.format([0.1]).endsWith('0000')",
        "'%.2e'.format([1234.5]) == '1.23e+03'",
        "'%x|%X'.format([b'\\x0f\\xf0', 'hi']) == '0ff0|6869'",
        "'100%% %s %s'.format(['a', b'b']) == '100% a b'",
    ] {
        assert_eq!(eval(expression), Ok(Value::Bool(true)), "{expression}");
    }
    assert_eq!(
        eval("'%.99999999f'.format([1.0]) == ''"),
        Err(EvalError::MemoryLimitExceeded)
    );
}

#[test]
fn sorting_needs_no_order_between_all_values() {
    for expression in [
        "[3.0, double('NaN'), 1.0].sort().slice(0, 2) == [1.0, 3.0]",
        "lists.range(300).map(x, x % 3 == 0 ? double('NaN') : double(x % 7)).sort().size() == 300",
        "lists.range(300).map(x, x % 2 == 0 ? 9007199254740992 + x % 5 : \
         double(9007199254740992 + x % 7)).sort().size() == 300",
        "[1.0, 1, 2u].sort().size() == 3",
    ] {
        assert_eq!(eval(expression), Ok(Value::Bool(true)), "{expression}");
    }
}

#[test]
fn a_pattern_is_bounded_in_size_and_in_the_text_it_goes_through() {
    let text = "a".repeat(16_000);
    let error = eval_with(&text, "text.matches('(a{1000}){15}')").expect_err("refused");
    assert_eq!(
        error.to_string(),
        "Illegal regex: error parsing regexp: invalid repeat count: `{15}`"
    );
    let long = format!("text.matches('{}')", "a{1000}".repeat(15));
    assert_eq!(eval_with(&text, &long), Err(EvalError::WorkLimitExceeded));
    // A match at each character, and each time a look at all of the rest for more.
    assert_eq!(
        eval_with(&text, "text.findAll('a(.*b)?').size() > 0"),
        Err(EvalError::WorkLimitExceeded)
    );

    for expression in [
        "text.matches('^a{1000}')",
        // The search ends where no match can go on, however long the text is.
        "!text.matches('^(a{1000}|b)a{1000}$')",
        "text.findAll('a').size() == 16000",
        "text.findAll('a+').size() == 1",
        "'ab'.findAll('x*') == ['', '', '']",
        "'baac'.findAll('a*') == ['', 'aa', '']",
        "'é1é'.findAll('[0-9]?') == ['', '1', '']",
    ] {
        assert_eq!(
            eval_with(&text, expression),
            Ok(Value::Bool(true)),
            "{expression}"
        );
    }
}

#[test]
fn what_costs_nothing_is_counted_too() {
    let literals = vec!["true"; 30].join(" && ");
    for expression in [
        &*format!("lists.range(200000).all(x, {literals})"),
        "lists.range(5000).map(x, -x).distinct().size() > 0",
        "lists.range(700000).sort().size() > 0",
    ] {
        assert_eq!(
            eval(expression),
            Err(EvalError::WorkLimitExceeded),
            "{expression}"
        );
    }
}

#[test]
fn the_expressions_of_a_request_share_its_steps() {
    let env = Env::new().variable("x", Type::Dyn);
    let program = env.compile("x == x").expect("compiles");
    let items: Vec<i32> = (0..1000).collect();
    let activation = Activation::new().bind("x", Value::from_json(&serde_json::json!([items])));
    let mut budget = Budget::new(200).with_per_call_limit(200);
    assert_eq!(
        program.eval(&activation, &mut budget),
        Ok(Value::Bool(true))
    );
    assert_eq!(
        program.eval(&activation, &mut budget),
        Err(EvalError::WorkLimitExceeded)
    );
    assert!(budget.remaining() > 100, "neither cost much");
}

#[test]
fn comparing_and_adding_sets_is_counted() {
    let set = |items: Vec<Value>, expression: &str| {
        let env = Env::new().variable("set", Type::Dyn);
        let program = env.compile(expression).expect(expression);
        let set = Value::List(Arc::new(List::new(items, ListKind::Set)));
        let activation = Activation::new().bind("set", set);
        program.eval(&activation, &mut Budget::new(PER_CALL_LIMIT))
    };
    let small = vec![Value::string("a"), Value::string("b")];
    for expression in ["set + ['c', 'a'] == ['a', 'b', 'c']", "set == ['b', 'a']"] {
        assert_eq!(
            set(small.clone(), expression),
            Ok(Value::Bool(true)),
            "{expression}"
        );
    }
    let large = vec![Value::string("x".repeat(20_000)); 4096];
    for expression in ["set == set", "size(set + set) > 0"] {
        assert_eq!(
            set(large.clone(), expression),
            Err(EvalError::WorkLimitExceeded),
            "{expression}"
        );
    }
    // A set of what is no scalar cannot be compared.
    let odd = vec![Value::from_json(&serde_json::json!({}))];
    assert_eq!(set(odd.clone(), "[1] in [set, [1]]"), Ok(Value::Bool(true)));
    assert!(matches!(
        set(odd, "[1] in [set, [2]]"),
        Err(EvalError::Failed(_))
    ));
}

#[test]
fn values_nest_only_so_deep() {
    let env = Env::new().bindings(true);
    let within = |name: &str| format!("{}{name}{}", "[".repeat(10), "]".repeat(10));
    let mut expression = "v59 == []".to_owned();
    for level in (1..60).rev() {
        let inner = within(&format!("v{}", level - 1));
        expression = format!("cel.bind(v{level}, {inner}, {expression})");
    }
    let error = env
        .compile(&format!("cel.bind(v0, [], {expression})"))
        .expect_err("590 levels");
    assert!(error.message.contains("nest deeper than 500"), "{error}");

    let names: Vec<String> = (0..60).map(|level| format!("v{level}")).collect();
    let env = Env::new().lazy_variables("variables", &names);
    let programs: Vec<_> = (0..60)
        .map(|level: usize| {
            let inner = match level.checked_sub(1) {
                Some(before) => format!("variables.v{before}"),
                None => "1".to_owned(),
            };
            env.compile(&within(&inner)).expect("compiles")
        })
        .collect();
    let variables = LazyVariables::new(names.iter().map(String::as_str).zip(&programs));
    let activation = Activation::new().bind_lazy("variables", &variables);
    let mut budget = Budget::new(PER_CALL_LIMIT);
    let outcomes: Vec<bool> = (0..60)
        .map(|level| {
            let program = env
                .compile(&format!("variables.v{level}.size() == 1"))
                .expect("compiles");
            program.eval(&activation, &mut budget) == Ok(Value::Bool(true))
        })
        .collect();
    assert_eq!(outcomes.iter().filter(|fine| **fine).count(), 50);
    assert!(outcomes[..50].iter().all(|fine| *fine));
}
