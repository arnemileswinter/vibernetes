#![allow(dead_code, reason = "each test binary uses a part")]

use v8s_cel::{Activation, Budget, Env, PER_CALL_LIMIT, Value};

pub struct Case {
    pub name: &'static str,
    pub expr: &'static str,
    pub want: Want,
}

pub enum Want {
    /// An expression of the expected value.
    Value(&'static str),
    RuntimeError(&'static str),
    /// A regular expression the error matches.
    RuntimeErrorPattern(&'static str),
    CompileError,
}

pub fn env() -> Env<'static> {
    Env::new()
}

/// Compiles and evaluates without variables; errors as their messages.
pub fn eval_in(env: &Env<'_>, expr: &str) -> Result<Value, String> {
    let program = env
        .compile(expr)
        .map_err(|error| format!("compile: {error}"))?;
    program
        .eval(&Activation::new(), &mut Budget::new(PER_CALL_LIMIT))
        .map_err(|error| error.to_string())
}

pub fn eval(expr: &str) -> Result<Value, String> {
    eval_in(&env(), expr)
}

fn check(case: &Case) -> Result<(), String> {
    let got = eval(case.expr);
    match (&case.want, got) {
        (Want::Value(expected), Ok(value)) => {
            let expected = eval(expected).map_err(|error| format!("expectation: {error}"))?;
            if value.equals(&expected) {
                Ok(())
            } else {
                Err(format!("got {value:?}, expected {expected:?}"))
            }
        }
        (Want::RuntimeError(expected), Err(error)) if error == *expected => Ok(()),
        (Want::RuntimeErrorPattern(pattern), Err(error))
            if !error.starts_with("compile: ")
                && regex_lite::Regex::new(pattern).is_ok_and(|p| p.is_match(&error)) =>
        {
            Ok(())
        }
        (Want::CompileError, Err(error)) if error.starts_with("compile: ") => Ok(()),
        (_, got) => Err(format!("got {got:?}")),
    }
}

/// Runs a ported table. The cases named in `gaps` are known to differ from upstream;
/// one that starts to pass must leave the list.
#[track_caller]
pub fn run(library: &str, cases: &[Case], gaps: &[&str]) {
    let mut failures = Vec::new();
    let mut passed = 0;
    for case in cases {
        let known = gaps.contains(&case.name);
        match check(case) {
            Ok(()) if known => failures.push(format!("{}: passes, not a gap any more", case.name)),
            Ok(()) => passed += 1,
            Err(_) if known => {}
            Err(why) => failures.push(format!("{}: `{}`: {why}", case.name, case.expr)),
        }
    }
    println!("{library}: {passed}/{} upstream cases pass", cases.len());
    assert!(failures.is_empty(), "{library}:\n{}", failures.join("\n"));
}

#[track_caller]
pub fn all_true(exprs: &[&str]) {
    let failures: Vec<String> = exprs
        .iter()
        .filter_map(|expr| match eval(expr) {
            Ok(Value::Bool(true)) => None,
            other => Some(format!("{expr}: {other:?}")),
        })
        .collect();
    assert!(failures.is_empty(), "not true:\n{}", failures.join("\n"));
}

#[track_caller]
pub fn all_errors(cases: &[(&str, &str)]) {
    let failures: Vec<String> = cases
        .iter()
        .filter_map(|(expr, message)| match eval(expr) {
            Err(error) if error.contains(message) => None,
            other => Some(format!("{expr}: expected {message:?}, got {other:?}")),
        })
        .collect();
    assert!(
        failures.is_empty(),
        "wrong errors:\n{}",
        failures.join("\n")
    );
}
