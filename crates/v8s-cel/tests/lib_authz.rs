//! The authorizer library; cases after the examples in upstream's `authz.go`.

#![allow(clippy::expect_used, reason = "test helpers fail by panicking")]

mod common;

use std::sync::Mutex;

use v8s_cel::{
    AccessCheck, Activation, Authorizer, Budget, Decision, Env, PER_CALL_LIMIT, ResourceTarget,
    Target, Type, Value,
};

#[derive(Default)]
struct Recorder(Mutex<Vec<AccessCheck>>);

impl Authorizer for Recorder {
    fn check(&self, check: &AccessCheck) -> Decision {
        self.0.lock().expect("not poisoned").push(check.clone());
        match (&check.target, check.verb.as_str()) {
            (Target::Path(path), "get") if path == "/healthz" => Decision {
                allowed: true,
                reason: "health is public".to_owned(),
                error: None,
            },
            (Target::Resource(resource), "list") if resource.resource == "pods" => Decision {
                allowed: check.service_account.is_none(),
                ..Decision::default()
            },
            (Target::Resource(resource), _) if resource.resource == "broken" => Decision {
                allowed: false,
                reason: String::new(),
                error: Some("backend down".to_owned()),
            },
            _ => Decision::default(),
        }
    }
}

fn eval(recorder: &Recorder, expr: &str) -> Result<Value, String> {
    let env = Env::new().variable("object", Type::Dyn).authorizer(true);
    let program = env.compile(expr).map_err(|error| error.to_string())?;
    let activation = Activation::new().authorizer(recorder);
    program
        .eval(&activation, &mut Budget::new(PER_CALL_LIMIT))
        .map_err(|error| error.to_string())
}

#[test]
fn checks_reach_the_authorizer() {
    let recorder = Recorder::default();
    for expr in [
        "authorizer.path('/healthz').check('get').allowed()",
        "authorizer.path('/healthz').check('get').reason() == 'health is public'",
        "!authorizer.path('/healthz').check('post').allowed()",
        "authorizer.group('').resource('pods').namespace('default').check('list').allowed()",
        "!authorizer.group('').resource('pods').check('delete').allowed()",
        "!authorizer.serviceAccount('default', 'builder').group('').resource('pods').check('list').allowed()",
        "authorizer.group('').resource('broken').check('get').errored()",
        "authorizer.group('').resource('broken').check('get').error() == 'backend down'",
        "!authorizer.group('').resource('broken').check('get').allowed()",
        "!authorizer.group('').resource('pods').check('list').errored()",
        "authorizer.group('').resource('pods').check('list').error() == ''",
    ] {
        assert_eq!(eval(&recorder, expr), Ok(Value::Bool(true)), "{expr}");
    }

    let recorder = Recorder::default();
    let full = "authorizer.serviceAccount('ns1', 'sa1').group('apps').resource('deployments')\
                .subresource('status').namespace('test').name('backend')\
                .fieldSelector('spec.x=y').labelSelector('a in (b)').check('patch').allowed()";
    assert_eq!(eval(&recorder, full), Ok(Value::Bool(false)));
    assert_eq!(
        *recorder.0.lock().expect("not poisoned"),
        [AccessCheck {
            service_account: Some(("ns1".to_owned(), "sa1".to_owned())),
            verb: "patch".to_owned(),
            target: Target::Resource(ResourceTarget {
                group: "apps".to_owned(),
                resource: "deployments".to_owned(),
                subresource: "status".to_owned(),
                namespace: "test".to_owned(),
                name: "backend".to_owned(),
                field_selector: "spec.x=y".to_owned(),
                label_selector: "a in (b)".to_owned(),
            }),
        }]
    );
}

#[test]
fn misuse_is_an_error() {
    let recorder = Recorder::default();
    for (expr, message) in [
        (
            "authorizer.path('').check('get').allowed()",
            "path must not be empty",
        ),
        (
            "authorizer.group('').resource('').check('get').allowed()",
            "resource must not be empty",
        ),
        (
            "authorizer.serviceAccount('default', 'Not Valid').path('/x').check('get').allowed()",
            "Invalid service account name",
        ),
        (
            "authorizer.serviceAccount('Not Valid', 'a').path('/x').check('get').allowed()",
            "Invalid service account namespace",
        ),
        ("authorizer.group('').check('get')", "no such overload"),
        ("authorizer.path('/x').allowed()", "no such overload"),
        ("authorizer.allowed()", "no such overload"),
    ] {
        match eval(&recorder, expr) {
            Err(error) if error.contains(message) => {}
            other => panic!("{expr}: expected {message:?}, got {other:?}"),
        }
    }
    assert!(recorder.0.lock().expect("not poisoned").is_empty());
}

#[test]
fn a_check_costs_what_upstream_charges() {
    let recorder = Recorder::default();
    let env = Env::new().authorizer(true);
    let program = env
        .compile("authorizer.path('/healthz').check('get').allowed()")
        .expect("compiles");
    let activation = Activation::new().authorizer(&recorder);
    let mut budget = Budget::new(PER_CALL_LIMIT);
    program.eval(&activation, &mut budget).expect("evaluates");
    let spent = PER_CALL_LIMIT - budget.remaining();
    assert!((350_000..350_010).contains(&spent), "spent {spent}");
    assert!(
        program.eval(&activation, &mut budget).is_ok()
            && program.eval(&activation, &mut budget).is_err(),
        "three checks exceed one expression's worth of budget"
    );
}
