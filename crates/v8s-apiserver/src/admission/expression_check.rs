//! Compiles the expressions of webhooks and admission policies when they are written,
//! in the environment the plugins later evaluate them in.

use v8s_cel::{Env, ResultType, Type};

use crate::registry::strategy::admissionregistration::{
    ExpressionError, ExpressionSite, ExpressionUse,
};

fn environment(site: &ExpressionSite<'_>) -> Env<'static> {
    let mut env = Env::new()
        .variable("object", Type::Dyn)
        .variable("oldObject", Type::Dyn)
        .variable("request", Type::AdmissionRequest)
        .variable("namespaceObject", Type::Namespace);
    if site.has_params {
        env = env.variable("params", Type::Dyn);
    }
    if site.usage != ExpressionUse::MatchCondition {
        let variables = site.variables.iter();
        env = env.typed_variables(
            "variables",
            variables.map(|(name, result)| ((*name).to_owned(), result.clone())),
        );
    }
    let mutation = matches!(
        site.usage,
        ExpressionUse::ApplyConfiguration | ExpressionUse::JsonPatch
    );
    env.authorizer(site.usage != ExpressionUse::MessageExpression)
        .mutation(mutation)
}

/// What an expression may evaluate to; nothing for one that may to anything.
fn results(usage: ExpressionUse) -> &'static [&'static str] {
    match usage {
        ExpressionUse::MatchCondition | ExpressionUse::Validation => &["bool"],
        ExpressionUse::MessageExpression => &["string"],
        ExpressionUse::AuditAnnotation => &["string", "null_type"],
        ExpressionUse::Variable => &[],
        ExpressionUse::ApplyConfiguration => &["Object"],
        ExpressionUse::JsonPatch => &["list(JSONPatch)"],
    }
}

/// The check to install with
/// [`set_expression_check`](crate::registry::strategy::admissionregistration::set_expression_check).
///
/// # Errors
/// The expression does not compile where it stands, or evaluates to something else than
/// what is needed there.
pub fn check_expression(
    site: &ExpressionSite<'_>,
    expression: &str,
) -> Result<ResultType, ExpressionError> {
    let env = environment(site);
    let checked = env.check(expression);
    if site.stored {
        return Ok(checked.map_or_else(
            |_| ResultType::default(),
            |program| program.result_type().clone(),
        ));
    }
    if site.kept && env.compile(expression).is_ok() {
        return Ok(checked.map_or_else(
            |_| ResultType::default(),
            |program| program.result_type().clone(),
        ));
    }
    let program = checked.map_err(|error| {
        ExpressionError::Invalid(format!("compilation failed: {}", error.message))
    })?;
    let result = program.result_type();
    let expected = results(site.usage);
    if expected.is_empty() || expected.iter().any(|expected| result.is(expected)) {
        return Ok(result.clone());
    }
    Err(ExpressionError::Invalid(match expected {
        [expected] => format!("must evaluate to {expected} but got {result}"),
        several => format!(
            "must evaluate to one of [{}] but got {result}",
            several.join(" ")
        ),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn site(usage: ExpressionUse) -> ExpressionSite<'static> {
        ExpressionSite {
            usage,
            has_params: false,
            variables: &[],
            stored: false,
            kept: false,
        }
    }

    /// The type of an accepted expression, or why it is refused.
    fn check(site: &ExpressionSite<'_>, expression: &str) -> Result<String, String> {
        match check_expression(site, expression) {
            Ok(result) => Ok(result.to_string()),
            Err(ExpressionError::Invalid(detail)) => Err(detail),
            Err(other) => panic!("{other:?}"),
        }
    }

    #[test]
    fn an_expression_over_the_object_compiles() {
        let site = site(ExpressionUse::Validation);
        assert_eq!(
            check(&site, "object.spec.replicas <= 5"),
            Ok("bool".to_owned())
        );
    }

    #[test]
    fn a_syntax_error_is_refused() {
        let site = site(ExpressionUse::Validation);
        let refused = check(&site, "object.spec.replicas <=");
        assert!(refused.is_err_and(|detail| detail.starts_with("compilation failed: ")));
    }

    #[test]
    fn params_are_in_scope_only_with_a_parameter_kind() {
        let mut site = site(ExpressionUse::Validation);
        assert!(check(&site, "params.limit > 1").is_err());
        site.has_params = true;
        assert_eq!(check(&site, "params.limit > 1"), Ok("bool".to_owned()));
    }

    #[test]
    fn a_stored_expression_stays_accepted() {
        let mut site = site(ExpressionUse::Validation);
        site.stored = true;
        for expression in ["object.spec.replicas <=", "1 + 'a'", "'text'"] {
            assert!(check(&site, expression).is_ok(), "{expression}");
        }
    }

    #[test]
    fn a_kept_expression_has_to_name_what_there_is() {
        let mut site = site(ExpressionUse::JsonPatch);
        site.kept = true;
        assert_eq!(check(&site, "1 + 'a'"), Ok("dyn".to_owned()));
        assert!(check(&site, "nothing.here").is_err());
    }

    /// The table of upstream's `TestCompileValidatingPolicyExpression`, without what
    /// needs its test library, and what else a policy can ask an authorizer.
    #[test]
    fn what_a_validation_may_refer_to() {
        let accepted = [
            "namespaceObject.metadata.name.startsWith('test')",
            "object.foo == oldObject.foo",
            "object == null || oldObject == null || object.foo == oldObject.foo",
            "object.spec.string.matches('[0-9]+')",
            "object.spec.string.findAll('[0-9]+').size() > 0",
            "object.spec.list.isSorted()",
            "url(object.spec.endpoint).getHostname() in ['ok1', 'ok2']",
            "request.kind.group == 'example.com' && request.kind.version == 'v1' && \
             request.kind.kind == 'Fake'",
            "request.resource.group == 'example.com' && request.resource.version == 'v1' && \
             request.resource.resource == 'fake' && request.subResource == 'scale'",
            "request.requestKind.group == 'example.com' && request.requestKind.version == 'v1' \
             && request.requestKind.kind == 'Fake'",
            "request.requestResource.group == 'example.com' && \
             request.requestResource.version == 'v1' && \
             request.requestResource.resource == 'fake' && request.requestSubResource == 'scale'",
            "request.name == 'fake-name'",
            "request.namespace == 'fake-namespace'",
            "request.operation == 'CREATE'",
            "request.userInfo.username == 'admin'",
            "request.userInfo.uid == '014fbff9a07c'",
            "request.userInfo.groups == ['system:authenticated', 'my-admin-group']",
            "request.userInfo.extra == {'some-key': ['some-value1', 'some-value2']}",
            "request.dryRun == false",
            "request.options == {'whatever': 'you want'}",
            "authorizer.group('') != null",
            "authorizer.group('').resource('pods').check('create').allowed()",
            "authorizer.requestResource.check('custom').allowed()",
            "authorizer.serviceAccount('a', 'b').path('/healthz').check('get').reason() == ''",
            "namespaceObject.metadata != null",
            "namespaceObject.metadata.name == 'test'",
            "namespaceObject.metadata.generateName == 'test'",
            "namespaceObject.metadata.namespace == 'testns'",
            "'test' in namespaceObject.metadata.labels",
            "'test' in namespaceObject.metadata.annotations",
            "namespaceObject.metadata.UID == '12345'",
            "type(namespaceObject.metadata.creationTimestamp) == google.protobuf.Timestamp",
            "type(namespaceObject.metadata.deletionTimestamp) == google.protobuf.Timestamp",
            "namespaceObject.metadata.deletionGracePeriodSeconds == 5",
            "namespaceObject.metadata.generation == 2",
            "namespaceObject.metadata.resourceVersion == 'v1'",
            "namespaceObject.metadata.finalizers[0] == 'testEnv'",
            "namespaceObject.spec.finalizers[0] == 'testEnv'",
            "namespaceObject.status.phase == 'Active'",
            "namespaceObject.status.conditions[0].status == 'True'",
            "namespaceObject.status.conditions[0].type == 'NamespaceDeletionDiscoveryFailure'",
            "type(namespaceObject.status.conditions[0].lastTransitionTime) == \
             google.protobuf.Timestamp",
            "namespaceObject.status.conditions[0].message == 'Unknow'",
            "namespaceObject.status.conditions[0].reason == 'Invalid'",
        ];
        let refused = [
            (
                "1 < 'asdf'",
                "found no matching overload for '_<_' applied to '(int, string)'",
            ),
            ("'asdf'.contains('x'", "Syntax error: missing ')' at"),
            ("object.foo < params.x", "undeclared reference to 'params'"),
            (
                "object.foo < invalid.x",
                "undeclared reference to 'invalid'",
            ),
            ("request.foo1 == 'nope'", "undefined field 'foo1'"),
            ("request.resource.foo2 == 'nope'", "undefined field 'foo2'"),
            (
                "request.requestKind.foo3 == 'nope'",
                "undefined field 'foo3'",
            ),
            (
                "request.requestResource.foo4 == 'nope'",
                "undefined field 'foo4'",
            ),
            ("request.userInfo.foo5 == 'nope'", "undefined field 'foo5'"),
            ("test() == true", "undeclared reference to 'test'"),
            ("namespaceObject.foo1 == 'nope'", "undefined field 'foo1'"),
            (
                "namespaceObject.metadata.foo2 == 'nope'",
                "undefined field 'foo2'",
            ),
            (
                "namespaceObject.spec.foo3 == 'nope'",
                "undefined field 'foo3'",
            ),
            (
                "namespaceObject.status.foo4 == 'nope'",
                "undefined field 'foo4'",
            ),
            (
                "namespaceObject.status.conditions[0].foo5 == 'nope'",
                "undefined field 'foo5'",
            ),
        ];
        let validation = site(ExpressionUse::Validation);
        let annotation = site(ExpressionUse::AuditAnnotation);
        for expression in accepted {
            let result = check(&validation, expression);
            assert_eq!(result, Ok("bool".to_owned()), "{expression}");
            let result = check(&annotation, &format!("string({expression})"));
            assert_eq!(result, Ok("string".to_owned()), "{expression}");
        }
        for (expression, problem) in refused {
            let detail = check(&validation, expression).unwrap_err();
            assert!(detail.contains(problem), "{expression}: {detail}");
            let detail = check(&annotation, &format!("string({expression})")).unwrap_err();
            assert!(detail.contains(problem), "{expression}: {detail}");
        }
        let message = site(ExpressionUse::MessageExpression);
        let detail = check(&message, "string(authorizer.group('') != null)").unwrap_err();
        assert!(detail.contains("undeclared reference to 'authorizer'"));
    }

    #[test]
    fn each_use_has_its_results() {
        for (usage, expression, expected) in [
            (ExpressionUse::Validation, "'a'", "bool but got string"),
            (ExpressionUse::MatchCondition, "1", "bool but got int"),
            (
                ExpressionUse::MessageExpression,
                "true",
                "string but got bool",
            ),
            (
                ExpressionUse::AuditAnnotation,
                "true",
                "one of [string null_type] but got bool",
            ),
            (
                ExpressionUse::ApplyConfiguration,
                "object",
                "Object but got dyn",
            ),
            (
                ExpressionUse::JsonPatch,
                "['a']",
                "list(JSONPatch) but got list(string)",
            ),
        ] {
            let refused = check(&site(usage), expression);
            assert_eq!(refused, Err(format!("must evaluate to {expected}")));
        }
        for (usage, expression, result) in [
            (ExpressionUse::AuditAnnotation, "null", "null_type"),
            (ExpressionUse::AuditAnnotation, "'a'", "string"),
            (ExpressionUse::Variable, "object", "dyn"),
            (ExpressionUse::Variable, "[1]", "list(int)"),
            (
                ExpressionUse::ApplyConfiguration,
                "Object{spec: Object.spec{replicas: 1}}",
                "Object",
            ),
            (
                ExpressionUse::JsonPatch,
                "[JSONPatch{op: 'add', path: '/spec/' + jsonpatch.escapeKey('a/b'), value: 1}]",
                "list(JSONPatch)",
            ),
        ] {
            assert_eq!(check(&site(usage), expression), Ok(result.to_owned()));
        }
    }

    /// The cases of upstream's `TestCompositedPolicies` that do not compile, and what
    /// variables of other types may be used as.
    #[test]
    fn variables_have_the_types_of_their_expressions() {
        let of = |expression| check_expression(&site(ExpressionUse::Variable), expression).unwrap();
        let variables = [
            ("number", of("1")),
            ("names", of("['a', 'b']")),
            ("list", of("[1, 2, 3, 4]")),
            ("dict", of("{\"foo\": \"bar\"}")),
            ("spec", of("object.spec")),
            ("version", of("semver('1.2.3')")),
        ];
        let site = ExpressionSite {
            variables: &variables,
            ..site(ExpressionUse::Validation)
        };
        for expression in [
            "variables.number > 0",
            "variables.names.exists(name, name.startsWith('a'))",
            "variables.spec.replicas <= variables.number",
            "variables.version.major() == 1",
            "variables.list.sum() == 10",
            "variables.dict['foo'].contains('bar')",
        ] {
            assert_eq!(check(&site, expression), Ok("bool".to_owned()));
        }
        for (expression, problem) in [
            ("variables.number == 'a'", "'(int, string)'"),
            ("variables.names.exists(name, name > 1)", "'(string, int)'"),
            (
                "variables.list['invalid'] == 'invalid'",
                "found no matching overload for '_[_]' applied to '(list(int), string)'",
            ),
            (
                "variables.names[0] == 1",
                "'_==_' applied to '(string, int)'",
            ),
            ("variables.foo == 1", "undefined field 'foo'"),
        ] {
            let refused = check(&site, expression).unwrap_err();
            assert!(refused.contains(problem), "{expression}: {refused}");
        }
    }
}
