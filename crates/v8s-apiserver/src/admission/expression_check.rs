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

    /// The expressions of the policies and match conditions in upstream's end-to-end,
    /// integration and benchmark tests (v1.38), and of the policies it ships for node
    /// agents.
    #[test]
    fn the_expressions_of_real_policies_are_accepted() {
        let mut variables: Vec<(&str, ResultType)> = Vec::new();
        for (name, expression) in [
            ("replicas", "object.spec.replicas"),
            ("oddReplicas", "variables.replicas % 2 == 1"),
            ("containers", "object.spec.containers"),
            ("images", "variables.containers.map(c, c.image)"),
            (
                "userNodeName",
                "request.userInfo.extra[?'authentication.kubernetes.io/node-name'][0].orValue('')",
            ),
            (
                "objectNodeName",
                "(request.operation == 'DELETE' ? oldObject : object).?metadata.name.orValue('')",
            ),
        ] {
            let site = ExpressionSite {
                variables: &variables,
                ..site(ExpressionUse::Variable)
            };
            let result = check_expression(&site, expression).unwrap();
            variables.push((name, result));
        }
        let policies: [(ExpressionUse, &[&str]); 6] = [
            (
                ExpressionUse::Validation,
                &[
                    r#"object.spec.replicas > 1"#,
                    r#"object.spec.replicas > '1'"#,
                    r#"object.spec.maxRetries < 10"#,
                    r#"variables.replicas % 2 == 1"#,
                    r#"variables.replicas > 1"#,
                    r#"variables.oddReplicas"#,
                    r#"(has(params.metadata) && has(params.metadata.name) && object.metadata.name.startsWith(params.metadata.name)) || object.metadata.name.endsWith('k8s')"#,
                    r#"(params != null && object.metadata.name.endsWith(params.metadata.name))"#,
                    r#"namespaceObject == null"#,
                    r#"params.data.autofail != 'true' && (params.data.conditional == 'false' || object.metadata.name.startsWith(params.data.check))"#,
                    r#"object.metadata.name.startsWith(params.kind.lowerAscii())"#,
                    r#"object.metadata.name.startsWith(params.data['prefix'])"#,
                    r#"[1, 2, 3, 4, 5, 6, 7, 8, 9, 10].all(x, [1, 2, 3, 4, 5, 6, 7, 8, 9, 10].all(y, int('1'.find('[0-9]*')) < 100))"#,
                    r#"authorizer.group('apps').resource('deployments').subresource('status').namespace('test').name('backend').check('create').allowed()"#,
                    r#"authorizer.requestResource.check('test').reason() == authorizer.requestResource.check('test').reason()"#,
                    r#"authorizer.requestResource.subresource('a').check('test').reason() == '1'"#,
                    r#"!has(object.metadata.labels) || !('deny-me' in object.metadata.labels)"#,
                    r#"size(variables.containers) <= 200"#,
                    r#"variables.containers.all(c, c.image.startsWith('registry.k8s.io/'))"#,
                    r#"variables.containers.all(c, has(c.resources) && has(c.resources.requests) && 'memory' in c.resources.requests)"#,
                    r#"!variables.images.exists(i, i.endsWith(':latest'))"#,
                    r#"object.metadata.name.matches('^[a-z0-9]([-a-z0-9]*[a-z0-9])?$')"#,
                    r#"variables.userNodeName != """#,
                    r#"variables.userNodeName == variables.objectNodeName"#,
                ],
            ),
            (
                ExpressionUse::MatchCondition,
                &[
                    r#"object.nonExistentProperty == 'someval'"#,
                    r#"oldObject == null"#,
                    r#"!(request.resource.group == 'coordination.k8s.io' && request.resource.resource == 'leases')"#,
                    r#"!('system:nodes' in request.userInfo.groups)"#,
                    r#"!authorizer.group('admissionregistration.k8s.io').resource('validatingwebhookconfigurations').name('my-webhook.example.com').check('breakglass').allowed()"#,
                    r#"params.data.enabled == 'true'"#,
                    r#"request.userInfo.username == 'system:apiserver' && 'system:masters' in request.userInfo.groups"#,
                    r#"object == null || !has(object.metadata) || !has(object.metadata.annotations) || object.metadata.annotations.skipMatch != "yes""#,
                    r#"object.metadata.?labels["environment"] == optional.of("test")"#,
                    r#"object.?metadata.labels["environment"].orValue("") == "production""#,
                ],
            ),
            (
                ExpressionUse::MessageExpression,
                &[
                    r#"'wants replicas > 1, got ' + object.spec.replicas"#,
                    r#"'pod has ' + string(size(variables.containers)) + ' containers, more than 200'"#,
                    r#""this user running on node '"+variables.userNodeName+"' may not modify " + (variables.objectNodeName == "" ?"cluster resourceslices" : "resourceslices on node '"+variables.objectNodeName+"'")"#,
                ],
            ),
            (
                ExpressionUse::AuditAnnotation,
                &[
                    r#"'object name: ' + object.metadata.name"#,
                    r#"null"#,
                    r#"string(params.metadata.name)"#,
                    r#"string(size(variables.containers))"#,
                ],
            ),
            (
                ExpressionUse::ApplyConfiguration,
                &[
                    r#"Object{}"#,
                    r#"Object{spec: Object.spec{replicas: object.spec.replicas + 100}}"#,
                    r#"Object{metadata: Object.metadata{annotations: {"mutated-by": "admission-policy"}}}"#,
                    r#"Object{metadata: Object.metadata{finalizers: object.metadata.finalizers + Object.metadata{finalizers: ["finalizer.k8s.io/new"]}.finalizers}}"#,
                    r#"Object{metadata: Object.metadata{annotations: {params.data["key"]: params.data["value"]}}}"#,
                    r#"Object{metadata: Object.metadata{annotations: params.data}}"#,
                    r#"Object{metadata: Object.metadata{annotations: {?"foo": optional.of(string(int(object.metadata.annotations["foo"]) + 1)), "firstApplied": "true"}}}"#,
                    r#"Object{spec: Object.spec{containers: object.spec.containers + [Object.spec.containers{name: "sidecar", image: "busybox:1.36"}]}}"#,
                    r#"Object{status: Object.status{conditions: [Object.status.conditions{type: "NamespaceDeletionContentFailure", message: "mutated"}]}}"#,
                    r#"Object{spec: Object.spec{foods: Object.spec{foods: ["eucalyptus"]}.foods + object.spec.foods}}"#,
                    r#"Object{spec: Object.spec{replicas: object.spec.replicas + int(params.data['key'])}}"#,
                    r#"Object{metadata: Object.metadata{labels: {"policy1": string(int(object.?metadata.labels["count"].orValue("1")) + 1)}}}"#,
                ],
            ),
            (
                ExpressionUse::JsonPatch,
                &[
                    r#"[JSONPatch{op: "add", path: "/subsets/0/addresses", value: [Object.subsets.addresses{ip: "10.0.0.1"}]}]"#,
                    r#"[JSONPatch{op: "add", path: "/subsets/0/addresses", value: object.subsets[0].notReadyAddresses + [Object.subsets.addresses{ip: "10.0.0.1"}, Object.subsets.addresses{ip: "10.0.0.2"}]}]"#,
                    r#"[JSONPatch{op: "add", path: "/subsets/0/addresses", value: [Object.subsets.addresses{ip: "10.0.0.1"}] + object.subsets[0].notReadyAddresses}]"#,
                    r#"[JSONPatch{op: "add", path: "/metadata/labels/added", value: object.metadata.labels.all(k, k != "invalid") ? "true" : "false"}]"#,
                    r#"[JSONPatch{op: "test", path: "/metadata/annotations", value: {"foo1": variables.oddReplicas}}, JSONPatch{op: "add", path: "/a", value: variables.images},]"#,
                    r#"[JSONPatch{op: "add", path: "/spec/diet/secondary", value: "eucalyptus"}, JSONPatch{op: "replace", path: "/spec/diet/dailyKg", value: "25"}]"#,
                    r#"[JSONPatch{op: "add", path: "/spec/habitat", value: Object.spec.habitat{name: "mountain", protected: true}}]"#,
                    r#"[JSONPatch{op: "replace", path: "/spec/replicas", value: authorizer.group('').resource('endpoints').check('create').allowed() ? 10 : 0}]"#,
                    r#"[JSONPatch{op: "add", path: "/metadata/labels", value: {"value": Object{field: "x"}.field}}]"#,
                    r#"[JSONPatch{op: "add", path: "/metadata/labels", value: {"set": string(has(Object{field: "x"}.field)), "unset": string(has(Object{}.field))}}]"#,
                    r#"[JSONPatch{op: "add", path: "/metadata/labels", value: {"empty": string(Object{} == Object{}), "same": string(Object{field: "x"} == Object{field: "x"})}}]"#,
                    r#"[JSONPatch{op: "replace", path: "/spec/template/spec/containers", value: object.spec.template.spec.containers.map(c, Object.spec.template.spec.containers{name: c.name, image: c.image})}]"#,
                ],
            ),
        ];
        for (usage, expressions) in policies {
            let site = ExpressionSite {
                has_params: true,
                variables: &variables,
                ..site(usage)
            };
            for expression in expressions {
                let checked = check(&site, expression);
                assert!(checked.is_ok(), "{expression}: {checked:?}");
            }
        }
    }
}
