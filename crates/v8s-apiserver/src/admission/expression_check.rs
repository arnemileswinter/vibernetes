//! Compiles the expressions of webhooks and admission policies when they are written,
//! in the environment the plugins later evaluate them in.

use v8s_cel::{Env, Type};

use crate::registry::strategy::admissionregistration::{
    ExpressionError, ExpressionSite, ExpressionUse,
};

fn environment(site: &ExpressionSite<'_>) -> Env<'static> {
    let mut env = Env::new()
        .variable("object", Type::Dyn)
        .variable("oldObject", Type::Dyn)
        .variable("request", Type::Dyn)
        .variable("namespaceObject", Type::Dyn);
    if site.has_params {
        env = env.variable("params", Type::Dyn);
    }
    if site.usage != ExpressionUse::MatchCondition {
        env = env.lazy_variables("variables", site.variables.iter().copied());
    }
    let mutation = matches!(
        site.usage,
        ExpressionUse::ApplyConfiguration | ExpressionUse::JsonPatch
    );
    env.authorizer(site.usage != ExpressionUse::MessageExpression)
        .mutation(mutation)
}

/// The check to install with
/// [`set_expression_check`](crate::registry::strategy::admissionregistration::set_expression_check).
///
/// # Errors
/// The expression does not compile where it stands.
pub fn check_expression(
    site: &ExpressionSite<'_>,
    expression: &str,
) -> Result<(), ExpressionError> {
    if site.stored {
        return Ok(());
    }
    environment(site)
        .compile(expression)
        .map(|_| ())
        .map_err(|error| ExpressionError::Invalid(format!("compilation failed: {}", error.message)))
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
        }
    }

    #[test]
    fn an_expression_over_the_object_compiles() {
        let site = site(ExpressionUse::Validation);
        assert_eq!(check_expression(&site, "object.spec.replicas <= 5"), Ok(()));
    }

    #[test]
    fn a_syntax_error_is_refused() {
        let site = site(ExpressionUse::Validation);
        let refused = check_expression(&site, "object.spec.replicas <=");
        assert!(matches!(
            refused,
            Err(ExpressionError::Invalid(detail)) if detail.starts_with("compilation failed: ")
        ));
    }

    #[test]
    fn params_are_in_scope_only_with_a_parameter_kind() {
        let mut site = site(ExpressionUse::Validation);
        assert!(check_expression(&site, "params.limit > 1").is_err());
        site.has_params = true;
        assert_eq!(check_expression(&site, "params.limit > 1"), Ok(()));
    }

    #[test]
    fn a_stored_expression_stays_accepted() {
        let mut site = site(ExpressionUse::Validation);
        site.stored = true;
        assert_eq!(check_expression(&site, "object.spec.replicas <="), Ok(()));
    }
}
