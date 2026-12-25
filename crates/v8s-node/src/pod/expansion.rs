//! `$(VAR)` references in container commands, arguments and environment values.

use k8s_openapi::api::core::v1::EnvVar;

/// Replaces every `$(NAME)` with what `lookup` returns for it; `$$` yields a literal `$`.
///
/// `lookup` returns None for an unknown name; the reference then stays in the output as
/// `$(NAME)`.
pub(crate) fn expand(input: &str, lookup: &dyn Fn(&str) -> Option<String>) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(at) = rest.find('$') {
        let after = &rest[at + 1..];
        let Some(next) = after.chars().next() else {
            break;
        };
        out.push_str(&rest[..at]);
        match next {
            '$' => {
                out.push('$');
                rest = &after[1..];
            }
            '(' => {
                if let Some(close) = after.find(')') {
                    let name = &after[1..close];
                    match lookup(name) {
                        Some(value) => out.push_str(&value),
                        None => {
                            out.push_str("$(");
                            out.push_str(name);
                            out.push(')');
                        }
                    }
                    rest = &after[close + 1..];
                } else {
                    out.push_str("$(");
                    rest = &after[1..];
                }
            }
            other => {
                out.push('$');
                out.push(other);
                rest = &after[other.len_utf8()..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// Expands a command by the environment as the container's spec writes it: a variable
/// whose value comes from elsewhere counts as empty.
pub(crate) fn expand_command(command: &[String], env: &[EnvVar]) -> Vec<String> {
    let lookup = |name: &str| {
        let last = env.iter().rfind(|variable| variable.name == name)?;
        Some(last.value.clone().unwrap_or_default())
    };
    command.iter().map(|word| expand(word, &lookup)).collect()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    fn lookup_in<'a>(
        contexts: &'a [&'a BTreeMap<&'static str, String>],
    ) -> impl Fn(&str) -> Option<String> + 'a {
        move |name| contexts.iter().find_map(|vars| vars.get(name).cloned())
    }

    fn vars(pairs: &[(&'static str, &str)]) -> BTreeMap<&'static str, String> {
        pairs.iter().map(|(k, v)| (*k, (*v).to_owned())).collect()
    }

    #[test]
    fn references_to_earlier_variables_resolve_in_declaration_order() {
        let envs = [("FOO", "bar"), ("ZOO", "$(FOO)-1"), ("BLU", "$(ZOO)-2")];
        let mut declared = vars(&envs);
        let service = BTreeMap::new();
        for (name, value) in envs {
            let expanded = expand(value, &lookup_in(&[&declared, &service]));
            declared.insert(name, expanded);
        }
        assert_eq!(
            declared,
            vars(&[("FOO", "bar"), ("ZOO", "bar-1"), ("BLU", "bar-1-2")])
        );
    }

    #[test]
    fn mapping() {
        let context = vars(&[
            ("VAR_A", "A"),
            ("VAR_B", "B"),
            ("VAR_C", "C"),
            ("VAR_REF", "$(VAR_A)"),
            ("VAR_EMPTY", ""),
        ]);
        check_expansion(&lookup_in(&[&context]));
    }

    #[test]
    fn mapping_dual() {
        let first = vars(&[("VAR_A", "A"), ("VAR_EMPTY", "")]);
        let second = vars(&[("VAR_B", "B"), ("VAR_C", "C"), ("VAR_REF", "$(VAR_A)")]);
        check_expansion(&lookup_in(&[&first, &second]));
    }

    fn check_expansion(lookup: &dyn Fn(&str) -> Option<String>) {
        let cases = [
            ("whole string", "$(VAR_A)", "A"),
            ("repeat", "$(VAR_A)-$(VAR_A)", "A-A"),
            ("beginning", "$(VAR_A)-1", "A-1"),
            ("middle", "___$(VAR_B)___", "___B___"),
            ("end", "___$(VAR_C)", "___C"),
            ("compound", "$(VAR_A)_$(VAR_B)_$(VAR_C)", "A_B_C"),
            ("escape & expand", "$$(VAR_B)_$(VAR_A)", "$(VAR_B)_A"),
            (
                "compound escape",
                "$$(VAR_A)_$$(VAR_B)",
                "$(VAR_A)_$(VAR_B)",
            ),
            ("mixed in escapes", "f000-$$VAR_A", "f000-$VAR_A"),
            ("backslash escape ignored", "foo\\$(VAR_C)bar", "foo\\Cbar"),
            (
                "backslash escape ignored",
                "foo\\\\$(VAR_C)bar",
                "foo\\\\Cbar",
            ),
            (
                "lots of backslashes",
                "foo\\\\\\\\$(VAR_A)bar",
                "foo\\\\\\\\Abar",
            ),
            (
                "nested var references",
                "$(VAR_A$(VAR_B))",
                "$(VAR_A$(VAR_B))",
            ),
            (
                "nested var references second type",
                "$(VAR_A$(VAR_B)",
                "$(VAR_A$(VAR_B)",
            ),
            ("value is a reference", "$(VAR_REF)", "$(VAR_A)"),
            (
                "value is a reference x 2",
                "%%$(VAR_REF)--$(VAR_REF)%%",
                "%%$(VAR_A)--$(VAR_A)%%",
            ),
            ("empty var", "foo$(VAR_EMPTY)bar", "foobar"),
            (
                "unterminated expression",
                "foo$(VAR_Awhoops!",
                "foo$(VAR_Awhoops!",
            ),
            (
                "expression without operator",
                "f00__(VAR_A)__",
                "f00__(VAR_A)__",
            ),
            ("shell special vars pass through", "$?_boo_$!", "$?_boo_$!"),
            ("bare operators are ignored", "$VAR_A", "$VAR_A"),
            (
                "undefined vars are passed through",
                "$(VAR_DNE)",
                "$(VAR_DNE)",
            ),
            (
                "multiple (even) operators, var undefined",
                "$$$$$$(BIG_MONEY)",
                "$$$(BIG_MONEY)",
            ),
            (
                "multiple (even) operators, var defined",
                "$$$$$$(VAR_A)",
                "$$$(VAR_A)",
            ),
            (
                "multiple (odd) operators, var undefined",
                "$$$$$$$(GOOD_ODDS)",
                "$$$$(GOOD_ODDS)",
            ),
            (
                "multiple (odd) operators, var defined",
                "$$$$$$$(VAR_A)",
                "$$$A",
            ),
            ("missing open expression", "$VAR_A)", "$VAR_A)"),
            ("shell syntax ignored", "${VAR_A}", "${VAR_A}"),
            (
                "trailing incomplete expression not consumed",
                "$(VAR_B)_______$(A",
                "B_______$(A",
            ),
            (
                "trailing incomplete expression, no content, is not consumed",
                "$(VAR_C)_______$(",
                "C_______$(",
            ),
            (
                "operator at end of input string is preserved",
                "$(VAR_A)foobarzab$",
                "Afoobarzab$",
            ),
            (
                "shell escaped incomplete expr",
                "foo-\\$(VAR_A",
                "foo-\\$(VAR_A",
            ),
            ("lots of $( in middle", "--$($($($($--", "--$($($($($--"),
            (
                "lots of $( in beginning",
                "$($($($($--foo$(",
                "$($($($($--foo$(",
            ),
            ("lots of $( at end", "foo0--$($($($(", "foo0--$($($($("),
            (
                "escaped operators in variable names are not escaped",
                "$(foo$$var)",
                "$(foo$$var)",
            ),
            ("newline not expanded", "\n", "\n"),
            (
                "dollar sign followed by non-ASCII UTF-8 character",
                "$£FOO",
                "$£FOO",
            ),
            (
                "dollar sign followed by multi-byte UTF-8 character in middle",
                "prefix-$€-suffix",
                "prefix-$€-suffix",
            ),
            (
                "dollar sign followed by Chinese character",
                "$中文",
                "$中文",
            ),
        ];
        for (name, input, expected) in cases {
            assert_eq!(expand(input, lookup), expected, "{name}");
        }
    }

    #[test]
    fn a_command_is_expanded_by_the_values_the_spec_writes() {
        let env: Vec<EnvVar> = serde_json::from_value(serde_json::json!([
            {"name": "FOO", "value": "old"},
            {"name": "FOO", "value": "foo-value"},
            {"name": "BAR", "value": "bar-value"},
            {"name": "FIELD", "valueFrom": {"fieldRef": {"fieldPath": "metadata.name"}}},
        ]))
        .unwrap();
        let expanded = |command: &[&str]| {
            let command: Vec<String> = command.iter().map(ToString::to_string).collect();
            expand_command(&command, &env)
        };
        assert!(expanded(&[]).is_empty());
        assert_eq!(
            expanded(&["echo", "$(FOO)", "$(BAR)"]),
            ["echo", "foo-value", "bar-value"]
        );
        assert_eq!(
            expanded(&["echo", "$(FOO)", "$(MISSING)", "$$(FOO)", "[$(FIELD)]"]),
            ["echo", "foo-value", "$(MISSING)", "$(FOO)", "[]"]
        );
    }
}
