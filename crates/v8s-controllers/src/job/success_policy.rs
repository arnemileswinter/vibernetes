//! `spec.successPolicy`: when an indexed job counts as succeeded before all indexes have.

use k8s_openapi::api::batch::v1::SuccessPolicy;

use super::indexed::Intervals;

/// The message for the first rule the succeeded indexes satisfy.
pub(super) fn match_success_policy(
    policy: Option<&SuccessPolicy>,
    completions: i32,
    succeeded: &Intervals,
) -> Option<String> {
    let policy = policy?;
    if succeeded.is_empty() {
        return None;
    }
    policy
        .rules
        .iter()
        .position(
            |rule| match (&rule.succeeded_indexes, rule.succeeded_count) {
                (Some(indexes), count) => {
                    let required = Intervals::parse(indexes, completions);
                    !required.is_empty() && matches_succeeded_indexes(&required, succeeded, count)
                }
                (None, Some(count)) => succeeded.total() >= count,
                (None, None) => false,
            },
        )
        .map(|index| format!("Matched rules at index {index}"))
}

/// Whether all of `rule`'s indexes have succeeded, or at least `count` of them.
fn matches_succeeded_indexes(rule: &Intervals, succeeded: &Intervals, count: Option<i32>) -> bool {
    let (mut contained, mut s, mut r) = (0_i64, 0, 0);
    while r < rule.0.len() && s < succeeded.0.len() {
        let (rule_first, rule_last) = rule.0[r];
        let (first, last) = succeeded.0[s];
        let overlap = i64::from(rule_last.min(last)) - i64::from(rule_first.max(first)) + 1;
        contained += overlap.max(0);
        if last <= rule_last {
            s += 1;
        }
        if last >= rule_last {
            r += 1;
        }
    }
    contained == i64::from(rule.total()) || count.is_some_and(|count| contained >= i64::from(count))
}

#[cfg(test)]
mod tests {
    use k8s_openapi::api::batch::v1::SuccessPolicyRule;

    use super::*;

    type Rule = (Option<&'static str>, Option<i32>);
    /// Name, succeeded intervals, rules, index of the matching rule.
    type Case = (
        &'static str,
        &'static [(i32, i32)],
        Option<&'static [Rule]>,
        Option<usize>,
    );

    #[test]
    fn the_first_satisfied_rule_matches() {
        let cases: &[Case] = &[
            ("no policy", &[(0, 0)], None, None),
            ("no rules", &[(0, 0)], Some(&[]), None),
            (
                "invalid indexes",
                &[(0, 0)],
                Some(&[(Some("invalid-form"), None)]),
                None,
            ),
            (
                "indexes matched",
                &[(0, 2), (4, 7)],
                Some(&[(Some("0-2"), None)]),
                Some(0),
            ),
            (
                "indexes not matched",
                &[(0, 2)],
                Some(&[(Some("3"), None)]),
                None,
            ),
            (
                "count matched",
                &[(0, 2)],
                Some(&[(None, Some(2))]),
                Some(0),
            ),
            (
                "count not matched",
                &[(0, 2)],
                Some(&[(None, Some(4))]),
                None,
            ),
            (
                "second rule matched",
                &[(0, 2), (4, 7)],
                Some(&[(Some("9"), None), (Some("4,6"), None)]),
                Some(1),
            ),
            (
                "both rules matched",
                &[(0, 2), (4, 7)],
                Some(&[(Some("0,1"), None), (Some("5"), None)]),
                Some(0),
            ),
            (
                "count within indexes matched",
                &[(0, 2), (4, 7)],
                Some(&[(Some("3-6"), Some(2))]),
                Some(0),
            ),
            (
                "count within indexes not matched",
                &[(0, 2), (6, 7)],
                Some(&[(Some("3-6"), Some(2))]),
                None,
            ),
            ("nothing succeeded", &[], Some(&[(None, Some(4))]), None),
            (
                "rule is a proper subset",
                &[(1, 5), (6, 9)],
                Some(&[(Some("2-4,6-8"), None)]),
                Some(0),
            ),
            (
                "rule equals succeeded",
                &[(2, 4), (6, 9)],
                Some(&[(Some("2-4,6-9"), None)]),
                Some(0),
            ),
            (
                "rule is a subset",
                &[(2, 5), (7, 15)],
                Some(&[(Some("2-4,8-12"), None)]),
                Some(0),
            ),
            ("empty rule", &[(1, 3)], Some(&[(Some(""), None)]), None),
            (
                "empty rule, nothing succeeded",
                &[],
                Some(&[(Some(""), None)]),
                None,
            ),
            (
                "rule beyond completions",
                &[(1, 3), (5, 7)],
                Some(&[(Some("10-12,14-16"), None)]),
                None,
            ),
            (
                "overlap at first",
                &[(2, 4), (6, 8)],
                Some(&[(Some("1-3,5-7"), None)]),
                None,
            ),
            (
                "overlap at first, enough for the count",
                &[(2, 4), (6, 8)],
                Some(&[(Some("1-3,5-7"), Some(4))]),
                Some(0),
            ),
            (
                "overlap at last",
                &[(1, 3), (5, 7)],
                Some(&[(Some("2-4,6-9"), None)]),
                None,
            ),
            (
                "overlap at last, enough for the count",
                &[(1, 3), (5, 7)],
                Some(&[(Some("2-4,6-9"), Some(4))]),
                Some(0),
            ),
            (
                "rule covers succeeded",
                &[(1, 3), (7, 8)],
                Some(&[(Some("0-4,6-9"), None)]),
                None,
            ),
            (
                "rule covers succeeded, enough for the count",
                &[(1, 3), (7, 8)],
                Some(&[(Some("0-4,6-9"), Some(5))]),
                Some(0),
            ),
            (
                "rule overlaps several",
                &[(1, 3), (5, 9)],
                Some(&[(Some("0-6,8-9"), None)]),
                None,
            ),
            (
                "rule overlaps several, enough for the count",
                &[(1, 3), (5, 9)],
                Some(&[(Some("0-6,8-9"), Some(7))]),
                Some(0),
            ),
            (
                "overlap at first, equal at last",
                &[(1, 5), (7, 10)],
                Some(&[(Some("0-5,7-9"), None)]),
                None,
            ),
            (
                "overlap at first, equal at last, enough for the count",
                &[(1, 5), (7, 10)],
                Some(&[(Some("0-5,7-9"), Some(8))]),
                Some(0),
            ),
            (
                "one succeeded interval over two of the rule",
                &[(1, 10)],
                Some(&[(Some("0-3,6-9"), None)]),
                None,
            ),
            (
                "one succeeded interval over two of the rule, enough for the count",
                &[(1, 10)],
                Some(&[(Some("0-3,6-9"), Some(7))]),
                Some(0),
            ),
        ];
        for (name, succeeded, rules, want) in cases {
            let policy = rules.map(|rules| SuccessPolicy {
                rules: rules
                    .iter()
                    .map(|(indexes, count)| SuccessPolicyRule {
                        succeeded_indexes: indexes.map(str::to_owned),
                        succeeded_count: *count,
                    })
                    .collect(),
            });
            assert_eq!(
                match_success_policy(policy.as_ref(), 10, &Intervals(succeeded.to_vec())),
                want.map(|index| format!("Matched rules at index {index}")),
                "{name}"
            );
        }
    }
}
