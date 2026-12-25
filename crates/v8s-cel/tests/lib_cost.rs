//! Runtime cost against the numbers cel-go's tracker reports in upstream's table.

mod common;
#[path = "tables/cost.rs"]
mod table;

use v8s_cel::{AccessCheck, Activation, Authorizer, Budget, Decision, Env, RUNTIME_BUDGET};

struct AllowAll;

impl Authorizer for AllowAll {
    fn check(&self, _: &AccessCheck) -> Decision {
        Decision {
            allowed: true,
            ..Decision::default()
        }
    }
}

/// Expressions whose cost differs from upstream's.
const GAPS: &[&str] = &[];

#[test]
fn upstream_costs() {
    let env = Env::new().authorizer(true).mutation(true);
    let activation = Activation::new().authorizer(&AllowAll);
    let mut failures = Vec::new();
    let mut passed = 0;
    for (expr, expected) in table::CASES {
        let known = GAPS.contains(expr);
        let mut budget = Budget::new(RUNTIME_BUDGET).with_per_call_limit(RUNTIME_BUDGET);
        let outcome = env
            .compile(expr)
            .map_err(|error| error.to_string())
            .and_then(|program| {
                program
                    .eval(&activation, &mut budget)
                    .map_err(|error| error.to_string())
            })
            .map(|_| RUNTIME_BUDGET - budget.remaining());
        match outcome {
            Ok(spent) if spent == *expected && known => {
                failures.push(format!("{expr}: matches, not a gap any more"));
            }
            Ok(spent) if spent == *expected => passed += 1,
            _ if known => {}
            Ok(spent) => failures.push(format!("{expr}: spent {spent}, upstream {expected}")),
            Err(error) => failures.push(format!("{expr}: {error}")),
        }
    }
    println!("cost: {passed}/{} upstream cases match", table::CASES.len());
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
