//! The upstream table for the semver library.

mod common;
#[path = "tables/semver.rs"]
mod table;

#[test]
fn upstream_cases() {
    // Argument types are checked when the expression runs, not when it compiles.
    common::run("semver", table::CASES, &["isSemver_noOverload"]);
}
