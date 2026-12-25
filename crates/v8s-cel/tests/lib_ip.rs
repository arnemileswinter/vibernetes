//! The upstream table for the ip library.

mod common;
#[path = "tables/ip.rs"]
mod table;

#[test]
fn upstream_cases() {
    // Argument types are checked when the expression runs, not when it compiles.
    common::run(
        "ip",
        table::CASES,
        &["passing cidr into isIP returns compile error"],
    );
}
