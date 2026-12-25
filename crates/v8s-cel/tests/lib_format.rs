//! The upstream table for the format library.

mod common;
#[path = "tables/format.rs"]
mod table;

#[test]
fn upstream_cases() {
    common::run("format", table::CASES, &[]);
}
