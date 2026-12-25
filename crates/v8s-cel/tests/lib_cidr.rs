//! The upstream table for the cidr library.

mod common;
#[path = "tables/cidr.rs"]
mod table;

#[test]
fn upstream_cases() {
    common::run("cidr", table::CASES, &[]);
}
