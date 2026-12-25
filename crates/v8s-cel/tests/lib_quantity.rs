//! The upstream table for the quantity library.

mod common;
#[path = "tables/quantity.rs"]
mod table;

#[test]
fn upstream_cases() {
    // Argument types are checked when the expression runs, not when it compiles.
    common::run("quantity", table::CASES, &["isQuantity_noOverload"]);
}
