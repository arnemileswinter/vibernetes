// Ported from staging/src/k8s.io/apiserver/pkg/cel/library/semver_test.go (v1.38).
use crate::common::{Case, Want};

pub const CASES: &[Case] = &[
    Case {
        name: "parse",
        expr: r#"semver("1.2.3")"#,
        want: Want::Value(r##"semver("1.2.3")"##),
    },
    Case {
        name: "parseInvalidVersion",
        expr: r#"semver("v1.0")"#,
        want: Want::RuntimeErrorPattern("No Major.Minor.Patch elements found"),
    },
    Case {
        name: "isSemver",
        expr: r#"isSemver("1.2.3-beta.1+build.1")"#,
        want: Want::Value(r##"true"##),
    },
    Case {
        name: "isSemver_empty_false",
        expr: r#"isSemver("")"#,
        want: Want::Value(r##"false"##),
    },
    Case {
        name: "isSemver_v_prefix_false",
        expr: r#"isSemver("v1.0.0")"#,
        want: Want::Value(r##"false"##),
    },
    Case {
        name: "isSemver_v_leading_whitespace_false",
        expr: r#"isSemver(" 1.0.0")"#,
        want: Want::Value(r##"false"##),
    },
    Case {
        name: "isSemver_v_contains_whitespace_false",
        expr: r#"isSemver("1. 0.0")"#,
        want: Want::Value(r##"false"##),
    },
    Case {
        name: "isSemver_v_trailing_whitespace_false",
        expr: r#"isSemver("1.0.0 ")"#,
        want: Want::Value(r##"false"##),
    },
    Case {
        name: "isSemver_leading_zeros_false",
        expr: r#"isSemver("01.01.01")"#,
        want: Want::Value(r##"false"##),
    },
    Case {
        name: "isSemver_major_only_false",
        expr: r#"isSemver("1")"#,
        want: Want::Value(r##"false"##),
    },
    Case {
        name: "isSemver_major_minor_only_false",
        expr: r#"isSemver("1.1")"#,
        want: Want::Value(r##"false"##),
    },
    Case {
        name: "isSemver_empty_normalize_false",
        expr: r#"isSemver("", true)"#,
        want: Want::Value(r##"false"##),
    },
    Case {
        name: "isSemver_v_leading_whitespace_normalize_false",
        expr: r#"isSemver(" 1.0.0", true)"#,
        want: Want::Value(r##"false"##),
    },
    Case {
        name: "isSemver_v_contains_whitespace_normalize_false",
        expr: r#"isSemver("1. 0.0", true)"#,
        want: Want::Value(r##"false"##),
    },
    Case {
        name: "isSemver_v_trailing_whitespace_normalize_false",
        expr: r#"isSemver("1.0.0 ", true)"#,
        want: Want::Value(r##"false"##),
    },
    Case {
        name: "isSemver_v_prefix_normalize_true",
        expr: r#"isSemver("v1.0.0", true)"#,
        want: Want::Value(r##"true"##),
    },
    Case {
        name: "isSemver_leading_zeros_normalize_true",
        expr: r#"isSemver("01.01.01", true)"#,
        want: Want::Value(r##"true"##),
    },
    Case {
        name: "isSemver_major_only_normalize_true",
        expr: r#"isSemver("1", true)"#,
        want: Want::Value(r##"true"##),
    },
    Case {
        name: "isSemver_major_minor_only_normalize_true",
        expr: r#"isSemver("1.1", true)"#,
        want: Want::Value(r##"true"##),
    },
    Case {
        name: "isSemver_noOverload",
        expr: r#"isSemver([1, 2, 3])"#,
        want: Want::CompileError,
    },
    Case {
        name: "equality_normalize",
        expr: r#"semver("v01.01", true) == semver("1.1.0")"#,
        want: Want::Value(r##"true"##),
    },
    Case {
        name: "equality_reflexivity",
        expr: r#"semver("1.2.3") == semver("1.2.3")"#,
        want: Want::Value(r##"true"##),
    },
    Case {
        name: "inequality",
        expr: r#"semver("1.2.3") == semver("1.0.0")"#,
        want: Want::Value(r##"false"##),
    },
    Case {
        name: "semver_less",
        expr: r#"semver("1.0.0").isLessThan(semver("1.2.3"))"#,
        want: Want::Value(r##"true"##),
    },
    Case {
        name: "semver_less_false",
        expr: r#"semver("1.0.0").isLessThan(semver("1.0.0"))"#,
        want: Want::Value(r##"false"##),
    },
    Case {
        name: "semver_greater",
        expr: r#"semver("1.2.3").isGreaterThan(semver("1.0.0"))"#,
        want: Want::Value(r##"true"##),
    },
    Case {
        name: "semver_greater_false",
        expr: r#"semver("1.0.0").isGreaterThan(semver("1.0.0"))"#,
        want: Want::Value(r##"false"##),
    },
    Case {
        name: "compare_equal",
        expr: r#"semver("1.2.3").compareTo(semver("1.2.3"))"#,
        want: Want::Value(r##"0"##),
    },
    Case {
        name: "compare_less",
        expr: r#"semver("1.0.0").compareTo(semver("1.2.3"))"#,
        want: Want::Value(r##"-1"##),
    },
    Case {
        name: "compare_greater",
        expr: r#"semver("1.2.3").compareTo(semver("1.0.0"))"#,
        want: Want::Value(r##"1"##),
    },
    Case {
        name: "major",
        expr: r#"semver("1.2.3").major()"#,
        want: Want::Value(r##"1"##),
    },
    Case {
        name: "minor",
        expr: r#"semver("1.2.3").minor()"#,
        want: Want::Value(r##"2"##),
    },
    Case {
        name: "patch",
        expr: r#"semver("1.2.3").patch()"#,
        want: Want::Value(r##"3"##),
    },
];
