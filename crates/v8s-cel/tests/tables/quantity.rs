// Ported from staging/src/k8s.io/apiserver/pkg/cel/library/quantity_test.go (v1.38).
use crate::common::{Case, Want};

pub const CASES: &[Case] = &[
    Case {
        name: "parse",
        expr: r#"quantity("12Mi")"#,
        want: Want::Value(r##"quantity("12Mi")"##),
    },
    Case {
        name: "parseInvalidSuffix",
        expr: r#"quantity("10Mo")"#,
        want: Want::RuntimeErrorPattern("quantities must match the regular expression.*"),
    },
    Case {
        name: "parseInvalidSuffixPassesRegex",
        expr: r#"quantity("10Mm")"#,
        want: Want::RuntimeErrorPattern("unable to parse quantity's suffix"),
    },
    Case {
        name: "isQuantity",
        expr: r#"isQuantity("20")"#,
        want: Want::Value(r##"true"##),
    },
    Case {
        name: "isQuantity_megabytes",
        expr: r#"isQuantity("20M")"#,
        want: Want::Value(r##"true"##),
    },
    Case {
        name: "isQuantity_mebibytes",
        expr: r#"isQuantity("20Mi")"#,
        want: Want::Value(r##"true"##),
    },
    Case {
        name: "isQuantity_invalidSuffix",
        expr: r#"isQuantity("20Mo")"#,
        want: Want::Value(r##"false"##),
    },
    Case {
        name: "isQuantity_passingRegex",
        expr: r#"isQuantity("10Mm")"#,
        want: Want::Value(r##"false"##),
    },
    Case {
        name: "isQuantity_noOverload",
        expr: r#"isQuantity([1, 2, 3])"#,
        want: Want::CompileError,
    },
    Case {
        name: "equality_reflexivity",
        expr: r#"quantity("200M") == quantity("200M")"#,
        want: Want::Value(r##"true"##),
    },
    Case {
        name: "equality_symmetry",
        expr: r#"quantity("200M") == quantity("0.2G") && quantity("0.2G") == quantity("200M")"#,
        want: Want::Value(r##"true"##),
    },
    Case {
        name: "equality_transitivity",
        expr: r#"quantity("2M") == quantity("0.002G") && quantity("2000k") == quantity("2M") && quantity("0.002G") == quantity("2000k")"#,
        want: Want::Value(r##"true"##),
    },
    Case {
        name: "inequality",
        expr: r#"quantity("200M") == quantity("0.3G")"#,
        want: Want::Value(r##"false"##),
    },
    Case {
        name: "quantity_less",
        expr: r#"quantity("50M").isLessThan(quantity("50Mi"))"#,
        want: Want::Value(r##"true"##),
    },
    Case {
        name: "quantity_less_obvious",
        expr: r#"quantity("50M").isLessThan(quantity("100M"))"#,
        want: Want::Value(r##"true"##),
    },
    Case {
        name: "quantity_less_false",
        expr: r#"quantity("100M").isLessThan(quantity("50M"))"#,
        want: Want::Value(r##"false"##),
    },
    Case {
        name: "quantity_greater",
        expr: r#"quantity("50Mi").isGreaterThan(quantity("50M"))"#,
        want: Want::Value(r##"true"##),
    },
    Case {
        name: "quantity_greater_obvious",
        expr: r#"quantity("150Mi").isGreaterThan(quantity("100Mi"))"#,
        want: Want::Value(r##"true"##),
    },
    Case {
        name: "quantity_greater_false",
        expr: r#"quantity("50M").isGreaterThan(quantity("100M"))"#,
        want: Want::Value(r##"false"##),
    },
    Case {
        name: "compare_equal",
        expr: r#"quantity("200M").compareTo(quantity("0.2G"))"#,
        want: Want::Value(r##"0"##),
    },
    Case {
        name: "compare_less",
        expr: r#"quantity("50M").compareTo(quantity("50Mi"))"#,
        want: Want::Value(r##"-1"##),
    },
    Case {
        name: "compare_greater",
        expr: r#"quantity("50Mi").compareTo(quantity("50M"))"#,
        want: Want::Value(r##"1"##),
    },
    Case {
        name: "add_quantity",
        expr: r#"quantity("50k").add(quantity("20")) == quantity("50.02k")"#,
        want: Want::Value(r##"true"##),
    },
    Case {
        name: "add_int",
        expr: r#"quantity("50k").add(20).isLessThan(quantity("50020"))"#,
        want: Want::Value(r##"false"##),
    },
    Case {
        name: "sub_quantity",
        expr: r#"quantity("50k").sub(quantity("20")) == quantity("49.98k")"#,
        want: Want::Value(r##"true"##),
    },
    Case {
        name: "sub_int",
        expr: r#"quantity("50k").sub(20) == quantity("49980")"#,
        want: Want::Value(r##"true"##),
    },
    Case {
        name: "arith_chain_1",
        expr: r#"quantity("50k").add(20).sub(quantity("100k")).asInteger()"#,
        want: Want::Value(r##"-49980"##),
    },
    Case {
        name: "arith_chain",
        expr: r#"quantity("50k").add(20).sub(quantity("100k")).sub(-50000).asInteger()"#,
        want: Want::Value(r##"20"##),
    },
    Case {
        name: "as_integer",
        expr: r#"quantity("50k").asInteger()"#,
        want: Want::Value(r##"50000"##),
    },
    Case {
        name: "as_integer_error",
        expr: r#"quantity("9999999999999999999999999999999999999G").asInteger()"#,
        want: Want::RuntimeErrorPattern(r#"cannot convert value to integer"#),
    },
    Case {
        name: "is_integer",
        expr: r#"quantity("9999999999999999999999999999999999999G").isInteger()"#,
        want: Want::Value(r##"false"##),
    },
    Case {
        name: "is_integer",
        expr: r#"quantity("50").isInteger()"#,
        want: Want::Value(r##"true"##),
    },
    Case {
        name: "is_integer_max_int64",
        expr: r#"quantity("9223372036854775807").isInteger()"#,
        want: Want::Value(r##"true"##),
    },
    Case {
        name: "as_integer_max_int64",
        expr: r#"quantity("9223372036854775807").asInteger()"#,
        want: Want::Value(r##"9223372036854775807"##),
    },
    Case {
        name: "is_integer_min_int64",
        expr: r#"quantity("-9223372036854775808").isInteger()"#,
        want: Want::Value(r##"true"##),
    },
    Case {
        name: "as_integer_min_int64",
        expr: r#"quantity("-9223372036854775808").asInteger()"#,
        want: Want::Value(r##"-9223372036854775808"##),
    },
    Case {
        name: "is_integer_above_max_int64",
        expr: r#"quantity("9223372036854775808").isInteger()"#,
        want: Want::Value(r##"false"##),
    },
    Case {
        name: "as_integer_above_max_int64",
        expr: r#"quantity("9223372036854775808").asInteger()"#,
        want: Want::RuntimeErrorPattern(r#"cannot convert value to integer"#),
    },
    Case {
        name: "is_integer_below_min_int64",
        expr: r#"quantity("-9223372036854775809").isInteger()"#,
        want: Want::Value(r##"false"##),
    },
    Case {
        name: "is_quantity_above_max_int64",
        expr: r#"isQuantity("9223372036854775808")"#,
        want: Want::Value(r##"true"##),
    },
    Case {
        name: "is_integer_19_digits",
        expr: r#"quantity("1000000000000000000").isInteger()"#,
        want: Want::Value(r##"true"##),
    },
    Case {
        name: "as_integer_19_digits",
        expr: r#"quantity("1000000000000000000").asInteger()"#,
        want: Want::Value(r##"1000000000000000000"##),
    },
    Case {
        name: "as_float",
        expr: r#"quantity("50.703k").asApproximateFloat()"#,
        want: Want::Value(r##"50703.0"##),
    },
    Case {
        name: "add_does_not_mutate_receiver",
        expr: r#"[quantity("9999999999999999999999999999999999999")].all(x, x.add(quantity("1")).compareTo(x.add(quantity("2"))) == -1)"#,
        want: Want::Value(r##"true"##),
    },
    Case {
        name: "is_integer_after_less_than_dec",
        expr: r#"[quantity("1Gi")].all(x, x.isLessThan(quantity("1.5Gi")) && x.isInteger())"#,
        want: Want::Value(r##"true"##),
    },
    Case {
        name: "as_integer_after_less_than_dec",
        expr: r#"[quantity("1Gi")].all(x, x.isLessThan(quantity("1.5Gi")) && x.asInteger() == 1073741824)"#,
        want: Want::Value(r##"true"##),
    },
    Case {
        name: "is_integer_after_greater_than_dec",
        expr: r#"[quantity("1Gi")].all(x, x.isGreaterThan(quantity("0.5Gi")) && x.isInteger())"#,
        want: Want::Value(r##"true"##),
    },
    Case {
        name: "as_integer_after_greater_than_dec",
        expr: r#"[quantity("1Gi")].all(x, x.isGreaterThan(quantity("0.5Gi")) && x.asInteger() == 1073741824)"#,
        want: Want::Value(r##"true"##),
    },
    Case {
        name: "is_integer_after_compare_to_dec",
        expr: r#"[quantity("1Gi")].all(x, x.compareTo(quantity("1.5Gi")) == -1 && x.isInteger())"#,
        want: Want::Value(r##"true"##),
    },
    Case {
        name: "as_integer_after_compare_to_dec",
        expr: r#"[quantity("1Gi")].all(x, x.compareTo(quantity("1.5Gi")) == -1 && x.asInteger() == 1073741824)"#,
        want: Want::Value(r##"true"##),
    },
];
