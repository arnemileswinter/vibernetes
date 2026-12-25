// Ported from staging/src/k8s.io/apiserver/pkg/cel/library/cidr_test.go (v1.38).
use crate::common::{Case, Want};

pub const CASES: &[Case] = &[
    Case {
        name: "parse ipv4",
        expr: r#"cidr("192.168.0.0/24")"#,
        want: Want::Value(r##"cidr("192.168.0.0/24")"##),
    },
    Case {
        name: "parse ipv4 ifaddr",
        expr: r#"cidr("192.168.0.1/24")"#,
        want: Want::Value(r##"cidr("192.168.0.1/24")"##),
    },
    Case {
        name: "parse invalid ipv4",
        expr: r#"cidr("192.168.0.0/")"#,
        want: Want::RuntimeError(
            "network address parse error during conversion from string: network address parse error during conversion from string: netip.ParsePrefix(\"192.168.0.0/\"): bad bits after slash: \"\"",
        ),
    },
    Case {
        name: "contains IP ipv4 (IP)",
        expr: r#"cidr("192.168.0.0/24").containsIP(ip("192.168.0.1"))"#,
        want: Want::Value(r##"true"##),
    },
    Case {
        name: "does not contain IP ipv4 (IP)",
        expr: r#"cidr("192.168.0.0/24").containsIP(ip("192.168.1.1"))"#,
        want: Want::Value(r##"false"##),
    },
    Case {
        name: "contains IP ipv4 (string)",
        expr: r#"cidr("192.168.0.0/24").containsIP("192.168.0.1")"#,
        want: Want::Value(r##"true"##),
    },
    Case {
        name: "does not contain IP ipv4 (string)",
        expr: r#"cidr("192.168.0.0/24").containsIP("192.168.1.1")"#,
        want: Want::Value(r##"false"##),
    },
    Case {
        name: "contains CIDR ipv4 (CIDR)",
        expr: r#"cidr("192.168.0.0/24").containsCIDR(cidr("192.168.0.0/25"))"#,
        want: Want::Value(r##"true"##),
    },
    Case {
        name: "contains CIDR ipv4 (CIDR) (/32)",
        expr: r#"cidr("192.168.0.0/24").containsCIDR(cidr("192.168.0.1/32"))"#,
        want: Want::Value(r##"true"##),
    },
    Case {
        name: "does not contain IP ipv4 (CIDR)",
        expr: r#"cidr("192.168.0.0/24").containsCIDR(cidr("192.168.0.0/23"))"#,
        want: Want::Value(r##"false"##),
    },
    Case {
        name: "does not contain IP ipv4 (CIDR) (/32)",
        expr: r#"cidr("192.168.0.0/24").containsCIDR(cidr("192.169.0.1/32"))"#,
        want: Want::Value(r##"false"##),
    },
    Case {
        name: "contains CIDR ipv4 (string)",
        expr: r#"cidr("192.168.0.0/24").containsCIDR("192.168.0.0/25")"#,
        want: Want::Value(r##"true"##),
    },
    Case {
        name: "does not contain CIDR ipv4 (string)",
        expr: r#"cidr("192.168.0.0/24").containsCIDR("192.168.0.0/23")"#,
        want: Want::Value(r##"false"##),
    },
    Case {
        name: "returns IP ipv4",
        expr: r#"cidr("192.168.0.0/24").ip()"#,
        want: Want::Value(r##"ip("192.168.0.0")"##),
    },
    Case {
        name: "ipv4 mask isMask",
        expr: r#"cidr("192.168.0.0/24").isMask()"#,
        want: Want::Value(r##"true"##),
    },
    Case {
        name: "ipv4 mask can be masked",
        expr: r#"cidr("192.168.0.0/24").masked()"#,
        want: Want::Value(r##"cidr("192.168.0.0/24")"##),
    },
    Case {
        name: "ipv4 mask masks to itself",
        expr: r#"cidr("192.168.0.0/24").masked() == cidr("192.168.0.0/24")"#,
        want: Want::Value(r##"true"##),
    },
    Case {
        name: "ipv4 address !isMask",
        expr: r#"cidr("192.168.0.1/24").isMask()"#,
        want: Want::Value(r##"false"##),
    },
    Case {
        name: "ipv4 address can be masked",
        expr: r#"cidr("192.168.0.1/24").masked()"#,
        want: Want::Value(r##"cidr("192.168.0.0/24")"##),
    },
    Case {
        name: "ipv4 address does not mask to itself",
        expr: r#"cidr("192.168.0.1/24").masked() == cidr("192.168.0.1/24")"#,
        want: Want::Value(r##"false"##),
    },
    Case {
        name: "returns prefix length ipv4",
        expr: r#"cidr("192.168.0.0/24").prefixLength()"#,
        want: Want::Value(r##"24"##),
    },
    Case {
        name: "parse ipv6",
        expr: r#"cidr("2001:db8::/32")"#,
        want: Want::Value(r##"cidr("2001:db8::/32")"##),
    },
    Case {
        name: "parse ipv6 ifaddr",
        expr: r#"cidr("2001:db8::1/32")"#,
        want: Want::Value(r##"cidr("2001:db8::1/32")"##),
    },
    Case {
        name: "parse invalid ipv6",
        expr: r#"cidr("2001:db8::/")"#,
        want: Want::RuntimeError(
            "network address parse error during conversion from string: network address parse error during conversion from string: netip.ParsePrefix(\"2001:db8::/\"): bad bits after slash: \"\"",
        ),
    },
    Case {
        name: "contains IP ipv6 (IP)",
        expr: r#"cidr("2001:db8::/32").containsIP(ip("2001:db8::1"))"#,
        want: Want::Value(r##"true"##),
    },
    Case {
        name: "does not contain IP ipv6 (IP)",
        expr: r#"cidr("2001:db8::/32").containsIP(ip("2001:dc8::1"))"#,
        want: Want::Value(r##"false"##),
    },
    Case {
        name: "contains IP ipv6 (string)",
        expr: r#"cidr("2001:db8::/32").containsIP("2001:db8::1")"#,
        want: Want::Value(r##"true"##),
    },
    Case {
        name: "does not contain IP ipv6 (string)",
        expr: r#"cidr("2001:db8::/32").containsIP("2001:dc8::1")"#,
        want: Want::Value(r##"false"##),
    },
    Case {
        name: "contains CIDR ipv6 (CIDR)",
        expr: r#"cidr("2001:db8::/32").containsCIDR(cidr("2001:db8::/33"))"#,
        want: Want::Value(r##"true"##),
    },
    Case {
        name: "does not contain IP ipv6 (CIDR)",
        expr: r#"cidr("2001:db8::/32").containsCIDR(cidr("2001:db8::/31"))"#,
        want: Want::Value(r##"false"##),
    },
    Case {
        name: "contains CIDR ipv6 (string)",
        expr: r#"cidr("2001:db8::/32").containsCIDR("2001:db8::/33")"#,
        want: Want::Value(r##"true"##),
    },
    Case {
        name: "does not contain CIDR ipv6 (string)",
        expr: r#"cidr("2001:db8::/32").containsCIDR("2001:db8::/31")"#,
        want: Want::Value(r##"false"##),
    },
    Case {
        name: "returns IP ipv6",
        expr: r#"cidr("2001:db8::/32").ip()"#,
        want: Want::Value(r##"ip("2001:db8::")"##),
    },
    Case {
        name: "ipv6 mask isMask",
        expr: r#"cidr("2001:db8::/32").isMask()"#,
        want: Want::Value(r##"true"##),
    },
    Case {
        name: "ipv6 mask can be masked",
        expr: r#"cidr("2001:db8::/32").masked()"#,
        want: Want::Value(r##"cidr("2001:db8::/32")"##),
    },
    Case {
        name: "ipv6 mask masks to itself",
        expr: r#"cidr("2001:db8::/32").masked() == cidr("2001:db8::/32")"#,
        want: Want::Value(r##"true"##),
    },
    Case {
        name: "ipv6 address !isMask",
        expr: r#"cidr("2001:db8:1::/32").isMask()"#,
        want: Want::Value(r##"false"##),
    },
    Case {
        name: "ipv6 address can be masked",
        expr: r#"cidr("2001:db8:1::/32").masked()"#,
        want: Want::Value(r##"cidr("2001:db8::/32")"##),
    },
    Case {
        name: "ipv6 address does not mask to itself",
        expr: r#"cidr("2001:db8:1::/32").masked() == cidr("2001:db8:1::/32")"#,
        want: Want::Value(r##"false"##),
    },
    Case {
        name: "returns prefix length ipv6",
        expr: r#"cidr("2001:db8::/32").prefixLength()"#,
        want: Want::Value(r##"32"##),
    },
    Case {
        name: "ipv6 CIDR isCIDR",
        expr: r#"isCIDR("2001:db8::/32")"#,
        want: Want::Value(r##"true"##),
    },
    Case {
        name: "ipv6 ifaddr isCIDR",
        expr: r#"isCIDR("2001:db8::1/32")"#,
        want: Want::Value(r##"true"##),
    },
    Case {
        name: "cidr(ipv6IfAddr).masked() == cidr(ipv6CIDR)",
        expr: r#"cidr("2001:db8::1/32").masked() == cidr("2001:db8::/32")"#,
        want: Want::Value(r##"true"##),
    },
    Case {
        name: "converting a CIDR to a string",
        expr: r#"string(cidr("192.168.0.0/24"))"#,
        want: Want::Value(r##""192.168.0.0/24""##),
    },
    Case {
        name: "type of CIDR is net.CIDR",
        expr: r#"type(cidr("192.168.0.0/24")) == net.CIDR"#,
        want: Want::Value(r##"true"##),
    },
];
