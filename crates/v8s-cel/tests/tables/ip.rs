// Ported from staging/src/k8s.io/apiserver/pkg/cel/library/ip_test.go (v1.38).
use crate::common::{Case, Want};

pub const CASES: &[Case] = &[
    Case {
        name: "parse ipv4",
        expr: r#"ip("192.168.0.1")"#,
        want: Want::Value(r##"ip("192.168.0.1")"##),
    },
    Case {
        name: "parse invalid ipv4",
        expr: r#"ip("192.168.0.1.0")"#,
        want: Want::RuntimeError(
            "IP Address \"192.168.0.1.0\" parse error during conversion from string: ParseAddr(\"192.168.0.1.0\"): IPv4 address too long",
        ),
    },
    Case {
        name: "isIP valid ipv4",
        expr: r#"isIP("192.168.0.1")"#,
        want: Want::Value(r##"true"##),
    },
    Case {
        name: "isIP invalid ipv4",
        expr: r#"isIP("192.168.0.1.0")"#,
        want: Want::Value(r##"false"##),
    },
    Case {
        name: "ip.isCanonical valid ipv4",
        expr: r#"ip.isCanonical("127.0.0.1")"#,
        want: Want::Value(r##"true"##),
    },
    Case {
        name: "ip.isCanonical invalid ipv4",
        expr: r#"ip.isCanonical("127.0.0.1.0")"#,
        want: Want::RuntimeError(
            "IP Address \"127.0.0.1.0\" parse error during conversion from string: ParseAddr(\"127.0.0.1.0\"): IPv4 address too long",
        ),
    },
    Case {
        name: "ipv4 family",
        expr: r#"ip("192.168.0.1").family()"#,
        want: Want::Value(r##"4"##),
    },
    Case {
        name: "ipv4 isUnspecified true",
        expr: r#"ip("0.0.0.0").isUnspecified()"#,
        want: Want::Value(r##"true"##),
    },
    Case {
        name: "ipv4 isUnspecified false",
        expr: r#"ip("127.0.0.1").isUnspecified()"#,
        want: Want::Value(r##"false"##),
    },
    Case {
        name: "ipv4 isLoopback true",
        expr: r#"ip("127.0.0.1").isLoopback()"#,
        want: Want::Value(r##"true"##),
    },
    Case {
        name: "ipv4 isLoopback false",
        expr: r#"ip("1.2.3.4").isLoopback()"#,
        want: Want::Value(r##"false"##),
    },
    Case {
        name: "ipv4 isLinkLocalMulticast true",
        expr: r#"ip("224.0.0.1").isLinkLocalMulticast()"#,
        want: Want::Value(r##"true"##),
    },
    Case {
        name: "ipv4 isLinkLocalMulticast false",
        expr: r#"ip("224.0.1.1").isLinkLocalMulticast()"#,
        want: Want::Value(r##"false"##),
    },
    Case {
        name: "ipv4 isLinkLocalUnicast true",
        expr: r#"ip("169.254.169.254").isLinkLocalUnicast()"#,
        want: Want::Value(r##"true"##),
    },
    Case {
        name: "ipv4 isLinkLocalUnicast false",
        expr: r#"ip("192.168.0.1").isLinkLocalUnicast()"#,
        want: Want::Value(r##"false"##),
    },
    Case {
        name: "ipv4 isGlobalUnicast true",
        expr: r#"ip("192.168.0.1").isGlobalUnicast()"#,
        want: Want::Value(r##"true"##),
    },
    Case {
        name: "ipv4 isGlobalUnicast false",
        expr: r#"ip("255.255.255.255").isGlobalUnicast()"#,
        want: Want::Value(r##"false"##),
    },
    Case {
        name: "parse ipv6",
        expr: r#"ip("2001:db8::68")"#,
        want: Want::Value(r##"ip("2001:db8::68")"##),
    },
    Case {
        name: "parse invalid ipv6",
        expr: r#"ip("2001:db8:::68")"#,
        want: Want::RuntimeError(
            "IP Address \"2001:db8:::68\" parse error during conversion from string: ParseAddr(\"2001:db8:::68\"): each colon-separated field must have at least one digit (at \":68\")",
        ),
    },
    Case {
        name: "isIP valid ipv6",
        expr: r#"isIP("2001:db8::68")"#,
        want: Want::Value(r##"true"##),
    },
    Case {
        name: "isIP invalid ipv4",
        expr: r#"isIP("2001:db8:::68")"#,
        want: Want::Value(r##"false"##),
    },
    Case {
        name: "ip.isCanonical valid ipv6",
        expr: r#"ip.isCanonical("2001:db8::68")"#,
        want: Want::Value(r##"true"##),
    },
    Case {
        name: "ip.isCanonical non-canonical ipv6",
        expr: r#"ip.isCanonical("2001:DB8::68")"#,
        want: Want::Value(r##"false"##),
    },
    Case {
        name: "ip.isCanonical invalid ipv6",
        expr: r#"ip.isCanonical("2001:db8:::68")"#,
        want: Want::RuntimeError(
            "IP Address \"2001:db8:::68\" parse error during conversion from string: ParseAddr(\"2001:db8:::68\"): each colon-separated field must have at least one digit (at \":68\")",
        ),
    },
    Case {
        name: "ipv6 family",
        expr: r#"ip("2001:db8::68").family()"#,
        want: Want::Value(r##"6"##),
    },
    Case {
        name: "ipv6 isUnspecified true",
        expr: r#"ip("::").isUnspecified()"#,
        want: Want::Value(r##"true"##),
    },
    Case {
        name: "ipv6 isUnspecified false",
        expr: r#"ip("::1").isUnspecified()"#,
        want: Want::Value(r##"false"##),
    },
    Case {
        name: "ipv6 isLoopback true",
        expr: r#"ip("::1").isLoopback()"#,
        want: Want::Value(r##"true"##),
    },
    Case {
        name: "ipv6 isLoopback false",
        expr: r#"ip("2001:db8::abcd").isLoopback()"#,
        want: Want::Value(r##"false"##),
    },
    Case {
        name: "ipv6 isLinkLocalMulticast true",
        expr: r#"ip("ff02::1").isLinkLocalMulticast()"#,
        want: Want::Value(r##"true"##),
    },
    Case {
        name: "ipv6 isLinkLocalMulticast false",
        expr: r#"ip("fd00::1").isLinkLocalMulticast()"#,
        want: Want::Value(r##"false"##),
    },
    Case {
        name: "ipv6 isLinkLocalUnicast true",
        expr: r#"ip("fe80::1").isLinkLocalUnicast()"#,
        want: Want::Value(r##"true"##),
    },
    Case {
        name: "ipv6 isLinkLocalUnicast false",
        expr: r#"ip("fd80::1").isLinkLocalUnicast()"#,
        want: Want::Value(r##"false"##),
    },
    Case {
        name: "ipv6 isGlobalUnicast true",
        expr: r#"ip("2001:db8::abcd").isGlobalUnicast()"#,
        want: Want::Value(r##"true"##),
    },
    Case {
        name: "ipv6 isGlobalUnicast false",
        expr: r#"ip("ff00::1").isGlobalUnicast()"#,
        want: Want::Value(r##"false"##),
    },
    Case {
        name: "passing cidr into isIP returns compile error",
        expr: r#"isIP(cidr("192.168.0.0/24"))"#,
        want: Want::CompileError,
    },
    Case {
        name: "converting an IP address to a string",
        expr: r#"string(ip("192.168.0.1"))"#,
        want: Want::Value(r##""192.168.0.1""##),
    },
    Case {
        name: "type of IP is net.IP",
        expr: r#"type(ip("192.168.0.1")) == net.IP"#,
        want: Want::Value(r##"true"##),
    },
];
