// Ported from staging/src/k8s.io/apiserver/pkg/cel/library/format_test.go (v1.38).
use crate::common::{Case, Want};

pub const CASES: &[Case] = &[
    Case {
        name: "example_usage_dns1123Label",
        expr: r#"format.dns1123Label().validate("my-label-name")"#,
        want: Want::Value(r##"optional.none()"##),
    },
    Case {
        name: "example_usage_dns1123Subdomain",
        expr: r#"format.dns1123Subdomain().validate("apiextensions.k8s.io")"#,
        want: Want::Value(r##"optional.none()"##),
    },
    Case {
        name: "example_usage_qualifiedName",
        expr: r#"format.qualifiedName().validate("apiextensions.k8s.io/v1beta1")"#,
        want: Want::Value(r##"optional.none()"##),
    },
    Case {
        name: "example_usage_dns1123LabelPrefix",
        expr: r#"format.dns1123LabelPrefix().validate("my-label-prefix-")"#,
        want: Want::Value(r##"optional.none()"##),
    },
    Case {
        name: "example_usage_dns1123SubdomainPrefix",
        expr: r#"format.dns1123SubdomainPrefix().validate("mysubdomain.prefix.-")"#,
        want: Want::Value(r##"optional.none()"##),
    },
    Case {
        name: "example_usage_dns1035LabelPrefix",
        expr: r#"format.dns1035LabelPrefix().validate("my-label-prefix-")"#,
        want: Want::Value(r##"optional.none()"##),
    },
    Case {
        name: "example_usage_uri",
        expr: r#"format.uri().validate("http://example.com")"#,
        want: Want::Value(r##"optional.none()"##),
    },
    Case {
        name: "example_usage_uuid",
        expr: r#"format.uuid().validate("123e4567-e89b-12d3-a456-426614174000")"#,
        want: Want::Value(r##"optional.none()"##),
    },
    Case {
        name: "example_usage_byte",
        expr: r#"format.byte().validate("aGVsbG8=")"#,
        want: Want::Value(r##"optional.none()"##),
    },
    Case {
        name: "example_usage_date",
        expr: r#"format.date().validate("2021-01-01")"#,
        want: Want::Value(r##"optional.none()"##),
    },
    Case {
        name: "example_usage_datetime",
        expr: r#"format.datetime().validate("2021-01-01T00:00:00Z")"#,
        want: Want::Value(r##"optional.none()"##),
    },
    Case {
        name: "dns1123Label",
        expr: r#"format.dns1123Label().validate("contains a space")"#,
        want: Want::Value(
            r##"optional.of(["a lowercase RFC 1123 label must consist of lower case alphanumeric characters or '-', and must start and end with an alphanumeric character (e.g. 'my-name',  or '123-abc', regex used for validation is '[a-z0-9]([-a-z0-9]*[a-z0-9])?')"])"##,
        ),
    },
    Case {
        name: "dns1123Subdomain",
        expr: r#"format.dns1123Subdomain().validate("contains a space")"#,
        want: Want::Value(
            r##"optional.of(["a lowercase RFC 1123 subdomain must consist of lower case alphanumeric characters, '-' or '.', and must start and end with an alphanumeric character (e.g. 'example.com', regex used for validation is '[a-z0-9]([-a-z0-9]*[a-z0-9])?(\\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*')"])"##,
        ),
    },
    Case {
        name: "dns1035Label",
        expr: r#"format.dns1035Label().validate("contains a space")"#,
        want: Want::Value(
            r##"optional.of(["a DNS-1035 label must consist of lower case alphanumeric characters or '-', start with an alphabetic character, and end with an alphanumeric character (e.g. 'my-name',  or 'abc-123', regex used for validation is '[a-z]([-a-z0-9]*[a-z0-9])?')"])"##,
        ),
    },
    Case {
        name: "qualifiedName",
        expr: r#"format.qualifiedName().validate("contains a space")"#,
        want: Want::Value(
            r##"optional.of(["name part must consist of alphanumeric characters, '-', '_' or '.', and must start and end with an alphanumeric character (e.g. 'MyName',  or 'my.name',  or '123-abc', regex used for validation is '([A-Za-z0-9][-A-Za-z0-9_.]*)?[A-Za-z0-9]')"])"##,
        ),
    },
    Case {
        name: "dns1123LabelPrefix",
        expr: r#"format.dns1123LabelPrefix().validate("contains a space-")"#,
        want: Want::Value(
            r##"optional.of(["a lowercase RFC 1123 label must consist of lower case alphanumeric characters or '-', and must start and end with an alphanumeric character (e.g. 'my-name',  or '123-abc', regex used for validation is '[a-z0-9]([-a-z0-9]*[a-z0-9])?')"])"##,
        ),
    },
    Case {
        name: "dns1123SubdomainPrefix",
        expr: r#"format.dns1123SubdomainPrefix().validate("contains a space-")"#,
        want: Want::Value(
            r##"optional.of(["a lowercase RFC 1123 subdomain must consist of lower case alphanumeric characters, '-' or '.', and must start and end with an alphanumeric character (e.g. 'example.com', regex used for validation is '[a-z0-9]([-a-z0-9]*[a-z0-9])?(\\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*')"])"##,
        ),
    },
    Case {
        name: "dns1035LabelPrefix",
        expr: r#"format.dns1035LabelPrefix().validate("contains a space-")"#,
        want: Want::Value(
            r##"optional.of(["a DNS-1035 label must consist of lower case alphanumeric characters or '-', start with an alphabetic character, and end with an alphanumeric character (e.g. 'my-name',  or 'abc-123', regex used for validation is '[a-z]([-a-z0-9]*[a-z0-9])?')"])"##,
        ),
    },
    Case {
        name: "dns1123Label_Success",
        expr: r#"format.dns1123Label().validate("my-label-name")"#,
        want: Want::Value(r##"optional.none()"##),
    },
    Case {
        name: "dns1123Subdomain_Success",
        expr: r#"format.dns1123Subdomain().validate("example.com")"#,
        want: Want::Value(r##"optional.none()"##),
    },
    Case {
        name: "dns1035Label_Success",
        expr: r#"format.dns1035Label().validate("my-label-name")"#,
        want: Want::Value(r##"optional.none()"##),
    },
    Case {
        name: "qualifiedName_Success",
        expr: r#"format.qualifiedName().validate("my.name")"#,
        want: Want::Value(r##"optional.none()"##),
    },
    Case {
        name: "byte_success",
        expr: r#"format.byte().validate("aGVsbG8=")"#,
        want: Want::Value(r##"optional.none()"##),
    },
    Case {
        name: "byte_failure",
        expr: r#"format.byte().validate("aGVsbG8")"#,
        want: Want::Value(r##"optional.of(["invalid base64"])"##),
    },
    Case {
        name: "date_success",
        expr: r#"format.date().validate("2020-01-01")"#,
        want: Want::Value(r##"optional.none()"##),
    },
    Case {
        name: "date_failure",
        expr: r#"format.date().validate("2020-01-32")"#,
        want: Want::Value(r##"optional.of(["invalid date"])"##),
    },
    Case {
        name: "datetime_success",
        expr: r#"format.datetime().validate("2020-01-01T00:00:00Z")"#,
        want: Want::Value(r##"optional.none()"##),
    },
    Case {
        name: "datetime_failure",
        expr: r#"format.datetime().validate("2020-01-32T00:00:00Z")"#,
        want: Want::Value(r##"optional.of(["invalid datetime"])"##),
    },
    Case {
        name: "unknown_format",
        expr: r#"format.named("unknown").hasValue()"#,
        want: Want::Value(r##"false"##),
    },
    Case {
        name: "labelValue_success",
        expr: r#"format.labelValue().validate("my-cool-label-Value")"#,
        want: Want::Value(r##"optional.none()"##),
    },
    Case {
        name: "labelValue_failure",
        expr: r#"format.labelValue().validate("my-cool-label-Value!!\n\n!!!")"#,
        want: Want::Value(
            r##"optional.of(["a valid label must be an empty string or consist of alphanumeric characters, '-', '_' or '.', and must start and end with an alphanumeric character (e.g. 'MyValue',  or 'my_value',  or '12345', regex used for validation is '(([A-Za-z0-9][-A-Za-z0-9_.]*)?[A-Za-z0-9])?')"])"##,
        ),
    },
];
