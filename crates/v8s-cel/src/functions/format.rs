//! The Kubernetes named formats: `format.dns1123Label().validate(s)`.

use v8s_api::meta::validation::{
    is_label_value, is_qualified_name, name_is_dns_label, name_is_dns_subdomain,
    name_is_dns1035_label,
};

use super::{Cx, Function, new_list, string};
use crate::error::{EvalError, Result};
use crate::time::Timestamp;
use crate::value::Value;

/// A named string format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Dns1123Label,
    Dns1123Subdomain,
    Dns1035Label,
    QualifiedName,
    Dns1123LabelPrefix,
    Dns1123SubdomainPrefix,
    Dns1035LabelPrefix,
    LabelValue,
    Uri,
    Uuid,
    Byte,
    Date,
    Datetime,
}

const NAMES: [(&str, Format); 13] = [
    ("dns1123Label", Format::Dns1123Label),
    ("dns1123Subdomain", Format::Dns1123Subdomain),
    ("dns1035Label", Format::Dns1035Label),
    ("qualifiedName", Format::QualifiedName),
    ("dns1123LabelPrefix", Format::Dns1123LabelPrefix),
    ("dns1123SubdomainPrefix", Format::Dns1123SubdomainPrefix),
    ("dns1035LabelPrefix", Format::Dns1035LabelPrefix),
    ("labelValue", Format::LabelValue),
    ("uri", Format::Uri),
    ("uuid", Format::Uuid),
    ("byte", Format::Byte),
    ("date", Format::Date),
    ("datetime", Format::Datetime),
];

fn is_uuid(text: &str) -> bool {
    let bytes = text.as_bytes();
    let hyphenated = bytes.len() == 36
        && bytes.iter().enumerate().all(|(index, b)| match index {
            8 | 13 | 18 | 23 => *b == b'-',
            _ => b.is_ascii_hexdigit(),
        });
    hyphenated || bytes.len() == 32 && bytes.iter().all(u8::is_ascii_hexdigit)
}

fn is_date(text: &str) -> bool {
    text.len() == 10 && format!("{text}T00:00:00Z").parse::<Timestamp>().is_ok()
}

impl Format {
    /// The size upstream's cost model assumes for the format's regular expression.
    pub(crate) const fn max_regex_size(self) -> u64 {
        match self {
            Self::Dns1123Label | Self::Dns1035Label => 30,
            Self::Dns1123LabelPrefix | Self::Dns1035LabelPrefix => 30,
            Self::Dns1123Subdomain | Self::Dns1123SubdomainPrefix | Self::QualifiedName => 60,
            Self::LabelValue => 40,
            Self::Uri => 1103,
            Self::Uuid => 85,
            Self::Byte => 84,
            Self::Date | Self::Datetime => 71,
        }
    }

    fn validate(self, text: &str) -> Vec<String> {
        let one = |valid: bool, message: &str| {
            if valid {
                Vec::new()
            } else {
                vec![message.to_owned()]
            }
        };
        match self {
            Self::Dns1123Label => name_is_dns_label(text, false),
            Self::Dns1123Subdomain => name_is_dns_subdomain(text, false),
            Self::Dns1035Label => name_is_dns1035_label(text, false),
            Self::QualifiedName => is_qualified_name(text),
            Self::Dns1123LabelPrefix => name_is_dns_label(text, true),
            Self::Dns1123SubdomainPrefix => name_is_dns_subdomain(text, true),
            Self::Dns1035LabelPrefix => name_is_dns1035_label(text, true),
            Self::LabelValue => is_label_value(text),
            Self::Uri => super::url::Url::parse_request_uri(text)
                .err()
                .into_iter()
                .collect(),
            Self::Uuid => one(is_uuid(text), "does not match the UUID format"),
            Self::Byte => one(super::base64_decode(text).is_some(), "invalid base64"),
            Self::Date => one(is_date(text), "invalid date"),
            Self::Datetime => one(text.parse::<Timestamp>().is_ok(), "invalid datetime"),
        }
    }
}

fn named(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    let name = string(&args[0])?;
    Ok(NAMES
        .iter()
        .find(|(known, _)| *known == name)
        .map_or(Value::Optional(None), |(_, format)| {
            Value::some(Value::Format(*format))
        }))
}

fn validate(cx: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    let Value::Format(format) = &args[0] else {
        return Err(EvalError::NoOverload);
    };
    let problems = format.validate(string(&args[1])?);
    if problems.is_empty() {
        return Ok(Value::Optional(None));
    }
    new_list(cx, problems.into_iter().map(Value::string).collect()).map(Value::some)
}

macro_rules! constructors {
    ($($function:ident $name:literal $format:ident,)*) => {
        $(fn $function(_: &mut Cx<'_, '_>, _: &[Value]) -> Result {
            Ok(Value::Format(Format::$format))
        })*
        pub(crate) const FUNCTIONS: &[Function] = &[
            Function::global("format.named", 1..=1, named),
            Function::member("validate", 2..=2, validate),
            $(Function::global(concat!("format.", $name), 0..=0, $function),)*
        ];
    };
}

constructors! {
    dns1123_label "dns1123Label" Dns1123Label,
    dns1123_subdomain "dns1123Subdomain" Dns1123Subdomain,
    dns1035_label "dns1035Label" Dns1035Label,
    qualified_name "qualifiedName" QualifiedName,
    dns1123_label_prefix "dns1123LabelPrefix" Dns1123LabelPrefix,
    dns1123_subdomain_prefix "dns1123SubdomainPrefix" Dns1123SubdomainPrefix,
    dns1035_label_prefix "dns1035LabelPrefix" Dns1035LabelPrefix,
    label_value "labelValue" LabelValue,
    uri "uri" Uri,
    uuid "uuid" Uuid,
    byte "byte" Byte,
    date "date" Date,
    datetime "datetime" Datetime,
}
