//! The messages of `OpenAPIv2.proto` and what each of them is made from.

use serde_json::Value;

use super::{Choice, Kind, Message, Names};

fn parameter_or_reference(value: &Value) -> Option<Choice> {
    if value.get("$ref").is_some() {
        return Some((&[2], &JSON_REFERENCE));
    }
    Some(match value.get("in")?.as_str()? {
        "body" => (&[1, 1], &BODY_PARAMETER),
        "header" => (&[1, 2, 1], &HEADER_PARAMETER_SUB_SCHEMA),
        "formData" => (&[1, 2, 2], &FORM_DATA_PARAMETER_SUB_SCHEMA),
        "query" => (&[1, 2, 3], &QUERY_PARAMETER_SUB_SCHEMA),
        "path" => (&[1, 2, 4], &PATH_PARAMETER_SUB_SCHEMA),
        _ => return None,
    })
}

/// A parameter where no reference may stand, which has a wrapper less.
fn parameter(value: &Value) -> Option<Choice> {
    match parameter_or_reference(value)? {
        ([1, path @ ..], message) => Some((path, message)),
        _ => None,
    }
}

fn response_or_reference(value: &Value) -> Option<Choice> {
    Some(match value.get("$ref") {
        Some(_) => (&[2], &JSON_REFERENCE),
        None => (&[1], &RESPONSE),
    })
}

fn schema_or_file(value: &Value) -> Option<Choice> {
    Some(match value.get("type").and_then(Value::as_str) {
        Some("file") => (&[2], &FILE_SCHEMA),
        _ => (&[1], &SCHEMA),
    })
}

fn security(value: &Value) -> Option<Choice> {
    let text = |key| value.get(key).and_then(Value::as_str);
    Some(match (text("type")?, text("flow")) {
        ("basic", _) => (&[1], &BASIC_AUTHENTICATION_SECURITY),
        ("apiKey", _) => (&[2], &API_KEY_SECURITY),
        ("oauth2", Some("implicit")) => (&[3], &OAUTH2_IMPLICIT_SECURITY),
        ("oauth2", Some("password")) => (&[4], &OAUTH2_PASSWORD_SECURITY),
        ("oauth2", Some("application")) => (&[5], &OAUTH2_APPLICATION_SECURITY),
        ("oauth2", Some("accessCode")) => (&[6], &OAUTH2_ACCESS_CODE_SECURITY),
        _ => return None,
    })
}

static API_KEY_SECURITY: Message = Message {
    fields: &[
        ("type", 1, Kind::Text),
        ("name", 2, Kind::Text),
        ("in", 3, Kind::Text),
        ("description", 4, Kind::Text),
    ],
    named: &[(Names::Extensions, 5, Kind::Any)],
};

static BASIC_AUTHENTICATION_SECURITY: Message = Message {
    fields: &[("type", 1, Kind::Text), ("description", 2, Kind::Text)],
    named: &[(Names::Extensions, 3, Kind::Any)],
};

static BODY_PARAMETER: Message = Message {
    fields: &[
        ("description", 1, Kind::Text),
        ("name", 2, Kind::Text),
        ("in", 3, Kind::Text),
        ("required", 4, Kind::Flag),
        ("schema", 5, Kind::One(&SCHEMA)),
    ],
    named: &[(Names::Extensions, 6, Kind::Any)],
};

static CONTACT: Message = Message {
    fields: &[
        ("name", 1, Kind::Text),
        ("url", 2, Kind::Text),
        ("email", 3, Kind::Text),
    ],
    named: &[(Names::Extensions, 4, Kind::Any)],
};

static DEFINITIONS: Message = Message {
    fields: &[],
    named: &[(Names::All, 1, Kind::One(&SCHEMA))],
};

pub(super) static DOCUMENT: Message = Message {
    fields: &[
        ("swagger", 1, Kind::Text),
        ("info", 2, Kind::One(&INFO)),
        ("host", 3, Kind::Text),
        ("basePath", 4, Kind::Text),
        ("schemes", 5, Kind::Texts),
        ("consumes", 6, Kind::Texts),
        ("produces", 7, Kind::Texts),
        ("paths", 8, Kind::One(&PATHS)),
        ("definitions", 9, Kind::One(&DEFINITIONS)),
        ("parameters", 10, Kind::One(&PARAMETER_DEFINITIONS)),
        ("responses", 11, Kind::One(&RESPONSE_DEFINITIONS)),
        ("security", 12, Kind::Many(&SECURITY_REQUIREMENT)),
        ("securityDefinitions", 13, Kind::One(&SECURITY_DEFINITIONS)),
        ("tags", 14, Kind::Many(&TAG)),
        ("externalDocs", 15, Kind::One(&EXTERNAL_DOCS)),
    ],
    named: &[(Names::Extensions, 16, Kind::Any)],
};

static EXAMPLES: Message = Message {
    fields: &[],
    named: &[(Names::All, 1, Kind::Any)],
};

static EXTERNAL_DOCS: Message = Message {
    fields: &[("description", 1, Kind::Text), ("url", 2, Kind::Text)],
    named: &[(Names::Extensions, 3, Kind::Any)],
};

static FILE_SCHEMA: Message = Message {
    fields: &[
        ("format", 1, Kind::Text),
        ("title", 2, Kind::Text),
        ("description", 3, Kind::Text),
        ("default", 4, Kind::Any),
        ("required", 5, Kind::Texts),
        ("type", 6, Kind::Text),
        ("readOnly", 7, Kind::Flag),
        ("externalDocs", 8, Kind::One(&EXTERNAL_DOCS)),
        ("example", 9, Kind::Any),
    ],
    named: &[(Names::Extensions, 10, Kind::Any)],
};

static FORM_DATA_PARAMETER_SUB_SCHEMA: Message = Message {
    fields: &[
        ("required", 1, Kind::Flag),
        ("in", 2, Kind::Text),
        ("description", 3, Kind::Text),
        ("name", 4, Kind::Text),
        ("allowEmptyValue", 5, Kind::Flag),
        ("type", 6, Kind::Text),
        ("format", 7, Kind::Text),
        ("items", 8, Kind::One(&PRIMITIVES_ITEMS)),
        ("collectionFormat", 9, Kind::Text),
        ("default", 10, Kind::Any),
        ("maximum", 11, Kind::Number),
        ("exclusiveMaximum", 12, Kind::Flag),
        ("minimum", 13, Kind::Number),
        ("exclusiveMinimum", 14, Kind::Flag),
        ("maxLength", 15, Kind::Integer),
        ("minLength", 16, Kind::Integer),
        ("pattern", 17, Kind::Text),
        ("maxItems", 18, Kind::Integer),
        ("minItems", 19, Kind::Integer),
        ("uniqueItems", 20, Kind::Flag),
        ("enum", 21, Kind::Anys),
        ("multipleOf", 22, Kind::Number),
    ],
    named: &[(Names::Extensions, 23, Kind::Any)],
};

static HEADER: Message = Message {
    fields: &[
        ("type", 1, Kind::Text),
        ("format", 2, Kind::Text),
        ("items", 3, Kind::One(&PRIMITIVES_ITEMS)),
        ("collectionFormat", 4, Kind::Text),
        ("default", 5, Kind::Any),
        ("maximum", 6, Kind::Number),
        ("exclusiveMaximum", 7, Kind::Flag),
        ("minimum", 8, Kind::Number),
        ("exclusiveMinimum", 9, Kind::Flag),
        ("maxLength", 10, Kind::Integer),
        ("minLength", 11, Kind::Integer),
        ("pattern", 12, Kind::Text),
        ("maxItems", 13, Kind::Integer),
        ("minItems", 14, Kind::Integer),
        ("uniqueItems", 15, Kind::Flag),
        ("enum", 16, Kind::Anys),
        ("multipleOf", 17, Kind::Number),
        ("description", 18, Kind::Text),
    ],
    named: &[(Names::Extensions, 19, Kind::Any)],
};

static HEADER_PARAMETER_SUB_SCHEMA: Message = Message {
    fields: &[
        ("required", 1, Kind::Flag),
        ("in", 2, Kind::Text),
        ("description", 3, Kind::Text),
        ("name", 4, Kind::Text),
        ("type", 5, Kind::Text),
        ("format", 6, Kind::Text),
        ("items", 7, Kind::One(&PRIMITIVES_ITEMS)),
        ("collectionFormat", 8, Kind::Text),
        ("default", 9, Kind::Any),
        ("maximum", 10, Kind::Number),
        ("exclusiveMaximum", 11, Kind::Flag),
        ("minimum", 12, Kind::Number),
        ("exclusiveMinimum", 13, Kind::Flag),
        ("maxLength", 14, Kind::Integer),
        ("minLength", 15, Kind::Integer),
        ("pattern", 16, Kind::Text),
        ("maxItems", 17, Kind::Integer),
        ("minItems", 18, Kind::Integer),
        ("uniqueItems", 19, Kind::Flag),
        ("enum", 20, Kind::Anys),
        ("multipleOf", 21, Kind::Number),
    ],
    named: &[(Names::Extensions, 22, Kind::Any)],
};

static HEADERS: Message = Message {
    fields: &[],
    named: &[(Names::All, 1, Kind::One(&HEADER))],
};

static INFO: Message = Message {
    fields: &[
        ("title", 1, Kind::Text),
        ("version", 2, Kind::Text),
        ("description", 3, Kind::Text),
        ("termsOfService", 4, Kind::Text),
        ("contact", 5, Kind::One(&CONTACT)),
        ("license", 6, Kind::One(&LICENSE)),
    ],
    named: &[(Names::Extensions, 7, Kind::Any)],
};

static JSON_REFERENCE: Message = Message {
    fields: &[("$ref", 1, Kind::Text), ("description", 2, Kind::Text)],
    named: &[],
};

static LICENSE: Message = Message {
    fields: &[("name", 1, Kind::Text), ("url", 2, Kind::Text)],
    named: &[(Names::Extensions, 3, Kind::Any)],
};

static OAUTH2_ACCESS_CODE_SECURITY: Message = Message {
    fields: &[
        ("type", 1, Kind::Text),
        ("flow", 2, Kind::Text),
        ("scopes", 3, Kind::One(&OAUTH2_SCOPES)),
        ("authorizationUrl", 4, Kind::Text),
        ("tokenUrl", 5, Kind::Text),
        ("description", 6, Kind::Text),
    ],
    named: &[(Names::Extensions, 7, Kind::Any)],
};

static OAUTH2_APPLICATION_SECURITY: Message = Message {
    fields: &[
        ("type", 1, Kind::Text),
        ("flow", 2, Kind::Text),
        ("scopes", 3, Kind::One(&OAUTH2_SCOPES)),
        ("tokenUrl", 4, Kind::Text),
        ("description", 5, Kind::Text),
    ],
    named: &[(Names::Extensions, 6, Kind::Any)],
};

static OAUTH2_IMPLICIT_SECURITY: Message = Message {
    fields: &[
        ("type", 1, Kind::Text),
        ("flow", 2, Kind::Text),
        ("scopes", 3, Kind::One(&OAUTH2_SCOPES)),
        ("authorizationUrl", 4, Kind::Text),
        ("description", 5, Kind::Text),
    ],
    named: &[(Names::Extensions, 6, Kind::Any)],
};

static OAUTH2_PASSWORD_SECURITY: Message = Message {
    fields: &[
        ("type", 1, Kind::Text),
        ("flow", 2, Kind::Text),
        ("scopes", 3, Kind::One(&OAUTH2_SCOPES)),
        ("tokenUrl", 4, Kind::Text),
        ("description", 5, Kind::Text),
    ],
    named: &[(Names::Extensions, 6, Kind::Any)],
};

static OAUTH2_SCOPES: Message = Message {
    fields: &[],
    named: &[(Names::All, 1, Kind::Text)],
};

static OPERATION: Message = Message {
    fields: &[
        ("tags", 1, Kind::Texts),
        ("summary", 2, Kind::Text),
        ("description", 3, Kind::Text),
        ("externalDocs", 4, Kind::One(&EXTERNAL_DOCS)),
        ("operationId", 5, Kind::Text),
        ("produces", 6, Kind::Texts),
        ("consumes", 7, Kind::Texts),
        ("parameters", 8, Kind::Choices(parameter_or_reference)),
        ("responses", 9, Kind::One(&RESPONSES)),
        ("schemes", 10, Kind::Texts),
        ("deprecated", 11, Kind::Flag),
        ("security", 12, Kind::Many(&SECURITY_REQUIREMENT)),
    ],
    named: &[(Names::Extensions, 13, Kind::Any)],
};

static PARAMETER_DEFINITIONS: Message = Message {
    fields: &[],
    named: &[(Names::All, 1, Kind::Choice(parameter))],
};

static PATH_ITEM: Message = Message {
    fields: &[
        ("$ref", 1, Kind::Text),
        ("get", 2, Kind::One(&OPERATION)),
        ("put", 3, Kind::One(&OPERATION)),
        ("post", 4, Kind::One(&OPERATION)),
        ("delete", 5, Kind::One(&OPERATION)),
        ("options", 6, Kind::One(&OPERATION)),
        ("head", 7, Kind::One(&OPERATION)),
        ("patch", 8, Kind::One(&OPERATION)),
        ("parameters", 9, Kind::Choices(parameter_or_reference)),
    ],
    named: &[(Names::Extensions, 10, Kind::Any)],
};

static PATH_PARAMETER_SUB_SCHEMA: Message = Message {
    fields: &[
        ("required", 1, Kind::Flag),
        ("in", 2, Kind::Text),
        ("description", 3, Kind::Text),
        ("name", 4, Kind::Text),
        ("type", 5, Kind::Text),
        ("format", 6, Kind::Text),
        ("items", 7, Kind::One(&PRIMITIVES_ITEMS)),
        ("collectionFormat", 8, Kind::Text),
        ("default", 9, Kind::Any),
        ("maximum", 10, Kind::Number),
        ("exclusiveMaximum", 11, Kind::Flag),
        ("minimum", 12, Kind::Number),
        ("exclusiveMinimum", 13, Kind::Flag),
        ("maxLength", 14, Kind::Integer),
        ("minLength", 15, Kind::Integer),
        ("pattern", 16, Kind::Text),
        ("maxItems", 17, Kind::Integer),
        ("minItems", 18, Kind::Integer),
        ("uniqueItems", 19, Kind::Flag),
        ("enum", 20, Kind::Anys),
        ("multipleOf", 21, Kind::Number),
    ],
    named: &[(Names::Extensions, 22, Kind::Any)],
};

static PATHS: Message = Message {
    fields: &[],
    named: &[
        (Names::Extensions, 1, Kind::Any),
        (Names::Paths, 2, Kind::One(&PATH_ITEM)),
    ],
};

static PRIMITIVES_ITEMS: Message = Message {
    fields: &[
        ("type", 1, Kind::Text),
        ("format", 2, Kind::Text),
        ("items", 3, Kind::One(&PRIMITIVES_ITEMS)),
        ("collectionFormat", 4, Kind::Text),
        ("default", 5, Kind::Any),
        ("maximum", 6, Kind::Number),
        ("exclusiveMaximum", 7, Kind::Flag),
        ("minimum", 8, Kind::Number),
        ("exclusiveMinimum", 9, Kind::Flag),
        ("maxLength", 10, Kind::Integer),
        ("minLength", 11, Kind::Integer),
        ("pattern", 12, Kind::Text),
        ("maxItems", 13, Kind::Integer),
        ("minItems", 14, Kind::Integer),
        ("uniqueItems", 15, Kind::Flag),
        ("enum", 16, Kind::Anys),
        ("multipleOf", 17, Kind::Number),
    ],
    named: &[(Names::Extensions, 18, Kind::Any)],
};

static PROPERTIES: Message = Message {
    fields: &[],
    named: &[(Names::All, 1, Kind::One(&SCHEMA))],
};

static QUERY_PARAMETER_SUB_SCHEMA: Message = Message {
    fields: &[
        ("required", 1, Kind::Flag),
        ("in", 2, Kind::Text),
        ("description", 3, Kind::Text),
        ("name", 4, Kind::Text),
        ("allowEmptyValue", 5, Kind::Flag),
        ("type", 6, Kind::Text),
        ("format", 7, Kind::Text),
        ("items", 8, Kind::One(&PRIMITIVES_ITEMS)),
        ("collectionFormat", 9, Kind::Text),
        ("default", 10, Kind::Any),
        ("maximum", 11, Kind::Number),
        ("exclusiveMaximum", 12, Kind::Flag),
        ("minimum", 13, Kind::Number),
        ("exclusiveMinimum", 14, Kind::Flag),
        ("maxLength", 15, Kind::Integer),
        ("minLength", 16, Kind::Integer),
        ("pattern", 17, Kind::Text),
        ("maxItems", 18, Kind::Integer),
        ("minItems", 19, Kind::Integer),
        ("uniqueItems", 20, Kind::Flag),
        ("enum", 21, Kind::Anys),
        ("multipleOf", 22, Kind::Number),
    ],
    named: &[(Names::Extensions, 23, Kind::Any)],
};

static RESPONSE: Message = Message {
    fields: &[
        ("description", 1, Kind::Text),
        ("schema", 2, Kind::Choice(schema_or_file)),
        ("headers", 3, Kind::One(&HEADERS)),
        ("examples", 4, Kind::One(&EXAMPLES)),
    ],
    named: &[(Names::Extensions, 5, Kind::Any)],
};

static RESPONSE_DEFINITIONS: Message = Message {
    fields: &[],
    named: &[(Names::All, 1, Kind::One(&RESPONSE))],
};

static RESPONSES: Message = Message {
    fields: &[],
    named: &[
        (Names::Codes, 1, Kind::Choice(response_or_reference)),
        (Names::Extensions, 2, Kind::Any),
    ],
};

pub(super) static SCHEMA: Message = Message {
    fields: &[
        ("$ref", 1, Kind::Text),
        ("format", 2, Kind::Text),
        ("title", 3, Kind::Text),
        ("description", 4, Kind::Text),
        ("default", 5, Kind::Any),
        ("multipleOf", 6, Kind::Number),
        ("maximum", 7, Kind::Number),
        ("exclusiveMaximum", 8, Kind::Flag),
        ("minimum", 9, Kind::Number),
        ("exclusiveMinimum", 10, Kind::Flag),
        ("maxLength", 11, Kind::Integer),
        ("minLength", 12, Kind::Integer),
        ("pattern", 13, Kind::Text),
        ("maxItems", 14, Kind::Integer),
        ("minItems", 15, Kind::Integer),
        ("uniqueItems", 16, Kind::Flag),
        ("maxProperties", 17, Kind::Integer),
        ("minProperties", 18, Kind::Integer),
        ("required", 19, Kind::Texts),
        ("enum", 20, Kind::Anys),
        ("additionalProperties", 21, Kind::Wrapped),
        ("type", 22, Kind::TextList),
        ("items", 23, Kind::Wrapped),
        ("allOf", 24, Kind::Many(&SCHEMA)),
        ("properties", 25, Kind::One(&PROPERTIES)),
        ("discriminator", 26, Kind::Text),
        ("readOnly", 27, Kind::Flag),
        ("xml", 28, Kind::One(&XML)),
        ("externalDocs", 29, Kind::One(&EXTERNAL_DOCS)),
        ("example", 30, Kind::Any),
    ],
    named: &[(Names::Extensions, 31, Kind::Any)],
};

static SECURITY_DEFINITIONS: Message = Message {
    fields: &[],
    named: &[(Names::All, 1, Kind::Choice(security))],
};

static SECURITY_REQUIREMENT: Message = Message {
    fields: &[],
    named: &[(Names::All, 1, Kind::TextList)],
};

static TAG: Message = Message {
    fields: &[
        ("name", 1, Kind::Text),
        ("description", 2, Kind::Text),
        ("externalDocs", 3, Kind::One(&EXTERNAL_DOCS)),
    ],
    named: &[(Names::Extensions, 4, Kind::Any)],
};

static XML: Message = Message {
    fields: &[
        ("name", 1, Kind::Text),
        ("namespace", 2, Kind::Text),
        ("prefix", 3, Kind::Text),
        ("attribute", 4, Kind::Flag),
        ("wrapped", 5, Kind::Flag),
    ],
    named: &[(Names::Extensions, 6, Kind::Any)],
};
