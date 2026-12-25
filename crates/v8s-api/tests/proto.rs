//! The protobuf transcoder against the upstream example object of every
//! built-in kind, which upstream serialises both as JSON and as protobuf.

#![allow(clippy::unwrap_used, reason = "test helpers fail by panicking")]

use std::fs;
use std::path::Path;

use serde_json::{Value, json};
use v8s_api::proto::{
    self, DecodeError, EncodeError, Envelope, ListEncoder, read_frame, watch_frame,
};
use v8s_api::schema::{OwnedSchema, Schema, Tables};
use v8s_api::weight;

const TESTDATA: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../vendor/kubernetes/v1.38.0/testdata"
);

struct Fixture {
    name: String,
    json: Value,
    pb: Vec<u8>,
    schema: Schema<'static>,
}

fn fixtures() -> Vec<Fixture> {
    let mut fixtures = Vec::new();
    for entry in fs::read_dir(TESTDATA).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_none_or(|ext| ext != "json") {
            continue;
        }
        let name = path.file_stem().unwrap().to_str().unwrap().to_owned();
        let json: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        let pb = fs::read(Path::new(TESTDATA).join(format!("{name}.pb"))).unwrap();
        let api_version = json["apiVersion"].as_str().unwrap();
        let (group, version) = api_version.rsplit_once('/').unwrap_or(("", api_version));
        let schema = Tables::builtin()
            .kind(group, version, json["kind"].as_str().unwrap())
            .unwrap();
        fixtures.push(Fixture {
            name,
            json,
            pb,
            schema,
        });
    }
    fixtures.sort_by(|a, b| a.name.cmp(&b.name));
    assert_eq!(fixtures.len(), 103);
    fixtures
}

/// The first place where two values differ.
fn difference(left: &Value, right: &Value, path: &str) -> Option<String> {
    match (left, right) {
        (Value::Object(a), Value::Object(b)) => {
            a.keys()
                .chain(b.keys())
                .find_map(|key| match (a.get(key), b.get(key)) {
                    (Some(x), Some(y)) => difference(x, y, &format!("{path}.{key}")),
                    (x, y) => Some(format!("{path}.{key}: {x:?} != {y:?}")),
                })
        }
        (Value::Array(a), Value::Array(b)) if a.len() == b.len() => a
            .iter()
            .zip(b)
            .enumerate()
            .find_map(|(at, (x, y))| difference(x, y, &format!("{path}[{at}]"))),
        _ if left == right => None,
        _ => Some(format!("{path}: {left} != {right}")),
    }
}

#[test]
fn protobuf_fixtures_decode_to_their_json_twins() {
    let mut failures = Vec::new();
    for fixture in fixtures() {
        match proto::decode(&fixture.pb, Tables::builtin()) {
            Ok(decoded) => {
                if let Some(diff) = difference(&decoded, &fixture.json, "") {
                    failures.push(format!("{}: {diff}", fixture.name));
                }
            }
            Err(error) => failures.push(format!("{}: {error}", fixture.name)),
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn json_fixtures_survive_the_round_trip() {
    let mut failures = Vec::new();
    for fixture in fixtures() {
        let encoded = match proto::encode(&fixture.json, fixture.schema) {
            Ok(encoded) => encoded,
            Err(error) => {
                failures.push(format!("{}: {error}", fixture.name));
                continue;
            }
        };
        assert_eq!(encoded.dropped, Vec::<String>::new(), "{}", fixture.name);
        match proto::decode(&encoded.bytes, Tables::builtin()) {
            Ok(decoded) => {
                if let Some(diff) = difference(&decoded, &fixture.json, "") {
                    failures.push(format!("{}: {diff}", fixture.name));
                }
            }
            Err(error) => failures.push(format!("{}: {error}", fixture.name)),
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// Where two byte strings first differ, with some context.
fn first_difference(ours: &[u8], theirs: &[u8]) -> String {
    let at = ours
        .iter()
        .zip(theirs)
        .position(|(a, b)| a != b)
        .unwrap_or(ours.len().min(theirs.len()));
    let window = |bytes: &[u8]| {
        let from = at.saturating_sub(24);
        let to = (at + 24).min(bytes.len());
        String::from_utf8_lossy(&bytes[from..to])
            .escape_debug()
            .to_string()
    };
    format!(
        "{} != {} bytes, at {at}: `{}` != `{}`",
        ours.len(),
        theirs.len(),
        window(ours),
        window(theirs)
    )
}

#[test]
fn json_fixtures_encode_to_their_protobuf_twins() {
    let mut failures = Vec::new();
    for fixture in fixtures() {
        let Ok(encoded) = proto::encode(&fixture.json, fixture.schema) else {
            continue;
        };
        if encoded.bytes != fixture.pb {
            let ours = Envelope::parse(&encoded.bytes).unwrap();
            let theirs = Envelope::parse(&fixture.pb).unwrap();
            failures.push(format!(
                "{}: {}",
                fixture.name,
                first_difference(ours.raw, theirs.raw)
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

const SPARSE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/proto");

/// Sparse objects as a client would send them, with what upstream makes of
/// each: the protobuf body and the JSON of the decoded object.
struct Sparse {
    name: String,
    input: Value,
    pb: Vec<u8>,
    go_json: Value,
}

fn sparse() -> Vec<Sparse> {
    let mut vectors = Vec::new();
    for entry in fs::read_dir(SPARSE).unwrap() {
        let path = entry.unwrap().path();
        let Some(name) = path
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(|name| name.strip_suffix(".go.json"))
        else {
            continue;
        };
        let read =
            |extension: &str| fs::read(Path::new(SPARSE).join(format!("{name}.{extension}")));
        vectors.push(Sparse {
            name: name.to_owned(),
            input: serde_json::from_slice(&read("json").unwrap()).unwrap(),
            pb: read("pb").unwrap(),
            go_json: serde_json::from_slice(&read("go.json").unwrap()).unwrap(),
        });
    }
    vectors.sort_by(|a, b| a.name.cmp(&b.name));
    assert_eq!(vectors.len(), 26);
    vectors
}

fn schema_of(object: &Value) -> Schema<'static> {
    let api_version = object["apiVersion"].as_str().unwrap();
    let (group, version) = api_version.rsplit_once('/').unwrap_or(("", api_version));
    Tables::builtin()
        .kind(group, version, object["kind"].as_str().unwrap())
        .unwrap_or_else(|| panic!("{api_version} {} is not in the registry", object["kind"]))
}

/// Vectors whose bytes differ from upstream, each for a stated reason.
const NOT_BYTE_IDENTICAL: [&str; 1] = [
    // A raw extension holds the client's JSON text verbatim upstream. The
    // dynamic value does not keep that text, so it is written canonically:
    // the same JSON value with sorted keys.
    "controllerrevision",
];

#[test]
fn sparse_objects_encode_as_upstream_does() {
    let mut failures = Vec::new();
    for vector in sparse() {
        let encoded = proto::encode(&vector.input, schema_of(&vector.input)).unwrap();
        assert_eq!(encoded.dropped, Vec::<String>::new(), "{}", vector.name);
        let identical = encoded.bytes == vector.pb;
        if identical == NOT_BYTE_IDENTICAL.contains(&vector.name.as_str()) {
            let ours = Envelope::parse(&encoded.bytes).unwrap();
            let theirs = Envelope::parse(&vector.pb).unwrap();
            failures.push(format!(
                "{}: {}",
                vector.name,
                first_difference(ours.raw, theirs.raw)
            ));
        }
        // What differs in bytes still decodes to what upstream decodes.
        let mut ours = proto::decode(&encoded.bytes, Tables::builtin()).unwrap();
        let mut theirs = vector.go_json.clone();
        without_nulls(&mut ours);
        without_nulls(&mut theirs);
        assert_eq!(difference(&ours, &theirs, ""), None, "{}", vector.name);
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// Removes the null members of objects.
fn without_nulls(value: &mut Value) {
    match value {
        Value::Object(object) => {
            object.retain(|_, member| !member.is_null());
            object.values_mut().for_each(without_nulls);
        }
        Value::Array(items) => items.iter_mut().for_each(without_nulls),
        _ => {}
    }
}

/// Go writes null for an unset time and for a list that is unset but always
/// serialised; the decoder leaves both out. Nulls inside raw JSON are
/// stripped here on both sides only to keep the comparison simple.
#[test]
fn sparse_objects_decode_as_upstream_does() {
    let mut failures = Vec::new();
    for mut vector in sparse() {
        let mut decoded = proto::decode(&vector.pb, Tables::builtin()).unwrap();
        without_nulls(&mut decoded);
        without_nulls(&mut vector.go_json);
        if let Some(diff) = difference(&decoded, &vector.go_json, "") {
            failures.push(format!("{}: {diff}", vector.name));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

fn kind(group: &str, version: &str, kind: &str) -> Schema<'static> {
    Tables::builtin().kind(group, version, kind).unwrap()
}

#[test]
fn list_is_built_item_by_item() {
    for name in ["podlist", "podlist-empty", "partialobjectmetadatalist"] {
        let vector = sparse().into_iter().find(|v| v.name == name).unwrap();
        let list = schema_of(&vector.input);
        let item = list.field("items").unwrap().schema().items().unwrap();
        let mut encoder = ListEncoder::new(list).unwrap();
        for (at, object) in vector.input["items"].as_array().unwrap().iter().enumerate() {
            if at % 2 == 0 {
                encoder.push(object).unwrap();
            } else {
                // As from a cache of encoded objects.
                let mut message = Vec::new();
                proto::encode_message(object, item, &mut message).unwrap();
                encoder.push_message(&message);
            }
        }
        let body = encoder
            .finish(
                vector.input["apiVersion"].as_str().unwrap(),
                vector.input["kind"].as_str().unwrap(),
                &vector.input["metadata"],
            )
            .unwrap();
        assert_eq!(body.dropped, Vec::<String>::new());
        assert_eq!(
            [&body.head[..], &body.items[..], body.tail].concat(),
            vector.pb,
            "{name}"
        );
    }
}

#[test]
fn list_items_sent_apart_make_the_same_list() {
    for name in ["podlist", "podlist-empty", "partialobjectmetadatalist"] {
        let vector = sparse().into_iter().find(|v| v.name == name).unwrap();
        let list = schema_of(&vector.input);
        let item = list.field("items").unwrap().schema().items().unwrap();
        let mut encoder = ListEncoder::new(list).unwrap();
        let mut sent = Vec::new();
        for object in vector.input["items"].as_array().unwrap() {
            let mut message = Vec::new();
            proto::encode_message(object, item, &mut message).unwrap();
            encoder.count_message(message.len());
            sent.extend_from_slice(&ListEncoder::framed(&message));
        }
        let body = encoder
            .finish(
                vector.input["apiVersion"].as_str().unwrap(),
                vector.input["kind"].as_str().unwrap(),
                &vector.input["metadata"],
            )
            .unwrap();
        assert!(body.items.is_empty());
        assert_eq!(
            [&body.head[..], &sent[..], body.tail].concat(),
            vector.pb,
            "{name}"
        );
    }
}

#[test]
fn list_encoder_refuses_what_is_not_a_list_and_survives_a_bad_item() {
    assert!(ListEncoder::new(kind("", "v1", "Pod")).is_err());
    assert!(ListEncoder::new(kind("meta.k8s.io", "v1", "Table")).is_err());

    let list = kind("", "v1", "ConfigMapList");
    let mut encoder = ListEncoder::new(list).unwrap();
    encoder.push(&json!({"metadata": {"name": "a"}})).unwrap();
    assert!(encoder.push(&json!({"metadata": "broken"})).is_err());
    encoder
        .push(&json!({"metadata": {"name": "b"}, "extra": 1}))
        .unwrap();
    let body = encoder.finish("v1", "ConfigMapList", &json!({})).unwrap();
    assert_eq!(body.dropped, ["extra"]);
    let decoded = proto::decode(
        &[&body.head[..], &body.items[..], body.tail].concat(),
        Tables::builtin(),
    )
    .unwrap();
    assert_eq!(
        decoded,
        json!({
            "apiVersion": "v1",
            "kind": "ConfigMapList",
            "metadata": {},
            "items": [{"metadata": {"name": "a"}}, {"metadata": {"name": "b"}}],
        })
    );
}

#[test]
fn watch_stream_is_framed_as_upstream_frames_it() {
    let events: Value =
        serde_json::from_slice(&fs::read(Path::new(SPARSE).join("events.watch.json")).unwrap())
            .unwrap();
    let expected = fs::read(Path::new(SPARSE).join("events.watch.pb")).unwrap();

    let mut stream = Vec::new();
    for event in events.as_array().unwrap() {
        let body = proto::encode(&event["object"], schema_of(&event["object"])).unwrap();
        stream.extend_from_slice(&watch_frame(event["type"].as_str().unwrap(), &body.bytes));
    }
    assert_eq!(stream, expected);

    let watch_event = kind("", "v1", "WatchEvent");
    let mut rest = &expected[..];
    let mut decoded = Vec::new();
    while let Some((frame, tail)) = read_frame(rest) {
        decoded.push(proto::decode_message(frame, watch_event).unwrap());
        rest = tail;
    }
    assert!(rest.is_empty());
    assert_eq!(decoded.len(), 3);
    assert_eq!(decoded[0]["type"], "ADDED");
    assert_eq!(decoded[0]["object"]["kind"], "Pod");
    assert_eq!(decoded[0]["object"]["metadata"]["resourceVersion"], "5");
    assert_eq!(decoded[1]["type"], "BOOKMARK");
    assert_eq!(decoded[2]["object"]["reason"], "Expired");

    // An incomplete frame is not a frame yet.
    assert_eq!(read_frame(&expected[..3]), None);
    let first = 4 + read_frame(&expected).unwrap().0.len();
    assert_eq!(read_frame(&expected[..first - 1]), None);
    assert!(read_frame(&expected[..first]).is_some());
}

#[test]
fn envelope_is_split_without_decoding() {
    let vector = sparse().into_iter().find(|v| v.name == "status").unwrap();
    let envelope = Envelope::parse(&vector.pb).unwrap();
    assert_eq!((envelope.api_version, envelope.kind), ("v1", "Status"));
    assert_eq!((envelope.content_encoding, envelope.content_type), ("", ""));
    let status = proto::decode_message(envelope.raw, kind("", "v1", "Status")).unwrap();
    assert_eq!(status["code"], 404);
    assert_eq!(status.get("apiVersion"), None);

    assert_eq!(Envelope::parse(b""), Err(DecodeError::Magic));
    assert_eq!(Envelope::parse(b"{\"kind\":1}"), Err(DecodeError::Magic));
    assert_eq!(
        Envelope::parse(b"k8s\0").unwrap(),
        Envelope {
            api_version: "",
            kind: "",
            raw: &[],
            content_encoding: "",
            content_type: ""
        }
    );
    assert_eq!(
        proto::decode(b"k8s\0\x0a\x09\x0a\x02v9\x12\x03Pod", Tables::builtin()),
        Err(DecodeError::UnknownKind {
            api_version: "v9".to_owned(),
            kind: "Pod".to_owned()
        })
    );
}

#[test]
fn unknown_fields_are_dropped_and_reported() {
    let pod = kind("", "v1", "Pod");
    let clean = json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": "a", "labels": {"anything": "goes"}},
        "spec": {"containers": [{"name": "c"}], "volumes": [{"name": "v", "emptyDir": {}}]},
    });
    let mut dirty = clean.clone();
    dirty["bogus"] = json!(1);
    dirty["spec"]["containers"][0]["imagee"] = json!("typo");
    dirty["spec"]["volumes"][0]["emptyDir"]["size"] = json!("1Gi");
    dirty["metadata"]["unknown"] = json!({"deep": true});

    let expected = proto::encode(&clean, pod).unwrap();
    assert_eq!(expected.dropped, Vec::<String>::new());
    let encoded = proto::encode(&dirty, pod).unwrap();
    assert_eq!(encoded.bytes, expected.bytes);
    assert_eq!(
        encoded.dropped,
        [
            "metadata.unknown",
            "spec.volumes[0].emptyDir.size",
            "spec.containers[0].imagee",
            "bogus",
        ]
    );
}

#[test]
fn wrong_types_are_errors_with_a_path() {
    let pod = kind("", "v1", "Pod");
    let error = |object: Value| proto::encode(&object, pod).unwrap_err().to_string();
    assert_eq!(
        error(json!({"spec": {"containers": [{"name": "c"}, {"name": 7}]}})),
        "spec.containers[1].name: expected a string"
    );
    assert_eq!(
        error(json!({"spec": {"containers": {}}})),
        "spec.containers: expected an array"
    );
    assert_eq!(
        error(json!({"metadata": {"labels": {"a": 1}}})),
        "metadata.labels.a: expected a string"
    );
    assert_eq!(
        error(json!({"spec": {"activeDeadlineSeconds": 1.5}})),
        "spec.activeDeadlineSeconds: expected an integer"
    );
    assert_eq!(
        error(json!({"spec": {"priority": 2_147_483_648_i64}})),
        "spec.priority: the integer is out of range"
    );
    assert_eq!(
        error(json!({"metadata": {"creationTimestamp": "yesterday"}})),
        "metadata.creationTimestamp: parsing time \"yesterday\": not in RFC 3339 format"
    );
    assert!(
        error(json!({"spec": {"overhead": {"cpu": "lots"}}})).starts_with("spec.overhead.cpu: ")
    );
    assert_eq!(error(json!([])), ": expected an object");
    assert!(
        proto::encode(
            &json!({"data": {"k": "not base64!"}}),
            kind("", "v1", "Secret")
        )
        .is_err()
    );

    // A failed message leaves the buffer as it was.
    let mut out = b"before".to_vec();
    assert!(proto::encode_message(&json!({"spec": 1}), pod, &mut out).is_err());
    assert_eq!(out, b"before");
}

#[test]
fn types_without_a_protobuf_form_are_refused() {
    let custom = OwnedSchema::from_openapi(&json!({
        "type": "object",
        "properties": {"spec": {"type": "object"}},
    }))
    .unwrap();
    let object = json!({"apiVersion": "example.com/v1", "kind": "Foo", "spec": {}});
    assert_eq!(
        proto::encode(&object, custom.root()),
        Err(EncodeError::Unsupported {
            path: String::new()
        })
    );
    assert!(proto::decode_message(&[], custom.root()).is_ok());
    assert!(matches!(
        proto::encode(&json!({"rows": []}), kind("meta.k8s.io", "v1", "Table")),
        Err(EncodeError::Unsupported { .. })
    ));
}

fn varint(mut value: u64) -> Vec<u8> {
    let mut out = Vec::new();
    while value >= 0x80 {
        out.push(value as u8 | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
    out
}

/// A length-delimited field.
fn field(number: u64, payload: &[u8]) -> Vec<u8> {
    [
        varint(number << 3 | 2),
        varint(payload.len() as u64),
        payload.to_vec(),
    ]
    .concat()
}

fn uint(number: u64, value: u64) -> Vec<u8> {
    [varint(number << 3), varint(value)].concat()
}

#[test]
fn decoder_reads_what_other_writers_send() {
    let pod = kind("", "v1", "Pod");
    let spec = |fields: &[u8]| proto::decode_message(&field(2, fields), pod).unwrap();

    // Unknown fields of every wire type are skipped.
    let unknown = [
        uint(900, 7),
        field(901, b"ignored"),
        [varint(902 << 3 | 1), vec![0; 8]].concat(),
        [varint(903 << 3 | 5), vec![0; 4]].concat(),
        field(19, b"scheduler"),
    ]
    .concat();
    assert_eq!(
        spec(&unknown),
        json!({"spec": {"schedulerName": "scheduler"}})
    );

    // Repeated scalars may come packed or one by one, in pieces.
    let groups = |payload: &[u8]| spec(&field(14, payload))["spec"]["securityContext"].clone();
    assert_eq!(
        groups(&[uint(4, 1), field(4, &[2, 0xac, 0x02]), uint(4, 4)].concat()),
        json!({"supplementalGroups": [1, 2, 300, 4]})
    );

    // The last scalar wins, messages merge, lists and maps accumulate.
    let twice = [
        field(19, b"first"),
        field(7, &field(1, b"a")),
        field(14, &uint(2, 1)),
        field(1, &field(1, b"v")),
        field(7, &[field(1, b"b"), field(2, b"x")].concat()),
        field(19, b"second"),
        field(14, &uint(5, 2)),
        field(7, &[field(1, b"a"), field(2, b"y")].concat()),
        field(1, &field(1, b"w")),
    ]
    .concat();
    assert_eq!(
        spec(&twice),
        json!({"spec": {
            "schedulerName": "second",
            "nodeSelector": {"a": "y", "b": "x"},
            "securityContext": {"runAsUser": 1, "fsGroup": 2},
            "volumes": [{"name": "v"}, {"name": "w"}],
        }})
    );

    // Varints are narrowed to the width of the field.
    assert_eq!(
        spec(&uint(25, 0xffff_ffff_ffff_ffff))["spec"]["priority"],
        json!(-1)
    );
}

#[test]
fn decoder_leaves_out_what_go_leaves_out_of_json() {
    let pod = kind("", "v1", "Pod");
    let container = |fields: &[u8]| {
        proto::decode_message(&field(2, &field(2, fields)), pod).unwrap()["spec"]["containers"][0]
            .clone()
    };
    // `name` is always serialised, `image` only when set, `stdin` only when true.
    assert_eq!(
        container(&[field(1, b""), field(2, b""), uint(16, 0)].concat()),
        json!({"name": ""})
    );
    // A pointer shows its zero value.
    let security = container(&field(15, &[uint(2, 0), uint(4, 0)].concat()));
    assert_eq!(
        security,
        json!({"securityContext": {"privileged": false, "runAsUser": 0}})
    );

    // An unset time is the empty message; the epoch is not unset.
    let meta = |fields: &[u8]| proto::decode_message(&field(1, fields), pod).unwrap();
    assert_eq!(meta(&field(8, &[])), json!({"metadata": {}}));
    assert_eq!(
        meta(&field(8, &uint(1, 0))),
        json!({"metadata": {"creationTimestamp": "1970-01-01T00:00:00Z"}})
    );
    assert_eq!(
        meta(&field(8, &[uint(1, 1), uint(2, 999_999_999)].concat())),
        json!({"metadata": {"creationTimestamp": "1970-01-01T00:00:01Z"}})
    );
}

#[test]
fn a_packed_list_cannot_outgrow_its_input() {
    let pod = kind("", "v1", "Pod");
    let groups = |count: usize| {
        let packed = field(4, &vec![1; count]);
        proto::decode_message(&field(2, &field(14, &packed)), pod)
    };

    // One byte an element: three million of them would be a hundred megabytes of values.
    assert_eq!(groups(3 << 20).unwrap_err(), DecodeError::Elements);
    assert_eq!(groups(1 << 18).unwrap_err(), DecodeError::Elements);

    let read = groups(60_000).unwrap();
    let read = read["spec"]["securityContext"]["supplementalGroups"]
        .as_array()
        .unwrap();
    assert_eq!(read.len(), 60_000);

    // Written one by one an element is two bytes or more, and as many fit as there are.
    let single: Vec<u8> = (0..200_000).flat_map(|_| uint(4, 1)).collect();
    let read = proto::decode_message(&field(2, &field(14, &single)), pod).unwrap();
    let read = read["spec"]["securityContext"]["supplementalGroups"]
        .as_array()
        .unwrap();
    assert_eq!(read.len(), 200_000);
}

#[test]
fn a_body_weighs_at_least_what_its_json_does() {
    for fixture in fixtures() {
        let (name, json) = (&fixture.name, fixture.json.to_string());
        let (weight, json) = (proto::weight(&fixture.pb), weight::of_json(json.as_bytes()));
        assert!(weight >= json, "{name}: {weight} bytes for {json}");
    }

    // An element takes two bytes on the wire and a map as a value.
    let volumes = field(2, &field(1, &[]).repeat(10_000));
    assert!(proto::weight(&volumes) > 10_000 * 632);
    // A packed list looks like a text and takes a value for each of its bytes.
    assert!(proto::weight(&field(2, &field(14, &field(4, &[97; 60_000])))) > 60_000 * 32);
    assert!(proto::weight(&[0xff; 100]) < 10_000);
}

#[test]
fn decoder_refuses_malformed_input() {
    let pod = kind("", "v1", "Pod");
    let decode = |message: &[u8]| proto::decode_message(message, pod).unwrap_err();

    assert_eq!(decode(&[0x0a]), DecodeError::Truncated);
    assert_eq!(decode(&[0x0a, 5, 1]), DecodeError::Truncated);
    // A length far beyond the input is refused before anything is read.
    assert_eq!(
        decode(&[varint(1 << 3 | 2), varint(u64::MAX)].concat()),
        DecodeError::Truncated
    );
    assert_eq!(
        decode(&field(2, &[varint(19 << 3 | 2), varint(1 << 40)].concat())),
        DecodeError::Truncated
    );
    assert_eq!(decode(&[0x80; 11]), DecodeError::Overflow);
    assert_eq!(decode(&[0x00]), DecodeError::IllegalTag(0));
    // Groups do not exist in this encoding, in known and unknown fields.
    assert_eq!(
        decode(&[0x0b]),
        DecodeError::WireType {
            field: "metadata".to_owned(),
            wire_type: 3
        }
    );
    assert_eq!(decode(&[0xfb, 0x07]), DecodeError::IllegalWireType(3));
    assert_eq!(decode(&[0xfc, 0x07]), DecodeError::IllegalWireType(4));
    assert_eq!(
        decode(&uint(1, 1)),
        DecodeError::WireType {
            field: "metadata".to_owned(),
            wire_type: 0
        }
    );
    assert_eq!(
        decode(&field(1, &field(1, &[0xff, 0xfe]))).to_string(),
        "name: invalid UTF-8"
    );
    assert_eq!(
        decode(&field(1, &field(8, &uint(1, 1 << 60)))).to_string(),
        "creationTimestamp: year outside of range [0,9999]"
    );
    let quantity = field(2, &field(32, &field(2, &field(1, b"many"))));
    assert!(decode(&quantity).to_string().starts_with("overhead: "));
    let raw = field(2, &field(1, b"{not json"));
    assert!(
        proto::decode_message(&raw, kind("apps", "v1", "ControllerRevision"))
            .unwrap_err()
            .to_string()
            .starts_with("data: ")
    );
}

/// A schema whose `not` nests `levels` deep, as a bare `JSONSchemaProps`
/// message.
fn nested_schema(levels: usize) -> Vec<u8> {
    (0..levels).fold(Vec::new(), |message, _| field(28, &message))
}

fn nested_schema_json(levels: usize) -> Value {
    (0..levels).fold(json!({}), |schema, _| json!({"not": schema}))
}

#[test]
fn nesting_is_bounded_in_both_directions() {
    let crd = kind("apiextensions.k8s.io", "v1", "CustomResourceDefinition");
    let props = crd
        .child("spec")
        .and_then(|spec| {
            spec.child("versions")?
                .items()?
                .child("schema")?
                .child("openAPIV3Schema")
        })
        .unwrap();

    let message = nested_schema(proto::MAX_DEPTH - 1);
    let json = nested_schema_json(proto::MAX_DEPTH - 1);
    assert_eq!(proto::decode_message(&message, props).unwrap(), json);
    let mut out = Vec::new();
    proto::encode_message(&json, props, &mut out).unwrap();
    assert_eq!(proto::decode_message(&out, props).unwrap(), json);

    let message = nested_schema(proto::MAX_DEPTH + 1);
    let json = nested_schema_json(proto::MAX_DEPTH + 1);
    assert_eq!(
        proto::decode_message(&message, props),
        Err(DecodeError::Depth)
    );
    assert!(matches!(
        proto::encode_message(&json, props, &mut out),
        Err(EncodeError::Depth { .. })
    ));

    // Far beyond the limit the decoder still returns instead of overflowing
    // the stack.
    let message = nested_schema(10_000);
    assert_eq!(
        proto::decode_message(&message, props),
        Err(DecodeError::Depth)
    );

    // Bodies nested in raw extensions count towards the same limit.
    let event = kind("", "v1", "WatchEvent");
    let mut frame = Vec::new();
    for _ in 0..=proto::MAX_DEPTH {
        let body = [
            &b"k8s\0"[..],
            &field(1, &[field(1, b"v1"), field(2, b"WatchEvent")].concat()),
            &field(2, &frame),
        ]
        .concat();
        frame = field(2, &field(1, &body));
    }
    assert_eq!(
        proto::decode_message(&frame, event),
        Err(DecodeError::Depth)
    );
}

/// xorshift64*, enough to vary inputs reproducibly.
struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, bound: usize) -> usize {
        (self.next() % bound as u64) as usize
    }
}

#[test]
fn no_input_makes_the_decoder_panic() {
    let mut random = Random(0x9e37_79b9_7f4a_7c15);
    let fixtures = fixtures();

    // Noise, as a message of every fixture kind in turn and as a body.
    for round in 0..20_000 {
        let noise: Vec<u8> = (0..random.below(64)).map(|_| random.next() as u8).collect();
        let _ = proto::decode_message(&noise, fixtures[round % fixtures.len()].schema);
        let _ = proto::decode(&[&b"k8s\0"[..], &noise].concat(), Tables::builtin());
    }

    // Valid bodies with a few bytes changed, cut short or spliced.
    for fixture in &fixtures {
        for _ in 0..300 {
            let mut body = fixture.pb.clone();
            for _ in 0..=random.below(3) {
                let at = random.below(body.len());
                match random.below(4) {
                    0 => body[at] = random.next() as u8,
                    1 => body[at] ^= 1 << random.below(8),
                    2 => body.truncate(at.max(4)),
                    _ => {
                        let from = random.below(body.len());
                        let piece = body[from..(from + 16).min(body.len())].to_vec();
                        body.splice(at..at, piece);
                    }
                }
            }
            if let Ok(decoded) = proto::decode(&body, Tables::builtin()) {
                // Whatever decodes is a value the encoder takes back.
                let schema = Tables::builtin()
                    .kind(
                        decoded["apiVersion"]
                            .as_str()
                            .unwrap()
                            .rsplit_once('/')
                            .map_or("", |p| p.0),
                        decoded["apiVersion"]
                            .as_str()
                            .unwrap()
                            .rsplit('/')
                            .next()
                            .unwrap(),
                        decoded["kind"].as_str().unwrap(),
                    )
                    .unwrap();
                proto::encode(&decoded, schema).unwrap();
            }
        }
    }
}
