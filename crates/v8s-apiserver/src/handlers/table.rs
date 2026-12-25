//! The `Table` and `PartialObjectMetadata` representations of objects.

use bytes::Bytes;
use serde_json::{Map, Value, json};
use v8s_api::status::Status;
use v8s_api::time::Time;

use crate::registry::ResourceInfo;
use crate::registry::strategy::{AGE_COLUMN, Column, NAME_COLUMN, human_duration};

/// How much of each object a table row carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum IncludeObject {
    None,
    Metadata,
    Object,
}

impl IncludeObject {
    pub fn parse(value: Option<&str>) -> Result<Self, Status> {
        match value {
            None | Some("" | "Metadata") => Ok(Self::Metadata),
            Some("None") => Ok(Self::None),
            Some("Object") => Ok(Self::Object),
            Some(other) => Err(Status::bad_request(format!(
                "includeObject: Unsupported value: {other:?}: supported values: \"None\", \
                 \"Metadata\", \"Object\""
            ))),
        }
    }
}

/// The `metadata` of a list-shaped response.
#[derive(Debug, Clone, Default)]
pub(super) struct ListMeta {
    pub resource_version: String,
    pub continue_token: Option<String>,
    pub remaining: Option<u64>,
    /// The shard selector the list was made with.
    pub shard: Option<String>,
}

impl ListMeta {
    pub fn to_value(&self) -> Value {
        let mut meta = Map::new();
        meta.insert(
            "resourceVersion".to_owned(),
            self.resource_version.as_str().into(),
        );
        if let Some(token) = &self.continue_token {
            meta.insert("continue".to_owned(), token.as_str().into());
        }
        if let Some(remaining) = self.remaining {
            meta.insert("remainingItemCount".to_owned(), remaining.into());
        }
        if let Some(selector) = &self.shard {
            meta.insert("shardInfo".to_owned(), json!({"selector": selector}));
        }
        meta.into()
    }
}

fn parse(bytes: &[u8]) -> Result<Value, Status> {
    serde_json::from_slice(bytes).map_err(|e| Status::internal_error(format!("stored object: {e}")))
}

fn partial(object: &Value, meta_version: &str) -> Value {
    json!({
        "kind": "PartialObjectMetadata",
        "apiVersion": format!("meta.k8s.io/{meta_version}"),
        "metadata": object.get("metadata").cloned().unwrap_or_else(|| json!({})),
    })
}

/// One object as `PartialObjectMetadata`.
pub(super) fn metadata(bytes: &[u8], meta_version: &str) -> Result<Value, Status> {
    Ok(partial(&parse(bytes)?, meta_version))
}

/// Objects as a `PartialObjectMetadataList`.
pub(super) fn metadata_list(
    items: &[Bytes],
    meta: &ListMeta,
    meta_version: &str,
) -> Result<Value, Status> {
    let items = items
        .iter()
        .map(|bytes| metadata(bytes, meta_version))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(json!({
        "kind": "PartialObjectMetadataList",
        "apiVersion": format!("meta.k8s.io/{meta_version}"),
        "metadata": meta.to_value(),
        "items": items,
    }))
}

/// The columns of a `Scale` and its cells. The name and the age are described as those of
/// the resource are, which differ between custom and built-in resources.
fn scale_columns(scale: &Value, custom: bool, now: Time) -> ([Column; 4], Value) {
    let (desired, available, age) = if custom {
        (
            "Number of desired replicas",
            "Number of actual replicas",
            "date",
        )
    } else {
        (
            "replicas is the desired number of instances for the scaled object.",
            "replicas is the actual number of observed instances of the scaled object.",
            AGE_COLUMN.kind,
        )
    };
    let columns = [
        NAME_COLUMN,
        Column::new("Desired", "integer", desired),
        Column::new("Available", "integer", available),
        Column {
            kind: age,
            ..AGE_COLUMN
        },
    ];
    // A custom resource shows no value where the object has none.
    let replicas = |path: &str| match scale.pointer(path) {
        None if !custom => Value::from(0),
        found => found.cloned().unwrap_or_default(),
    };
    let created = scale.pointer("/metadata/creationTimestamp");
    let age = match created.and_then(Value::as_str) {
        Some(created) => created.parse::<Time>().map_or_else(
            |_| "<invalid>".to_owned(),
            |created| human_duration(now.unix() - created.unix()),
        ),
        None => "<unknown>".to_owned(),
    };
    let cells = json!([
        scale.pointer("/metadata/name"),
        replicas("/spec/replicas"),
        replicas("/status/replicas"),
        age,
    ]);
    (columns, cells)
}

/// The `Table` of the `Scale` of an object of the resource.
fn scale_table(
    info: &ResourceInfo,
    scale: Value,
    meta: &Value,
    include: IncludeObject,
    meta_version: &str,
    now: Time,
) -> Value {
    let custom = info.strategy.custom_columns().is_some();
    let (columns, cells) = scale_columns(&scale, custom, now);
    let columns: Vec<Value> = columns.iter().map(definition).collect();
    let mut table = envelope(&columns, meta, meta_version);
    table["rows"] = vec![with_object(cells, scale, include, meta_version)].into();
    table
}

/// Objects as a `Table` with the columns of the resource.
pub(super) fn table(
    info: &ResourceInfo,
    items: &[Bytes],
    meta: &Value,
    include: IncludeObject,
    meta_version: &str,
    now: Time,
) -> Result<Value, Status> {
    let rows = match items {
        [item] => {
            let object = parse(item)?;
            if object["kind"] == "Scale" && object["apiVersion"] == "autoscaling/v1" {
                return Ok(scale_table(info, object, meta, include, meta_version, now));
            }
            vec![object_row(info, object, include, meta_version, now)]
        }
        items => items
            .iter()
            .map(|bytes| row(info, bytes, include, meta_version, now))
            .collect::<Result<Vec<_>, _>>()?,
    };
    let mut table = head(info, meta, meta_version);
    table["rows"] = rows.into();
    Ok(table)
}

fn definition(column: &Column) -> Value {
    json!({
        "name": column.name,
        "type": column.kind,
        "format": column.format,
        "description": column.description,
        "priority": column.priority,
    })
}

fn envelope(definitions: &[Value], meta: &Value, meta_version: &str) -> Value {
    json!({
        "kind": "Table",
        "apiVersion": format!("meta.k8s.io/{meta_version}"),
        "metadata": meta,
        "columnDefinitions": definitions,
    })
}

/// A `Table` of the resource without its rows: the columns are those of its strategy,
/// or data of its definition.
pub(super) fn head(info: &ResourceInfo, meta: &Value, meta_version: &str) -> Value {
    let definitions: Vec<Value> = match info.strategy.custom_columns() {
        Some(columns) => columns
            .iter()
            .map(|column| {
                json!({
                    "name": column.name,
                    "type": column.kind,
                    "format": column.format,
                    "description": column.description,
                    "priority": column.priority,
                })
            })
            .collect(),
        None => info.strategy.columns().iter().map(definition).collect(),
    };
    envelope(&definitions, meta, meta_version)
}

/// A row with as much of its object as was asked for.
fn with_object(cells: Value, object: Value, include: IncludeObject, meta_version: &str) -> Value {
    let mut row = json!({});
    row["cells"] = cells;
    match include {
        IncludeObject::None => {}
        IncludeObject::Metadata => row["object"] = partial(&object, meta_version),
        IncludeObject::Object => row["object"] = object,
    }
    row
}

/// The row of one object in the resource's `Table`.
pub(super) fn row(
    info: &ResourceInfo,
    bytes: &[u8],
    include: IncludeObject,
    meta_version: &str,
    now: Time,
) -> Result<Value, Status> {
    Ok(object_row(info, parse(bytes)?, include, meta_version, now))
}

fn object_row(
    info: &ResourceInfo,
    object: Value,
    include: IncludeObject,
    meta_version: &str,
    now: Time,
) -> Value {
    let name = || {
        object
            .pointer("/metadata/name")
            .cloned()
            .unwrap_or_default()
    };
    let mut own = info.strategy.cells(&object).into_iter();
    let cells: Vec<Value> = if info.strategy.custom_columns().is_some() {
        std::iter::once(name()).chain(own).collect()
    } else {
        info.strategy
            .columns()
            .iter()
            .map(|column| match column.name {
                "Name" => name(),
                "Age" => object
                    .pointer("/metadata/creationTimestamp")
                    .and_then(Value::as_str)
                    .and_then(|created| created.parse::<Time>().ok())
                    .map_or_else(
                        || "<unknown>".to_owned(),
                        |created| human_duration(now.unix() - created.unix()),
                    )
                    .into(),
                _ => own.next().unwrap_or_default(),
            })
            .collect()
    };
    with_object(cells.into(), object, include, meta_version)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_scale_has_columns_of_its_own() {
        let now = "2001-01-02T00:00:00Z".parse().unwrap();
        let mut scale = json!({
            "kind": "Scale",
            "apiVersion": "autoscaling/v1",
            "metadata": {"name": "g", "creationTimestamp": "2001-01-01T21:00:00Z"},
            "spec": {"replicas": 3},
            "status": {"replicas": 2},
        });
        let (columns, cells) = scale_columns(&scale, false, now);
        let kinds = columns.map(|column| (column.name, column.kind));
        assert_eq!(
            kinds,
            [
                ("Name", "string"),
                ("Desired", "integer"),
                ("Available", "integer"),
                ("Age", "string"),
            ]
        );
        assert_eq!(cells, json!(["g", 3, 2, "3h"]));

        scale["spec"] = json!({});
        assert_eq!(
            scale_columns(&scale, false, now).1,
            json!(["g", 0, 2, "3h"])
        );
        let (columns, cells) = scale_columns(&scale, true, now);
        assert_eq!(columns[3].kind, "date");
        assert_eq!(cells, json!(["g", null, 2, "3h"]));
    }

    #[test]
    fn durations_read_like_kubectl() {
        let cases = [
            (-5, "<invalid>"),
            (0, "0s"),
            (119, "119s"),
            (120, "2m"),
            (125, "2m5s"),
            (600, "10m"),
            (3 * 3600 + 60, "3h1m"),
            (8 * 3600 + 60, "8h"),
            (48 * 3600, "2d"),
            (50 * 3600, "2d2h"),
            (9 * 86400, "9d"),
            (800 * 86400, "2y70d"),
            (9 * 365 * 86400, "9y"),
        ];
        for (seconds, expected) in cases {
            assert_eq!(human_duration(seconds), expected);
        }
    }
}
