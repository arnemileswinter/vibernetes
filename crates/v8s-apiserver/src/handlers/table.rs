//! The `Table` and `PartialObjectMetadata` representations of objects.

use bytes::Bytes;
use serde_json::{Map, Value, json};
use v8s_api::status::Status;
use v8s_api::time::Time;

use crate::registry::ResourceInfo;
use crate::registry::strategy::CustomColumn;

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
        meta.into()
    }
}

/// A duration as kubectl shows ages: the two most significant units at most.
pub(super) fn human_duration(seconds: i64) -> String {
    let (minutes, hours) = (seconds / 60, seconds / 3600);
    let pair = |major: i64, major_unit: &str, minor: i64, minor_unit: &str| {
        if minor == 0 {
            format!("{major}{major_unit}")
        } else {
            format!("{major}{major_unit}{minor}{minor_unit}")
        }
    };
    if seconds < -1 {
        "<invalid>".to_owned()
    } else if seconds < 0 {
        "0s".to_owned()
    } else if seconds < 120 {
        format!("{seconds}s")
    } else if minutes < 10 {
        pair(minutes, "m", seconds % 60, "s")
    } else if minutes < 180 {
        format!("{minutes}m")
    } else if hours < 8 {
        pair(hours, "h", minutes % 60, "m")
    } else if hours < 48 {
        format!("{hours}h")
    } else if hours < 24 * 8 {
        pair(hours / 24, "d", hours % 24, "h")
    } else if hours < 24 * 365 * 2 {
        format!("{}d", hours / 24)
    } else if hours < 24 * 365 * 8 {
        pair(hours / 24 / 365, "y", (hours / 24) % 365, "d")
    } else {
        format!("{}y", hours / 24 / 365)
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

/// Objects as a `Table` with the columns of the resource's strategy.
pub(super) fn table(
    info: &ResourceInfo,
    items: &[Bytes],
    meta: &Value,
    include: IncludeObject,
    meta_version: &str,
    now: Time,
) -> Result<Value, Status> {
    if let Some(columns) = info.strategy.custom_columns() {
        return custom_table(info, columns, items, meta, include, meta_version);
    }
    let columns = info.strategy.columns();
    let definitions: Vec<Value> = columns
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
        .collect();
    let mut rows = Vec::with_capacity(items.len());
    for bytes in items {
        let object = parse(bytes)?;
        let mut own = info.strategy.cells(&object).into_iter();
        let cells: Vec<Value> = columns
            .iter()
            .map(|column| match column.name {
                "Name" => object
                    .pointer("/metadata/name")
                    .cloned()
                    .unwrap_or_default(),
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
            .collect();
        let mut row = json!({"cells": cells});
        match include {
            IncludeObject::None => {}
            IncludeObject::Metadata => row["object"] = partial(&object, meta_version),
            IncludeObject::Object => row["object"] = object,
        }
        rows.push(row);
    }
    Ok(json!({
        "kind": "Table",
        "apiVersion": format!("meta.k8s.io/{meta_version}"),
        "metadata": meta,
        "columnDefinitions": definitions,
        "rows": rows,
    }))
}

/// A `Table` whose columns are data of the resource's definition.
fn custom_table(
    info: &ResourceInfo,
    columns: &[CustomColumn],
    items: &[Bytes],
    meta: &Value,
    include: IncludeObject,
    meta_version: &str,
) -> Result<Value, Status> {
    let definitions: Vec<Value> = columns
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
        .collect();
    let mut rows = Vec::with_capacity(items.len());
    for bytes in items {
        let object = parse(bytes)?;
        let mut cells = vec![
            object
                .pointer("/metadata/name")
                .cloned()
                .unwrap_or_default(),
        ];
        cells.extend(info.strategy.cells(&object));
        let mut row = json!({"cells": cells});
        match include {
            IncludeObject::None => {}
            IncludeObject::Metadata => row["object"] = partial(&object, meta_version),
            IncludeObject::Object => row["object"] = object,
        }
        rows.push(row);
    }
    Ok(json!({
        "kind": "Table",
        "apiVersion": format!("meta.k8s.io/{meta_version}"),
        "metadata": meta,
        "columnDefinitions": definitions,
        "rows": rows,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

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
