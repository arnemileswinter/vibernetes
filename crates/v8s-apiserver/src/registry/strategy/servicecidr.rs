use v8s_api::status::field::{BadValue, Error, ErrorList, Path};
use v8s_api::value::Value;

use super::access::{self, remove, set};
use super::apimachinery::{self, IMMUTABLE, parse_cidr_sloppy};
use super::{AGE_COLUMN, Column, Context, Generation, NAME_COLUMN, Strategy};

pub struct ServiceCidr;

fn cidrs(object: &Value) -> Vec<&str> {
    object
        .get("spec")
        .map(|spec| access::strings(spec, "cidrs").collect())
        .unwrap_or_default()
}

fn validate_spec(object: &Value) -> ErrorList {
    let path = Path::new("spec").child("cidrs");
    let cidrs = cidrs(object);
    if cidrs.is_empty() {
        return Error::required(&path, "at least one CIDR required").into();
    }
    if cidrs.len() > 2 {
        // Upstream shows its internal spec here, with the Go field name.
        let shown = serde_json::json!({ "CIDRs": cidrs });
        return Error::invalid(&path, BadValue::Json(shown), "may only hold up to 2 values").into();
    }
    let mut errors = ErrorList::new();
    for (i, cidr) in cidrs.iter().enumerate() {
        errors.append(apimachinery::cidr(&path.index(i), cidr));
    }
    let family = |cidr: &str| parse_cidr_sloppy(cidr).map(|(ip, _)| ip.is_ipv4());
    if let [first, second] = cidrs[..]
        && family(first).is_some()
        && family(first) == family(second)
    {
        errors.push(Error::invalid(
            &path,
            BadValue::Json(cidrs.iter().copied().map(Value::from).collect()),
            "may specify no more than one IP for each IP family, i.e 192.168.0.0/24 and \
             2001:db8::/64",
        ));
    }
    errors
}

impl Strategy for ServiceCidr {
    fn generation(&self) -> Generation {
        Generation::Untracked
    }

    fn columns(&self) -> &'static [Column] {
        const COLUMNS: [Column; 3] = [
            NAME_COLUMN,
            Column::new(
                "CIDRs",
                "string",
                "cidrs defines the IP blocks in CIDR notation (e.g. \"192.168.0.0/24\" or \
                 \"2001:db8::/64\") from which to assign service cluster IPs. Max of two CIDRs \
                 is allowed, one of each IP family. This field is immutable.",
            ),
            AGE_COLUMN,
        ];
        &COLUMNS
    }

    fn cells(&self, object: &Value) -> Vec<Value> {
        vec![cidrs(object).join(",").into()]
    }

    fn prepare_for_create(&self, _ctx: &Context<'_>, object: &mut Value) {
        remove(object, "status");
    }

    fn prepare_for_update(&self, ctx: &Context<'_>, object: &mut Value, old: &Value) {
        // A status update leaves the metadata alone, but for what any update may change.
        if ctx.subresource == Some("status")
            && let Some(metadata) = old.get("metadata")
        {
            let mut metadata = metadata.clone();
            for key in ["resourceVersion", "managedFields"] {
                match object.pointer(&format!("/metadata/{key}")) {
                    Some(value) => set(&mut metadata, key, value.clone()),
                    None => remove(&mut metadata, key),
                }
            }
            set(object, "metadata", metadata);
        }
    }

    fn validate(&self, _ctx: &Context<'_>, object: &Value) -> ErrorList {
        validate_spec(object)
    }

    fn validate_update(&self, ctx: &Context<'_>, object: &Value, old: &Value) -> ErrorList {
        let mut errors = ErrorList::new();
        if ctx.subresource == Some("status") {
            return errors;
        }
        let path = Path::new("spec").child("cidrs");
        let (old, new) = (cidrs(old), cidrs(object));
        if old.len() == new.len() {
            for (i, (old, new)) in old.iter().zip(&new).enumerate() {
                if old != new {
                    errors.push(Error::invalid(&path.index(i), *new, IMMUTABLE));
                }
            }
        } else if old.len() == 1 && new.len() == 2 {
            if old[0] != new[0] {
                errors.push(Error::invalid(&path.index(0), new[0], IMMUTABLE));
            }
            errors.append(validate_spec(object));
        } else {
            errors.push(Error::invalid(
                &path,
                BadValue::Json(new.iter().copied().map(Value::from).collect()),
                IMMUTABLE,
            ));
        }
        errors
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::super::fixture::Fixture;
    use super::*;

    fn cidr(cidrs: &[&str]) -> Value {
        json!({"metadata": {"name": "test-name"}, "spec": {"cidrs": cidrs}})
    }

    fn bodies(errors: &ErrorList) -> Vec<String> {
        errors.iter().map(ToString::to_string).collect()
    }

    #[tokio::test]
    async fn a_status_write_leaves_labels_finalizers_and_owners_alone() {
        let f = Fixture::new("networking.k8s.io", "servicecidrs").await;
        let mut body = cidr(&["192.168.0.0/24"]);
        body["metadata"]["labels"] = json!({"tier": "kept"});
        body["metadata"]["finalizers"] = json!(["example.com/hold"]);
        let created = f.create(body).await.unwrap();

        let mut changed = created.clone();
        changed["metadata"]["labels"] = json!({"tier": "taken"});
        changed["metadata"]["annotations"] = json!({"note": "added"});
        changed["metadata"]["finalizers"] = json!([]);
        changed["metadata"]["ownerReferences"] = json!([{
            "apiVersion": "v1",
            "kind": "Node",
            "name": "n",
            "uid": "11111111-2222-3333-4444-555555555555",
        }]);
        let updated = f.update(Some("status"), &changed).await.unwrap();
        for field in ["labels", "annotations", "finalizers", "ownerReferences"] {
            assert_eq!(
                updated["metadata"][field], created["metadata"][field],
                "{field}"
            );
        }
    }

    #[test]
    fn spec_as_upstream() {
        let cases: &[(&[&str], usize)] = &[
            (&[], 1),
            (&["192.168.0.0/24", "fd00::/64", "10.0.0.0/16"], 1),
            (&["192.168.0.0/24", "10.0.0.0/16"], 1),
            (&["fd00::/64", "fd00:1234::/64"], 1),
            (&["192.168.0.0/24"], 0),
            (&["fd00:1234::/64"], 0),
            (&["192.168.0.0/24", "fd00:1234::/64"], 0),
            (&["fd00:1234::/64", "192.168.0.0/24"], 0),
            (&["192.168.007.0/24"], 1),
            (&["192.168.0.0/24", "fd00:1234::/64", "10.0.0.0/16"], 1),
            (&["192.168.0.1/24"], 1),
            (&["fd00:1234::2/64"], 1),
            (&["192.168.0.0/024"], 1),
            (&["192.168.0.1"], 1),
            (&["FD00:1234::/64"], 1),
            (&["192.168.0.0/24", "FD00:1234::/64"], 1),
            (&["192.168.0.0/24", "192.168.0.0/24"], 1),
        ];
        for (cidrs, expected) in cases {
            let errors = validate_spec(&cidr(cidrs));
            assert_eq!(errors.len(), *expected, "{cidrs:?}: {:?}", bodies(&errors));
        }
        assert_eq!(
            bodies(&validate_spec(&cidr(&[]))),
            ["spec.cidrs: Required value: at least one CIDR required"]
        );
        assert_eq!(
            bodies(&validate_spec(&cidr(&["10.0.0.0/8", "10.1.0.0/16"]))),
            [
                "spec.cidrs: Invalid value: [\"10.0.0.0/8\",\"10.1.0.0/16\"]: may specify no \
              more than one IP for each IP family, i.e 192.168.0.0/24 and 2001:db8::/64"
            ]
        );
    }
}
