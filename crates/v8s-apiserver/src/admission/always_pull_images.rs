use std::collections::{HashMap, HashSet};

use v8s_api::status::Status;
use v8s_api::status::field::{Error, Path};
use v8s_api::value::Value;

use super::{Operation, Outcome, Plugin, Request, by_name};

const CONTAINERS: [&str; 3] = ["initContainers", "containers", "ephemeralContainers"];
const ALWAYS: &str = "Always";

/// Makes every pod pull its images anew, so that the credentials to do so are asked for
/// also where an image is present already.
pub struct AlwaysPullImages;

fn elements<'a>(pod: &'a Value, list: &str) -> &'a [Value] {
    pod.get("spec")
        .and_then(|spec| spec.get(list))
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

fn text<'a>(object: &'a Value, key: &str) -> &'a str {
    object.get(key).and_then(Value::as_str).unwrap_or_default()
}

type Named<'a> = HashMap<&'a str, &'a Value>;

fn named<'a>(before: &Named<'a>, element: &Value) -> Option<&'a Value> {
    before.get(text(element, "name")).copied()
}

fn image_volume(volume: &Value) -> Option<&Value> {
    volume.get("image").filter(|image| image.is_object())
}

/// Whether `volume` holds an image that the volume of its name before did not.
fn is_new_image_volume(before: &Named<'_>, volume: &Value) -> bool {
    image_volume(volume).is_some_and(|image| {
        named(before, volume)
            .and_then(image_volume)
            .is_none_or(|before| text(before, "reference") != text(image, "reference"))
    })
}

fn brings_images(old: &Value, pod: &Value) -> bool {
    let images = |pod| {
        CONTAINERS
            .into_iter()
            .flat_map(move |list| elements(pod, list))
            .map(|container| text(container, "image"))
    };
    let before: HashSet<&str> = images(old).collect();
    let containers = by_name(elements(old, "containers"));
    let volumes = by_name(elements(old, "volumes"));
    images(pod).any(|image| !before.contains(image))
        || elements(pod, "containers")
            .iter()
            .any(|container| named(&containers, container).is_none())
        || elements(pod, "volumes")
            .iter()
            .any(|volume| is_new_image_volume(&volumes, volume))
}

/// Where a pull policy must be `Always`: the list, the position in it and the field.
/// Through `pods/dynamic` only what is new counts, since the policy of what the pod has
/// cannot change.
fn pulled(request: &Request<'_>, pod: &Value) -> Vec<(&'static str, usize, &'static str)> {
    if !request.sets_pod_spec() {
        return Vec::new();
    }
    let old = match request.operation {
        Operation::Update => request.old_object,
        _ => None,
    };
    if old.is_some_and(|old| !brings_images(old, pod)) {
        return Vec::new();
    }
    let dynamic = old.filter(|_| request.subresource == "dynamic");
    let mut places = Vec::new();
    let before = |list: &str| dynamic.map(|old| by_name(elements(old, list)));
    for list in CONTAINERS {
        let before = before(list);
        for (index, container) in elements(pod, list).iter().enumerate() {
            let is_pulled = before.as_ref().is_none_or(|before| {
                list != "ephemeralContainers"
                    && named(before, container)
                        .is_none_or(|before| text(before, "image") != text(container, "image"))
            });
            if is_pulled {
                places.push((list, index, "imagePullPolicy"));
            }
        }
    }
    let before = before("volumes");
    for (index, volume) in elements(pod, "volumes").iter().enumerate() {
        let is_pulled = match &before {
            Some(before) => is_new_image_volume(before, volume),
            None => image_volume(volume).is_some(),
        };
        if is_pulled {
            places.push(("volumes", index, "pullPolicy"));
        }
    }
    places
}

impl Plugin for AlwaysPullImages {
    fn name(&self) -> &'static str {
        "AlwaysPullImages"
    }

    fn admit(
        &self,
        request: &Request<'_>,
        object: &mut Value,
        _outcome: &mut Outcome,
    ) -> Result<(), Status> {
        for (list, index, field) in pulled(request, object) {
            let holder = if list == "volumes" { "/image" } else { "" };
            let holder = object.pointer_mut(&format!("/spec/{list}/{index}{holder}"));
            if let Some(holder) = holder.and_then(Value::as_object_mut) {
                holder.insert(field.to_owned(), ALWAYS.into());
            }
        }
        Ok(())
    }

    fn validate(
        &self,
        request: &Request<'_>,
        object: &Value,
        _outcome: &mut Outcome,
    ) -> Result<(), Status> {
        let mut refusals = Vec::new();
        for (list, index, field) in pulled(request, object) {
            let element = &elements(object, list)[index];
            let path = Path::new("spec").child(list).index(index);
            let (holder, path) = match image_volume(element).filter(|_| list == "volumes") {
                Some(image) => (image, path.child("image")),
                None => (element, path),
            };
            let policy = text(holder, field);
            if policy != ALWAYS {
                let cause = Error::not_supported(&path.child(field), policy, &[ALWAYS]);
                refusals.push(request.forbidden(object, cause));
            }
        }
        if refusals.len() < 2 {
            return refusals.pop().map_or(Ok(()), Err);
        }
        let messages: Vec<&str> = refusals.iter().map(|r| r.message.as_str()).collect();
        let message = format!("[{}]", messages.join(", "));
        let refusal = refusals.swap_remove(0);
        Err(Status { message, ..refusal })
    }
}
