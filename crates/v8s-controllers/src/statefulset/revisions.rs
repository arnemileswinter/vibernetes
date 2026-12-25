//! The revisions of a set: each holds one pod template as a patch to the set.

use std::collections::{BTreeMap, BTreeSet};

use k8s_openapi::api::apps::v1::ControllerRevision;
use serde_json::{Value, json};
use v8s_api::meta::StringMap;

use super::set::Set;
use crate::framework::{Error, Owner, equal_revision, new_revision};

const PATCH_DIRECTIVE: &str = "$patch";

pub(super) fn revision_name(revision: &ControllerRevision) -> &str {
    revision.metadata.name.as_deref().unwrap_or_default()
}

/// The revision the set's template amounts to now. It carries the set's annotations, so
/// that a change cause recorded there stays with the revision.
pub(super) fn propose(
    owner: &Owner<'_>,
    set: &Set,
    annotations: &StringMap,
    number: i64,
    collision_count: i32,
) -> Result<ControllerRevision, Error> {
    let mut template = set.spec.template.clone();
    template
        .as_object_mut()
        .ok_or_else(|| Error::Invalid("StatefulSet has no pod template".into()))?
        .insert(PATCH_DIRECTIVE.into(), "replace".into());
    let labels: BTreeMap<String, String> = template
        .pointer("/metadata/labels")
        .and_then(|labels| serde_json::from_value(labels.clone()).ok())
        .unwrap_or_default();
    let mut revision = new_revision(
        owner,
        &labels,
        json!({"spec": {"template": template}}),
        number,
        Some(collision_count),
    );
    if !annotations.is_empty() {
        revision.metadata.annotations = Some(
            annotations
                .iter()
                .map(|(key, value)| (key.to_owned(), value.to_owned()))
                .collect(),
        );
    }
    Ok(revision)
}

/// The pod template a revision holds.
pub(super) fn template_of(revision: &ControllerRevision) -> Value {
    let mut template = revision
        .data
        .0
        .pointer("/spec/template")
        .cloned()
        .unwrap_or_default();
    if let Some(template) = template.as_object_mut() {
        template.remove(PATCH_DIRECTIVE);
    }
    template
}

/// Fills in what the API server defaults in a StatefulSet that is written now.
pub type SetDefaults = fn(&mut Value);

/// Whether `revision` stands for the template the set has now although its data differs:
/// the set put back to the revision and written now would get the same template. A default
/// that did not exist when the revision was made then rolls nothing out.
pub(super) fn restores_template(
    revision: &ControllerRevision,
    mut set: Value,
    defaults: SetDefaults,
) -> bool {
    let current = set["spec"]["template"].take();
    set["spec"]["template"] = template_of(revision);
    defaults(&mut set);
    set["spec"]["template"] == current
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Choice {
    /// The newest revision already holds the proposed template.
    Newest,
    /// The revision at this index holds it and becomes the newest again: a rollback.
    Renumber(usize),
    Create,
}

/// Which revision stands for the proposed one, given the stored ones oldest first.
pub(super) fn choose(revisions: &[ControllerRevision], proposed: &ControllerRevision) -> Choice {
    match revisions
        .iter()
        .rposition(|revision| equal_revision(revision, proposed))
    {
        Some(index) if index + 1 == revisions.len() => Choice::Newest,
        Some(index) => Choice::Renumber(index),
        None => Choice::Create,
    }
}

/// The oldest revisions beyond the history limit, of those nothing lives on. `revisions`
/// are oldest first; a negative limit keeps everything.
pub(super) fn expired<'a>(
    revisions: &'a [ControllerRevision],
    live: &BTreeSet<&str>,
    limit: i32,
) -> Vec<&'a ControllerRevision> {
    let Ok(limit) = usize::try_from(limit) else {
        return Vec::new();
    };
    let history: Vec<&ControllerRevision> = revisions
        .iter()
        .filter(|revision| !live.contains(revision_name(revision)))
        .collect();
    let excess = history.len().saturating_sub(limit);
    history.into_iter().take(excess).collect()
}
