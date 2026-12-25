//! Who owns which fields after an apply or an update.

use std::collections::BTreeMap;
use std::ops::Deref;
use std::sync::Arc;

use serde_json::Value;

use super::path::{PathElement, compare_values, path_string};
use super::set::Set;
use super::typed::{self, Comparison};
use super::types::TypeRef;

/// A value that is read where it is, or was made here. A clone is the same value: walks
/// convert an object once for each of its managers, mostly to the version it has.
#[derive(Clone)]
pub(crate) enum Held<'a> {
    Borrowed(&'a Value),
    Made(Arc<Value>),
}

impl Held<'_> {
    pub(crate) fn into_value(self) -> Value {
        match self {
            Self::Borrowed(value) => value.clone(),
            Self::Made(value) => Arc::unwrap_or_clone(value),
        }
    }
}

impl From<Value> for Held<'_> {
    fn from(value: Value) -> Self {
        Self::Made(Arc::new(value))
    }
}

impl Deref for Held<'_> {
    type Target = Value;

    fn deref(&self) -> &Value {
        match self {
            Self::Borrowed(value) => value,
            Self::Made(value) => value,
        }
    }
}

/// A value with its type.
#[derive(Clone)]
pub(crate) struct Typed<'a> {
    pub value: Held<'a>,
    pub ty: TypeRef<'a>,
}

pub(crate) enum ConvertError {
    /// The version no longer exists; what its managers own is forgotten.
    MissingVersion,
    Failed(String),
}

/// Converts an object to another version of its API.
pub(crate) trait Converter<'a> {
    fn convert(
        &self,
        object: &Typed<'a>,
        version: &str,
    ) -> std::result::Result<Typed<'a>, ConvertError>;
}

/// The fields one manager owns, at the version it last wrote them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct VersionedSet {
    pub set: Set,
    pub api_version: String,
    pub applied: bool,
}

pub(crate) type Managers = BTreeMap<String, VersionedSet>;

/// A field an apply would change that another manager owns.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Conflict {
    pub manager: String,
    pub path: Vec<PathElement>,
}

impl std::fmt::Display for Conflict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "conflict with {}: {}",
            crate::gofmt::quote(&self.manager),
            path_string(&self.path)
        )
    }
}

#[derive(Debug)]
pub(crate) enum UpdateError {
    Conflicts(Vec<Conflict>),
    Failed(String),
}

pub(crate) struct Updater<'u, 'a> {
    pub converter: &'u dyn Converter<'a>,
    /// Per version, fields nobody owns.
    pub ignored: &'u BTreeMap<String, Set>,
    /// Whether an apply that changes nothing still returns the object.
    pub return_input_on_noop: bool,
}

type Result<T> = std::result::Result<T, UpdateError>;

/// The most bytes the paths of the conflicts of one apply may have together.
const MAX_CONFLICT_BYTES: usize = 16 * 1024 * 1024;

fn failed<E: std::fmt::Display>(what: &'static str) -> impl Fn(E) -> UpdateError {
    move |error| UpdateError::Failed(format!("{what}: {error}"))
}

impl<'a> Updater<'_, 'a> {
    fn convert(&self, object: &Typed<'a>, version: &str) -> Result<Option<Typed<'a>>> {
        match self.converter.convert(object, version) {
            Ok(converted) => Ok(Some(converted)),
            Err(ConvertError::MissingVersion) => Ok(None),
            Err(ConvertError::Failed(reason)) => Err(UpdateError::Failed(reason)),
        }
    }

    fn compare(&self, old: &Typed<'a>, new: &Typed<'a>, version: &str) -> Result<Comparison> {
        let mut comparison = typed::compare(old.ty, &old.value, &new.value)
            .map_err(failed("failed to compare objects"))?;
        // Nobody owns the record of who owns what, and a new object comes without it.
        let record = ["metadata", "managedFields"].map(PathElement::field);
        comparison.removed.remove(&record);
        comparison.exclude(self.ignored.get(version));
        Ok(comparison)
    }

    fn filtered(&self, set: Set, version: &str) -> Set {
        match self.ignored.get(version) {
            Some(ignored) => set.recursive_difference(ignored),
            None => set,
        }
    }

    /// Takes from every other manager what `new` changes or removes. Unless
    /// forced, a change to a field another manager owns is a conflict.
    fn update(
        &self,
        old: &Typed<'a>,
        new: &Typed<'a>,
        version: &str,
        mut managers: Managers,
        workflow: &str,
        force: bool,
    ) -> Result<(Managers, Comparison)> {
        let mut versions = BTreeMap::new();
        versions.insert(version.to_owned(), self.compare(old, new, version)?);
        let mut conflicts = Vec::new();
        let mut room = Some(MAX_CONFLICT_BYTES);
        let mut obsolete = Vec::new();

        for (manager, owned) in &mut managers {
            if manager == workflow {
                continue;
            }
            if !versions.contains_key(&owned.api_version) {
                let convert = |object, what| -> Result<Option<Typed<'a>>> {
                    self.convert(object, &owned.api_version)
                        .map_err(|e| match e {
                            UpdateError::Failed(reason) => UpdateError::Failed(format!(
                                "failed to convert {what} object: {reason}"
                            )),
                            other => other,
                        })
                };
                let (Some(old), Some(new)) = (convert(old, "old")?, convert(new, "new")?) else {
                    obsolete.push(manager.clone());
                    continue;
                };
                let comparison = self.compare(&old, &new, &owned.api_version)?;
                versions.insert(owned.api_version.clone(), comparison);
            }
            let Some(comparison) = versions.get(&owned.api_version) else {
                continue;
            };
            let conflict = owned
                .set
                .intersection(&comparison.modified.union(&comparison.added));
            if !force {
                conflict.for_each_path(&mut |path| {
                    room = room.and_then(|room| room.checked_sub(path_string(path).len()));
                    if room.is_some() {
                        conflicts.push(Conflict {
                            manager: manager.clone(),
                            path: path.to_vec(),
                        });
                    }
                });
                if room.is_none() {
                    return Err(UpdateError::Failed(
                        "the apply conflicts with other managers in too many fields".to_owned(),
                    ));
                }
            }
            owned.set = owned
                .set
                .difference(&conflict)
                .difference(&comparison.removed);
        }
        if !conflicts.is_empty() {
            return Err(UpdateError::Conflicts(conflicts));
        }
        for manager in obsolete {
            managers.remove(&manager);
        }
        managers.retain(|_, owned| !owned.set.is_empty());
        let comparison = versions.remove(version).unwrap_or_default();
        Ok((managers, comparison))
    }

    /// The owners after `manager` replaced `live` with `new`.
    pub(crate) fn updated(
        &self,
        live: &Typed<'a>,
        new: &Typed<'a>,
        version: &str,
        managers: Managers,
        manager: &str,
    ) -> Result<Managers> {
        let managers = self.reconciled(live, managers)?;
        let (mut managers, comparison) =
            self.update(live, new, version, managers, manager, true)?;
        let owned = managers
            .remove(manager)
            .map(|owned| owned.set)
            .unwrap_or_default();
        let set = owned
            .difference(&comparison.removed)
            .union(&comparison.modified)
            .union(&comparison.added);
        let set = self.filtered(set, version);
        if !set.is_empty() {
            managers.insert(
                manager.to_owned(),
                VersionedSet {
                    set,
                    api_version: version.to_owned(),
                    applied: false,
                },
            );
        }
        Ok(managers)
    }

    /// Applies `config` to `live` for `manager`: the object that results,
    /// or `None` if it is `live` unchanged, and the owners.
    pub(crate) fn applied(
        &self,
        live: &Typed<'a>,
        config: &Typed<'a>,
        version: &str,
        managers: Managers,
        manager: &str,
        force: bool,
    ) -> Result<(Option<Typed<'a>>, Managers)> {
        let mut managers = self.reconciled(live, managers)?;
        let merged = Typed {
            value: typed::merge(live.ty, &live.value, &config.value)
                .map_err(failed("failed to merge config"))?
                .into(),
            ty: live.ty,
        };
        let set = typed::field_set(config.ty, &config.value)
            .map_err(failed("failed to get field set"))?;
        let last = managers.insert(
            manager.to_owned(),
            VersionedSet {
                set: self.filtered(set, version),
                api_version: version.to_owned(),
                applied: true,
            },
        );
        let new = self
            .prune(merged, &managers, version, last.as_ref())
            .map_err(|e| match e {
                UpdateError::Failed(reason) => {
                    UpdateError::Failed(format!("failed to prune fields: {reason}"))
                }
                other => other,
            })?;
        let (managers, _) = self.update(live, &new, version, managers, manager, force)?;
        let unchanged =
            !self.return_input_on_noop && compare_values(&live.value, &new.value).is_eq();
        Ok(((!unchanged).then_some(new), managers))
    }

    /// Removes from `merged` what the manager applied last time and no
    /// longer applies, unless another manager owns it.
    fn prune(
        &self,
        merged: Typed<'a>,
        managers: &Managers,
        version: &str,
        last: Option<&VersionedSet>,
    ) -> Result<Typed<'a>> {
        let Some(last) = last.filter(|last| !last.set.is_empty()) else {
            return Ok(merged);
        };
        let Some(converted) = self.convert(&merged, &last.api_version).map_err(prefix(
            "failed to convert merged object to last applied version",
        ))?
        else {
            return Ok(merged);
        };
        let ty = converted.ty;
        let pruned = Typed {
            value: typed::remove(
                ty,
                &converted.value,
                &typed::with_named_fields(&last.set, ty),
            )
            .into(),
            ty,
        };
        let pruned = self
            .add_back_owned(converted.clone(), pruned, &last.api_version, managers)
            .map_err(prefix("failed add back owned items"))?;
        let pruned = self
            .add_back_dangling(&converted, &pruned, last)
            .map_err(prefix("failed add back dangling items"))?;
        match self.convert(&pruned, version)? {
            Some(pruned) => Ok(pruned),
            None => Err(UpdateError::Failed(format!(
                "no version {version} to convert to"
            ))),
        }
    }

    /// Restores what pruning removed although a manager owns it, version by
    /// version, the pruned version first.
    fn add_back_owned(
        &self,
        mut merged: Typed<'a>,
        mut pruned: Typed<'a>,
        pruned_version: &str,
        managers: &Managers,
    ) -> Result<Typed<'a>> {
        let mut owned: BTreeMap<&str, Set> = BTreeMap::new();
        for manager in managers.values() {
            let set = owned.entry(&manager.api_version).or_default();
            *set = set.union(&manager.set);
        }
        let first = owned.remove_entry(pruned_version);
        for (version, owned) in first.into_iter().chain(owned) {
            let (Some(m), Some(p)) = (
                self.convert(&merged, version)
                    .map_err(prefix("failed to convert merged object"))?,
                self.convert(&pruned, version)
                    .map_err(prefix("failed to convert pruned object"))?,
            ) else {
                continue;
            };
            let merged_set = typed::field_set(m.ty, &m.value)
                .map_err(failed("failed to create field set from merged object"))?;
            let pruned_set = typed::field_set(p.ty, &p.value)
                .map_err(failed("failed to create field set from pruned object"))?;
            let named = |set: &Set| typed::with_named_fields(set, m.ty);
            let gone = named(&merged_set).difference(&named(&pruned_set).union(&named(&owned)));
            pruned = Typed {
                value: typed::remove(m.ty, &m.value, &gone).into(),
                ty: m.ty,
            };
            merged = m;
        }
        Ok(pruned)
    }

    /// Restores what pruning removed although the manager never applied it.
    fn add_back_dangling(
        &self,
        merged: &Typed<'a>,
        pruned: &Typed<'a>,
        last: &VersionedSet,
    ) -> Result<Typed<'a>> {
        let Some(pruned) = self.convert(pruned, &last.api_version).map_err(prefix(
            "failed to convert pruned object to last applied version",
        ))?
        else {
            return Ok(merged.clone());
        };
        let pruned_set = typed::field_set(pruned.ty, &pruned.value).map_err(failed(
            "failed to create field set from pruned object in last applied version",
        ))?;
        let merged_set = typed::field_set(merged.ty, &merged.value).map_err(failed(
            "failed to create field set from merged object in last applied version",
        ))?;
        let named = |set: &Set| typed::with_named_fields(set, merged.ty);
        let gone = named(&merged_set)
            .difference(&named(&pruned_set))
            .intersection(&named(&last.set));
        Ok(Typed {
            value: typed::remove(merged.ty, &merged.value, &gone).into(),
            ty: merged.ty,
        })
    }

    /// Adapts what every manager owns to the schema of its version as it is
    /// now.
    fn reconciled(&self, live: &Typed<'a>, managers: Managers) -> Result<Managers> {
        let mut out = Managers::new();
        for (manager, mut owned) in managers {
            let Some(converted) = self.convert(live, &owned.api_version)? else {
                continue;
            };
            if let Some(set) =
                typed::reconcile(&owned.set, converted.ty).map_err(UpdateError::Failed)?
            {
                owned.set = set;
            }
            out.insert(manager, owned);
        }
        Ok(out)
    }
}

fn prefix(what: &'static str) -> impl Fn(UpdateError) -> UpdateError {
    move |error| match error {
        UpdateError::Failed(reason) => UpdateError::Failed(format!("{what}: {reason}")),
        other => other,
    }
}
