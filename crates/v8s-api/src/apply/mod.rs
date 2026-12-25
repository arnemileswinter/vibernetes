//! Server-side apply: field ownership tracked in `managedFields`.

mod managed;
mod path;
mod set;
#[cfg(test)]
mod tests;
mod typed;
mod types;
mod update;

pub(crate) use managed::unclassified;
pub use managed::{
    ConversionError, Converted, FieldManager, Updated, VersionConverter, builtin_zero_object,
};
pub use path::{PathElement, PathElementError};
pub use set::{FieldsV1Error, Set};
pub use update::Conflict;
