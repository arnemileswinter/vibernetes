//! Server-side apply: field ownership tracked in `managedFields`.

mod path;
mod set;

pub use path::{PathElement, PathElementError};
pub use set::{FieldsV1Error, Set};
