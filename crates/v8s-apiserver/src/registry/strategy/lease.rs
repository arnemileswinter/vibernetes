use super::{Generation, Strategy};
use crate::registry::resource::StorageClass;

pub struct Lease;

impl Strategy for Lease {
    fn generation(&self) -> Generation {
        Generation::Untracked
    }

    fn storage_class(&self) -> StorageClass {
        StorageClass::Volatile
    }

    fn allow_create_on_update(&self) -> bool {
        true
    }
}
