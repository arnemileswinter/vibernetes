use super::{Generation, Strategy};

pub struct ResourceQuota;

impl Strategy for ResourceQuota {
    fn generation(&self) -> Generation {
        Generation::Untracked
    }

    fn returns_deleted_object(&self) -> bool {
        true
    }
}
