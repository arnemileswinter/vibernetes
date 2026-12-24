use super::{Generation, Strategy};

pub struct LimitRange;

impl Strategy for LimitRange {
    fn generation(&self) -> Generation {
        Generation::Untracked
    }
}
