pub mod json;
pub mod merge;
mod request;
pub mod strategic;
pub mod yaml;

pub use request::{
    APPLY_PATCH_YAML, JSON_PATCH, MERGE_PATCH, PatchOptions, PatchOutcome, Patcher,
    STRATEGIC_MERGE_PATCH, apply_patch, json_patch, merge_patch, patcher, strategic_merge_patch,
};
