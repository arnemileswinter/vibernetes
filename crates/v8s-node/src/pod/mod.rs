//! Pod lifecycle: from a Pod object to sandboxes and containers in the runtime.

pub(crate) mod dns;
pub(crate) mod expansion;
pub(crate) mod hosts;
pub(crate) mod resources;
pub(crate) mod security;
