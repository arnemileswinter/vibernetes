use std::time::{SystemTime, UNIX_EPOCH};

use k8s_openapi::jiff::Timestamp;

/// The wall clock controllers read. Delays are tokio timers; a test that pauses tokio's time
/// pairs it with a clock that follows it.
pub trait Clock: Send + Sync + 'static {
    fn now(&self) -> Timestamp;
}

pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Timestamp {
        let since_epoch = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        i64::try_from(since_epoch.as_secs())
            .ok()
            .and_then(|secs| {
                Timestamp::new(secs, i32::try_from(since_epoch.subsec_nanos()).ok()?).ok()
            })
            .unwrap_or(Timestamp::UNIX_EPOCH)
    }
}
