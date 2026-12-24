use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::time::Instant;

/// Wall-clock time derived from the tokio clock, so that a paused runtime makes every
/// timestamp of the agent deterministic.
#[derive(Debug, Clone, Copy)]
pub struct Clock {
    origin: Instant,
    /// Nanoseconds since the Unix epoch at `origin`.
    epoch_nanos: i128,
}

impl Clock {
    #[must_use]
    pub fn system() -> Self {
        let since_epoch = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or(Duration::ZERO);
        Self {
            origin: Instant::now(),
            epoch_nanos: i128::try_from(since_epoch.as_nanos()).unwrap_or(i128::MAX),
        }
    }

    /// A clock that reads `unix_seconds` now and advances with the tokio clock.
    #[must_use]
    pub fn starting_at(unix_seconds: i64) -> Self {
        Self {
            origin: Instant::now(),
            epoch_nanos: i128::from(unix_seconds) * 1_000_000_000,
        }
    }

    #[must_use]
    pub fn instant(&self) -> Instant {
        Instant::now()
    }

    /// Nanoseconds since the Unix epoch, the unit of CRI timestamps.
    #[must_use]
    pub fn unix_nanos(&self) -> i64 {
        let elapsed = i128::try_from(self.origin.elapsed().as_nanos()).unwrap_or(i128::MAX);
        i64::try_from(self.epoch_nanos.saturating_add(elapsed)).unwrap_or(i64::MAX)
    }

    #[must_use]
    pub fn unix_seconds(&self) -> i64 {
        self.unix_nanos().div_euclid(1_000_000_000)
    }
}
