//! Keeps what expires fresh while the process runs: renews at four fifths of a lifetime
//! and tries again soon when that fails.

use std::time::{Duration, SystemTime};

use tracing::{info, warn};

use crate::Error;

/// The part of a lifetime after which a certificate is renewed.
const RENEW_AT: f64 = 0.8;
pub const RETRY: Duration = Duration::from_secs(3600);

fn due(lifetime: Duration) -> Duration {
    lifetime.mul_f64(RENEW_AT)
}

/// Calls `renew` whenever four fifths of `lifetime` have passed since it last succeeded,
/// and after `retry` when it failed. Never returns.
pub async fn run<F>(what: &str, lifetime: Duration, retry: Duration, mut renew: F)
where
    F: FnMut(SystemTime) -> Result<(), Error>,
{
    let mut wait = due(lifetime);
    loop {
        tokio::time::sleep(wait).await;
        wait = match renew(SystemTime::now()) {
            Ok(()) => {
                info!(what, "renewed");
                due(lifetime)
            }
            Err(error) => {
                warn!(what, %error, "renewal failed; trying again");
                retry.min(due(lifetime))
            }
        };
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU32, Ordering};

    use super::*;

    #[tokio::test]
    async fn renews_before_the_lifetime_ends_and_again_after_a_failure() {
        let lifetime = Duration::from_millis(50);
        let calls = AtomicU32::new(0);
        let started = std::time::Instant::now();
        let mut first = None;
        let renewing = run("test", lifetime, Duration::from_millis(5), |_| {
            first.get_or_insert_with(|| started.elapsed());
            // The second attempt fails and is repeated sooner than a renewal is due.
            if calls.fetch_add(1, Ordering::Relaxed) == 1 {
                return Err("no".into());
            }
            Ok(())
        });
        let _ = tokio::time::timeout(Duration::from_millis(120), renewing).await;
        assert!(calls.load(Ordering::Relaxed) >= 3);
        let first = first.unwrap();
        assert!(first >= Duration::from_millis(40), "{first:?}");
        assert!(first < lifetime + Duration::from_millis(40), "{first:?}");
    }
}
