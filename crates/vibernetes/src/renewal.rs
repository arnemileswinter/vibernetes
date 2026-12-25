//! Keeps what expires fresh while the process runs: renews at four fifths of a validity
//! as the wall clock tells it, which goes on while the machine is suspended and may be
//! set, and tries again soon when that fails.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rustls_pki_types::CertificateDer;
use tracing::{info, warn};
use v8s_crypto::cert::{Validity, inspect};

type Error = Box<dyn std::error::Error + Send + Sync>;

pub const RETRY: Duration = Duration::from_secs(3600);
/// How soon a wall clock that jumped is noticed.
const STEP: Duration = Duration::from_secs(60);

/// Seconds since 1970, as a [`Validity`] counts.
#[must_use]
pub fn unix(time: SystemTime) -> i64 {
    let since = time.duration_since(UNIX_EPOCH).unwrap_or_default();
    i64::try_from(since.as_secs()).unwrap_or(i64::MAX)
}

/// The time during which all of `certificates` are valid.
///
/// # Errors
/// When one cannot be read.
pub fn validity<'a>(
    certificates: impl IntoIterator<Item = &'a CertificateDer<'static>>,
) -> Result<Validity, Error> {
    let mut all = Validity {
        not_before: 0,
        not_after: i64::MAX,
    };
    for certificate in certificates {
        let one = inspect(certificate)?;
        all.not_before = all.not_before.max(one.not_before);
        all.not_after = all.not_after.min(one.not_after);
    }
    Ok(all)
}

/// How long `validity` needs no renewal yet, at `now`; `None` when it needs one: four
/// fifths are over, or the clock was set back to before it began.
#[must_use]
pub fn remaining(validity: Validity, now: i64) -> Option<Duration> {
    let lifetime = validity.not_after.saturating_sub(validity.not_before);
    let due = validity.not_before.saturating_add(lifetime / 5 * 4);
    if now < validity.not_before || now >= due {
        return None;
    }
    u64::try_from(due - now).ok().map(Duration::from_secs)
}

/// Calls `renew` when what is valid for `validity` is due, and again when what it made
/// valid is; after `retry` when it failed, and never sooner than that after a renewal.
/// Never returns.
pub async fn run<F>(what: &str, validity: Validity, retry: Duration, renew: F)
where
    F: FnMut(SystemTime) -> Result<Validity, Error>,
{
    run_by(SystemTime::now, what, validity, retry, renew).await;
}

async fn run_by<F>(
    clock: impl Fn() -> SystemTime,
    what: &str,
    mut validity: Validity,
    retry: Duration,
    mut renew: F,
) where
    F: FnMut(SystemTime) -> Result<Validity, Error>,
{
    loop {
        while let Some(remaining) = remaining(validity, unix(clock())) {
            tokio::time::sleep(remaining.min(STEP)).await;
        }
        match renew(clock()) {
            Ok(renewed) => {
                info!(what, "renewed");
                validity = renewed;
                if remaining(validity, unix(clock())).is_some() {
                    continue;
                }
            }
            Err(error) => warn!(what, %error, "renewal failed; trying again"),
        }
        tokio::time::sleep(retry).await;
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use tokio::time::Instant;

    use super::*;

    const DAY: u64 = 86_400;
    const START: u64 = 1_800_000_000;

    /// A wall clock that goes with the paused time of the runtime until it is set.
    struct Wall {
        started: Instant,
        set: Cell<i64>,
    }

    impl Wall {
        fn new() -> Self {
            Self {
                started: Instant::now(),
                set: Cell::new(0),
            }
        }

        fn now(&self) -> SystemTime {
            let now = START + self.started.elapsed().as_secs();
            UNIX_EPOCH + Duration::from_secs(now.checked_add_signed(self.set.get()).unwrap())
        }

        fn valid_for(&self, lifetime: Duration) -> Validity {
            valid(self.now(), lifetime)
        }
    }

    fn valid(from: SystemTime, lifetime: Duration) -> Validity {
        Validity {
            not_before: unix(from),
            not_after: unix(from + lifetime),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn renewal_keeps_ninety_day_certificates_valid_over_a_year_with_a_failure() {
        let wall = Wall::new();
        let lifetime = Duration::from_secs(90 * DAY);
        let mut calls = Vec::new();
        let first = wall.valid_for(lifetime);
        let renewing = run_by(
            || wall.now(),
            "test",
            first,
            RETRY,
            |now| {
                calls.push(wall.started.elapsed().as_secs());
                // The second renewal fails once.
                if calls.len() == 2 {
                    return Err("no".into());
                }
                Ok(valid(now, lifetime))
            },
        );
        let _ = tokio::time::timeout(Duration::from_secs(365 * DAY), renewing).await;
        let hour = RETRY.as_secs();
        assert_eq!(
            calls,
            [
                72 * DAY,
                144 * DAY,
                144 * DAY + hour,
                216 * DAY + hour,
                288 * DAY + hour,
                360 * DAY + hour,
            ]
        );
        // Each certificate was replaced before its ninety days ended, the failure included.
        assert!(calls[2] < 72 * DAY + 90 * DAY);
    }

    #[tokio::test(start_paused = true)]
    async fn renews_before_the_lifetime_ends_and_again_after_a_failure() {
        let wall = Wall::new();
        let lifetime = Duration::from_secs(50);
        let mut calls = Vec::new();
        let first = wall.valid_for(lifetime);
        let retry = Duration::from_secs(5);
        let renewing = run_by(
            || wall.now(),
            "test",
            first,
            retry,
            |now| {
                calls.push(wall.started.elapsed());
                // The second attempt fails and is repeated sooner than a renewal is due.
                if calls.len() == 2 {
                    return Err("no".into());
                }
                Ok(valid(now, lifetime))
            },
        );
        let _ = tokio::time::timeout(Duration::from_secs(120), renewing).await;
        assert!(calls.len() >= 3);
        assert!(calls[0] >= Duration::from_secs(40), "{calls:?}");
        assert!(calls[0] < lifetime, "{calls:?}");
        let again = calls[2] - calls[1];
        assert!(again >= retry && again < retry * 2, "{calls:?}");
    }

    /// When a renewal follows on the clock being set by `jump` seconds after ten days.
    async fn after_a_jump(jump: i64) -> Vec<Duration> {
        let wall = Wall::new();
        let lifetime = Duration::from_secs(90 * DAY);
        let mut calls = Vec::new();
        let first = wall.valid_for(lifetime);
        let renewing = run_by(
            || wall.now(),
            "test",
            first,
            RETRY,
            |now| {
                calls.push(wall.started.elapsed());
                Ok(valid(now, lifetime))
            },
        );
        let set = async {
            tokio::time::sleep(Duration::from_secs(10 * DAY)).await;
            wall.set.set(jump);
            tokio::time::sleep(Duration::from_secs(20 * DAY)).await;
        };
        tokio::select! {
            () = renewing => {}
            () = set => {}
        }
        calls
    }

    #[tokio::test(start_paused = true)]
    async fn a_suspended_machine_and_a_clock_that_is_set_do_not_outlive_a_certificate() {
        let ten_days = Duration::from_secs(10 * DAY);
        let day = i64::try_from(DAY).unwrap();
        // Past four fifths, or past the end: renewed as soon as it is seen, and once.
        for forward in [70 * day, 300 * day] {
            let calls = after_a_jump(forward).await;
            assert_eq!(calls.len(), 1, "{calls:?}");
            assert!(calls[0] >= ten_days && calls[0] <= ten_days + STEP);
        }
        // Set back to before the certificate began to be valid.
        let calls = after_a_jump(-400 * day).await;
        assert_eq!(calls.len(), 1, "{calls:?}");
        assert!(calls[0] <= ten_days + STEP);
        // Neither matters while the certificate is good.
        for harmless in [20 * day, -5 * day] {
            assert!(after_a_jump(harmless).await.is_empty());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn an_authority_near_its_end_is_not_asked_all_the_time() {
        let wall = Wall::new();
        let mut calls = 0;
        let ended = Validity {
            not_before: 0,
            not_after: unix(wall.now()) + 60,
        };
        let renewing = run_by(
            || wall.now(),
            "test",
            ended,
            RETRY,
            |_| {
                calls += 1;
                Ok(ended)
            },
        );
        let _ = tokio::time::timeout(Duration::from_secs(DAY - 1), renewing).await;
        assert_eq!(calls, 24);
    }

    #[test]
    fn the_shortest_certificate_counts() {
        use v8s_crypto::alg::KeyType;
        use v8s_crypto::cert::CertificateAuthority;

        let make = |not_before, not_after| {
            let window = Validity {
                not_before,
                not_after,
            };
            let (authority, _) =
                CertificateAuthority::generate(KeyType::DEFAULT, "test", window).unwrap();
            authority.certificate().clone()
        };
        let (one, two) = (
            make(1_800_000_000, 1_800_500_000),
            make(1_800_000_300, 1_800_900_000),
        );
        let both = validity([&one, &two]).unwrap();
        assert_eq!(
            (both.not_before, both.not_after),
            (1_800_000_300, 1_800_500_000)
        );
    }
}
