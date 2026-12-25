use std::sync::atomic::{AtomicI64, Ordering};

use tokio::time::Instant;

use super::*;

const DAY: i64 = 86_400;
const START: i64 = 1_800_000_000;

/// A wall clock that follows the paused time of the test and can be set.
struct FakeClock {
    started: Instant,
    set: AtomicI64,
}

impl FakeClock {
    fn new() -> Self {
        Self {
            started: Instant::now(),
            set: AtomicI64::new(0),
        }
    }

    fn now(&self) -> i64 {
        let elapsed = i64::try_from(self.started.elapsed().as_secs()).unwrap();
        START + elapsed + self.set.load(Ordering::Relaxed)
    }
}

fn issued(not_before: i64, not_after: i64) -> Issued {
    Issued {
        chain: Vec::new(),
        key: Arc::new(PrivateKey::generate(KeyType::DEFAULT).unwrap()),
        not_before,
        not_after,
    }
}

#[test]
fn a_certificate_is_replaced_after_seven_to_nine_tenths_of_its_life() {
    let certificate = issued(START, START + 90 * DAY);
    let mut times = std::collections::BTreeSet::new();
    for _ in 0..200 {
        let renewal = certificate.renewal();
        assert!(renewal >= START + 63 * DAY, "{renewal}");
        assert!(renewal <= START + 81 * DAY, "{renewal}");
        assert!(certificate.is_valid_at(renewal));
        times.insert(renewal);
    }
    // Spread, so that nodes set up together do not ask together.
    assert!(times.len() > 100, "{}", times.len());

    // A certificate without a life is replaced at once.
    assert_eq!(issued(START, START).renewal(), START);
    assert_eq!(issued(START, START - DAY).renewal(), START);
}

#[tokio::test(start_paused = true)]
async fn the_wait_for_a_renewal_ends_when_the_clock_says_so() {
    let clock = FakeClock::new();
    let begun = Instant::now();
    sleep_until_by(START + 72 * DAY, || clock.now()).await;
    let waited = begun.elapsed();
    assert!(waited >= Duration::from_secs(72 * 86_400), "{waited:?}");
    assert!(
        waited < Duration::from_secs(72 * 86_400 + 600),
        "{waited:?}"
    );

    // A time that has passed is not waited for.
    let begun = Instant::now();
    sleep_until_by(clock.now() - 1, || clock.now()).await;
    assert_eq!(begun.elapsed(), Duration::ZERO);
}

#[tokio::test(start_paused = true)]
async fn a_clock_set_while_waiting_is_followed_within_ten_minutes() {
    // Set forward past the deadline: the wait ends at its next look at the clock.
    let clock = FakeClock::new();
    let deadline = clock.now() + 72 * DAY;
    let begun = Instant::now();
    tokio::join!(sleep_until_by(deadline, || clock.now()), async {
        tokio::time::sleep(Duration::from_secs(3600)).await;
        clock.set.store(80 * DAY, Ordering::Relaxed);
    });
    let waited = begun.elapsed();
    assert!(waited >= Duration::from_secs(3600), "{waited:?}");
    assert!(waited <= Duration::from_secs(3600 + 600), "{waited:?}");

    // Set back: the wait lasts until the clock reads the deadline, not for the time
    // that was left when it began.
    let clock = FakeClock::new();
    let deadline = clock.now() + DAY;
    let begun = Instant::now();
    tokio::join!(sleep_until_by(deadline, || clock.now()), async {
        tokio::time::sleep(Duration::from_secs(3600)).await;
        clock.set.store(-DAY, Ordering::Relaxed);
    });
    let waited = begun.elapsed();
    assert!(waited >= Duration::from_secs(2 * 86_400), "{waited:?}");
    assert!(waited < Duration::from_secs(2 * 86_400 + 600), "{waited:?}");
    assert!(clock.now() >= deadline);
}
