//! When there is enough to give back.

use std::fs::File;
use std::io::Read;
use std::time::{Duration, Instant};

use crate::glibc;

const MIB: usize = 1024 * 1024;
/// How often to look, and so the least time between two times that memory is given back.
const PAUSE: Duration = Duration::from_secs(5);
/// Less is not worth it: stacks and static data count too, and so do the gaps in pages
/// that are partly used.
const WORTH: usize = 16 * MIB;
/// How long to leave memory alone that could not be given back.
const FUTILE: Duration = Duration::from_secs(60);

pub fn keep_small() {
    let mut idle = Idle::default();
    loop {
        std::thread::sleep(PAUSE);
        let Some(before) = unused() else {
            continue;
        };
        if idle.is_due(before, Instant::now()) {
            glibc::trim();
            idle.trimmed(before, unused().unwrap_or(before), Instant::now());
        }
    }
}

/// The memory the kernel has given to the process and nothing has allocated.
fn unused() -> Option<usize> {
    let mut status = [0; 4096];
    let read = File::open("/proc/self/status")
        .and_then(|mut file| file.read(&mut status))
        .ok()?;
    let resident = anonymous(status.get(..read)?)?;
    Some(resident.saturating_sub(glibc::in_use()))
}

/// The anonymous memory that is resident, from `/proc/self/status`.
fn anonymous(status: &[u8]) -> Option<usize> {
    let line = status
        .split(|byte| *byte == b'\n')
        .find_map(|line| line.strip_prefix(b"RssAnon:"))?;
    let kib = std::str::from_utf8(line).ok()?.trim().strip_suffix("kB")?;
    kib.trim().parse::<usize>().ok()?.checked_mul(1024)
}

#[derive(Default)]
struct Idle {
    /// What was left although it was to be given back, and until when to accept that.
    futile: Option<(usize, Instant)>,
}

impl Idle {
    fn is_due(&self, unused: usize, now: Instant) -> bool {
        let accepted = self
            .futile
            .filter(|(_, until)| now < *until)
            .map_or(0, |(left, _)| left);
        unused >= accepted.saturating_add(WORTH)
    }

    fn trimmed(&mut self, before: usize, after: usize, now: Instant) {
        let was_futile = before.saturating_sub(after) < WORTH / 2;
        self.futile = was_futile.then(|| (after, now + FUTILE));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_resident_anonymous_memory_is_read() {
        let status = b"Name:\tx\nVmRSS:\t   900 kB\nRssAnon:\t     512 kB\nRssFile:\t 1 kB\n";
        assert_eq!(anonymous(status), Some(512 * 1024));
        assert_eq!(anonymous(b"VmRSS:\t 900 kB\n"), None);
        assert!(unused().is_some());
    }

    #[test]
    fn much_that_is_unused_is_given_back() {
        let now = Instant::now();
        let mut idle = Idle::default();
        assert!(!idle.is_due(WORTH - 1, now));
        assert!(idle.is_due(WORTH, now));
        idle.trimmed(200 * MIB, 8 * MIB, now);
        assert!(!idle.is_due(8 * MIB, now));
        assert!(idle.is_due(200 * MIB, now));
    }

    #[test]
    fn what_cannot_be_given_back_is_left_alone_for_a_while() {
        let now = Instant::now();
        let mut idle = Idle::default();
        idle.trimmed(40 * MIB, 39 * MIB, now);
        assert!(!idle.is_due(40 * MIB, now));
        assert!(idle.is_due(39 * MIB + WORTH, now));
        assert!(idle.is_due(40 * MIB, now + FUTILE));
    }
}
