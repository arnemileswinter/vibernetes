//! Memory divided among requests before they use it, so that a few that need much of it
//! hold up neither the many small ones nor those of other users.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::Duration;

use tokio::sync::{AcquireError, OwnedSemaphorePermit, Semaphore};
use tokio::time::timeout;

const KIB: usize = 1024;
/// Small requests have one part in so many, and at least as much as so many of the
/// largest of them take.
const SMALL_PART: usize = 8;
const SMALL_REQUESTS: usize = 16;
/// One user has at most one part in so many of what either kind has.
const USERS: u32 = 2;
/// So much of a body that is declared large has to be there before memory for all of it
/// is set aside.
const EARNEST: usize = 16 * KIB;
/// The requests a cluster runs on have one part in so many to themselves.
const VITAL_PART: usize = 4;

/// Two budgets, so that no other request takes the memory of a vital one.
#[derive(Debug)]
pub struct Budgets {
    vital: Budget,
    others: Budget,
}

impl Budgets {
    /// Divides `bytes`. Large requests, see [`Budget::new`], have `vital` at least if they
    /// are vital and `others` if they are not.
    pub fn new(bytes: usize, large_from: usize, vital: usize, others: usize) -> Self {
        let part = bytes / VITAL_PART;
        Self {
            vital: Budget::new(part, large_from, vital),
            others: Budget::new(bytes - part, large_from, others),
        }
    }

    pub fn of(&self, vital: bool) -> &Budget {
        if vital { &self.vital } else { &self.others }
    }
}

#[derive(Debug)]
pub struct Budget {
    /// The bytes from which on a request is not a small one.
    large_from: usize,
    small: Part,
    large: Part,
}

/// Memory set aside until this is dropped.
#[derive(Debug, Default)]
pub struct Reserved {
    permits: Vec<OwnedSemaphorePermit>,
}

/// The memory of a body while it arrives. A small one takes what has arrived of it. A
/// large one takes all it will need at once, when enough has arrived to tell that it is
/// large: many of them that wait for more with a part in hand could wait for each other.
#[derive(Debug)]
pub struct Charge<'a> {
    budget: &'a Budget,
    user: &'a str,
    whole: usize,
    whole_from: usize,
    /// What of a small body is covered.
    kib: u32,
    reserved: Reserved,
    /// The memory for the rest of a small body is held.
    has_last: bool,
    /// The memory for the whole of a large body is held.
    has_whole: bool,
}

impl Charge<'_> {
    /// Covers a body of which `arrived` bytes are there. `None` when that takes longer than
    /// `patience`.
    pub async fn cover(&mut self, arrived: usize, patience: Duration) -> Option<()> {
        timeout(patience, self.grow(arrived)).await.ok()?.ok()
    }

    pub fn into_reserved(self) -> Reserved {
        self.reserved
    }

    async fn grow(&mut self, arrived: usize) -> Result<(), AcquireError> {
        if self.has_whole {
            return Ok(());
        }
        if arrived >= self.whole_from {
            let large = &self.budget.large;
            self.reserved = large.take(self.user, kib(self.whole)).await?;
            self.has_whole = true;
            return Ok(());
        }
        let missing = kib(arrived).saturating_sub(self.kib);
        if self.has_last || missing == 0 {
            return Ok(());
        }
        let small = &self.budget.small;
        let taken = small.take(self.user, missing);
        if self.kib == 0 {
            self.reserved = taken.await?;
        } else {
            // Bodies that all have a part and wait for more get on one after another.
            tokio::select! {
                biased;
                taken = taken => self.reserved.permits.extend(taken?.permits),
                last = Arc::clone(&small.last).acquire_owned() => {
                    self.reserved.permits.push(last?);
                    self.has_last = true;
                }
            }
        }
        self.kib += missing;
        Ok(())
    }
}

impl Budget {
    /// Divides `bytes`, of which requests from `large_from` on have `large` at least.
    pub fn new(bytes: usize, large_from: usize, large: usize) -> Self {
        let small = (bytes / SMALL_PART).max(SMALL_REQUESTS * large_from);
        Self {
            large_from,
            small: Part::new(small),
            large: Part::new(bytes.saturating_sub(small).max(large)),
        }
    }

    /// Sets `bytes` aside for a request of `user`, after those that came before it. One
    /// that needs more than there is runs with nothing else beside it but small ones.
    /// `None` when that takes longer than `patience`.
    pub async fn reserve(&self, user: &str, bytes: usize, patience: Duration) -> Option<Reserved> {
        let part = if bytes < self.large_from {
            &self.small
        } else {
            &self.large
        };
        timeout(patience, part.take(user, kib(bytes)))
            .await
            .ok()?
            .ok()
    }

    /// Starts to count a body that `user` sends, of the length it `declared` or else of
    /// `most` bytes at the most.
    pub fn charge<'a>(&'a self, user: &'a str, declared: Option<usize>, most: usize) -> Charge<'a> {
        let known_large = declared.is_some_and(|bytes| bytes >= self.large_from);
        Charge {
            budget: self,
            user,
            whole: declared.map_or(most, |bytes| bytes.min(most)),
            whole_from: if known_large {
                EARNEST.min(self.large_from)
            } else {
                self.large_from
            },
            kib: 0,
            reserved: Reserved::default(),
            has_last: false,
            has_whole: false,
        }
    }
}

fn kib(bytes: usize) -> u32 {
    u32::try_from(bytes.div_ceil(KIB)).unwrap_or(u32::MAX)
}

#[derive(Debug)]
struct Part {
    size: u32,
    /// A permit is a KiB.
    memory: Arc<Semaphore>,
    /// Memory beside that for the rest of one small body.
    last: Arc<Semaphore>,
    /// What each user may have of it at a time, for those who have or wait for some.
    shares: Mutex<HashMap<String, Weak<Semaphore>>>,
}

impl Part {
    fn new(bytes: usize) -> Self {
        let size = kib(bytes);
        Self {
            size,
            memory: Arc::new(Semaphore::new(size as usize)),
            last: Arc::new(Semaphore::new(1)),
            shares: Mutex::default(),
        }
    }

    fn share_size(&self) -> u32 {
        self.size.div_ceil(USERS)
    }

    fn share(&self, user: &str) -> Arc<Semaphore> {
        let mut shares = self.shares.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(share) = shares.get(user).and_then(Weak::upgrade) {
            return share;
        }
        shares.retain(|_, share| share.strong_count() > 0);
        let share = Arc::new(Semaphore::new(self.share_size() as usize));
        shares.insert(user.to_owned(), Arc::downgrade(&share));
        share
    }

    async fn take(&self, user: &str, kib: u32) -> Result<Reserved, AcquireError> {
        // The share comes first: who has used it up does not stand in the way of others.
        let share = self
            .share(user)
            .acquire_many_owned(kib.min(self.share_size()))
            .await?;
        let memory = Arc::clone(&self.memory)
            .acquire_many_owned(kib.min(self.size))
            .await?;
        Ok(Reserved {
            permits: vec![share, memory],
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIB: usize = 1 << 20;

    async fn take(budget: &Budget, user: &str, bytes: usize) -> Option<Reserved> {
        budget.reserve(user, bytes, Duration::from_millis(20)).await
    }

    #[tokio::test]
    async fn a_request_larger_than_the_budget_runs_alone() {
        let budget = Budget::new(80 * MIB, MIB, 0);
        let giant = take(&budget, "jane", 1 << 40).await.unwrap();
        assert!(take(&budget, "joe", 2 * MIB).await.is_none());
        // Small ones have memory of their own.
        assert!(take(&budget, "joe", MIB - 1).await.is_some());
        assert!(take(&budget, "jane", MIB - 1).await.is_some());
        drop(giant);

        let other = take(&budget, "joe", 2 * MIB).await.unwrap();
        assert!(take(&budget, "jane", 1 << 40).await.is_none());
        drop(other);
        assert!(take(&budget, "jane", 1 << 40).await.is_some());
    }

    #[tokio::test]
    async fn one_user_has_half_of_the_budget() {
        let budget = Budget::new(80 * MIB, MIB, 0);
        let mut held = Vec::new();
        while let Some(reserved) = take(&budget, "jane", 4 * MIB).await {
            held.push(reserved);
        }
        assert_eq!(held.len(), 8);
        assert!(take(&budget, "joe", 32 * MIB).await.is_some());
        held.pop();
        assert!(take(&budget, "jane", 4 * MIB).await.is_some());
    }

    const PATIENCE: Duration = Duration::from_millis(20);

    #[tokio::test]
    async fn a_body_counts_for_what_has_arrived() {
        // Small bodies have 1 MiB, one user has half of it.
        let budget = Budget::new(0, 64 * KIB, 3 * MIB);
        let mut trickling = Vec::new();
        for _ in 0..100 {
            let mut charge = budget.charge("jane", Some(64 * KIB - 1), 3 * MIB);
            charge.cover(1, PATIENCE).await.unwrap();
            trickling.push(charge);
        }
        assert_eq!(budget.small.memory.available_permits(), 1024 - 100);
        for charge in &mut trickling {
            charge.cover(KIB, PATIENCE).await.unwrap();
        }
        assert_eq!(budget.small.memory.available_permits(), 1024 - 100);
        drop(trickling);
        assert_eq!(budget.small.memory.available_permits(), 1024);
    }

    #[tokio::test]
    async fn a_large_body_has_memory_for_all_of_it_once_a_part_has_arrived() {
        let budget = Budget::new(0, 64 * KIB, 3 * MIB);
        let free = || {
            let parts = [&budget.small, &budget.large];
            parts.map(|part| part.memory.available_permits())
        };
        let mut declared = budget.charge("jane", Some(MIB), 3 * MIB);
        declared.cover(10 * KIB, PATIENCE).await.unwrap();
        assert_eq!(free(), [1024 - 10, 3072]);
        declared.cover(20 * KIB, PATIENCE).await.unwrap();
        assert_eq!(free(), [1024, 2048]);
        declared.cover(MIB, PATIENCE).await.unwrap();
        assert_eq!(free(), [1024, 2048]);

        let mut unknown = budget.charge("joe", None, 3 * MIB);
        unknown.cover(20 * KIB, PATIENCE).await.unwrap();
        assert_eq!(free(), [1024 - 20, 2048]);
        assert!(unknown.cover(64 * KIB, PATIENCE).await.is_none());
        drop(declared);
        unknown.cover(64 * KIB, PATIENCE).await.unwrap();
        assert_eq!(free(), [1024, 0]);
    }

    #[tokio::test]
    async fn small_bodies_that_wait_for_more_do_not_wait_for_each_other() {
        let budget = Budget::new(0, 64 * KIB, MIB);
        let mut waiting = Vec::new();
        for _ in 0..16 {
            let mut charge = budget.charge("jane", Some(60 * KIB), MIB);
            charge.cover(32 * KIB, PATIENCE).await.unwrap();
            waiting.push(charge);
        }
        // All of the share is taken and no body is complete.
        for mut charge in waiting {
            charge.cover(60 * KIB, PATIENCE).await.unwrap();
        }
    }

    #[tokio::test]
    async fn others_do_not_take_the_memory_of_vital_requests() {
        let budgets = Budgets::new(80 * MIB, MIB, MIB, MIB);
        let mut held = Vec::new();
        for user in ["jane", "joe"] {
            for bytes in [MIB - 1, 1 << 40] {
                while let Some(reserved) = take(budgets.of(false), user, bytes).await {
                    held.push(reserved);
                }
            }
        }
        assert!(take(budgets.of(false), "jim", 1).await.is_none());
        assert!(take(budgets.of(true), "node", 1).await.is_some());
        assert!(take(budgets.of(true), "node", 1 << 40).await.is_some());
    }

    #[tokio::test]
    async fn users_are_forgotten_with_their_last_request() {
        let budget = Budget::new(0, MIB, MIB);
        for user in 0..100 {
            assert!(take(&budget, &user.to_string(), 1).await.is_some());
        }
        assert_eq!(budget.small.shares.lock().unwrap().len(), 1);
    }
}
