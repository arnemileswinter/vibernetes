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

#[derive(Debug)]
pub struct Budget {
    /// The bytes from which on a request is not a small one.
    large_from: usize,
    small: Part,
    large: Part,
}

/// Memory set aside until this is dropped.
#[derive(Debug)]
pub struct Reserved {
    _share: OwnedSemaphorePermit,
    _memory: OwnedSemaphorePermit,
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
}

fn kib(bytes: usize) -> u32 {
    u32::try_from(bytes.div_ceil(KIB)).unwrap_or(u32::MAX)
}

#[derive(Debug)]
struct Part {
    size: u32,
    /// A permit is a KiB.
    memory: Arc<Semaphore>,
    /// What each user may have of it at a time, for those who have or wait for some.
    shares: Mutex<HashMap<String, Weak<Semaphore>>>,
}

impl Part {
    fn new(bytes: usize) -> Self {
        let size = kib(bytes);
        Self {
            size,
            memory: Arc::new(Semaphore::new(size as usize)),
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
            _share: share,
            _memory: memory,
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

    #[tokio::test]
    async fn users_are_forgotten_with_their_last_request() {
        let budget = Budget::new(0, MIB, MIB);
        for user in 0..100 {
            assert!(take(&budget, &user.to_string(), 1).await.is_some());
        }
        assert_eq!(budget.small.shares.lock().unwrap().len(), 1);
    }
}
