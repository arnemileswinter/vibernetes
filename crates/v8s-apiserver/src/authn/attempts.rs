//! How often one address may be wrong about the secret of a join token. It is short enough
//! to be written down, and the port is open to whoever reaches the server.
//!
//! An address that was wrong about a token too often gets no answer to its next secret for
//! that one, right or wrong, until it has waited: the refusal says nothing about the secret.
//! Machines behind one address do not hold each other up: each token counts for itself,
//! and an id that no token has counts for nothing, since there is no secret to find.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use http::HeaderMap;
use v8s_api::status::Status;

use super::{bearer_token, bootstrap_token};

/// Wrong secrets in a row that are answered.
const BURST: u32 = 20;
/// The time after which one more is.
const EVERY: Duration = Duration::from_secs(2);
/// Counts kept apart. The addresses beyond share one for each token, under what no
/// [`subscriber`] is.
const COUNTS: usize = 4096;
const BEYOND: IpAddr = IpAddr::V6(Ipv6Addr::LOCALHOST);

/// The id in what the request presents, when that has the form of a join token.
#[must_use]
pub fn join_token_id(headers: &HeaderMap) -> Option<&str> {
    let (id, _) = bootstrap_token::split(bearer_token(headers)?)?;
    Some(id)
}

/// An address and the id of a token.
type Key = (IpAddr, String);

/// For each address that was wrong about a token lately, when that will be forgotten.
#[derive(Debug, Default)]
pub struct JoinAttempts(Mutex<HashMap<Key, Instant>>);

impl JoinAttempts {
    /// Counts an attempt of `address` at the token `id`, which exists, before its secret is
    /// looked at.
    ///
    /// # Errors
    /// When too many went wrong; the secret is not to be looked at.
    pub fn begin(&self, address: IpAddr, id: &str, now: Instant) -> Result<(), Status> {
        let mut attempts = self.lock();
        let mut key = (subscriber(address), id.to_owned());
        if attempts.len() >= COUNTS && !attempts.contains_key(&key) {
            attempts.retain(|_, forgotten| *forgotten > now);
            if attempts.len() >= COUNTS {
                key.0 = BEYOND;
            }
        }
        let forgotten = attempts.entry(key).or_insert(now);
        let after = (*forgotten).max(now) + EVERY;
        let wait = after.duration_since(now).saturating_sub(EVERY * BURST);
        if !wait.is_zero() {
            let seconds = i32::try_from(wait.as_secs() + 1).unwrap_or(i32::MAX);
            return Err(Status::too_many_requests(
                "Too many wrong secrets for this join token from this address, please try again later.",
                seconds,
            ));
        }
        *forgotten = after;
        Ok(())
    }

    /// Takes back what [`JoinAttempts::begin`] counted: the token was right.
    pub fn succeeded(&self, address: IpAddr, id: &str) {
        let mut attempts = self.lock();
        let mut key = (subscriber(address), id.to_owned());
        if !attempts.contains_key(&key) {
            key.0 = BEYOND;
        }
        if let Some(forgotten) = attempts.get_mut(&key) {
            *forgotten = forgotten.checked_sub(EVERY).unwrap_or(*forgotten);
        }
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<Key, Instant>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// What one party has of its own: an IPv4 address, or an IPv6 network of 64 bits, in which
/// it can take any address.
fn subscriber(address: IpAddr) -> IpAddr {
    match address.to_canonical() {
        IpAddr::V6(address) => {
            let network = (u128::from(address) >> 64) << 64;
            IpAddr::V6(Ipv6Addr::from(network))
        }
        v4 @ IpAddr::V4(_) => v4,
    }
}

#[cfg(test)]
mod tests {
    use http::header::AUTHORIZATION;

    use super::*;

    const ID: &str = "a1b2c3";

    fn spend(attempts: &JoinAttempts, address: IpAddr, now: Instant) -> u32 {
        spend_on(attempts, address, ID, now)
    }

    fn spend_on(attempts: &JoinAttempts, address: IpAddr, id: &str, now: Instant) -> u32 {
        (0..1000)
            .take_while(|_| attempts.begin(address, id, now).is_ok())
            .count()
            .try_into()
            .unwrap()
    }

    #[test]
    fn an_address_that_keeps_guessing_has_to_wait() {
        let attempts = JoinAttempts::default();
        let (here, there) = ("192.0.2.1".parse().unwrap(), "192.0.2.2".parse().unwrap());
        let now = Instant::now();
        assert_eq!(spend(&attempts, here, now), BURST);
        let refused = attempts.begin(here, ID, now).unwrap_err();
        assert_eq!(refused.code, 429);
        // Being refused costs nothing more, and nobody else pays.
        assert_eq!(spend(&attempts, here, now + EVERY), 1);
        assert_eq!(spend(&attempts, there, now), BURST);
        let mapped = "::ffff:192.0.2.1".parse().unwrap();
        assert_eq!(spend(&attempts, mapped, now + EVERY), 0);
        assert_eq!(spend(&attempts, here, now + EVERY * 100), BURST);
    }

    #[test]
    fn guessing_at_one_token_blocks_no_other_behind_the_address() {
        let attempts = JoinAttempts::default();
        let shared = "192.0.2.1".parse().unwrap();
        let now = Instant::now();
        assert_eq!(spend(&attempts, shared, now), BURST);
        assert_eq!(spend_on(&attempts, shared, "d4e5f6", now), BURST);
        assert_eq!(spend(&attempts, shared, now), 0);
    }

    #[test]
    fn a_right_token_costs_nothing() {
        let attempts = JoinAttempts::default();
        let node = "2001:db8::1".parse().unwrap();
        let now = Instant::now();
        for _ in 0..BURST * 3 {
            attempts.begin(node, ID, now).unwrap();
            attempts.succeeded(node, ID);
        }
        // The next address of the same network is no other party.
        let neighbour = "2001:db8::2".parse().unwrap();
        assert_eq!(spend(&attempts, neighbour, now), BURST);
        assert_eq!(spend(&attempts, node, now), 0);
        assert_eq!(
            spend(&attempts, "2001:db8:0:1::1".parse().unwrap(), now),
            BURST
        );
    }

    #[test]
    fn addresses_beyond_the_bound_share_one_count() {
        let attempts = JoinAttempts::default();
        let now = Instant::now();
        let address = |n: usize| IpAddr::from(u32::try_from(n).unwrap().to_be_bytes());
        for n in 0..COUNTS {
            attempts.begin(address(n), ID, now).unwrap();
        }
        assert_eq!(spend(&attempts, address(COUNTS), now), BURST);
        assert_eq!(spend(&attempts, address(COUNTS + 1), now), 0);
        assert!(attempts.lock().len() <= COUNTS + 1);
        // Old ones make room.
        let later = now + EVERY * 100;
        assert_eq!(spend(&attempts, address(COUNTS + 1), later), BURST);
        assert_eq!(attempts.lock().len(), 1);
    }

    #[test]
    fn only_what_has_the_form_of_a_join_token_counts() {
        let with = |value: &str| {
            let mut headers = HeaderMap::new();
            headers.insert(AUTHORIZATION, value.parse().unwrap());
            join_token_id(&headers).map(str::to_owned)
        };
        assert_eq!(with("Bearer a1b2c3.0123456789abcdef").as_deref(), Some(ID));
        assert_eq!(with("Bearer eyJhbGciOi.eyJpc3Mi.c2ln"), None);
        assert_eq!(join_token_id(&HeaderMap::new()), None);
    }
}
