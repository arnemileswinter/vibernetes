//! How often one address may be wrong about a join token. Its secret is short enough to be
//! written down, and the port is open to whoever reaches the server.
//!
//! An address that was wrong too often gets no answer to its next token, right or wrong,
//! until it has waited: the refusal says nothing about the token.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use http::HeaderMap;
use v8s_api::status::Status;

use super::{bearer_token, bootstrap_token};

/// Wrong tokens in a row that are answered.
const BURST: u32 = 20;
/// The time after which one more is.
const EVERY: Duration = Duration::from_secs(2);
/// Addresses told apart. Those beyond share one count, under what no [`subscriber`] is.
const ADDRESSES: usize = 4096;
const BEYOND: IpAddr = IpAddr::V6(Ipv6Addr::LOCALHOST);

/// Whether the request presents something with the form of a join token.
#[must_use]
pub fn is_join(headers: &HeaderMap) -> bool {
    bearer_token(headers).is_some_and(|token| bootstrap_token::split(token).is_some())
}

/// For each address that was wrong lately, when that will be forgotten.
#[derive(Debug, Default)]
pub struct JoinAttempts(Mutex<HashMap<IpAddr, Instant>>);

impl JoinAttempts {
    /// Counts an attempt of `address`, before its token is looked at.
    ///
    /// # Errors
    /// When too many went wrong; the token is not to be looked at.
    pub fn begin(&self, address: IpAddr, now: Instant) -> Result<(), Status> {
        let mut attempts = self.lock();
        let address = subscriber(address);
        if attempts.len() >= ADDRESSES && !attempts.contains_key(&address) {
            attempts.retain(|_, forgotten| *forgotten > now);
        }
        let free = attempts.len() < ADDRESSES || attempts.contains_key(&address);
        let key = if free { address } else { BEYOND };
        let forgotten = attempts.entry(key).or_insert(now);
        let after = (*forgotten).max(now) + EVERY;
        let wait = after.duration_since(now).saturating_sub(EVERY * BURST);
        if !wait.is_zero() {
            let seconds = i32::try_from(wait.as_secs() + 1).unwrap_or(i32::MAX);
            return Err(Status::too_many_requests(
                "Too many wrong join tokens from this address, please try again later.",
                seconds,
            ));
        }
        *forgotten = after;
        Ok(())
    }

    /// Takes back what [`JoinAttempts::begin`] counted: the token was right.
    pub fn succeeded(&self, address: IpAddr) {
        let mut attempts = self.lock();
        let address = subscriber(address);
        let key = if attempts.contains_key(&address) {
            address
        } else {
            BEYOND
        };
        if let Some(forgotten) = attempts.get_mut(&key) {
            *forgotten = forgotten.checked_sub(EVERY).unwrap_or(*forgotten);
        }
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<IpAddr, Instant>> {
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

    fn spend(attempts: &JoinAttempts, address: IpAddr, now: Instant) -> u32 {
        (0..1000)
            .take_while(|_| attempts.begin(address, now).is_ok())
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
        let refused = attempts.begin(here, now).unwrap_err();
        assert_eq!(refused.code, 429);
        // Being refused costs nothing more, and nobody else pays.
        assert_eq!(spend(&attempts, here, now + EVERY), 1);
        assert_eq!(spend(&attempts, there, now), BURST);
        let mapped = "::ffff:192.0.2.1".parse().unwrap();
        assert_eq!(spend(&attempts, mapped, now + EVERY), 0);
        assert_eq!(spend(&attempts, here, now + EVERY * 100), BURST);
    }

    #[test]
    fn a_right_token_costs_nothing() {
        let attempts = JoinAttempts::default();
        let node = "2001:db8::1".parse().unwrap();
        let now = Instant::now();
        for _ in 0..BURST * 3 {
            attempts.begin(node, now).unwrap();
            attempts.succeeded(node);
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
        for n in 0..ADDRESSES {
            attempts.begin(address(n), now).unwrap();
        }
        assert_eq!(spend(&attempts, address(ADDRESSES), now), BURST);
        assert_eq!(spend(&attempts, address(ADDRESSES + 1), now), 0);
        assert!(attempts.lock().len() <= ADDRESSES + 1);
        // Old ones make room.
        let later = now + EVERY * 100;
        assert_eq!(spend(&attempts, address(ADDRESSES + 1), later), BURST);
        assert_eq!(attempts.lock().len(), 1);
    }

    #[test]
    fn only_what_has_the_form_of_a_join_token_counts() {
        let with = |value: &str| {
            let mut headers = HeaderMap::new();
            headers.insert(AUTHORIZATION, value.parse().unwrap());
            is_join(&headers)
        };
        assert!(with("Bearer a1b2c3.0123456789abcdef"));
        assert!(!with("Bearer eyJhbGciOi.eyJpc3Mi.c2ln"));
        assert!(!is_join(&HeaderMap::new()));
    }
}
