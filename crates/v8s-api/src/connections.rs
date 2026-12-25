//! Which connections a listener keeps when more come than it has places for.
//!
//! Until its peer has proved who it is, a connection counts for the address it comes from
//! and has a place among others like it. One more is always let in: where there is no room
//! the oldest makes it, of the same address when that has its share, else of the address
//! with the most. So a flood of peers with nothing to show displaces itself, and one that
//! proves itself at once gets through beside it, from the same address too.
//!
//! A peer that has proved itself counts for who it is, wherever it comes from, and nobody
//! unknown can take or end its place. When these places are all taken, whoever has the
//! most of them gives up the newest to one who has fewer; so nobody is held to a share
//! while there is room, and nobody can take all of it.

use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::hash::Hash;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tokio::sync::watch;

/// How many connections of each kind are open at most.
#[derive(Debug, Clone)]
pub struct Bounds {
    /// Of peers that have not proved who they are.
    pub unproven: usize,
    /// Of those, from one [`source`].
    pub unproven_per_source: usize,
    pub proven: usize,
    /// Places only nodes get, beside those of `proven`.
    pub nodes: usize,
    /// Places only local peers get. A local peer needs to prove nothing, never makes room
    /// for one that did not, and may take what is free of `proven` as well.
    pub local: usize,
    pub is_local: fn(IpAddr) -> bool,
}

/// Whom a connection from `address` counts for: an IPv4 address or an IPv6 network of 64
/// bits, as one machine has all addresses of such a network.
#[must_use]
pub fn source(address: IpAddr) -> IpAddr {
    match address.to_canonical() {
        IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from_bits(v6.to_bits() >> 64 << 64)),
        v4 @ IpAddr::V4(_) => v4,
    }
}

/// Ends a connection from outside of the task that serves it.
type Close = Box<dyn FnOnce() + Send>;

/// The open connections of one kind, by whom they count for and in the order they came.
struct Pool<K> {
    most: usize,
    open: usize,
    parties: HashMap<K, BTreeMap<u64, Close>>,
}

impl<K: Eq + Hash + Clone> Pool<K> {
    fn new(most: usize) -> Self {
        Self {
            most,
            open: 0,
            parties: HashMap::new(),
        }
    }

    fn has_room(&self) -> bool {
        self.open < self.most
    }

    fn count(&self, party: &K) -> usize {
        self.parties.get(party).map_or(0, BTreeMap::len)
    }

    fn insert(&mut self, party: K, number: u64, close: Close) {
        self.parties.entry(party).or_default().insert(number, close);
        self.open += 1;
    }

    fn remove(&mut self, party: &K, number: u64) -> Option<Close> {
        let connections = self.parties.get_mut(party)?;
        let close = connections.remove(&number)?;
        if connections.is_empty() {
            self.parties.remove(party);
        }
        self.open -= 1;
        Some(close)
    }

    fn empty(&mut self) -> Vec<Close> {
        self.open = 0;
        let parties = std::mem::take(&mut self.parties);
        parties
            .into_values()
            .flat_map(BTreeMap::into_values)
            .collect()
    }

    /// The party with the most connections; of several the one that has the oldest.
    fn largest(&self) -> Option<K> {
        self.parties
            .iter()
            .filter_map(|(party, connections)| {
                let (oldest, _) = connections.first_key_value()?;
                Some((connections.len(), Reverse(*oldest), party))
            })
            .max_by_key(|(open, oldest, _)| (*open, *oldest))
            .map(|(_, _, party)| party.clone())
    }

    /// Takes in one more connection in any case. Returns the one that makes room for it.
    fn enter_always(&mut self, party: K, each: usize, number: u64, close: Close) -> Option<Close> {
        let gives_way = if self.count(&party) >= each {
            Some(party.clone())
        } else if self.has_room() {
            None
        } else {
            self.largest()
        };
        let displaced = gives_way.and_then(|party| {
            let (oldest, _) = self.parties.get(&party)?.first_key_value()?;
            let oldest = *oldest;
            self.remove(&party, oldest)
        });
        self.insert(party, number, close);
        displaced
    }

    /// Takes in one more connection where there is room, or where another party has more
    /// even without the one that makes room for it, which is returned.
    ///
    /// # Errors
    /// The connection that has no place.
    fn enter_fairly(
        &mut self,
        party: K,
        number: u64,
        close: Close,
    ) -> Result<Option<Close>, Close> {
        let mut displaced = None;
        if !self.has_room() {
            let fair = self.count(&party) + 1;
            let Some(largest) = self.largest().filter(|party| self.count(party) > fair) else {
                return Err(close);
            };
            let connections = self.parties.get(&largest);
            let newest = connections.and_then(|open| open.last_key_value().map(|(n, _)| *n));
            displaced = newest.and_then(|newest| self.remove(&largest, newest));
        }
        self.insert(party, number, close);
        Ok(displaced)
    }
}

struct Pools {
    last: u64,
    unproven: Pool<IpAddr>,
    nodes: Pool<Box<str>>,
    proven: Pool<Box<str>>,
    local: Pool<()>,
}

struct Shared {
    bounds: Bounds,
    pools: Mutex<Pools>,
    /// Places not given back yet, also of connections that were told to end.
    held: watch::Sender<usize>,
}

impl Shared {
    fn pools(&self) -> MutexGuard<'_, Pools> {
        self.pools.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The places of one listener.
#[derive(Clone)]
pub struct Gate(Arc<Shared>);

/// Whom a connection counts for.
enum Class {
    Unproven(IpAddr),
    Node(Box<str>),
    Proven(Box<str>),
    Local,
}

/// The place of one connection; dropping it makes room.
pub struct Place {
    gate: Gate,
    number: u64,
    class: Mutex<Class>,
}

/// There is no place for one more connection of this peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("too many connections are open")]
pub struct Crowded;

impl Gate {
    #[must_use]
    pub fn new(bounds: Bounds) -> Self {
        let pools = Pools {
            last: 0,
            unproven: Pool::new(bounds.unproven),
            nodes: Pool::new(bounds.nodes),
            proven: Pool::new(bounds.proven),
            local: Pool::new(bounds.local),
        };
        Self(Arc::new(Shared {
            bounds,
            pools: Mutex::new(pools),
            held: watch::Sender::new(0),
        }))
    }

    /// Gives a new connection from `peer` its place; only a local peer can find none.
    /// `close` ends the connection when it has to make room, and must not wait.
    #[must_use]
    pub fn admit(&self, peer: IpAddr, close: impl FnOnce() + Send + 'static) -> Option<Place> {
        let close: Close = Box::new(close);
        let mut pools = self.0.pools();
        pools.last += 1;
        let number = pools.last;
        let mut displaced = None;
        let is_local = (self.0.bounds.is_local)(peer);
        let class = if is_local && pools.local.has_room() {
            pools.local.insert((), number, close);
            Class::Local
        } else if is_local && pools.proven.has_room() {
            pools.proven.insert(Box::default(), number, close);
            Class::Proven(Box::default())
        } else if is_local {
            return None;
        } else {
            let source = source(peer);
            let each = self.0.bounds.unproven_per_source;
            displaced = pools.unproven.enter_always(source, each, number, close);
            Class::Unproven(source)
        };
        self.0.held.send_modify(|held| *held += 1);
        drop(pools);
        if let Some(close) = displaced {
            close();
        }
        Some(Place {
            gate: self.clone(),
            number,
            class: Mutex::new(class),
        })
    }

    /// Resolves once every place was given back.
    pub async fn emptied(&self) {
        let _ = self.0.held.subscribe().wait_for(|held| *held == 0).await;
    }

    /// Ends every connection.
    pub fn close(&self) {
        let mut pools = self.0.pools();
        let mut open = pools.unproven.empty();
        open.extend(pools.nodes.empty());
        open.extend(pools.proven.empty());
        open.extend(pools.local.empty());
        drop(pools);
        for close in open {
            close();
        }
    }
}

impl Place {
    /// Whether nothing remains to be proved.
    #[must_use]
    pub fn is_proven(&self) -> bool {
        !matches!(*self.class(), Class::Unproven(_))
    }

    /// Has the connection count for `party`, who its peer proved to be, instead of the
    /// address it comes from. What a peer proves after that changes nothing.
    ///
    /// # Errors
    /// There is no place for the party, or the connection already had to make room; it
    /// stays unproven.
    pub fn prove(&self, party: &str, is_node: bool) -> Result<(), Crowded> {
        let mut class = self.class();
        let Class::Unproven(source) = *class else {
            return Ok(());
        };
        let number = self.number;
        let mut pools = self.gate.0.pools();
        let Pools {
            unproven,
            nodes,
            proven,
            ..
        } = &mut *pools;
        let mut close = unproven.remove(&source, number).ok_or(Crowded)?;
        // Nobody makes room while there are free places.
        if is_node && (nodes.has_room() || !proven.has_room()) {
            match nodes.enter_fairly(party.into(), number, close) {
                Ok(displaced) => {
                    *class = Class::Node(party.into());
                    drop(pools);
                    if let Some(close) = displaced {
                        close();
                    }
                    return Ok(());
                }
                Err(refused) => close = refused,
            }
        }
        match proven.enter_fairly(party.into(), number, close) {
            Ok(displaced) => {
                *class = Class::Proven(party.into());
                drop(pools);
                if let Some(close) = displaced {
                    close();
                }
                Ok(())
            }
            Err(close) => {
                unproven.insert(source, number, close);
                Err(Crowded)
            }
        }
    }

    fn class(&self) -> MutexGuard<'_, Class> {
        self.class.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl fmt::Debug for Place {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Place")
            .field("number", &self.number)
            .field("is_proven", &self.is_proven())
            .finish_non_exhaustive()
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        {
            let class = self.class();
            let mut pools = self.gate.0.pools();
            // A connection that had to make room is not there any more.
            let _closed = match &*class {
                Class::Unproven(source) => pools.unproven.remove(source, self.number),
                Class::Node(party) => pools.nodes.remove(party, self.number),
                Class::Proven(party) => pools.proven.remove(party, self.number),
                Class::Local => pools.local.remove(&(), self.number),
            };
        }
        self.gate.0.held.send_modify(|held| *held -= 1);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::*;

    const BOUNDS: Bounds = Bounds {
        unproven: 8,
        unproven_per_source: 4,
        proven: 6,
        nodes: 2,
        local: 2,
        is_local: |peer| peer.is_loopback(),
    };

    /// A connection and whether it was told to end.
    struct Open {
        place: Place,
        ended: Arc<AtomicBool>,
    }

    impl Open {
        fn ended(&self) -> bool {
            self.ended.load(Ordering::Relaxed)
        }
    }

    fn open(gate: &Gate, peer: &str) -> Option<Open> {
        let ended = Arc::new(AtomicBool::new(false));
        let end = ended.clone();
        let close = move || end.store(true, Ordering::Relaxed);
        let place = gate.admit(peer.parse().unwrap(), close)?;
        Some(Open { place, ended })
    }

    fn proven(gate: &Gate, party: &str, is_node: bool) -> Result<Open, Crowded> {
        let open = open(gate, "192.0.2.1").unwrap();
        open.place.prove(party, is_node).map(|()| open)
    }

    fn ended(connections: &[Open]) -> Vec<bool> {
        connections.iter().map(Open::ended).collect()
    }

    #[test]
    fn an_address_or_an_ipv6_network_is_one_source() {
        let source = |address: &str| source(address.parse().unwrap()).to_string();
        assert_eq!(source("192.0.2.1"), "192.0.2.1");
        assert_eq!(source("::ffff:192.0.2.1"), "192.0.2.1");
        assert_eq!(source("2001:db8:0:1:2:3:4:5"), "2001:db8:0:1::");
    }

    #[test]
    fn the_oldest_of_a_source_with_its_share_makes_room() {
        let gate = Gate::new(BOUNDS);
        let held: Vec<Open> = (1..=5)
            .map(|n| open(&gate, &format!("2001:db8::{n}")).unwrap())
            .collect();
        assert_eq!(ended(&held), [true, false, false, false, false]);
        assert_eq!(held[0].place.prove("late", false), Err(Crowded));
        assert_eq!(held[4].place.prove("known", false), Ok(()));
    }

    #[test]
    fn a_full_house_makes_room_where_the_most_are() {
        let gate = Gate::new(BOUNDS);
        let quiet = open(&gate, "198.51.100.1").unwrap();
        let few: Vec<Open> = (0..3)
            .map(|_| open(&gate, "198.51.100.2").unwrap())
            .collect();
        let many: Vec<Open> = (0..4)
            .map(|_| open(&gate, "198.51.100.3").unwrap())
            .collect();
        let newcomer = open(&gate, "198.51.100.4").unwrap();
        assert_eq!(ended(&many), [true, false, false, false]);
        assert_eq!(ended(&few), [false; 3]);
        assert!(!quiet.ended() && !newcomer.ended());
    }

    #[test]
    fn nobody_unknown_displaces_who_is_proven() {
        let gate = Gate::new(BOUNDS);
        let known: Vec<Open> = (0..6)
            .map(|n| proven(&gate, &format!("user-{n}"), false).unwrap())
            .collect();
        let flood: Vec<Open> = (0..100)
            .map(|n| open(&gate, &format!("192.0.2.{}", n % 16)).unwrap())
            .collect();
        assert_eq!(ended(&known), [false; 6]);
        assert_eq!(flood.iter().filter(|open| !open.ended()).count(), 8);
    }

    #[test]
    fn who_has_the_most_gives_the_newest_to_who_has_fewer() {
        let gate = Gate::new(BOUNDS);
        let greedy: Vec<Open> = (0..6)
            .map(|_| proven(&gate, "greedy", false).unwrap())
            .collect();
        assert_eq!(proven(&gate, "greedy", false).err(), Some(Crowded));
        let other: Vec<Open> = (0..3)
            .map(|_| proven(&gate, "other", false).unwrap())
            .collect();
        assert_eq!(ended(&greedy), [false, false, false, true, true, true]);
        // Both have as many: neither takes from the other.
        assert_eq!(proven(&gate, "other", false).err(), Some(Crowded));
        assert_eq!(proven(&gate, "greedy", false).err(), Some(Crowded));
        assert_eq!(ended(&other), [false; 3]);
    }

    #[test]
    fn nodes_have_places_nobody_else_gets() {
        let gate = Gate::new(BOUNDS);
        let users: Vec<Open> = (0..6)
            .map(|n| proven(&gate, &format!("user-{n}"), false).unwrap())
            .collect();
        assert_eq!(proven(&gate, "user-6", false).err(), Some(Crowded));
        let one: Vec<Open> = (0..2)
            .map(|_| proven(&gate, "node-1", true).unwrap())
            .collect();
        let two = proven(&gate, "node-2", true).unwrap();
        assert_eq!(ended(&one), [false, true]);
        assert_eq!(ended(&users), [false; 6]);
        drop(users);
        // Free places come before those of other nodes.
        let three = proven(&gate, "node-3", true).unwrap();
        assert!(!two.ended() && !three.ended() && !one[0].ended());
    }

    #[test]
    fn a_local_peer_has_places_of_its_own_and_proves_nothing() {
        let gate = Gate::new(BOUNDS);
        let users: Vec<Open> = (0..5)
            .map(|n| proven(&gate, &format!("user-{n}"), false).unwrap())
            .collect();
        let local: Vec<Open> = (0..3).map(|_| open(&gate, "127.0.0.1").unwrap()).collect();
        assert!(local.iter().all(|open| open.place.is_proven()));
        assert!(open(&gate, "::1").is_none());
        assert_eq!(ended(&users), [false; 5]);
        assert_eq!(ended(&local), [false; 3]);
    }

    #[tokio::test]
    async fn a_place_is_held_until_it_is_dropped() {
        let gate = Gate::new(BOUNDS);
        gate.emptied().await;
        let held: Vec<Open> = (0..5)
            .map(|_| open(&gate, "192.0.2.1").unwrap())
            .chain([proven(&gate, "node", true).unwrap()])
            .collect();
        gate.close();
        assert_eq!(ended(&held), [true; 6]);
        let mut emptied = std::pin::pin!(gate.emptied());
        let soon = std::time::Duration::from_millis(10);
        assert!(tokio::time::timeout(soon, &mut emptied).await.is_err());
        drop(held);
        emptied.await;
        let pools = gate.0.pools();
        assert!(pools.unproven.parties.is_empty() && pools.nodes.parties.is_empty());
        assert_eq!((pools.unproven.open, pools.nodes.open), (0, 0));
    }
}
