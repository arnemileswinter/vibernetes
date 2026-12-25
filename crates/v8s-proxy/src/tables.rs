//! Keeps the node's nftables tables from staying lost. Any program on the machine can take
//! them away: a firewall that reloads commonly starts by flushing every table there is.
//!
//! [`Tables::follow`] asks for a look at the tables as soon as the kernel reports that one
//! was deleted, and every few seconds without a report. Each part of the node that has
//! tables holds an [`Owner`]: when a look is [due](Owner::due) it compares the [`TableId`]
//! of its tables with those it wrote and writes again only what is gone. The node's own
//! writes are reported like any other; they lead to a look and to nothing else.
//!
//! What was lost comes back in the order of [`Stage`]: an owner [waits](Owner::turn) for
//! those before it, so that no traffic is let through that the policies would stop.

use std::io;
use std::os::fd::OwnedFd;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use rustix::net::netlink::SocketAddrNetlink;
use rustix::net::{RecvFlags, SendFlags, SocketFlags};
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;
use tokio::sync::watch;
use tokio::time::Instant;
use v8s_metrics::CounterVec;

use crate::netfilter::{self, FAMILY_HEADER, NLMSG_ERROR};

/// The tables are looked at this often without a report from the kernel.
const LOOK_PERIOD: Duration = Duration::from_secs(5);
/// The least time between two attempts to write a lost table again: a program that keeps
/// deleting tables does not make the node write without end.
const PAUSE: Duration = Duration::from_secs(1);
/// How long an owner waits for the tables that come before its own.
const TURN_LIMIT: Duration = Duration::from_secs(10);

/// Every table of the node is named this way.
const PREFIX: &str = "v8s-";

const NFTABLES: u16 = 10 << 8;
const GET_TABLE: u16 = NFTABLES | 1;
const NEW_TABLE: u16 = NFTABLES;
const DELETE_TABLE: u16 = NFTABLES | 2;
/// `NFNLGRP_NFTABLES` as a bit of the groups a socket listens to.
const NFTABLES_GROUP: u32 = 1 << 6;
const TABLE_NAME: u16 = 1;
const TABLE_HANDLE: u16 = 4;
const ENOENT: i32 = 2;
const ENOBUFS: i32 = 105;
/// Larger than any datagram the kernel puts reports in.
const RECEIVE_BUFFER: usize = 64 * 1024;

static RECOVERIES: CounterVec<1> = CounterVec::new(
    "vibernetes_nftables_table_recoveries_total",
    "Counter of nftables tables of the node that something else deleted and the node wrote again, by table.",
    ["table"],
    3,
    (),
);

/// Writes the counter of recovered tables.
pub(crate) fn collect(out: &mut v8s_metrics::Encoder) {
    out.collect(&RECOVERIES);
}

/// The tables of the node in the order they are restored in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    /// What pods may not do.
    Policy,
    /// What the node itself is closed for, host ports and the way out.
    Node,
    Services,
}

impl Stage {
    const COUNT: usize = 3;

    const fn table(self) -> &'static str {
        match self {
            Self::Policy => "v8s-policy",
            Self::Node => "v8s-node",
            Self::Services => crate::ruleset::TABLE,
        }
    }
}

/// What tells a table from another one of the same name: the kernel numbers tables as they
/// are made and uses no number twice.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TableId {
    Absent,
    Handle(u64),
    /// The kernel did not say.
    #[default]
    Unknown,
}

impl TableId {
    /// The table the kernel has under `table`, a family and a name as in `ip v8s-node`.
    #[must_use]
    pub fn read(table: &str) -> Self {
        match read_handle(table) {
            Ok(Some(handle)) => Self::Handle(handle),
            Ok(None) => Self::Absent,
            Err(error) => {
                tracing::debug!(table, %error, "cannot ask for the nftables table");
                Self::Unknown
            }
        }
    }

    /// Whether the table that is `self` now is no longer the one that was `written`.
    #[must_use]
    pub const fn lost_since(self, written: Self) -> bool {
        match (written, self) {
            (_, Self::Absent) | (Self::Absent, Self::Handle(_)) => true,
            (Self::Handle(written), Self::Handle(now)) => written != now,
            (Self::Unknown, _) | (_, Self::Unknown) => false,
        }
    }
}

const fn family_number(family: &str) -> Option<u8> {
    match family.as_bytes() {
        b"inet" => Some(1),
        b"ip" => Some(2),
        b"ip6" => Some(10),
        _ => None,
    }
}

fn get_request(table: &str) -> io::Result<Vec<u8>> {
    let (family, name) = table
        .split_once(' ')
        .and_then(|(family, name)| Some((family_number(family)?, name)))
        .ok_or(io::ErrorKind::InvalidInput)?;
    let mut terminated = name.as_bytes().to_vec();
    terminated.push(0);
    let mut attributes = Vec::new();
    netfilter::attribute(&mut attributes, TABLE_NAME, &terminated);
    Ok(netfilter::message(GET_TABLE, 0, family, &attributes))
}

fn parse_handle(datagram: &[u8]) -> io::Result<Option<u64>> {
    for (kind, body) in netfilter::messages(datagram) {
        match kind {
            NEW_TABLE => {
                let handle = netfilter::attributes(body.get(FAMILY_HEADER..).unwrap_or_default())
                    .find(|(kind, _)| *kind == TABLE_HANDLE)
                    .and_then(|(_, value)| <[u8; 8]>::try_from(value).ok())
                    .ok_or(io::ErrorKind::InvalidData)?;
                return Ok(Some(u64::from_be_bytes(handle)));
            }
            NLMSG_ERROR => {
                return match netfilter::error_code(body) {
                    code if code == -ENOENT => Ok(None),
                    code => Err(io::Error::from_raw_os_error(code.saturating_neg())),
                };
            }
            _ => {}
        }
    }
    Err(io::ErrorKind::InvalidData.into())
}

fn read_handle(table: &str) -> io::Result<Option<u64>> {
    // The kernel answers while it takes the request, so nothing here waits.
    let socket = netfilter::socket(SocketFlags::NONBLOCK)?;
    rustix::net::send(&socket, &get_request(table)?, SendFlags::empty())?;
    let mut buffer = vec![0u8; 4096];
    let (length, _) = rustix::net::recv(&socket, buffer.as_mut_slice(), RecvFlags::empty())?;
    parse_handle(&buffer[..length])
}

/// Whether the reports in `datagram` name a table of the node as deleted.
fn reports_loss(datagram: &[u8]) -> bool {
    netfilter::messages(datagram)
        .filter(|(kind, _)| *kind == DELETE_TABLE)
        .flat_map(|(_, body)| netfilter::attributes(body.get(FAMILY_HEADER..).unwrap_or_default()))
        .any(|(kind, value)| kind == TABLE_NAME && value.starts_with(PREFIX.as_bytes()))
}

/// The kernel's reports of changes to nftables.
struct Reports(AsyncFd<OwnedFd>);

impl Reports {
    #[expect(
        deprecated,
        reason = "an OwnedFd holds its descriptor open, which is all the unsafe replacement asks for"
    )]
    fn open() -> io::Result<Self> {
        let socket = netfilter::socket(SocketFlags::NONBLOCK)?;
        rustix::net::bind(&socket, &SocketAddrNetlink::new(0, NFTABLES_GROUP))?;
        AsyncFd::new(socket).map(Self)
    }

    /// Waits for the next reports. True when a table of the node was deleted, or when
    /// there were more reports than the kernel kept.
    async fn loss(&self, buffer: &mut [u8]) -> io::Result<bool> {
        let received = self
            .0
            .async_io(Interest::READABLE, |socket| {
                let (length, _) = rustix::net::recv(socket, &mut *buffer, RecvFlags::empty())?;
                Ok(length)
            })
            .await;
        match received {
            Ok(length) => Ok(reports_loss(&buffer[..length])),
            Err(error) if error.raw_os_error() == Some(ENOBUFS) => Ok(true),
            Err(error) => Err(error),
        }
    }
}

/// A look at the tables, as a place in the order of all looks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Look(u64);

#[derive(Debug)]
struct Progress {
    /// The latest look asked for.
    asked: Look,
    /// The latest look each stage has finished: its tables are those it wrote. `None`
    /// while the stage has no owner.
    finished: [Option<Look>; Stage::COUNT],
}

/// See the [module documentation](self).
#[derive(Debug)]
pub struct Tables(watch::Sender<Progress>);

impl Default for Tables {
    fn default() -> Self {
        Self(watch::Sender::new(Progress {
            asked: Look(0),
            finished: [None; Stage::COUNT],
        }))
    }
}

impl Tables {
    /// The owner of the tables of `stage`. There is one per stage at a time.
    #[must_use]
    pub fn owner(self: &Arc<Self>, stage: Stage) -> Owner {
        // The series is there from the start, so that the first recovery is an increase.
        let _ = RECOVERIES.with(&[stage.table()]);
        self.0
            .send_modify(|progress| progress.finished[stage as usize] = Some(progress.asked));
        Owner {
            tables: Arc::clone(self),
            stage,
            not_before: Mutex::new(None),
        }
    }

    /// Has every owner look at its tables.
    pub(crate) fn ask(&self) -> Look {
        self.0.send_modify(|progress| progress.asked.0 += 1);
        self.0.borrow().asked
    }

    /// Asks for looks until the returned future is dropped.
    pub async fn follow(&self) {
        let mut buffer = vec![0u8; RECEIVE_BUFFER];
        let mut reports: Option<Reports> = None;
        let mut warned = false;
        let mut period = tokio::time::interval(LOOK_PERIOD);
        period.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            let loss = async {
                match &reports {
                    Some(reports) => reports.loss(&mut buffer).await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                loss = loss => match loss {
                    Ok(true) => {
                        self.ask();
                    }
                    Ok(false) => {}
                    Err(error) => {
                        tracing::warn!(%error, "the kernel's nftables reports ended");
                        reports = None;
                    }
                },
                _ = period.tick() => {
                    if reports.is_none() {
                        match Reports::open() {
                            Ok(opened) => {
                                reports = Some(opened);
                                warned = false;
                            }
                            Err(error) if !warned => {
                                tracing::warn!(
                                    %error,
                                    "no nftables reports from the kernel; looking at the tables regularly"
                                );
                                warned = true;
                            }
                            Err(_) => {}
                        }
                    }
                    self.ask();
                }
            }
        }
    }
}

/// The part of the node that writes the tables of one [`Stage`].
#[derive(Debug)]
pub struct Owner {
    tables: Arc<Tables>,
    stage: Stage,
    not_before: Mutex<Option<Instant>>,
}

impl Owner {
    /// Resolves when the tables are to be looked at. The look stays due until it is
    /// [finished](Self::finish).
    pub async fn due(&self) {
        let stage = self.stage as usize;
        // The sender lives in `self.tables`.
        let _ = self
            .tables
            .0
            .subscribe()
            .wait_for(|progress| progress.finished[stage].is_none_or(|last| last < progress.asked))
            .await
            .is_ok();
    }

    /// The latest look asked for. Take it before looking: what happens to the tables
    /// afterwards makes another one due.
    #[must_use]
    pub fn look(&self) -> Look {
        self.tables.0.borrow().asked
    }

    /// Says that at `look` or later the tables were those the owner wrote.
    pub fn finish(&self, look: Look) {
        self.tables.0.send_if_modified(|progress| {
            let last = &mut progress.finished[self.stage as usize];
            let newer = last.is_none_or(|last| last < look);
            if newer {
                *last = Some(look);
            }
            newer
        });
    }

    /// Waits until this stage's tables, which are lost, may be written again: every stage
    /// before it has seen that its own are in force, and the last attempt was a while ago.
    /// False when the others take too long: write nothing then.
    #[must_use = "without its turn the owner must not write"]
    pub async fn turn(&self) -> bool {
        let not_before = *self
            .not_before
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(at) = not_before {
            tokio::time::sleep_until(at).await;
        }
        let look = self.tables.ask();
        let earlier = self.stage as usize;
        let mut progress = self.tables.0.subscribe();
        let in_force = progress.wait_for(|progress| {
            progress.finished[..earlier]
                .iter()
                .flatten()
                .all(|last| *last >= look)
        });
        tokio::time::timeout(TURN_LIMIT, in_force).await.is_ok()
    }

    /// Counts and reports a lost table that is in the kernel again.
    pub fn recovered(&self, table: &str) {
        RECOVERIES.with(&[self.stage.table()]).inc();
        tracing::warn!(
            table,
            "something other than the node deleted its nftables table; it is written again"
        );
        self.pause();
    }

    /// Makes another look due, after a lost table could not be written.
    pub fn postpone(&self) {
        self.pause();
        self.tables.ask();
    }

    fn pause(&self) {
        *self
            .not_before
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(Instant::now() + PAUSE);
    }
}

impl Drop for Owner {
    fn drop(&mut self) {
        self.tables
            .0
            .send_modify(|progress| progress.finished[self.stage as usize] = None);
    }
}

#[cfg(test)]
mod tests {
    use std::pin::{Pin, pin};

    use super::*;

    fn report(kind: u16, family: u8, name: &str, handle: u64) -> Vec<u8> {
        let mut attributes = Vec::new();
        netfilter::attribute(&mut attributes, TABLE_NAME, format!("{name}\0").as_bytes());
        netfilter::attribute(&mut attributes, 3, &1u32.to_be_bytes());
        netfilter::attribute(&mut attributes, TABLE_HANDLE, &handle.to_be_bytes());
        netfilter::message(kind, 0, family, &attributes)
    }

    #[test]
    fn a_table_is_asked_for_by_family_and_name() {
        let mut expected = Vec::new();
        expected.extend_from_slice(&36u32.to_ne_bytes());
        expected.extend_from_slice(&0x0a01u16.to_ne_bytes());
        expected.extend_from_slice(&1u16.to_ne_bytes());
        expected.extend_from_slice(&1u32.to_ne_bytes());
        expected.extend_from_slice(&0u32.to_ne_bytes());
        expected.extend_from_slice(&[1, 0, 0, 0]);
        expected.extend_from_slice(&15u16.to_ne_bytes());
        expected.extend_from_slice(&1u16.to_ne_bytes());
        expected.extend_from_slice(b"v8s-policy\0\0");
        assert_eq!(get_request("inet v8s-policy").unwrap(), expected);
        assert_eq!(get_request("ip v8s-node").unwrap()[16], 2);
        assert_eq!(get_request("ip6 v8s-node").unwrap()[16], 10);
        for bad in ["v8s-node", "bridge v8s-node"] {
            assert!(get_request(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_answer_is_the_handle_or_that_there_is_no_table() {
        let found = report(NEW_TABLE, 1, "v8s-policy", 0x0102);
        assert_eq!(parse_handle(&found).unwrap(), Some(0x0102));
        let error = |code: i32| {
            let mut message = netfilter::message(NLMSG_ERROR, 0, 0, &[0; 16]);
            message[16..20].copy_from_slice(&code.to_ne_bytes());
            message
        };
        assert_eq!(parse_handle(&error(-ENOENT)).unwrap(), None);
        assert_eq!(
            parse_handle(&error(-1)).unwrap_err().raw_os_error(),
            Some(1)
        );
        assert!(parse_handle(&[]).is_err());
        assert!(parse_handle(&found[..30]).is_err());
    }

    #[test]
    fn only_the_deletion_of_a_table_of_the_node_is_a_loss() {
        let deleted = report(DELETE_TABLE, 2, "v8s-node", 4);
        let mut flushed = report(DELETE_TABLE, 1, "filter", 1);
        assert!(!reports_loss(&flushed));
        flushed.extend(&deleted);
        assert!(reports_loss(&flushed));
        assert!(!reports_loss(&report(NEW_TABLE, 2, "v8s-node", 4)));
        // A rule of the table is gone, not the table.
        assert!(!reports_loss(&report(NFTABLES | 8, 2, "v8s-node", 4)));
        for length in 0..deleted.len() {
            let _ = reports_loss(&deleted[..length]);
        }
    }

    #[test]
    fn a_table_is_lost_when_it_is_gone_or_another_one() {
        use TableId::{Absent, Handle, Unknown};
        for (written, now, lost) in [
            (Handle(4), Handle(4), false),
            (Handle(4), Handle(5), true),
            (Handle(4), Absent, true),
            // Deleted before the node could ask for what it had just written.
            (Absent, Absent, true),
            (Absent, Handle(5), true),
            (Unknown, Absent, true),
            (Unknown, Handle(5), false),
            (Handle(4), Unknown, false),
            (Absent, Unknown, false),
        ] {
            assert_eq!(now.lost_since(written), lost, "{written:?} {now:?}");
        }
    }

    async fn is_due(owner: &Owner) -> bool {
        tokio::time::timeout(Duration::from_millis(1), owner.due())
            .await
            .is_ok()
    }

    #[tokio::test(start_paused = true)]
    async fn a_burst_of_reports_is_one_look() {
        let tables = Arc::new(Tables::default());
        let owner = tables.owner(Stage::Policy);
        assert!(!is_due(&owner).await);
        for _ in 0..100 {
            tables.ask();
        }
        assert!(is_due(&owner).await);
        assert!(is_due(&owner).await, "due until it is finished");
        let look = owner.look();
        tables.ask();
        owner.finish(look);
        assert!(is_due(&owner).await, "a report during the look counts");
        owner.finish(owner.look());
        assert!(!is_due(&owner).await);
    }

    #[tokio::test(start_paused = true)]
    async fn a_lost_table_is_written_once_in_a_while() {
        let tables = Arc::new(Tables::default());
        let owner = tables.owner(Stage::Services);
        assert!(comes(pin!(owner.turn())).await);
        owner.recovered("ip v8s-proxy");
        assert!(!comes(pin!(owner.turn())).await);
        tokio::time::sleep(PAUSE).await;
        assert!(comes(pin!(owner.turn())).await);

        owner.finish(owner.look());
        owner.postpone();
        assert!(is_due(&owner).await);
        assert!(!comes(pin!(owner.turn())).await);
        tokio::time::sleep(PAUSE).await;
        assert!(comes(pin!(owner.turn())).await);
    }

    async fn comes(turn: Pin<&mut impl Future<Output = bool>>) -> bool {
        tokio::time::timeout(Duration::from_millis(1), turn)
            .await
            .is_ok_and(|turn| turn)
    }

    #[tokio::test(start_paused = true)]
    async fn lost_tables_come_back_in_the_order_of_the_stages() {
        let tables = Arc::new(Tables::default());
        let services = tables.owner(Stage::Services);
        assert!(services.turn().await, "nobody comes before it");

        let policy = tables.owner(Stage::Policy);
        let node = tables.owner(Stage::Node);
        assert!(policy.turn().await);
        assert!(!services.turn().await, "the others have not looked");

        let mut turn = pin!(services.turn());
        assert!(!comes(turn.as_mut()).await);
        node.finish(node.look());
        assert!(!comes(turn.as_mut()).await);
        policy.finish(policy.look());
        assert!(comes(turn.as_mut()).await);

        // An owner that is gone holds nobody up.
        drop(policy);
        drop(node);
        assert!(services.turn().await);
    }
}
