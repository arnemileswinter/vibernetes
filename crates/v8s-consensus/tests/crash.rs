//! The redb log store against `kill -9` at random points and against a
//! damaged file.

#![allow(clippy::unwrap_used, reason = "test helpers")]

use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use bytes::Bytes;
use v8s_consensus::core::{HardState, Save};
use v8s_consensus::{
    Digest, Entry, Identity, LogStore, Membership, Payload, Redb, SnapshotMeta, StorageError,
};

const CHILD: &str = "V8S_CRASH_DIR";

struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("v8s-consensus-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// What entry `index` must contain, so a reader can tell a wrong entry from a right one.
fn payload(index: u64, term: u64) -> Bytes {
    let len = 16 + (index * 7919 % 3000) as usize;
    let seed = index.wrapping_mul(31).wrapping_add(term);
    (0..len)
        .map(|i| (seed.wrapping_add(i as u64) % 251) as u8)
        .collect::<Vec<u8>>()
        .into()
}

/// The state after entry `index`, another one for every place in the log.
fn state(index: u64, term: u64) -> Digest {
    let mut name = [0xD5; 16];
    name[..8].copy_from_slice(&index.to_be_bytes());
    name[12..].copy_from_slice(&(term as u32).to_be_bytes());
    Digest(name)
}

const ORIGIN: Digest = Digest([0x0F; 16]);

fn verify(log: &mut Redb, acked: Option<(u64, u64)>) -> (u64, u64) {
    let recovered = log.load().unwrap();
    let first = recovered.floor.index + 1;
    let last = recovered.floor.index + recovered.entries.len() as u64;
    if let Some((term, index)) = acked {
        assert!(
            recovered.hard.term >= term,
            "acknowledged term {term} is gone"
        );
        assert!(
            last >= index,
            "acknowledged entry {index} is gone, log ends at {last}"
        );
    }
    let floor = &recovered.floor;
    if floor.index > 0 {
        assert_eq!(floor.state, state(floor.index, floor.term));
        assert_eq!(floor.origin, ORIGIN);
    }
    let mut at = first;
    while at <= last {
        let entries = log.read(at, last, 1 << 20).unwrap();
        assert!(!entries.is_empty(), "entry {at} is missing");
        for entry in entries {
            assert_eq!(entry.index, at);
            assert_eq!(
                entry.payload,
                Payload::Command(payload(at, entry.term)),
                "entry {at}"
            );
            assert_eq!(entry.state, state(at, entry.term), "entry {at}");
            let known = recovered.entries[(at - first) as usize];
            assert_eq!((known.0, known.2), (entry.term, entry.state), "entry {at}");
            at += 1;
        }
    }
    (recovered.hard.term, last)
}

/// The victim: appends, truncates, compacts and votes for as long as it lives,
/// reporting each save only after the store acknowledged it.
#[test]
fn crash_child() {
    let Some(dir) = std::env::var_os(CHILD) else {
        return;
    };
    let mut log = Redb::open(&Path::new(&dir).join("log.redb")).unwrap();
    let (mut term, mut last) = verify(&mut log, None);
    let mut floor = log.load().unwrap().floor.index;
    for generation in 1..=u64::MAX {
        let mut save = Save {
            generation,
            ..Save::default()
        };
        if generation % 5 == 0 {
            term += 1;
            save.hard = Some(HardState {
                term,
                vote: Some(generation),
            });
        }
        if generation % 7 == 0 && last > floor + 2 {
            last -= 2;
            save.truncate_after = Some(last);
        }
        for _ in 0..1 + generation % 4 {
            last += 1;
            let payload = Payload::Command(payload(last, term));
            save.entries.push(Entry {
                index: last,
                term,
                state: state(last, term),
                payload,
            });
        }
        if generation % 11 == 0 && last > floor + 20 {
            floor = last - 10;
            save.floor = Some(SnapshotMeta {
                index: floor,
                term,
                state: state(floor, term),
                origin: ORIGIN,
                terms: Vec::new(),
                membership: Membership::default(),
            });
        }
        log.save(&save).unwrap();
        println!("acked {term} {last}");
    }
}

#[test]
fn every_acknowledged_save_survives_kill_9() {
    let dir = Scratch::new("kill");
    let mut seed = 0x2545_F491_4F6C_DD1Du64;
    let mut acked = None;
    for round in 0..12 {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["crash_child", "--exact", "--nocapture", "--test-threads=1"])
            .env(CHILD, &dir.0)
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
        let deadline = Instant::now() + Duration::from_millis(40 + seed % 400);
        let mut saves = 0;
        while Instant::now() < deadline || saves == 0 {
            let Some(Ok(line)) = lines.next() else { break };
            if let Some(report) = line.strip_prefix("acked ") {
                let mut fields = report.split(' ').map(|f| f.parse::<u64>().unwrap());
                acked = Some((fields.next().unwrap(), fields.next().unwrap()));
                saves += 1;
            }
        }
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(saves > 0, "round {round}: the child acknowledged nothing");
        let mut log = Redb::open(&dir.0.join("log.redb")).unwrap();
        // A truncation may legitimately have shortened the log after the last report read.
        let (term, last) = verify(&mut log, None);
        let (acked_term, acked_last) = acked.unwrap();
        assert!(
            term >= acked_term && last + 2 >= acked_last,
            "round {round}: {term} {last} vs {acked:?}"
        );
    }
}

#[test]
fn a_save_is_all_or_nothing_and_reads_back() {
    let dir = Scratch::new("roundtrip");
    let path = dir.0.join("log.redb");
    let mut log = Redb::open(&path).unwrap();
    assert_eq!(log.identity().unwrap(), None);
    log.set_identity(Identity {
        cluster: 7,
        node: 3,
    })
    .unwrap();
    let entry = |index, term| Entry {
        index,
        term,
        state: state(index, term),
        payload: Payload::Command(payload(index, term)),
    };
    let members = Membership::single(3, "s3:6444".into(), v8s_consensus::KeyPin([3; 48]));
    let config = Entry {
        index: 4,
        term: 2,
        state: state(4, 2),
        payload: Payload::Membership(members.clone()),
    };
    log.save(&Save {
        hard: Some(HardState {
            term: 2,
            vote: Some(3),
        }),
        entries: vec![entry(1, 1), entry(2, 1), entry(3, 2), config, entry(5, 2)],
        ..Save::default()
    })
    .unwrap();
    // Conflict: 5 goes, 5' and 6 arrive, 1..=2 are compacted, an intent is recorded.
    let floor = SnapshotMeta {
        index: 2,
        term: 1,
        state: state(2, 1),
        origin: ORIGIN,
        terms: Vec::new(),
        membership: Membership::default(),
    };
    let intent = SnapshotMeta {
        index: 90,
        term: 3,
        state: state(90, 3),
        origin: ORIGIN,
        terms: Vec::new(),
        membership: members.clone(),
    };
    log.save(&Save {
        truncate_after: Some(4),
        entries: vec![entry(5, 3), entry(6, 3)],
        floor: Some(floor.clone()),
        intent: Some(Some(intent.clone())),
        ..Save::default()
    })
    .unwrap();
    drop(log);

    let mut log = Redb::open(&path).unwrap();
    assert_eq!(
        log.identity().unwrap(),
        Some(Identity {
            cluster: 7,
            node: 3
        })
    );
    let recovered = log.load().unwrap();
    assert_eq!(
        recovered.hard,
        HardState {
            term: 2,
            vote: Some(3)
        }
    );
    assert_eq!(recovered.floor, floor);
    assert_eq!(recovered.intent, Some(intent));
    assert_eq!(
        recovered
            .entries
            .iter()
            .map(|e| (e.0, e.2))
            .collect::<Vec<_>>(),
        [(3, 2), (4, 2), (5, 3), (6, 3)].map(|(index, term)| (term, state(index, term)))
    );
    assert_eq!(recovered.memberships, [(4, members)]);
    assert_eq!(
        log.read(5, 6, usize::MAX).unwrap(),
        [entry(5, 3), entry(6, 3)]
    );
    assert_eq!(
        log.read(3, 6, 1).unwrap().len(),
        1,
        "at least one entry, whatever the budget"
    );
    assert_eq!(
        log.read(1, 6, usize::MAX).unwrap(),
        [],
        "compacted entries are not there"
    );
    log.save(&Save {
        intent: Some(None),
        ..Save::default()
    })
    .unwrap();
    assert_eq!(log.load().unwrap().intent, None);
}

#[test]
fn damage_is_reported_and_never_returned_as_data() {
    let dir = Scratch::new("damage");
    let path = dir.0.join("log.redb");
    let mut log = Redb::open(&path).unwrap();
    let entries: Vec<Entry> = (1..=200)
        .map(|index| Entry {
            index,
            term: 1,
            state: state(index, 1),
            payload: Payload::Command(payload(index, 1)),
        })
        .collect();
    log.save(&Save {
        entries,
        ..Save::default()
    })
    .unwrap();
    drop(log);
    let pristine = std::fs::read(&path).unwrap();
    let mut seed = 0x9E37_79B9u64;
    let mut detected = 0;
    for _ in 0..60 {
        seed = seed
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        let mut damaged = pristine.clone();
        let at = (seed >> 16) as usize % damaged.len();
        damaged[at] ^= 1 << (seed % 8);
        std::fs::write(&path, &damaged).unwrap();
        // Either a typed error, or exactly the data that was written.
        let outcome = Redb::open(&path).and_then(|mut log| {
            let recovered = log.load()?;
            log.read(1, 200, usize::MAX)
                .map(|entries| (recovered, entries))
        });
        match outcome {
            Ok((recovered, entries)) => {
                assert_eq!(recovered.entries.len(), 200);
                for entry in entries {
                    assert_eq!(entry.payload, Payload::Command(payload(entry.index, 1)));
                    assert_eq!(entry.state, state(entry.index, 1));
                    let known = recovered.entries[entry.index as usize - 1];
                    assert_eq!(known.2, entry.state);
                }
            }
            Err(
                StorageError::Corrupt(_)
                | StorageError::Engine(_)
                | StorageError::Format { .. }
                | StorageError::State,
            ) => {
                detected += 1;
            }
        }
    }
    assert!(detected > 0, "no flipped bit landed anywhere that matters");
}
