use std::path::Path;

use bytes::Bytes;
use redb::{Database, Durability, ReadableDatabase, ReadableTable, TableDefinition};

use super::{Identity, LogStore, StorageError};
use crate::core::{HardState, Recovered, Save};
use crate::entry::{Entry, Index, Payload, SnapshotMeta};
use crate::wire::{Reader, WireError, Writer, crc32c};

/// Log index to the entry, behind its CRC-32C.
const ENTRIES: TableDefinition<u64, &[u8]> = TableDefinition::new("entries");
/// Hard state, floor, snapshot intent and identity, each behind its CRC-32C.
const META: TableDefinition<&str, &[u8]> = TableDefinition::new("meta");
const FORMAT: &str = "format";
const HARD: &str = "hard";
const FLOOR: &str = "floor";
const INTENT: &str = "intent";
const IDENTITY: &str = "identity";
const VERSION: u8 = 3;
const CACHE_BYTES: usize = 4 << 20;

/// The log in one redb file. A save is one transaction and one fsync; redb
/// never exposes half of one, and every record carries a checksum of its own
/// against what the medium does to it later.
pub struct Redb {
    db: Database,
}

fn engine(e: impl Into<redb::Error>) -> StorageError {
    StorageError::Engine(Box::new(e.into()))
}

fn checked(body: &[u8]) -> Vec<u8> {
    let mut record = crc32c(0, body).to_le_bytes().to_vec();
    record.extend_from_slice(body);
    record
}

fn verified(record: &[u8]) -> Result<Reader, WireError> {
    let (sum, body) = record.split_at_checked(4).ok_or(WireError::Truncated)?;
    if sum != crc32c(0, body).to_le_bytes() {
        return Err(WireError::Checksum);
    }
    Ok(Reader(Bytes::copy_from_slice(body)))
}

fn entry(index: Index, record: &[u8]) -> Result<Entry, StorageError> {
    let damaged = |_| StorageError::Corrupt(index);
    let mut reader = verified(record).map_err(damaged)?;
    let entry = Entry::decode(&mut reader).map_err(damaged)?;
    if entry.index != index || reader.end().is_err() {
        return Err(StorageError::Corrupt(index));
    }
    Ok(entry)
}

fn database(path: &Path) -> Result<Database, StorageError> {
    // The engine trusts a file whose commits were in two phases, and gives
    // up on a damaged page of its own tables by panicking: that is a refusal
    // like any other.
    let opening = std::panic::AssertUnwindSafe(|| {
        Database::builder().set_cache_size(CACHE_BYTES).create(path)
    });
    std::panic::catch_unwind(opening)
        .map_err(|_| StorageError::Engine("the log file is damaged".into()))?
        .map_err(engine)
}

impl Redb {
    pub fn open(path: &Path) -> Result<Self, StorageError> {
        if !path.try_exists().map_err(engine)? {
            // The engine refuses a file whose making was cut short, so it is
            // made under another name.
            let making = path.with_extension("making");
            match std::fs::remove_file(&making) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(engine(e)),
                _ => drop(Self::on(database(&making)?)?),
            }
            std::fs::rename(&making, path).map_err(engine)?;
            if let Some(dir) = path.parent().filter(|dir| !dir.as_os_str().is_empty()) {
                std::fs::File::open(dir)
                    .and_then(|dir| dir.sync_all())
                    .map_err(engine)?;
            }
        }
        Self::on(database(path)?)
    }

    fn on(db: Database) -> Result<Self, StorageError> {
        // Every commit is in two phases, so that the newest one is whole
        // whenever the file says it is the newest. The repair after a kill
        // then refuses a damaged file instead of going back one commit, which
        // would take back entries, a term or a vote that others rely on.
        let mut txn = db.begin_write().map_err(engine)?;
        txn.set_two_phase_commit(true);
        {
            txn.open_table(ENTRIES).map_err(engine)?;
            let mut meta = txn.open_table(META).map_err(engine)?;
            let format = meta
                .get(FORMAT)
                .map_err(engine)?
                .map(|v| v.value().to_vec());
            match format.as_deref() {
                None => {
                    meta.insert(FORMAT, &[VERSION][..]).map_err(engine)?;
                }
                Some([VERSION]) => {}
                Some(found) => {
                    return Err(StorageError::Format {
                        found: found.first().copied().unwrap_or(0),
                        supported: VERSION,
                    });
                }
            }
        }
        txn.commit().map_err(engine)?;
        Ok(Self { db })
    }

    fn meta<T>(
        &self,
        key: &str,
        decode: impl FnOnce(&mut Reader) -> Result<T, WireError>,
    ) -> Result<Option<T>, StorageError> {
        let txn = self.db.begin_read().map_err(engine)?;
        let meta = txn.open_table(META).map_err(engine)?;
        let Some(record) = meta.get(key).map_err(engine)? else {
            return Ok(None);
        };
        let mut reader = verified(record.value()).map_err(|_| StorageError::State)?;
        decode(&mut reader)
            .map(Some)
            .map_err(|_| StorageError::State)
    }
}

impl LogStore for Redb {
    fn identity(&mut self) -> Result<Option<Identity>, StorageError> {
        self.meta(IDENTITY, |r| {
            Ok(Identity {
                cluster: r.u64()?,
                node: r.u64()?,
            })
        })
    }

    fn set_identity(&mut self, identity: Identity) -> Result<(), StorageError> {
        let mut body = Writer::default();
        body.u64(identity.cluster);
        body.u64(identity.node);
        let mut txn = self.db.begin_write().map_err(engine)?;
        txn.set_durability(Durability::Immediate).map_err(engine)?;
        txn.set_two_phase_commit(true);
        txn.open_table(META)
            .map_err(engine)?
            .insert(IDENTITY, &checked(&body.0)[..])
            .map_err(engine)?;
        txn.commit().map_err(engine)
    }

    fn load(&mut self) -> Result<Recovered, StorageError> {
        let hard = self.meta(HARD, |r| {
            let (term, vote) = (r.u64()?, r.u64()?);
            Ok(HardState {
                term,
                vote: (vote != 0).then_some(vote),
            })
        })?;
        let floor = self.meta(FLOOR, SnapshotMeta::decode)?.unwrap_or_default();
        let intent = self.meta(INTENT, SnapshotMeta::decode)?;
        let txn = self.db.begin_read().map_err(engine)?;
        let table = txn.open_table(ENTRIES).map_err(engine)?;
        let mut entries = Vec::new();
        let mut memberships = Vec::new();
        for item in table.iter().map_err(engine)? {
            let (index, record) = item.map_err(engine)?;
            let expected = floor.index.saturating_add(entries.len() as u64 + 1);
            if index.value() != expected {
                return Err(StorageError::Corrupt(expected));
            }
            let entry = entry(expected, record.value())?;
            let size = u32::try_from(entry.size()).unwrap_or(u32::MAX);
            entries.push((entry.term, size, entry.state));
            if let Payload::Membership(membership) = entry.payload {
                memberships.push((entry.index, membership));
            }
        }
        Ok(Recovered {
            hard: hard.unwrap_or_default(),
            floor,
            entries,
            memberships,
            intent,
        })
    }

    fn save(&mut self, save: &Save) -> Result<(), StorageError> {
        let mut txn = self.db.begin_write().map_err(engine)?;
        txn.set_durability(Durability::Immediate).map_err(engine)?;
        txn.set_two_phase_commit(true);
        {
            let mut entries = txn.open_table(ENTRIES).map_err(engine)?;
            let mut meta = txn.open_table(META).map_err(engine)?;
            if let Some(hard) = save.hard {
                let mut body = Writer::default();
                body.u64(hard.term);
                body.u64(hard.vote.unwrap_or(0));
                meta.insert(HARD, &checked(&body.0)[..]).map_err(engine)?;
            }
            if let Some(after) = save.truncate_after {
                entries
                    .retain_in(after + 1.., |_, _| false)
                    .map_err(engine)?;
            }
            let mut body = Writer::default();
            for entry in &save.entries {
                body.0.clear();
                entry.encode(&mut body);
                entries
                    .insert(entry.index, &checked(&body.0)[..])
                    .map_err(engine)?;
            }
            if let Some(floor) = &save.floor {
                entries
                    .retain_in(..=floor.index, |_, _| false)
                    .map_err(engine)?;
                let mut body = Writer::default();
                floor.encode(&mut body);
                meta.insert(FLOOR, &checked(&body.0)[..]).map_err(engine)?;
            }
            match &save.intent {
                Some(Some(intent)) => {
                    let mut body = Writer::default();
                    intent.encode(&mut body);
                    meta.insert(INTENT, &checked(&body.0)[..]).map_err(engine)?;
                }
                Some(None) => {
                    meta.remove(INTENT).map_err(engine)?;
                }
                None => {}
            }
        }
        txn.commit().map_err(engine)
    }

    fn read(
        &mut self,
        from: Index,
        to: Index,
        max_bytes: usize,
    ) -> Result<Vec<Entry>, StorageError> {
        let txn = self.db.begin_read().map_err(engine)?;
        let table = txn.open_table(ENTRIES).map_err(engine)?;
        let mut entries = Vec::new();
        let mut bytes = 0;
        for item in table.range(from..=to).map_err(engine)? {
            let (index, record) = item.map_err(engine)?;
            let expected = from.saturating_add(entries.len() as u64);
            if index.value() != expected {
                break;
            }
            let entry = entry(expected, record.value())?;
            bytes += entry.size();
            if bytes > max_bytes && !entries.is_empty() {
                break;
            }
            entries.push(entry);
        }
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "tests")]

    use super::*;
    use crate::entry::{Digest, Membership};
    use crate::storage::faulty_disk::{Fault, FaultyDisk};

    fn stamp(path: &Path, version: u8) {
        let db = Database::create(path).unwrap();
        let txn = db.begin_write().unwrap();
        txn.open_table(META)
            .unwrap()
            .insert(FORMAT, &[version][..])
            .unwrap();
        txn.commit().unwrap();
    }

    #[test]
    fn any_other_format_is_refused_and_the_current_one_is_read() {
        let dir = std::env::temp_dir().join(format!("v8s-log-format-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        // Killed while the file was made.
        std::fs::write(dir.join("fresh.making"), [0; 4096]).unwrap();
        drop(Redb::open(&dir.join("fresh.redb")).unwrap());
        assert!(!dir.join("fresh.making").exists());

        let current = dir.join("current");
        stamp(&current, VERSION);
        assert!(Redb::open(&current).is_ok());

        for other in [VERSION - 1, VERSION + 1] {
            let path = dir.join(format!("format-{other}"));
            stamp(&path, other);
            let refused = Redb::open(&path).err().unwrap();
            assert!(
                matches!(refused, StorageError::Format { found, supported: VERSION } if found == other)
            );
            assert!(refused.to_string().contains("another version"));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A server that was killed is opened by a repair that would rather
    /// go back one commit than give up. A log must not: what it saved, it
    /// promised to others.
    #[test]
    fn a_garbled_page_is_refused_or_costs_nothing_that_was_saved() {
        let dir = std::env::temp_dir().join(format!("v8s-log-garbled-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("log");
        let mut log = Redb::open(&path).unwrap();
        for index in 1..=40u64 {
            let entry = Entry {
                index,
                term: index,
                state: Digest([index as u8; 16]),
                payload: Payload::Command(Bytes::from(vec![7; 3000])),
            };
            log.save(&Save {
                hard: Some(HardState {
                    term: index,
                    vote: Some(index),
                }),
                entries: vec![entry],
                ..Save::default()
            })
            .unwrap();
        }
        let saved = log.load().unwrap();
        assert_eq!(saved.entries.len(), 40);
        // The file as a kill leaves it: read while the store is open.
        let bytes = std::fs::read(&path).unwrap();
        let copy = dir.join("copy");
        let (mut refused, mut lost) = (0, Vec::new());
        for page in 0..bytes.len() / 4096 {
            let mut damaged = bytes.clone();
            for byte in &mut damaged[page * 4096..(page + 1) * 4096] {
                *byte = !*byte;
            }
            std::fs::write(&copy, &damaged).unwrap();
            match Redb::open(&copy).and_then(|mut log| log.load()) {
                Ok(found) if found == saved => {}
                Ok(found) => lost.push((page, found.entries.len(), found.hard)),
                Err(_) => refused += 1,
            }
        }
        assert!(lost.is_empty(), "opened without what was saved: {lost:?}");
        assert!(refused > 0, "no page mattered");
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn on_disk(disk: &FaultyDisk) -> Redb {
        let db = Database::builder().create_with_backend(disk.clone());
        Redb::on(db.unwrap()).unwrap()
    }

    fn append(term: u64, indexes: std::ops::RangeInclusive<Index>) -> Save {
        Save {
            hard: Some(HardState {
                term,
                vote: Some(term),
            }),
            entries: indexes
                .map(|index| Entry {
                    index,
                    term,
                    state: Digest([index as u8; 16]),
                    payload: Payload::Command(Bytes::from(vec![term as u8; 900])),
                })
                .collect(),
            ..Save::default()
        }
    }

    fn meta(index: Index) -> SnapshotMeta {
        SnapshotMeta {
            index,
            term: 2,
            state: Digest([index as u8; 16]),
            origin: Digest([index as u8; 16]),
            terms: vec![(1, 1), (9, 2)],
            membership: Membership::default(),
        }
    }

    fn holds(log: &mut Redb) -> (Recovered, Vec<Entry>) {
        let found = log.load().unwrap();
        let (first, last) = (found.floor.index + 1, Index::MAX);
        let entries = log.read(first, last, usize::MAX).unwrap();
        assert_eq!(entries.len(), found.entries.len());
        (found, entries)
    }

    /// Every save a server makes, with every call to the disk failing in
    /// every way: after a power cut the log is the one before the save or
    /// the one after it, whole, and the latter if the save was acknowledged.
    /// So it is with a save after the failed one, on a disk that works again.
    #[test]
    fn a_save_is_whole_or_absent_whichever_call_to_the_disk_fails() {
        let before = || {
            let disk = FaultyDisk::default();
            let mut log = on_disk(&disk);
            log.save(&append(1, 1..=20)).unwrap();
            (disk, log)
        };
        let conflict = Save {
            truncate_after: Some(17),
            ..append(2, 18..=30)
        };
        let intent = Save {
            intent: Some(Some(meta(90))),
            ..Save::default()
        };
        let installed = Save {
            truncate_after: Some(90),
            floor: Some(meta(90)),
            intent: Some(None),
            ..Save::default()
        };
        let compacted = Save {
            floor: Some(meta(12)),
            ..Save::default()
        };
        for save in [append(2, 21..=24), conflict, intent, installed, compacted] {
            let (disk, mut log) = before();
            let old = holds(&mut log);
            disk.arm(usize::MAX, Fault::Error);
            log.save(&save).unwrap();
            let new = holds(&mut log);
            assert_ne!(old, new);
            let calls = disk.calls();
            for fault in [Fault::Error, Fault::LostSync, Fault::Full] {
                let mut struck = 0;
                for call in 1..=calls {
                    let what = format!("{save:?}: {fault:?} at call {call} of {calls}");
                    let (disk, mut log) = before();
                    disk.arm(call, fault);
                    let outcome = log.save(&save);
                    struck += usize::from(disk.struck());
                    let after = |seed| {
                        let medium = FaultyDisk::holding(disk.power_cut(seed));
                        holds(&mut on_disk(&medium))
                    };
                    for seed in 1..=6 {
                        let found = after(seed);
                        let whole = found == new || (outcome.is_err() && found == old);
                        assert!(whole, "{what}: {outcome:?}, then {found:?}");
                    }
                    let vote = Save {
                        hard: Some(HardState {
                            term: 9,
                            vote: Some(3),
                        }),
                        ..Save::default()
                    };
                    let again = log.save(&vote);
                    for seed in 1..=6 {
                        let kept = after(seed).0.hard == vote.hard.unwrap();
                        assert!(again.is_err() || kept, "{what}, then {again:?}");
                    }
                }
                // What does not make the file longer has room on a full disk.
                assert!(struck > 0 || fault == Fault::Full, "{fault:?} never struck");
            }
        }
    }

    #[test]
    fn a_log_on_a_full_disk_refuses_and_loses_nothing() {
        let disk = FaultyDisk::default();
        let mut log = on_disk(&disk);
        disk.arm(200, Fault::Full);
        let mut kept = 0;
        while log.save(&append(1, kept + 1..=kept + 50)).is_ok() {
            kept += 50;
            assert!(kept < 100_000, "the disk is never full");
        }
        assert!(kept > 0);
        // Restarted once there is room again.
        let mut log = on_disk(&FaultyDisk::holding(disk.power_cut(1)));
        let last = holds(&mut log).1.len() as Index;
        assert!(last == kept || last == kept + 50, "{last} of {kept}");
        log.save(&append(1, last + 1..=last + 50)).unwrap();
    }
}
