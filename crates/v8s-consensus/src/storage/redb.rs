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
const VERSION: u8 = 2;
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

impl Redb {
    pub fn open(path: &Path) -> Result<Self, StorageError> {
        // The engine trusts a file whose commits were in two phases, and
        // gives up on a damaged page of its own tables by panicking: that
        // is a refusal like any other.
        let opening = std::panic::AssertUnwindSafe(|| {
            Database::builder().set_cache_size(CACHE_BYTES).create(path)
        });
        let db = std::panic::catch_unwind(opening)
            .map_err(|_| StorageError::Engine("the log file is damaged".into()))?
            .map_err(engine)?;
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
            entries.push((entry.term, u32::try_from(entry.size()).unwrap_or(u32::MAX)));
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
}
