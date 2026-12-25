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
const VERSION: u8 = 1;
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
        let db = Database::builder()
            .set_cache_size(CACHE_BYTES)
            .create(path)
            .map_err(engine)?;
        let txn = db.begin_write().map_err(engine)?;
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
                Some([version]) if (1..=VERSION).contains(version) => {}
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
            let expected = floor.index + entries.len() as u64 + 1;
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
            let expected = from + entries.len() as u64;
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
    fn a_later_format_is_refused_and_the_current_one_is_read() {
        let dir = std::env::temp_dir().join(format!("v8s-log-format-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let current = dir.join("current");
        stamp(&current, VERSION);
        assert!(Redb::open(&current).is_ok());

        let later = dir.join("later");
        stamp(&later, VERSION + 1);
        let refused = Redb::open(&later).err().unwrap();
        assert!(matches!(
            refused,
            StorageError::Format {
                found: 2,
                supported: 1
            }
        ));
        assert!(refused.to_string().contains("later version"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
