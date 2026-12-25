use std::path::Path;
use std::time::Duration;

use bytes::Bytes;
use redb::{Database, Durability, ReadableDatabase, ReadableTable, TableDefinition};

use super::{Backend, BackendError, Batch, Record};
use crate::Revision;

/// Key to create revision, mod revision, time to live in milliseconds (all
/// little endian; `u64::MAX` for no time to live) and value.
const KEYS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("keys");
const META: TableDefinition<&str, u64> = TableDefinition::new("meta");
const CEILING: &str = "ceiling";
const POSITION: &str = "position";
const FORMAT: &str = "format";
/// Version of the layout above. A later version of this code reads the files
/// of this one; this one refuses a file of a later version.
const VERSION: u64 = 1;
const HEADER: usize = 24;
/// redb caches pages in process memory, a gigabyte unless told otherwise.
const CACHE_BYTES: usize = 4 << 20;

/// Current state in one redb file. A commit costs one fsync; after a crash
/// the open verifies the whole file, which is small.
pub struct Redb {
    db: Database,
}

impl Redb {
    pub fn open(path: &Path) -> Result<Self, BackendError> {
        // The engine gives up on a damaged page of its own tables by
        // panicking: that is a refusal like any other.
        let opening = std::panic::AssertUnwindSafe(|| {
            Database::builder().set_cache_size(CACHE_BYTES).create(path)
        });
        let db = std::panic::catch_unwind(opening)
            .map_err(|_| BackendError::new("the store file is damaged"))?
            .map_err(error)?;
        let txn = db.begin_write().map_err(error)?;
        {
            let mut meta = txn.open_table(META).map_err(error)?;
            let found = meta.get(FORMAT).map_err(error)?.map(|v| v.value());
            match found {
                None => {
                    meta.insert(FORMAT, VERSION).map_err(error)?;
                }
                Some(version) if version <= VERSION => {}
                Some(version) => {
                    return Err(BackendError::new(format!(
                        "the store is in format {version}, written by a later version of \
                         vibernetes; this one reads up to format {VERSION}"
                    )));
                }
            }
        }
        txn.commit().map_err(error)?;
        Ok(Self { db })
    }
}

fn error(e: impl Into<redb::Error>) -> BackendError {
    BackendError::new(e.into())
}

impl Backend for Redb {
    fn load(&mut self, sink: &mut dyn FnMut(Record)) -> Result<Revision, BackendError> {
        let txn = self.db.begin_read().map_err(error)?;
        let keys = match txn.open_table(KEYS) {
            Ok(table) => table,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(0),
            Err(e) => return Err(error(e)),
        };
        for entry in keys.iter().map_err(error)? {
            let (key, value) = entry.map_err(error)?;
            let (header, value) = value
                .value()
                .split_at_checked(HEADER)
                .ok_or_else(|| BackendError::new("record shorter than its header"))?;
            let revision = |at: usize| {
                let mut bytes = [0; 8];
                bytes.copy_from_slice(&header[at..at + 8]);
                u64::from_le_bytes(bytes)
            };
            sink(Record {
                key: Bytes::copy_from_slice(key.value()),
                value: Bytes::copy_from_slice(value),
                create_revision: revision(0),
                mod_revision: revision(8),
                ttl: Some(revision(16))
                    .filter(|ms| *ms != u64::MAX)
                    .map(Duration::from_millis),
            });
        }
        let meta = txn.open_table(META).map_err(error)?;
        Ok(meta.get(CEILING).map_err(error)?.map_or(0, |v| v.value()))
    }

    fn apply(&mut self, batch: &Batch) -> Result<(), BackendError> {
        let mut txn = self.db.begin_write().map_err(error)?;
        let durability = if batch.relaxed {
            Durability::None
        } else {
            Durability::Immediate
        };
        txn.set_durability(durability).map_err(error)?;
        // A batch that must last by itself is all there is of the write it
        // answers: in two phases, the repair after a kill refuses a damaged
        // file instead of going back to the commit before. Where a log
        // holds the writes, going back is harmless: the position goes back
        // with the state, and the log is applied again from there.
        txn.set_two_phase_commit(!batch.relaxed);
        {
            let mut keys = txn.open_table(KEYS).map_err(error)?;
            let mut meta = txn.open_table(META).map_err(error)?;
            let mut buffer = Vec::new();
            for record in &batch.puts {
                buffer.clear();
                buffer.extend_from_slice(&record.create_revision.to_le_bytes());
                buffer.extend_from_slice(&record.mod_revision.to_le_bytes());
                let ttl = record.ttl.map_or(u64::MAX, |ttl| {
                    u64::try_from(ttl.as_millis()).unwrap_or(u64::MAX - 1)
                });
                buffer.extend_from_slice(&ttl.to_le_bytes());
                buffer.extend_from_slice(&record.value);
                keys.insert(&record.key[..], &buffer[..]).map_err(error)?;
            }
            for key in &batch.deletes {
                keys.remove(&key[..]).map_err(error)?;
            }
            if let Some(ceiling) = batch.ceiling {
                meta.insert(CEILING, ceiling).map_err(error)?;
            }
            if let Some(position) = batch.position {
                meta.insert(POSITION, position).map_err(error)?;
            }
        }
        txn.commit().map_err(error)
    }

    fn position(&mut self) -> Result<u64, BackendError> {
        let txn = self.db.begin_read().map_err(error)?;
        match txn.open_table(META) {
            Ok(meta) => Ok(meta.get(POSITION).map_err(error)?.map_or(0, |v| v.value())),
            Err(redb::TableError::TableDoesNotExist(_)) => Ok(0),
            Err(e) => Err(error(e)),
        }
    }

    fn sync(&mut self) -> Result<(), BackendError> {
        let mut txn = self.db.begin_write().map_err(error)?;
        txn.set_durability(Durability::Immediate).map_err(error)?;
        txn.commit().map_err(error)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "tests")]

    use super::*;

    fn stamp(path: &Path, version: u64) {
        let db = Database::create(path).unwrap();
        let txn = db.begin_write().unwrap();
        txn.open_table(META)
            .unwrap()
            .insert(FORMAT, version)
            .unwrap();
        txn.commit().unwrap();
    }

    #[test]
    fn a_later_format_is_refused_and_an_earlier_one_is_read() {
        let dir = std::env::temp_dir().join(format!("v8s-store-format-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let fresh = dir.join("fresh");
        drop(Redb::open(&fresh).unwrap());
        drop(Redb::open(&fresh).unwrap());

        let earlier = dir.join("earlier");
        stamp(&earlier, VERSION - 1);
        let mut opened = Redb::open(&earlier).unwrap();
        assert_eq!(opened.load(&mut |_| {}).unwrap(), 0);
        drop(opened);

        let later = dir.join("later");
        stamp(&later, VERSION + 1);
        let refused = Redb::open(&later).err().unwrap().to_string();
        assert!(refused.contains("format 2"), "{refused}");
        assert!(refused.contains("later version"), "{refused}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn garbled(relaxed: bool) -> (usize, Vec<(usize, usize, u64)>) {
        let name = format!("v8s-store-garbled-{relaxed}-{}", std::process::id());
        let dir = std::env::temp_dir().join(name);
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("store");
        let mut store = Redb::open(&path).unwrap();
        for n in 1..=40u64 {
            let record = Record {
                key: Bytes::from(format!("/key/{n:03}")),
                value: Bytes::from(vec![7; 3000]),
                create_revision: n,
                mod_revision: n,
                ttl: None,
            };
            store
                .apply(&Batch {
                    puts: vec![record],
                    ceiling: Some(n),
                    position: relaxed.then_some(n),
                    relaxed,
                    ..Batch::default()
                })
                .unwrap();
            if relaxed {
                store.sync().unwrap();
            }
        }
        // The file as a kill leaves it: read while the store is open.
        let bytes = std::fs::read(&path).unwrap();
        let copy = dir.join("copy");
        let (mut refused, mut short) = (0, Vec::new());
        for page in 0..bytes.len() / 4096 {
            let mut damaged = bytes.clone();
            for byte in &mut damaged[page * 4096..(page + 1) * 4096] {
                *byte = !*byte;
            }
            std::fs::write(&copy, &damaged).unwrap();
            let read = Redb::open(&copy).and_then(|mut store| {
                let mut records = 0;
                store.load(&mut |_| records += 1)?;
                Ok((records, store.position()?))
            });
            match read {
                Ok((40, _)) => {}
                Ok((records, position)) => short.push((page, records, position)),
                Err(_) => refused += 1,
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
        (refused, short)
    }

    /// A store without a log answers for every write by itself: a damaged
    /// file is refused, never opened one write short.
    #[test]
    fn a_garbled_page_never_costs_a_store_without_a_log_a_write() {
        let (refused, short) = garbled(false);
        assert!(
            short.is_empty(),
            "opened without what was written: {short:?}"
        );
        assert!(refused > 0, "no page mattered");
    }

    /// A store behind a log may open on the state before the last one, but
    /// then says so: its position is that of the state it holds.
    #[test]
    fn a_garbled_page_takes_a_store_with_a_log_back_with_its_position() {
        let (refused, short) = garbled(true);
        assert!(refused > 0, "no page mattered");
        for (page, records, position) in short {
            assert_eq!(records as u64, position, "page {page}");
        }
    }
}
