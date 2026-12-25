use std::path::Path;

use bytes::Bytes;
use redb::{Database, Durability, ReadableDatabase, ReadableTable, TableDefinition};

use super::{Backend, BackendError, Batch, Record};
use crate::Revision;

/// Key to create revision, mod revision (both little endian) and value.
const KEYS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("keys");
const META: TableDefinition<&str, u64> = TableDefinition::new("meta");
const CEILING: &str = "ceiling";
const HEADER: usize = 16;
/// redb caches pages in process memory, a gigabyte unless told otherwise.
const CACHE_BYTES: usize = 4 << 20;

/// Current state in one redb file. A commit costs one fsync; after a crash
/// the open verifies the whole file, which is small.
pub struct Redb {
    db: Database,
}

impl Redb {
    pub fn open(path: &Path) -> Result<Self, BackendError> {
        let db = Database::builder()
            .set_cache_size(CACHE_BYTES)
            .create(path)
            .map_err(error)?;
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
            });
        }
        let meta = txn.open_table(META).map_err(error)?;
        Ok(meta.get(CEILING).map_err(error)?.map_or(0, |v| v.value()))
    }

    fn apply(&mut self, batch: &Batch) -> Result<(), BackendError> {
        let mut txn = self.db.begin_write().map_err(error)?;
        txn.set_durability(Durability::Immediate).map_err(error)?;
        {
            let mut keys = txn.open_table(KEYS).map_err(error)?;
            let mut meta = txn.open_table(META).map_err(error)?;
            let mut buffer = Vec::new();
            for record in &batch.puts {
                buffer.clear();
                buffer.extend_from_slice(&record.create_revision.to_le_bytes());
                buffer.extend_from_slice(&record.mod_revision.to_le_bytes());
                buffer.extend_from_slice(&record.value);
                keys.insert(&record.key[..], &buffer[..]).map_err(error)?;
            }
            for key in &batch.deletes {
                keys.remove(&key[..]).map_err(error)?;
            }
            if let Some(ceiling) = batch.ceiling {
                meta.insert(CEILING, ceiling).map_err(error)?;
            }
        }
        txn.commit().map_err(error)
    }
}
