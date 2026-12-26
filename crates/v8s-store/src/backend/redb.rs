use std::path::Path;
use std::time::Duration;

use bytes::Bytes;
use redb::{Database, Durability, ReadableDatabase, ReadableTable, TableDefinition};

use super::{Backend, BackendError, Batch, Record};
use crate::{Position, Revision};

/// Key to create revision, mod revision, time to live in milliseconds (all
/// little endian; `u64::MAX` for no time to live) and value.
const KEYS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("keys");
const META: TableDefinition<&str, u64> = TableDefinition::new("meta");
const CEILING: &str = "ceiling";
const POSITION: &str = "position";
/// The two halves of the name of the state at [`POSITION`]; a file without
/// them is from a store that never was in a replicated log.
const STATE: [&str; 2] = ["state-0", "state-1"];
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

fn database(path: &Path) -> Result<Database, BackendError> {
    // The engine gives up on a damaged page of its own tables by panicking:
    // that is a refusal like any other.
    let opening = std::panic::AssertUnwindSafe(|| {
        Database::builder().set_cache_size(CACHE_BYTES).create(path)
    });
    std::panic::catch_unwind(opening)
        .map_err(|_| BackendError::new("the store file is damaged"))?
        .map_err(error)
}

impl Redb {
    pub fn open(path: &Path) -> Result<Self, BackendError> {
        if !path.try_exists().map_err(error)? {
            // The engine refuses a file whose making was cut short, so it is
            // made under another name.
            let making = path.with_extension("making");
            match std::fs::remove_file(&making) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(error(e)),
                _ => drop(Self::on(database(&making)?)?),
            }
            std::fs::rename(&making, path).map_err(error)?;
            if let Some(dir) = path.parent().filter(|dir| !dir.as_os_str().is_empty()) {
                std::fs::File::open(dir)
                    .and_then(|dir| dir.sync_all())
                    .map_err(error)?;
            }
        }
        Self::on(database(path)?)
    }

    fn on(db: Database) -> Result<Self, BackendError> {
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

/// Writes `record` in the layout of [`KEYS`]; `buffer` is reused between calls.
fn insert(
    keys: &mut redb::Table<'_, &[u8], &[u8]>,
    record: &Record,
    buffer: &mut Vec<u8>,
) -> Result<(), BackendError> {
    buffer.clear();
    buffer.extend_from_slice(&record.create_revision.to_le_bytes());
    buffer.extend_from_slice(&record.mod_revision.to_le_bytes());
    let ttl = record.ttl.map_or(u64::MAX, |ttl| {
        u64::try_from(ttl.as_millis()).unwrap_or(u64::MAX - 1)
    });
    buffer.extend_from_slice(&ttl.to_le_bytes());
    buffer.extend_from_slice(&record.value);
    keys.insert(&record.key[..], &buffer[..]).map_err(error)?;
    Ok(())
}

fn put_position(
    meta: &mut redb::Table<'_, &str, u64>,
    position: Position,
) -> Result<(), BackendError> {
    let state = u128::from_le_bytes(position.state);
    let values = [position.index, state as u64, (state >> 64) as u64];
    for (name, value) in [POSITION, STATE[0], STATE[1]].into_iter().zip(values) {
        meta.insert(name, value).map_err(error)?;
    }
    Ok(())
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
                insert(&mut keys, record, &mut buffer)?;
            }
            for key in &batch.deletes {
                keys.remove(&key[..]).map_err(error)?;
            }
            if let Some(ceiling) = batch.ceiling {
                meta.insert(CEILING, ceiling).map_err(error)?;
            }
            if let Some(position) = batch.position {
                put_position(&mut meta, position)?;
            }
        }
        txn.commit().map_err(error)
    }

    /// One transaction: the engine writes its pages out as its cache fills,
    /// and they count from the commit on.
    fn replace(
        &mut self,
        ceiling: Revision,
        position: Position,
        next: &mut dyn FnMut() -> Result<Option<Record>, BackendError>,
    ) -> Result<(), BackendError> {
        let mut txn = self.db.begin_write().map_err(error)?;
        txn.set_durability(Durability::Immediate).map_err(error)?;
        txn.set_two_phase_commit(true);
        txn.delete_table(KEYS).map_err(error)?;
        {
            let mut keys = txn.open_table(KEYS).map_err(error)?;
            let mut buffer = Vec::new();
            while let Some(record) = next()? {
                insert(&mut keys, &record, &mut buffer)?;
            }
            let mut meta = txn.open_table(META).map_err(error)?;
            meta.insert(CEILING, ceiling).map_err(error)?;
            put_position(&mut meta, position)?;
        }
        txn.commit().map_err(error)
    }

    fn position(&mut self) -> Result<Position, BackendError> {
        let txn = self.db.begin_read().map_err(error)?;
        match txn.open_table(META) {
            Ok(meta) => {
                let number = |name| Ok(meta.get(name).map_err(error)?.map_or(0, |v| v.value()));
                let [low, high] = STATE.map(number);
                let state = u128::from(low?) | u128::from(high?) << 64;
                Ok(Position {
                    index: number(POSITION)?,
                    state: state.to_le_bytes(),
                })
            }
            Err(redb::TableError::TableDoesNotExist(_)) => Ok(Position::default()),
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

    fn at(index: u64) -> Position {
        Position {
            index,
            state: [index as u8; 16],
        }
    }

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

        // Killed while the file was made.
        std::fs::write(dir.join("fresh.making"), [0; 4096]).unwrap();
        let fresh = dir.join("fresh.redb");
        drop(Redb::open(&fresh).unwrap());
        assert!(!dir.join("fresh.making").exists());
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
                    position: relaxed.then_some(at(n)),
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
                Ok((records, store.position()?.index))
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

    use std::collections::BTreeMap;

    use crate::backend::faulty_disk::{Fault, FaultyDisk};
    use crate::{Config, Dump, DumpEntry, Image, Store, TxnError};

    fn on_disk(disk: &FaultyDisk) -> Redb {
        let db = Database::builder().create_with_backend(disk.clone());
        Redb::on(db.unwrap()).unwrap()
    }

    fn numbered(range: std::ops::Range<u64>, revision: u64) -> Vec<Record> {
        range
            .map(|n| Record {
                key: Bytes::from(format!("/key/{n:03}")),
                value: Bytes::from(vec![revision as u8; 1500 + n as usize]),
                create_revision: 1,
                mod_revision: revision,
                ttl: None,
            })
            .collect()
    }

    type Contents = (BTreeMap<Bytes, Record>, Revision, u64);

    fn contents(store: &mut Redb) -> Contents {
        let mut records = BTreeMap::new();
        let ceiling = store
            .load(&mut |record| {
                records.insert(record.key.clone(), record);
            })
            .unwrap();
        (records, ceiling, store.position().unwrap().index)
    }

    fn after_power_cut(disk: &FaultyDisk, seed: u64) -> Contents {
        contents(&mut on_disk(&FaultyDisk::holding(disk.power_cut(seed))))
    }

    fn replace(store: &mut Redb, records: Vec<Record>) -> Result<(), BackendError> {
        let mut records = records.into_iter();
        store.replace(200, at(20), &mut || Ok(records.next()))
    }

    /// A store of forty records on a disk that holds them durably, with a
    /// change on top that need not be there after a power cut.
    fn before() -> (FaultyDisk, Redb, [Contents; 2]) {
        let disk = FaultyDisk::default();
        let mut store = on_disk(&disk);
        let first = Batch {
            puts: numbered(0..40, 100),
            ceiling: Some(100),
            position: Some(at(10)),
            ..Batch::default()
        };
        store.apply(&first).unwrap();
        let synced = contents(&mut store);
        let second = Batch {
            puts: numbered(5..8, 101),
            deletes: vec![Bytes::from("/key/030")],
            ceiling: Some(101),
            position: Some(at(11)),
            relaxed: true,
        };
        store.apply(&second).unwrap();
        let relaxed = contents(&mut store);
        (disk, store, [synced, relaxed])
    }

    /// Does `step` over and over, each time with another call to the disk
    /// failing in another way, and hands `check` the outcome.
    fn with_every_fault(
        step: impl Fn(&mut Redb) -> Result<(), BackendError>,
        check: impl Fn(&FaultyDisk, &mut Redb, [Contents; 2], Result<(), BackendError>, &str),
    ) {
        let (disk, mut store, _) = before();
        disk.arm(usize::MAX, Fault::Error);
        step(&mut store).unwrap();
        let calls = disk.calls();
        for fault in [Fault::Error, Fault::LostSync, Fault::Full] {
            let mut struck = 0;
            for call in 1..=calls {
                let (disk, mut store, old) = before();
                disk.arm(call, fault);
                let outcome = step(&mut store);
                struck += usize::from(disk.struck());
                let what = format!("{fault:?} at call {call} of {calls}");
                check(&disk, &mut store, old, outcome, &what);
            }
            assert!(struck > 0, "{fault:?} never struck");
        }
    }

    /// Whichever call to the disk fails while all state is replaced, and
    /// whatever of it a power cut leaves, the next start finds the state
    /// before or the state after, whole, and after a success the latter.
    #[test]
    fn a_replacement_that_fails_leaves_the_old_state_or_the_new_one() {
        let records = || numbered(20..70, 200);
        let new = || -> Contents {
            let records = records().into_iter();
            let records = records.map(|record| (record.key.clone(), record));
            (records.collect(), 200, 20)
        };
        with_every_fault(
            |store| replace(store, records()),
            |disk, _, old, outcome, what| {
                for seed in 1..=6 {
                    let found = after_power_cut(disk, seed);
                    let whole = found == new() || (outcome.is_err() && old.contains(&found));
                    assert!(
                        whole,
                        "{what}: {outcome:?}, then {} records at {}",
                        found.0.len(),
                        found.2
                    );
                }
            },
        );
    }

    #[test]
    fn a_batch_that_was_acknowledged_survives_every_failure_after_and_before_it() {
        let batch = |revision: u64| Batch {
            puts: numbered(35..45, revision),
            deletes: vec![Bytes::from("/key/001")],
            ceiling: Some(revision),
            position: Some(at(revision)),
            relaxed: false,
        };
        with_every_fault(
            |store| store.apply(&batch(150)),
            |disk, store, old, outcome, what| {
                for seed in 1..=6 {
                    let found = after_power_cut(disk, seed);
                    let whole = found.2 == 150 && found.1 == 150 && found.0.len() == 43;
                    let kept = outcome.is_err() && old.contains(&found);
                    assert!(whole || kept, "{what}: {outcome:?}, then {}", found.2);
                }
                // The disk works again: what is acknowledged now is as good.
                let again = store.apply(&batch(151));
                for seed in 1..=6 {
                    let found = after_power_cut(disk, seed);
                    assert!(again.is_err() || found.2 == 151, "{what}: {again:?}");
                }
            },
        );
    }

    #[test]
    fn an_image_that_ends_early_changes_nothing() {
        let (disk, mut store, old) = before();
        let mut left = numbered(0..30, 200).into_iter();
        let outcome = store.replace(200, at(20), &mut || match left.next() {
            Some(record) => Ok(Some(record)),
            None => Err(BackendError::new("cut short")),
        });
        assert!(outcome.is_err());
        assert_eq!(contents(&mut store), old[1]);
        for seed in 1..=6 {
            assert!(old.contains(&after_power_cut(&disk, seed)));
        }
        replace(&mut store, numbered(0..3, 200)).unwrap();
        assert_eq!(contents(&mut store).0.len(), 3);
    }

    /// The store on top serves the old state on, says that it was the
    /// backend, and claims no new position; an image it cannot read is
    /// told apart from that.
    #[tokio::test]
    async fn a_store_that_cannot_install_serves_what_it_had() {
        let entry = |record: Record| DumpEntry {
            key: record.key,
            value: record.value,
            create_revision: record.create_revision,
            mod_revision: record.mod_revision,
            ttl: record.ttl,
        };
        let dump = || Dump {
            revision: 200,
            entries: numbered(20..70, 200).into_iter().map(entry).collect(),
        };
        let logged = || Config {
            log: Some(std::sync::Arc::new(|_, _| {})),
            ..Config::default()
        };
        for fault in [Fault::Error, Fault::LostSync, Fault::Full] {
            let (disk, backend, _) = before();
            let store = Store::open(Box::new(backend), logged()).unwrap();
            let held = store.range(crate::Range::default()).unwrap().items;
            let mut cut = dump().entries.into_iter().map(Ok).collect::<Vec<_>>();
            cut.push(Err("cut short".into()));
            let cut = Image {
                revision: 200,
                entries: Box::new(cut.into_iter()),
            };
            let refused = store.install(cut, at(20)).await;
            assert!(matches!(refused, Err(TxnError::Image(_))), "{refused:?}");
            assert!(!store.backend_failing());

            disk.arm(1, fault);
            let failed = store.install(dump(), at(20)).await;
            assert!(matches!(failed, Err(TxnError::Backend(_))), "{failed:?}");
            assert!(disk.struck());
            assert!(store.backend_failing());
            assert_eq!(store.durable_position(), at(11));
            assert_eq!(store.revision(), 101);
            assert_eq!(store.range(crate::Range::default()).unwrap().items, held);
        }
    }
}
