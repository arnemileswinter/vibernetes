//! A disk for tests of what is kept in a redb file: it counts the calls the
//! engine makes, fails one of them in the ways disks do, and shows what a
//! power cut would leave.

use std::sync::{Arc, Mutex};

use redb::{BackendError, StorageBackend};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// The call fails once and does nothing.
    Error,
    /// The next sync fails and forgets what it was to write: reads still
    /// show it, and every later sync succeeds without it.
    LostSync,
    /// From this call on the file does not grow.
    Full,
}

#[derive(Clone, Debug)]
enum Unsynced {
    Write(usize, Vec<u8>),
    Length(usize),
}

impl Unsynced {
    fn apply(&self, file: &mut Vec<u8>) {
        match self {
            Self::Write(at, data) => {
                if file.len() < at + data.len() {
                    file.resize(at + data.len(), 0);
                }
                file[*at..at + data.len()].copy_from_slice(data);
            }
            Self::Length(length) => file.resize(*length, 0),
        }
    }
}

#[derive(Debug, Default)]
struct State {
    /// What reads see.
    file: Vec<u8>,
    /// What the medium holds.
    medium: Vec<u8>,
    unsynced: Vec<Unsynced>,
    calls: usize,
    fault: Option<(usize, Fault)>,
    struck: bool,
}

/// Clones share the disk.
#[derive(Clone, Debug, Default)]
pub struct FaultyDisk(Arc<Mutex<State>>);

fn next(seed: &mut u64) -> u64 {
    *seed ^= *seed << 13;
    *seed ^= *seed >> 7;
    *seed ^= *seed << 17;
    *seed
}

impl FaultyDisk {
    /// A disk that holds `contents` durably.
    pub fn holding(contents: Vec<u8>) -> Self {
        let state = State {
            file: contents.clone(),
            medium: contents,
            ..State::default()
        };
        Self(Arc::new(Mutex::new(state)))
    }

    /// Has `fault` strike at the `call`th write, sync or resize from now on.
    pub fn arm(&self, call: usize, fault: Fault) {
        let mut state = self.0.lock().unwrap();
        state.calls = 0;
        state.fault = Some((call, fault));
        state.struck = false;
    }

    /// Writes, syncs and resizes since [`arm`](Self::arm).
    pub fn calls(&self) -> usize {
        self.0.lock().unwrap().calls
    }

    /// Whether something failed since [`arm`](Self::arm).
    pub fn struck(&self) -> bool {
        self.0.lock().unwrap().struck
    }

    /// What may be on the medium if the power goes now: of what was not
    /// synced any part, and of a write any number of its blocks.
    pub fn power_cut(&self, mut seed: u64) -> Vec<u8> {
        const BLOCK: usize = 512;
        let state = self.0.lock().unwrap();
        let mut medium = state.medium.clone();
        for unsynced in &state.unsynced {
            match unsynced {
                Unsynced::Write(at, data) => {
                    let all = next(&mut seed).is_multiple_of(2);
                    for (n, block) in data.chunks(BLOCK).enumerate() {
                        if all || next(&mut seed).is_multiple_of(2) {
                            Unsynced::Write(at + n * BLOCK, block.to_vec()).apply(&mut medium);
                        }
                    }
                }
                // A file is not shorter on the medium than a write that reached it.
                Unsynced::Length(length) if *length < medium.len() => {}
                Unsynced::Length(_) => unsynced.apply(&mut medium),
            }
        }
        medium
    }
}

impl State {
    fn call(&mut self, sync: bool, grows: bool) -> Result<(), BackendError> {
        self.calls += 1;
        let error = match self.fault.filter(|(call, _)| *call <= self.calls) {
            Some((_, Fault::Error)) if !self.struck => std::io::Error::other("the disk failed"),
            Some((_, Fault::LostSync)) if !self.struck && sync => {
                self.unsynced.clear();
                std::io::Error::other("the sync failed")
            }
            Some((_, Fault::Full)) if grows => std::io::ErrorKind::StorageFull.into(),
            _ => return Ok(()),
        };
        self.struck = true;
        Err(BackendError::Io(error))
    }

    fn change(&mut self, change: Unsynced) {
        change.apply(&mut self.file);
        self.unsynced.push(change);
    }
}

impl StorageBackend for FaultyDisk {
    fn len(&self) -> Result<u64, BackendError> {
        Ok(self.0.lock().unwrap().file.len() as u64)
    }

    fn read(&self, offset: u64, out: &mut [u8]) -> Result<(), BackendError> {
        let state = self.0.lock().unwrap();
        let at = offset as usize;
        let found = state.file.get(at..at + out.len());
        let found = found.ok_or(BackendError::Io(std::io::ErrorKind::UnexpectedEof.into()))?;
        out.copy_from_slice(found);
        Ok(())
    }

    fn set_len(&self, len: u64) -> Result<(), BackendError> {
        let mut state = self.0.lock().unwrap();
        let grows = len as usize > state.file.len();
        state.call(false, grows)?;
        state.change(Unsynced::Length(len as usize));
        Ok(())
    }

    fn sync_data(&self) -> Result<(), BackendError> {
        let mut state = self.0.lock().unwrap();
        state.call(true, false)?;
        for change in std::mem::take(&mut state.unsynced) {
            change.apply(&mut state.medium);
        }
        Ok(())
    }

    fn write(&self, offset: u64, data: &[u8]) -> Result<(), BackendError> {
        let mut state = self.0.lock().unwrap();
        let grows = offset as usize + data.len() > state.file.len();
        state.call(false, grows)?;
        state.change(Unsynced::Write(offset as usize, data.to_vec()));
        Ok(())
    }
}
