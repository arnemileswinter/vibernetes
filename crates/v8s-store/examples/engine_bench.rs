//! Measures the store on its on-disk engine (`redb`) or without one (`memory`).
//!
//! ```text
//! engine_bench run   <engine> <dir> <steady|burst> <seconds>
//! engine_bench crash <engine> <dir> <rounds>
//! ```
//!
//! `run` prints one tab-separated line of results. `crash` kills a writing
//! child process at random moments and checks after each kill that the store
//! opens, every acknowledged write is present and every value is intact.
//! Run it under `strace -f -e inject=fsync,fdatasync:delay_exit=<µs>` to model slow storage.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a benchmark may panic"
)]

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use v8s_store::{
    Backend, BackendError, Batch, Config, Expect, Memory, Op, Range, Record, Redb, Revision, Store,
};

const KEYS: u64 = 3000;
const HOT_KEYS: u64 = 20;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn between(&mut self, low: u64, high: u64) -> u64 {
        low + self.next() % (high - low)
    }
}

/// Counts backend commits.
struct Counted {
    inner: Box<dyn Backend>,
    applies: Arc<AtomicU64>,
}

impl Backend for Counted {
    fn load(&mut self, sink: &mut dyn FnMut(Record)) -> Result<Revision, BackendError> {
        self.inner.load(sink)
    }

    fn apply(&mut self, batch: &Batch) -> Result<(), BackendError> {
        self.applies.fetch_add(1, Ordering::Relaxed);
        self.inner.apply(batch)
    }

    fn replace(
        &mut self,
        ceiling: Revision,
        position: v8s_store::Position,
        next: &mut dyn FnMut() -> Result<Option<Record>, BackendError>,
    ) -> Result<(), BackendError> {
        self.inner.replace(ceiling, position, next)
    }

    fn position(&mut self) -> Result<v8s_store::Position, BackendError> {
        self.inner.position()
    }

    fn sync(&mut self) -> Result<(), BackendError> {
        self.inner.sync()
    }
}

fn open(engine: &str, dir: &Path) -> Box<dyn Backend> {
    match engine {
        "memory" => Box::new(Memory::new()),
        "redb" => Box::new(Redb::open(&dir.join("state.redb")).unwrap()),
        other => panic!("unknown engine {other}"),
    }
}

fn proc_field(file: &str, field: &str) -> u64 {
    let text = std::fs::read_to_string(file).unwrap();
    let line = text.lines().find(|l| l.starts_with(field)).unwrap();
    line.split_whitespace().nth(1).unwrap().parse().unwrap()
}

fn dir_bytes(dir: &Path) -> u64 {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().metadata().unwrap().len())
        .sum()
}

fn key(i: u64) -> Bytes {
    Bytes::from(format!("/registry/pods/namespace-{:02}/pod-{i:05}", i % 20))
}

fn filler(len: u64, seed: u64) -> Bytes {
    let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
    let mut bytes = Vec::with_capacity(len as usize + 8);
    while bytes.len() < len as usize {
        bytes.extend_from_slice(&rng.next().to_le_bytes());
    }
    bytes.truncate(len as usize);
    Bytes::from(bytes)
}

fn put(key: Bytes, value: Bytes) -> Op {
    Op::Put {
        revision_at: None,
        key,
        value,
        expect: Expect::Any,
        ttl: None,
    }
}

/// 60 % of objects 1–2 KiB, 30 % 2–6 KiB, 10 % 10–20 KiB.
fn object_size(rng: &mut Rng) -> u64 {
    match rng.next() % 10 {
        0..6 => rng.between(1024, 2048),
        6..9 => rng.between(2048, 6144),
        _ => rng.between(10_240, 20_480),
    }
}

/// 60 % small rewrites of a few hot keys, 25 % 4 KiB updates of any key,
/// 15 % creation or deletion of a short-lived 1 KiB key.
fn workload_op(rng: &mut Rng, short_lived: &mut Vec<Bytes>, n: u64) -> Op {
    match rng.next() % 100 {
        0..60 => put(key(rng.next() % HOT_KEYS), filler(300, n)),
        60..85 => put(key(rng.next() % KEYS), filler(4096, n)),
        _ if short_lived.len() > 8 => Op::Delete {
            revision_at: None,
            last: None,
            key: short_lived.swap_remove(0),
            expect: Expect::Any,
        },
        _ => {
            let key = Bytes::from(format!("/registry/events/default/event-{n:08}"));
            short_lived.push(key.clone());
            put(key, filler(1024, n))
        }
    }
}

fn op_bytes(op: &Op) -> u64 {
    match op {
        Op::Put { key, value, .. } => (key.len() + value.len()) as u64,
        Op::Delete { key, .. } => key.len() as u64,
    }
}

async fn run(engine: &str, dir: &Path, workload: &str, seconds: u64) {
    let applies = Arc::new(AtomicU64::new(0));
    let counted = Counted {
        inner: open(engine, dir),
        applies: Arc::clone(&applies),
    };
    let store = Store::open(Box::new(counted), Config::default()).unwrap();
    let mut rng = Rng(0x5EED);

    let load_start = Instant::now();
    let mut loading = Vec::new();
    for i in 0..KEYS {
        let op = put(key(i), filler(object_size(&mut rng), i));
        let store = store.clone();
        loading.push(tokio::spawn(async move {
            store.commit(vec![op]).await.unwrap()
        }));
        if loading.len() == 64 {
            for commit in loading.drain(..) {
                commit.await.unwrap();
            }
        }
    }
    for commit in loading {
        commit.await.unwrap();
    }
    let load = load_start.elapsed();

    let rate = if workload == "burst" { 300 } else { 5 };
    let total = rate * seconds;
    let io_before = proc_field("/proc/self/io", "write_bytes:");
    let size_before = dir_bytes(dir);
    let applies_before = applies.load(Ordering::Relaxed);
    let mut short_lived = Vec::new();
    let mut logical = 0;
    let mut commits = Vec::with_capacity(total as usize);
    let mut tick = tokio::time::interval(Duration::from_micros(1_000_000 / rate));
    for n in 0..total {
        let due = tick.tick().await.into_std();
        let op = workload_op(&mut rng, &mut short_lived, n);
        logical += op_bytes(&op);
        let store = store.clone();
        commits.push(tokio::spawn(async move {
            store.commit(vec![op]).await.map(|_| due.elapsed())
        }));
    }
    let mut latencies = Vec::with_capacity(commits.len());
    let mut failed = 0;
    for commit in commits {
        match commit.await.unwrap() {
            Ok(latency) => latencies.push(latency),
            Err(_) => failed += 1,
        }
    }
    latencies.sort_unstable();
    let device = proc_field("/proc/self/io", "write_bytes:") - io_before;
    let batches = applies.load(Ordering::Relaxed) - applies_before;
    let expected = store.range(Range::default()).unwrap().items;
    store.shutdown().await;
    let rss_kb = proc_field("/proc/self/status", "VmHWM:");
    let size_after = dir_bytes(dir);

    let reopen_start = Instant::now();
    let reopened = Store::open(open(engine, dir), Config::default()).unwrap();
    let reopen = reopen_start.elapsed();
    if engine != "memory" {
        assert_eq!(
            reopened.range(Range::default()).unwrap().items,
            expected,
            "state after reopen"
        );
    }

    let ms = |d: Duration| d.as_secs_f64() * 1000.0;
    let at = |q: f64| ms(latencies[((latencies.len() - 1) as f64 * q) as usize]);
    println!(
        "{engine}\t{workload}\t{}\t{failed}\t{:.1}\t{:.1}\t{:.1}\t{batches}\t{:.2}\t{rss_kb}\t{}\t{}\t{:.0}\t{:.1}\t{}",
        latencies.len(),
        at(0.5),
        at(0.99),
        at(1.0),
        device as f64 / logical as f64,
        size_before / 1024,
        size_after / 1024,
        ms(load),
        ms(reopen),
        applies.load(Ordering::Relaxed),
    );
}

/// A value that names its key and sequence number, so it can be checked on its own.
fn crash_value(key_index: u64, seq: u64) -> Bytes {
    let len = 200 + (key_index * 7919 + seq * 104_729) % 8000;
    let mut bytes = Vec::with_capacity(len as usize + 16);
    bytes.extend_from_slice(&key_index.to_le_bytes());
    bytes.extend_from_slice(&seq.to_le_bytes());
    bytes.extend_from_slice(&filler(len, key_index << 32 | seq));
    Bytes::from(bytes)
}

fn crash_seq(key_index: u64, value: &[u8]) -> u64 {
    let field = |at: usize| u64::from_le_bytes(value[at..at + 8].try_into().unwrap());
    let seq = field(8);
    assert_eq!(field(0), key_index, "value belongs to another key");
    assert_eq!(value, &crash_value(key_index, seq)[..], "value is corrupt");
    seq
}

const CRASH_KEYS: u64 = 500;
const CRASH_WRITERS: u64 = 8;

/// Writes forever and reports every acknowledged write on stdout.
async fn crash_child(engine: &str, dir: &Path) {
    let store = Store::open(open(engine, dir), Config::default()).unwrap();
    for writer in 0..CRASH_WRITERS {
        let store = store.clone();
        tokio::spawn(async move {
            let mut rng = Rng(0xC0FFEE + writer + u64::from(std::process::id()) * 31);
            loop {
                // Each writer owns the keys congruent to its number.
                let index = rng.next() % (CRASH_KEYS / CRASH_WRITERS) * CRASH_WRITERS + writer;
                let seq = store
                    .get(&key(index))
                    .map_or(0, |v| crash_seq(index, &v.bytes))
                    + 1;
                let mut ops = vec![put(key(index), crash_value(index, seq))];
                if seq.is_multiple_of(5) {
                    // A second key in the same transaction: both or neither must survive.
                    ops.push(put(
                        Bytes::from(format!("/pair/{index}")),
                        crash_value(index, seq),
                    ));
                }
                store.commit(ops).await.unwrap();
                let mut out = std::io::stdout().lock();
                writeln!(out, "{index} {seq}").unwrap();
                out.flush().unwrap();
            }
        });
    }
    std::future::pending::<()>().await;
}

fn crash(engine: &str, dir: &Path, rounds: u32) {
    let mut rng = Rng(0xDEAD_BEEF);
    let mut acked: HashMap<u64, u64> = HashMap::new();
    let mut slowest = Duration::ZERO;
    let mut total = Duration::ZERO;
    for round in 0..rounds {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["crash-child", engine])
            .arg(dir)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        let lifetime = Duration::from_millis(rng.between(200, 2000));
        let pid = child.id().to_string();
        let killer = std::thread::spawn(move || {
            std::thread::sleep(lifetime);
            Command::new("kill").args(["-9", &pid]).status().unwrap();
        });
        for line in stdout.lines() {
            let line = line.unwrap();
            // A line cut off by the kill is not an acknowledgement.
            let mut fields = line.split(' ').map(str::parse::<u64>);
            if let (Some(Ok(index)), Some(Ok(seq)), None) =
                (fields.next(), fields.next(), fields.next())
            {
                acked.insert(index, seq);
            }
        }
        killer.join().unwrap();
        child.wait().unwrap();

        let start = Instant::now();
        let store =
            Store::open(open(engine, dir), Config::default()).expect("store opens after a kill");
        let opened = start.elapsed();
        slowest = slowest.max(opened);
        total += opened;
        for (index, seq) in &acked {
            let value = store.get(&key(*index));
            let value = value.unwrap_or_else(|| panic!("round {round}: key {index} lost"));
            let stored = crash_seq(*index, &value.bytes);
            // Writes that were committed but killed before their acknowledgement may be ahead.
            assert!(
                stored >= *seq,
                "round {round}: key {index} at {stored}, acknowledged {seq}"
            );
        }
        for kv in store.range(Range::default()).unwrap().items {
            let number = |bytes: &[u8]| std::str::from_utf8(bytes).unwrap().parse::<u64>().unwrap();
            if let Some(index) = kv.key.strip_prefix(b"/pair/") {
                let index = number(index);
                let pair = crash_seq(index, &kv.value.bytes);
                let main = crash_seq(index, &store.get(&key(index)).unwrap().bytes);
                assert!(
                    pair.is_multiple_of(5) && main >= pair && main - pair < 5,
                    "torn transaction"
                );
            } else {
                let index = number(kv.key.rsplit(|b| *b == b'-').next().unwrap());
                crash_seq(index, &kv.value.bytes);
            }
        }
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        runtime.block_on(store.shutdown());
    }
    let writes: u64 = acked.values().sum();
    println!(
        "{engine}\tcrash\t{rounds} kills\t{writes} acknowledged writes verified\topen mean {:.1} ms\tmax {:.1} ms\t{} KiB",
        total.as_secs_f64() * 1000.0 / f64::from(rounds),
        slowest.as_secs_f64() * 1000.0,
        dir_bytes(dir) / 1024,
    );
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    match args[1..] {
        ["run", engine, dir, workload, seconds] => {
            runtime.block_on(run(
                engine,
                Path::new(dir),
                workload,
                seconds.parse().unwrap(),
            ));
        }
        ["crash", engine, dir, rounds] => crash(engine, Path::new(dir), rounds.parse().unwrap()),
        ["crash-child", engine, dir] => runtime.block_on(crash_child(engine, Path::new(dir))),
        _ => panic!("usage: engine_bench run|crash <engine> <dir> ..."),
    }
}
