//! What replacing the state of a store that lags takes in memory:
//! `install_peak <entries> <value bytes> <changed percent> <dir>` installs
//! an image in an empty store and then one in which that many of the values
//! differ, and prints the resident set around the second.

#![allow(clippy::unwrap_used, reason = "a measuring tool")]

use std::sync::Arc;

use bytes::Bytes;
use v8s_store::{Config, DumpEntry, Image, Redb, Store};

fn at(index: u64) -> v8s_store::Position {
    v8s_store::Position {
        index,
        ..Default::default()
    }
}

fn status(field: &str) -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let line = status.lines().find(|line| line.starts_with(field)).unwrap();
    line.split_whitespace().nth(1).unwrap().parse().unwrap()
}

fn entry(n: u64, size: usize, version: u64) -> DumpEntry {
    DumpEntry {
        key: Bytes::from(format!("registry/configmaps/default/object-{n:012}")),
        value: Bytes::from(vec![((n + version) % 251) as u8; size]),
        create_revision: n + 1,
        mod_revision: n + 1 + version,
        ttl: None,
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let mut args = std::env::args().skip(1);
    let mut number = || -> u64 { args.next().unwrap().parse().unwrap() };
    let (entries, size, changed) = (number(), number() as usize, number());
    let dir = std::path::PathBuf::from(args.next().unwrap());
    let config = Config {
        log: Some(Arc::new(|_, _| {})),
        ..Config::default()
    };
    let backend = Redb::open(&dir.join("store.redb")).unwrap();
    let store = Store::open(Box::new(backend), config).unwrap();
    let image = |version: u64| Image {
        revision: entries + 1 + version,
        entries: Box::new((0..entries).map(move |n| {
            let version = if n % 100 < changed { version } else { 0 };
            Ok(entry(n, size, version))
        })),
    };
    store.install(image(0), at(7)).await.unwrap();
    // Starts the peak anew.
    std::fs::write("/proc/self/clear_refs", "5").unwrap();
    let before = status("VmRSS:");
    store.install(image(1), at(8)).await.unwrap();
    let (peak, after) = (status("VmHWM:"), status("VmRSS:"));
    assert_eq!(store.revision(), entries + 2);
    println!(
        "{entries} entries of {size} bytes, {changed} % changed: before {before} kB, peak {peak} kB \
         (+{} kB), after {after} kB",
        peak.saturating_sub(before)
    );
    store.shutdown().await;
}
