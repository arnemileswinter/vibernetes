#![cfg(all(target_os = "linux", target_env = "gnu"))]
#![allow(clippy::unwrap_used, reason = "test code")]

const PIECE: usize = 1000;
const PIECES: usize = 64 * 1024;

fn resident_kib() -> usize {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let line = status
        .lines()
        .find_map(|line| line.strip_prefix("RssAnon:"));
    let kib = line.unwrap().trim().strip_suffix(" kB").unwrap();
    kib.parse().unwrap()
}

/// Alone in its process, so that nothing else allocates meanwhile.
#[test]
fn free_memory_between_allocations_that_stay_goes_back() {
    let mut pieces: Vec<Option<Vec<u8>>> = (0..PIECES).map(|_| Some(vec![1; PIECE])).collect();
    let peak = resident_kib();
    // One in a thousand stays, the last among them, so that no heap gets shorter.
    for (index, piece) in pieces.iter_mut().rev().enumerate() {
        if index % 1000 != 0 {
            *piece = None;
        }
    }
    let freed = PIECE * PIECES / 1024;
    assert!(
        resident_kib() + freed / 2 > peak,
        "the heap shrank by itself"
    );
    v8s_heap::give_back();
    assert!(resident_kib() + freed * 9 / 10 < peak);
    assert!(pieces.iter().flatten().all(|piece| piece == &[1; PIECE]));
}
