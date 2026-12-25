use super::{Faults, Options, Stats, World};

/// Seeds per scenario; `V8S_SIM_SEEDS` overrides for long runs.
fn seeds(default: u64) -> u64 {
    std::env::var("V8S_SIM_SEEDS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn first_seed() -> u64 {
    std::env::var("V8S_SIM_FIRST")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1)
}

fn sweep(count: u64, options: impl Fn(u64) -> Options) -> Stats {
    let mut total = Stats::default();
    for seed in first_seed()..first_seed() + count {
        match World::new(options(seed)).run() {
            Ok(stats) => {
                total.terms += stats.terms;
                total.chaos_terms += stats.chaos_terms;
                total.writes += stats.writes;
                total.reads += stats.reads;
                total.unknown += stats.unknown;
                total.committed += stats.committed;
                total.crashes += stats.crashes;
                total.installs += stats.installs;
                total.changes += stats.changes;
                total.transfers += stats.transfers;
                total.loads += stats.loads;
                total.gone += stats.gone;
            }
            Err(violation) => {
                panic!("{violation}\nrerun with V8S_SIM_FIRST={seed} V8S_SIM_SEEDS=1")
            }
        }
    }
    println!("{count} seeds: {total:?}");
    total
}

const ALL: Faults = Faults {
    partitions: true,
    crashes: true,
    loss_permille: 30,
    duplicate_permille: 30,
    slow_disks: true,
    skew: true,
    membership: false,
    compaction: true,
    transfers: true,
    lying_disk: false,
    steady_disk_ms: 0,
};

fn base(seed: u64) -> Options {
    Options {
        seed,
        voters: 3,
        spares: 0,
        hollow: 0,
        hollow_has_log: false,
        clients: 4,
        chaos_ms: 20_000,
        faults: Faults::default(),
    }
}

#[test]
fn a_quiet_cluster_serves_every_request() {
    let stats = sweep(seeds(20), |seed| Options {
        voters: 1 + 2 * (seed as usize % 3),
        ..base(seed)
    });
    assert_eq!(stats.unknown, 0);
    assert!(stats.writes > 0 && stats.reads > 0, "{stats:?}");
}

#[test]
fn partitions_loss_and_duplication() {
    let faults = Faults {
        partitions: true,
        loss_permille: 50,
        duplicate_permille: 50,
        ..Faults::default()
    };
    let stats = sweep(seeds(100), |seed| Options {
        faults,
        ..base(seed)
    });
    assert!(stats.writes > 0 && stats.reads > 0, "{stats:?}");
}

#[test]
fn crashes_with_lost_unsynced_writes() {
    let faults = Faults {
        crashes: true,
        compaction: true,
        ..Faults::default()
    };
    let stats = sweep(seeds(100), |seed| Options {
        faults,
        ..base(seed)
    });
    assert!(stats.crashes > 0 && stats.loads > 0, "{stats:?}");
}

#[test]
fn slow_disks_and_skewed_clocks() {
    let faults = Faults {
        slow_disks: true,
        skew: true,
        partitions: true,
        ..Faults::default()
    };
    let stats = sweep(seeds(80), |seed| Options {
        faults,
        ..base(seed)
    });
    assert!(stats.writes > 0, "{stats:?}");
}

#[test]
fn everything_at_once_on_three_servers() {
    let stats = sweep(seeds(150), |seed| Options {
        faults: ALL,
        ..base(seed)
    });
    assert!(stats.installs > 0 && stats.transfers > 0, "{stats:?}");
}

#[test]
fn everything_at_once_on_five_servers() {
    sweep(seeds(80), |seed| Options {
        voters: 5,
        faults: ALL,
        ..base(seed)
    });
}

#[test]
fn membership_changes_under_faults() {
    let faults = Faults {
        membership: true,
        ..ALL
    };
    let stats = sweep(seeds(150), |seed| Options {
        voters: 1 + 2 * (seed as usize % 2),
        spares: 2,
        faults,
        chaos_ms: 30_000,
        ..base(seed)
    });
    assert!(stats.changes > 0 && stats.installs > 0, "{stats:?}");
}

/// Voters that lack the state from before the log, as a server had that was
/// only sent the log. Each of them ends, at start or as soon as it is to
/// apply something, and never serves as leader; the others lose nothing.
#[test]
fn a_voter_without_the_state_ends_and_never_leads() {
    for hollow_has_log in [true, false] {
        let count = seeds(100);
        let stats = sweep(count, |seed| {
            let hollow = 1 + seed as usize % 2;
            Options {
                voters: 2 * hollow + 1,
                hollow,
                hollow_has_log,
                faults: ALL,
                ..base(seed)
            }
        });
        assert!(stats.gone >= count && stats.writes > 0, "{stats:?}");
    }
}

/// The control plane one server founded on its state, and two that joined
/// it without: those two do not make a majority against the first.
#[test]
fn a_majority_without_the_state_brings_nothing_about() {
    for seed in first_seed()..first_seed() + seeds(50) {
        let options = Options {
            hollow: 2,
            hollow_has_log: true,
            faults: ALL,
            ..base(seed)
        };
        let run = World::new(options).run_without_quorum();
        assert_eq!(run.unwrap().gone, 2, "seed {seed}");
    }
}

/// A voter that restarts with more log waiting to be applied than it may
/// hold back still tells a restarted leader what it holds, and so learns
/// how far to apply: this schedule ends with exactly those two servers.
#[test]
fn a_backlog_beyond_the_bound_does_not_stall_a_restarted_cluster() {
    let faults = Faults {
        membership: true,
        ..ALL
    };
    let run = World::new(Options {
        voters: 1,
        spares: 2,
        faults,
        chaos_ms: 30_000,
        ..base(2510)
    })
    .run();
    assert!(run.is_ok(), "{run:?}");
}

/// The harness must be able to fail: a disk that forgets acknowledged
/// writes breaks Raft, and some seed has to notice.
#[test]
fn a_disk_that_lies_is_caught() {
    let faults = Faults {
        lying_disk: true,
        ..ALL
    };
    let caught = (1..=100)
        .filter(|seed| {
            World::new(Options {
                faults,
                ..base(*seed)
            })
            .run()
            .is_err()
        })
        .count();
    assert!(caught > 0, "no seed noticed the lost writes");
}

/// With the timing the servers ship with, a disk that takes 200 ms or even
/// 2 s for every sync slows commits down but never costs the leader its
/// office: one election at the start, none after, for two minutes of load.
#[test]
fn slow_flash_does_not_make_leaders_flap() {
    for steady_disk_ms in [30, 200, 2000] {
        let count = seeds(4);
        let stats = sweep(count, |seed| Options {
            chaos_ms: 120_000,
            faults: Faults {
                steady_disk_ms,
                ..Faults::default()
            },
            ..base(seed)
        });
        assert_eq!(stats.chaos_terms, count, "{steady_disk_ms} ms: {stats:?}");
        assert!(stats.committed > 0, "{stats:?}");
    }
}

/// Two servers of a new cluster ask for votes at about the same time, and
/// each learns only from its first sync how slow its disk is. The one that
/// loses must not ask again while the votes for the other are being written:
/// it would depose the leader that has just been elected.
#[test]
fn a_rival_on_slow_flash_waits_out_the_first_election() {
    for seed in [26, 149, 511] {
        let stats = World::new(Options {
            chaos_ms: 40_000,
            faults: Faults {
                steady_disk_ms: 2000,
                ..Faults::default()
            },
            ..base(seed)
        })
        .run()
        .unwrap();
        assert_eq!(stats.chaos_terms, 1, "seed {seed}: {stats:?}");
    }
}
