use std::collections::BTreeMap;

use super::{Faults, Holder, Options, Stats, World};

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
                total.outlived += stats.outlived;
                total.reads += stats.reads;
                total.unknown += stats.unknown;
                total.committed += stats.committed;
                total.crashes += stats.crashes;
                total.installs += stats.installs;
                total.changes += stats.changes;
                total.transfers += stats.transfers;
                total.stops += stats.stops;
                total.handed += stats.handed;
                total.loads += stats.loads;
                total.gone += stats.gone;
                total.refused += stats.refused;
                total.unheard += stats.unheard;
                total.lies += stats.lies;
                total.limit += stats.limit;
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
    stops: true,
    lying_disk: false,
    steady_disk_ms: 0,
    late_permille: 0,
    set_back: false,
    refused_permille: 0,
    liars: false,
    only_confirmed_words: false,
};

fn base(seed: u64) -> Options {
    Options {
        seed,
        voters: 3,
        spares: 0,
        hollow: 0,
        hollow_lost_it: false,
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

/// A write waits while its server stops leading, another leads, and the first
/// leads again: it was made of a state that is no longer the last one.
#[test]
fn a_write_made_under_an_earlier_leadership_never_reaches_the_log() {
    let faults = Faults {
        transfers: true,
        partitions: true,
        late_permille: 300,
        ..Faults::default()
    };
    let stats = sweep(seeds(100), |seed| Options {
        faults,
        ..base(seed)
    });
    assert!(stats.outlived > 0 && stats.writes > 0, "{stats:?}");
}

/// A follower that comes back on a disk from before confirms nothing more
/// and ends, and the others go on without it.
#[test]
fn a_member_set_back_to_an_earlier_disk_ends() {
    let faults = Faults {
        set_back: true,
        ..Faults::default()
    };
    let count = seeds(100);
    let stats = sweep(count, |seed| Options {
        voters: 3 + 2 * (seed as usize % 2),
        faults,
        ..base(seed)
    });
    assert_eq!(stats.gone, count, "{stats:?}");
}

/// The others forgot what they had agreed on, elect one of them and write
/// on. None of it gets on top of what the one that forgot nothing holds.
#[test]
fn servers_that_were_set_back_do_not_change_what_another_one_holds() {
    let count = seeds(200);
    let mut became = BTreeMap::<Holder, u64>::new();
    for seed in first_seed()..first_seed() + count {
        let options = Options {
            voters: 3 + 2 * (seed % 2) as usize,
            faults: Faults {
                compaction: seed % 3 > 0,
                ..Faults::default()
            },
            ..base(seed)
        };
        match World::new(options).run_with_the_others_set_back() {
            Ok(holder) => *became.entry(holder).or_default() += 1,
            Err(violation) => panic!("seed {seed}: {violation}"),
        }
    }
    println!("{count} seeds: {became:?}");
    assert!(count < 100 || became.len() == 3, "{became:?}");
}

/// An image that is refused is sent again, and nobody is turned away for it.
#[test]
fn images_that_are_refused_are_sent_again() {
    let stats = sweep(seeds(100), |seed| Options {
        spares: 2,
        faults: Faults {
            membership: true,
            refused_permille: 500,
            ..ALL
        },
        ..base(seed)
    });
    assert!(stats.refused > 0 && stats.installs > 0, "{stats:?}");
}

/// The member that returns does not know the only server that can lead, and
/// nobody can confirm anything before it does.
#[test]
fn a_member_that_returns_hears_a_leader_it_never_heard_of() {
    let count = seeds(50);
    let led = |only_confirmed_words| {
        let led = (first_seed()..first_seed() + count).filter(|seed| {
            let faults = Faults {
                only_confirmed_words,
                ..Faults::default()
            };
            let options = Options {
                spares: 1,
                faults,
                ..base(*seed)
            };
            let led = World::new(options).run_with_a_member_that_returns();
            led.unwrap_or_else(|violation| panic!("seed {seed}: {violation}"))
        });
        led.count() as u64
    };
    assert_eq!(led(false), count);
    assert!(count < 50 || led(true) < count / 2);
}

/// Removed servers that missed their removal find members that missed it as
/// well, and lie about their logs.
#[test]
fn a_removed_server_that_lies_never_leads() {
    for set_back in [false, true] {
        let faults = Faults {
            membership: true,
            liars: true,
            set_back,
            ..ALL
        };
        let count = seeds(100);
        let stats = sweep(count, |seed| Options {
            voters: 3 + seed as usize % 3,
            spares: 2,
            faults,
            ..base(seed)
        });
        assert!(
            count == 1 || (stats.lies > 0 && stats.unheard > 0),
            "{stats:?}"
        );
        assert!(set_back || stats.limit == 0, "{stats:?}");
        assert!(stats.limit <= count / 10, "{stats:?}");
    }
}

#[test]
fn everything_at_once_on_three_servers() {
    let stats = sweep(seeds(150), |seed| Options {
        faults: ALL,
        ..base(seed)
    });
    assert!(stats.installs > 0 && stats.transfers > 0, "{stats:?}");
    assert!(stats.handed > stats.stops / 2, "{stats:?}");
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

/// Voters that lack the state from before the log, because they never got it
/// or lost it. Those that lost it do not start; the others get no vote and
/// confirm nothing until a leader sends them the state. The rest go on.
#[test]
fn voters_without_the_state_never_lead_the_others() {
    for hollow_lost_it in [true, false] {
        let count = seeds(100);
        let stats = sweep(count, |seed| {
            let hollow = 1 + seed as usize % 2;
            Options {
                voters: 2 * hollow + 1,
                hollow,
                hollow_lost_it,
                faults: ALL,
                ..base(seed)
            }
        });
        assert!(stats.writes > 0, "{stats:?}");
        assert_eq!(stats.gone > 0, hollow_lost_it, "{stats:?}");
    }
}

/// A leader without the state, and a follower as empty as it is: the one
/// server that holds the state follows neither, and keeps what it has.
#[test]
fn an_empty_majority_takes_nothing_from_the_server_that_holds_the_state() {
    let (mut led, count) = (0, seeds(100));
    for seed in first_seed()..first_seed() + count {
        let options = Options {
            hollow: 2,
            faults: ALL,
            ..base(seed)
        };
        let run = World::new(options).run_with_hollow_majority();
        led += u64::from(run.unwrap().terms > 0);
    }
    assert_eq!(led, count, "nobody led against it");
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
