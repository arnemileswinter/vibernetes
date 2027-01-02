<a href="../README.md"><img src="images/icon.svg" alt="Vibernetes" width="64"></a>

# Testing

Rungs 1 and 2 of the ladder in [CLAUDE.md](../CLAUDE.md#testing-ladder) are `cargo nextest` in
the crates. This page is about the others: a cluster in virtual machines and the upstream
conformance suite. Every script explains itself with `--help` or at its top.

## The cluster

Two NixOS machines under KVM with the CPU features of plain x86-64: `server` (2 cores, 2 GB) and
`agent` (1 core, 1 GB). They run the binary cargo built on the host.

```sh
nix develop -c cargo build -p vibernetes -j2
nix/tests/vm up              # --release; --keep reuses the disks; --firewall nftables|iptables
nix/tests/vm reload          # after the next build: swap the binary, restart the units
nix/tests/vm ssh agent journalctl -u vibernetes
nix/tests/vm kubeconfig      # prints the path of a kubeconfig that works on the host
nix/tests/vm mem             # memory of every process; --check holds vibernetes to its budget
nix/tests/vm down
```

`up` needs 5 GB of disk and 3.5 GB of memory. State is in `$V8S_STATE`, by default
`~/.local/state/vibernetes-vm`.

- **Three servers:** `vm up --servers 3`, 4.6 GB of memory.
- **An aarch64 agent, emulated:** build it with `nix develop .#aarch64 -c cargo build -p
  vibernetes -j2`, then `vm up --agent-system aarch64-linux`. Nix has to be able to build for
  aarch64 (`qemu-user-static` or `boot.binfmt.emulatedSystems`). It is about ten times slower,
  and does not show what a real board's memory order and drivers do.

CI boots two more, with the package from the flake: `checks.x86_64-linux.cluster`, both machines
with pods and volumes, and `checks.x86_64-linux.server-only`, a server without a node. Do not
build them locally; they compile everything again in the Nix store.

## Checks

Each runs against the cluster of `vm up`, prints a row per step and exits non-zero when one
fails. All are in `nix/tests`.

| Script | Shows |
| --- | --- |
| `node-check` | kernel log, out-of-memory kills, metrics of pods, every series of every metrics endpoint once, an iSCSI volume |
| `cgroup-check` | limits of pods and containers hold after `daemon-reload` and a resize |
| `eviction-check` | memory, disk and process pressure, lost nodes, drain, shutdown |
| `converge-check` | the node puts right what is broken behind its back; `--compare-only` just looks |
| `identity-check` | node names: revoke, allow, a machine set up anew |
| `vm network-check` | mesh, NetworkPolicy, Services; `V8S_FAMILIES=dual` with IPv6 |
| `firewall-check` | the same traffic behind the NixOS firewall (`vm up --firewall …`) |
| `stream-check` | `exec`, `attach` and `port-forward` beside pods that take the same ports |
| `csi-check` | a real CSI driver: provisioning, growing, reboot, deletion |
| `monitoring-check` | kube-prometheus-stack with the values of [operations](operations.md#kube-prometheus-stack): targets, rules, dashboards |
| `ha-check` | three servers: one killed, one cut off, the majority lost, one replaced (`vm up --servers 3`) |
| `aarch64-check` | part of the conformance tests on the emulated agent |

## Rungs

`nix/tests/rung <name>` runs a part of the upstream v1.38.0 conformance suite.

| Rung | Tests | About |
| --- | --- | --- |
| `smoke` | 12 kubectl commands | the API server |
| `api` | 75 | API machinery without pods |
| `crd` | 24 | CustomResourceDefinitions, OpenAPI |
| `node` | 189 | pods: volumes, probes, hooks, exec, logs |
| `apps` | 77 | workload controllers, garbage collection, quota |
| `network` | 36 | pod network, Services, DNS |
| `scheduling` | 11 | predicates, preemption, taints |
| `admission` | 34 | webhooks, policies, aggregation |
| `kubectl` | 21 | kubectl and streaming |
| `full` | 467 | every `[Conformance]` test, about two hours |

```sh
nix/tests/rung node --parallel 4
nix/tests/rung api --focus 'Watchers|chunking'
nix/tests/rung --verify      # every conformance test is in exactly one rung
```

Results are in `$V8S_STATE/runs/`: `summary.txt`, `failures.txt`, `junit_*.xml` and `e2e.log`. The
test programs come from `nix build .#conformance-tools`, looked for in `$V8S_CONFORMANCE_BIN`.

The workflow `conformance` builds the files of a release and runs every conformance test on GitHub
with the x86-64 one and with the binary of the NixOS module: for every release pull request and when
started by hand with the rungs spread over several clusters, weekly on `main` as `rung full` in one. The signed merge of a release pull request starts it again, and what it built is published when
every test has passed.

## Consensus

- **Simulated:** the pure core with lost, late and repeated messages, partitions, crashes and slow
  disks. Checked are one leader per term, equal logs, no acknowledged write lost, and
  linearizability. `V8S_SIM_SEEDS=<n>` runs more seeds; a failure prints its seed, which
  `V8S_SIM_FIRST` repeats.
- **In process:** driver and protocol on a network that is cut and healed; `V8S_NET_SEEDS=<n>` runs
  more. The log store is killed and damaged in `tests/crash.rs`.
- **Real processes:** `nix/tests/chaos [scenario…] --binary <vibernetes>` runs three or five servers
  on loopback, without root or virtual machines, breaks one thing per scenario (killed leaders,
  partitions, lost packets, torn files, skewed clocks, upgrades, restores, removed servers) and
  fails if an acknowledged write is lost, servers disagree, or a watch misses an event. `--help`
  lists the scenarios. The workflow `conformance` runs all of them, and `ha-check`,
  `monitoring-check` and `node-check`.

`.config/nextest.toml` ends a test after 5 minutes, the partition tests after 20: raise that for
long runs.
