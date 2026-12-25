# Testing

The ladder from `CLAUDE.md`, rung by rung. Rungs 1 and 2 are `cargo nextest`
in the crates. This page covers rungs 3 to 5: a cluster in two KVM virtual
machines and the upstream conformance suite run against it.

## The cluster

`nix/tests/cluster.nix` defines two NixOS machines with `services.vibernetes`
enabled, at the budgets of the target hardware:

| VM | Role | Cores | Memory | Address on the cluster network |
|---|---|---|---|---|
| `server` | `vibernetes server` | 2 | 2048 MiB | 192.168.1.2 |
| `agent` | `vibernetes agent` | 1 | 1024 MiB | 192.168.1.1 |

Both run under KVM with the `qemu64` CPU model (x86-64 baseline: no SSSE3,
SSE4, POPCNT or AVX), share the host's Nix store instead of a disk image of it,
and have the firewall off. Each boot asserts the CPU flags, cgroup v2, the
kernel modules, containerd with crun and the CNI plugin directory, and that the
`vibernetes` unit did not fail.

The topology exists twice:

- `checks.x86_64-linux.cluster` is hermetic: the package comes from the flake
  and the machines have no network. CI runs it. Do not build it locally; it
  builds the Rust package in the Nix store.
- `vm-cluster` is the dev loop below.

## Dev loop

The machines run the binary cargo built on the host. It is linked against the
glibc of the pinned nixpkgs, which the machines see through the shared store.

```sh
nix develop -c cargo build -p vibernetes -j2
nix/tests/vm up              # --release for target/release; --keep to reuse the disks
nix/tests/vm status
nix/tests/vm reload          # after the next cargo build: swap the binary, restart both units
nix/tests/vm ssh server      # or: nix/tests/vm ssh agent journalctl -u vibernetes
nix/tests/vm kubeconfig      # prints the path of a kubeconfig that works on the host
nix/tests/vm runtime-check   # node prerequisites without vibernetes
nix/tests/vm mem
nix/tests/vm down
```

`up` needs 5 GB of free disk and 3.5 GB of available memory, and takes about
45 s. Shut the cluster down when it is not in use.

| Host | Guest |
|---|---|
| `127.0.0.1:16443` | `server:6443`, the API |
| `127.0.0.1:16022` | `server:22` |
| `127.0.0.1:16023` | `agent:22` |

The machines reach the internet through QEMU's user network, so containerd
pulls images from `registry.k8s.io`. State (disks, SSH key, driver log, test
output) lives in `$V8S_STATE`, by default `~/.local/state/vibernetes-vm`; the
disks are sparse and grow with pulled images.

What the rig expects of the binary:

- `vibernetes server --node-ip=<ip> --tls-san=127.0.0.1 --token-file=<file>`
  and `vibernetes agent --server=https://server:6443 --node-ip=<ip>
  --token-file=<file>`; state in the working directory, `/var/lib/vibernetes`.
- The server listens on `0.0.0.0:6443` and writes a cluster-admin kubeconfig to
  `/var/lib/vibernetes/admin.kubeconfig`. Its serving certificate is valid for
  `127.0.0.1`.
- The node agent talks to containerd on `/run/containerd/containerd.sock` and
  writes its CNI configuration to `/var/lib/vibernetes/cni/net.d`, the
  directory containerd is configured to read.

`runtime-check` pulls busybox, writes a temporary `ptp` network into that
directory, runs a pod through CRI on each machine and checks that crun started
it and that the pod reaches the internet.

## Network

`nix/tests/vm network-check` proves the agent's network on the kernels of the
running VM pair, without `vibernetes` itself. It needs the test binary of
`v8s-node` and the `proxy-check` example of `v8s-proxy`
(`cargo test -p v8s-node --no-run`, `cargo build -p v8s-proxy --example
proxy-check`), finds both in the cargo target directory and copies them in;
`nix/tests/network-check <test binary> <example>` takes other paths. It removes
what it built when it ends.

It runs the ignored test `network::vm::node` as root on both machines and the
service proxy beside it, and sends traffic between pods that containerd creates
through `crictl`:

- the service proxy alone in network namespaces (`nix/tests/proxy-check.sh`):
  cluster IPs, node ports, traffic policy, affinity, UDP flows of endpoints
  that left;
- the CNI configuration, the WireGuard mesh (nothing but WireGuard on the
  underlay), a changed mesh secret, masquerading, host ports over TCP, UDP and
  SCTP, a kernel without WireGuard;
- NetworkPolicy as reachability matrices between four pods in two namespaces
  on two nodes: default deny, pod and namespace selectors, UDP, a named port,
  `ipBlock` with an exception, egress, and no packet let through while the
  agent restarts;
- both tables together: cluster IP and node port to a pod on the other node,
  hairpin, affinity kept across a proxy restart, a policy on a pod behind a
  service, a host port and a node port with the same number.

## Memory

`nix/tests/vm mem` prints, per machine, RSS and PSS from
`/proc/<pid>/smaps_rollup` for every `vibernetes` and `containerd` process, the
sum over all `containerd-shim` processes, and the memory in use on the machine
(`MemTotal - MemAvailable`). The budgets in `docs/architecture.md` are the RSS
of `vibernetes`: 300 MiB on `server`, 100 MiB on `agent`. Record it after every
rung.

## Rungs

`nix/tests/rung <name>` runs one rung against a kubeconfig (`--kubeconfig`,
`$KUBECONFIG`, or the one `vm kubeconfig` fetched) with the upstream v1.38.0
`e2e.test` on the host.

| Rung | Tests | What it needs |
|---|---|---|
| `smoke` | 12 kubectl commands | API server |
| `api` | 75 | API machinery without pods |
| `crd` | 24 | CustomResourceDefinitions, OpenAPI publishing, field validation |
| `node` | 189 | one node running pods: volumes, probes, hooks, exec, logs |
| `apps` | 77 | workload controllers, garbage collector, quota, namespaces |
| `network` | 36 | pod network across both nodes, Services, DNS |
| `scheduling` | 11 | predicates, preemption, taints; two schedulable nodes |
| `admission` | 34 | webhooks, admission policies, CRD conversion, aggregation |
| `kubectl` | 21 | the kubectl suite and WebSocket streaming |
| `full` | 467 | every `[Conformance]` test, protobuf, serial |

`api` to `kubectl` partition the 467 conformance tests. `rung --list` prints
each rung's ginkgo focus and skip expressions; `rung --verify` dry-runs them
and fails if a count changed or a test is in no rung or in two.

```sh
nix/tests/rung smoke
nix/tests/rung api --json            # typed clients speak JSON; bring-up only
nix/tests/rung node --parallel 4     # [Serial] tests run in a second pass
nix/tests/rung api --focus 'Watchers|chunking'      # a part of a rung, by test name
nix/tests/rung apps -- --ginkgo.skip='\[Slow\]'   # anything after -- goes to e2e.test
nix/tests/rung full                  # about two hours
```

Each run writes to `$V8S_STATE/runs/<rung>-<time>/` (or `--out`):
`summary.txt` (one line: verdict, server version, counts), `failures.txt`
(test name, tab, first line of the failure), `junit_*.xml` and `e2e.log` with
the exact command lines. A rung passes when every expected test passed;
`skipped` counts expected tests that neither passed nor failed.

The binaries come from `$V8S_CONFORMANCE_BIN`, by default
`~/.cache/vibernetes-conformance/bin`, which must hold `e2e.test`, `ginkgo` and
`kubectl`. `nix build .#conformance-tools` provides them pinned by hash: about
195 MiB in the Nix store, plus 145 MiB of fetched archives until the next
garbage collection.

## Consensus

Three layers, each with a history check; all run in `cargo nextest` with few seeds and take a count from the environment
for long runs.

- The pure core under the simulator (`v8s-consensus`, `sim::scenarios`): virtual time, message loss, duplication and
  reordering, partitions, crashes that lose unsynced writes, slow disks, skewed clocks, compaction, leadership transfer
  and membership changes, alone and all at once on three and five servers. Every run is checked for one leader per
  term, identical applied logs, no acknowledged write lost, and linearizability of all client calls. A violation prints
  the seed. `V8S_SIM_SEEDS=<n>` sets the seeds per scenario, `V8S_SIM_FIRST=<seed>` the first.
- Driver and protocol on an in-memory network that is cut and healed (`tests/partition.rs`): a leader without a
  majority steps down, refuses writes and confirms no read; random cuts never fork the logs or break what was promised
  about a write. `V8S_NET_SEEDS=<n>` sets the number of random schedules.
- The real binary, three processes, real files and TLS, through the Kubernetes API: `nix/tests/chaos` below.

The log store is killed at random points and its file damaged in `tests/crash.rs`; three processes are killed in turn
in `tests/processes.rs`.

## Chaos

`nix/tests/chaos [scenario…] --binary <vibernetes>` runs three control-plane
servers as local processes on loopback ports (no root, no virtual machine),
writes and watches through all of them, and breaks one thing per scenario:
`leader-kill`, `follower-kill`, `partition`, `rolling-restart` (an upgrade
with `--next-binary`), `corrupt-tail`, `torn-write`, `member-replace`, `all-down`, `restore`, `rotate-after-removal` (a member is removed, the control plane is restored with every key made anew, and the removed server's directory and the old administrator certificate get nowhere).
It prints one row per scenario (result, seconds until writes resumed, writes
acknowledged and lost) and fails if an acknowledged write is gone or listed
twice, the servers disagree on an object or its revision, a read does not find
a write acknowledged before it, a watch missed an event or delivered
revisions out of order, or two servers lead.
