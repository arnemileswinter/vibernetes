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
SSE4, POPCNT or AVX) and share the host's Nix store instead of a disk image of
it. The firewall is off in the dev loop unless `--firewall` turns it on; the
hermetic test has it on, with a backend of its own on each machine. Each boot
asserts the CPU flags, cgroup v2, the kernel modules, containerd with crun and
the CNI plugin directory, and that the `vibernetes` unit did not fail.

The topology exists twice:

- `checks.x86_64-linux.cluster` is hermetic: the package comes from the flake
  and the machines have no network. A pod of a preloaded image runs on each
  machine, with a memory and a disk volume and an `fsGroup`, and the pods reach
  each other; the kubelet's metrics and `kubectl top` tell what it uses; the unit
  holds the capabilities of `nix/module.nix` and nothing it asked for was
  refused; a pod that came before its preloaded image runs after the import, and
  a second boot imports nothing. CI runs it. Do not build it locally; it builds the Rust package in the
  Nix store.
- `vm-cluster` is the dev loop below.

`checks.x86_64-linux.server-only` boots one machine of 1 GB with
`disableAgent` and shows that the server serves, restarts and saves snapshots
under the limits it then runs with. CI runs it too.

Where the build users of Nix may not open `/dev/kvm`, as by default on Debian
and Ubuntu, both tests fail for want of it; run their driver as a user who may:

```sh
nix build .#checks.x86_64-linux.server-only.driver && ./result/bin/nixos-test-driver
```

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

### Three servers

`nix/tests/vm up --servers 3` boots `server`, `server2`, `server3` and `agent`:
`server` starts the control plane, the other two join it, each with a token
`server` makes for it, and the agent joins through `server` alone. Every
machine has one core and 1 GB; `up` wants 4.6 GB of available memory. Neither
that the three servers fit into 1 GB each nor how long `up` takes has been
measured. `vm ssh`, `vm reload`, `vm mem` and `vm status` know all four;
`vm kubeconfig server2` writes a kubeconfig that reaches that server
(`127.0.0.1:16443`, `:16444`, `:16445`); `vm nodes` lists the machines.

`nix/tests/ha-check [step…]` runs against that cluster, with kubectl and the
smoke rung as `nix/tests/rung` finds them, and prints one row per step:

| Step | What it does | Fails when |
| --- | --- | --- |
| `formed` | waits for three ready servers, four Ready nodes, a leader and two voters | the agent has not learned all three servers 90 s after |
| `smoke` | the smoke rung through `server2` | a smoke test fails |
| `workload` | a pod on every node behind a Service, a pod on the agent | a pod does not reach every other pod and the Service |
| `server-killed` | kills the server the agent uses, for 60 s | the agent's Node leaves Ready, two lease renewals are more than 30 s apart, a new pod does not start, logs or exec fail, or the agent's journal names no change of server |
| `server-cut-off` | drops everything sent to port 6443 of that server, for 75 s | as above, without the journal |
| `majority-lost` | stops two servers for a minute | a write is acknowledged, the agent's containers change, or the Node is not Ready 60 s after one returned |
| `rolling-restart` | restarts the three servers in turn while writing a ConfigMap every second | as `server-killed`, a container restarts, or no write is acknowledged for 30 s |
| `agent-restart` | restarts the agent while the server its unit names is down | the Node is not Ready, or a Service made afterwards is not reachable from a pod there |
| `member-replace` | removes `server3` from the control plane, empties its data directory, joins it anew, then stops another server | the replacement is no voter, or the agent's Node leaves Ready with the replacement in the majority |

Without a step it runs all in this order. It starts every server again after a
step that failed. The pods are agnhost; `--image` names another tag. It has not
been run yet. The replacement of `member-replace` has the address of the server
it replaces, so that the agent's list of servers changes is not shown.

### An aarch64 agent

`nix/tests/vm up --agent-system aarch64-linux` boots the x86-64 `server` under
KVM and, instead of the usual agent, an aarch64 machine of 1 GB that QEMU
emulates: a Cortex-A72 with two cores, ARMv8.0 without the later atomics, which
is what the target boards have. Everything on it is the aarch64 build: kernel,
containerd, crun, `vibernetes`.

```sh
nix develop -c cargo build -p vibernetes -j2            # for the server
nix develop .#aarch64 -c cargo build -p vibernetes -j2  # for the agent, by cross-compilation
nix/tests/vm up --agent-system aarch64-linux
nix/tests/aarch64-check                                 # smoke, 55 tests of node, 4 of network
nix/tests/vm down
```

`aarch64-check` keeps the pods of the node tests on the agent with a taint on
the server, and ends with `vm mem`; the budget of the agent is 100 MiB.

| What | Cost |
|---|---|
| shell `.#aarch64`: cross gcc and the Rust standard library, from the binary cache | 120 MiB download, 520 MiB in the store |
| the machines: QEMU for all systems and what of the aarch64 packages is not there | 230 MiB download, 1.3 GiB in the store |
| about 130 small files of the aarch64 system, built through `qemu-user` | minutes |
| the cross build | that of a second debug build: a full compile of all crates, its directory in the shared target directory |
| memory | 4.5 GB available: 2 GB and 1 GB of machines, the emulator's translated code |

The first two are for a store that has the x86-64 machines already. Emulated
code is about ten times slower than native: count on minutes to boot and one to
two hours for the check. That is an estimate; it has not been run.

Nix must be able to build for aarch64: `extra-platforms = aarch64-linux` in
`nix.conf` and `qemu-aarch64` registered in `/proc/sys/fs/binfmt_misc` with the
flag `F` (on NixOS `boot.binfmt.emulatedSystems = [ "aarch64-linux" ]`, on
Debian and Ubuntu the package `qemu-user-static`).

What emulation does not show is speed, and hardware: the memory order of real
cores is weaker than that of an x86-64 host the emulator runs on, and the
drivers and the firmware of a board are not there.

### Node names

`nix/tests/identity-check` runs against the cluster of `vm up`, a server and an
agent, with kubectl as above, and prints one row per step. The steps build on
each other: it ends with the first that fails, or after `--until <step>`.

| Step | What it does | Fails when |
| --- | --- | --- |
| `joined` | asks for another name with a token for `agent`, then joins from nothing under that name | the server does not deny the other name with `NodeNameNotAllowed`, or the agent does not become Ready |
| `other-machine` | starts the agent's machine without its keys, with a good token | it is not turned away with exit code 3, no request is denied with `NodeKeyMismatch`, or the records change |
| `revoked` | `node revoke` while `kubectl logs -f` and a watch of the node are open | either is open 15 s later, or the node's certificate, the token of its pod or an exec there is still taken |
| `rebooted` | restarts the revoked machine, with a token good for every name | it is not turned away, or its lease is renewed |
| `allowed` | `node allow`; then revokes and allows once more while a pod runs | the node is not Ready within 3 min, the pod has no good token 60 s later, an old token is good again, or its container was started again |
| `reinstalled` | empties the agent's data directory | it joins before `node allow`, or not after |
| `server-name-taken` | gives the agent the name `taken` and starts the server with `--node-name=taken` | the control plane does not serve, the agent loses the name before `node allow`, the server does not get it then, or keeps its former one |
| `server-renamed` | starts the server with `--node-name=renamed` and asks for the name `server` with a token for any | the agent's machine is not denied with `NodeExists` while the Node `server` is there |

At the end both machines go by their own names again. It has not been run yet.

### Ports and state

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
- The server listens on `[::]:6443`, both IP families, and writes a
  cluster-admin kubeconfig to
  `/var/lib/vibernetes/admin.kubeconfig`. Its serving certificate is valid for
  `127.0.0.1`.
- The node agent talks to containerd on `/run/containerd/containerd.sock` and
  writes its CNI configuration to `/var/lib/vibernetes/cni/net.d`, the
  directory containerd is configured to read.

`runtime-check` pulls busybox, writes a temporary `ptp` network into that
directory, runs a pod through CRI on each machine and checks that crun started
it and that the pod reaches the internet.

## Cgroups

`nix/tests/cgroup-check` (in `nix develop`) runs on the cluster of `vm up`, on
the agent or the node in `V8S_NODE`. It compares every limit of pods and
containers of each QoS class, huge pages included, before and after
`systemctl daemon-reload` with the agent stopped, does so again after a resize,
and checks that no slice stays of 50 deleted pods or of pods that went while no
agent ran.

## Node

`nix/tests/node-check` runs against the cluster of `vm up`, a server and an
agent, and shows what the agent gets from the kernel under its real unit. It
prints a row per step and ends at the first that fails:

| Step | What it shows |
| --- | --- |
| `kernel-log` | the agent has the kernel log open, for reading only, and no `CAP_SYSLOG` |
| `system-oom` | a process the kernel killed for want of memory is a `SystemOOM` event on the node |
| `secret-not-swapped` | the tmpfs of a Secret is mounted with `noswap` |
| `container-oom` | the nodes have the kernel settings of the kubelet; a container whose first process or a child of it goes over the memory limit is `OOMKilled` and restarted, and the node stays up |
| `figures` | `/metrics/cadvisor` and `/metrics/resource` have the network, processes, CPU and memory of a pod, and `kubectl top pod` shows it |
| `iscsi-target` | the server offers a disk |
| `iscsi-volume` | the agent logs in, formats and mounts the disk, logs out after the pod, and a second pod finds the data |

It has the kernel kill a process of its own on the agent. It removes what it
made; `--keep` leaves it. It has not been run yet.

## Eviction

`nix/tests/firewall-check` runs against a cluster of
`vm up --firewall iptables` or `vm up --firewall nftables`, whose machines have
the NixOS firewall on. It first shows that a port nobody opened is closed, then
sends traffic between pods, Services, node ports, the API and DNS, also from an
address on the network that is no node's, and tries what a NetworkPolicy and the
firewall forbid. It repeats that after a restart and a reload of the firewall,
after `nft flush ruleset`, and after a switch to a configuration with
`openFirewallFrom`. It needs the internet for one image.

`nix/tests/eviction-check` runs against the cluster of `vm up`, a server and an
agent, and takes pods away in every way a node can. It prints a row per step
and ends at the first that fails:

| Step | Fails when |
| --- | --- |
| `deploy` | the pods the later steps look at do not get ready |
| `memory-pressure`, `disk-pressure`, `pid-pressure` | the pod that takes too much is not evicted with its message and `DisruptionTarget`, its volume stays, another pod, containerd or the agent goes too, the node has no condition and taint, a new pod is scheduled there meanwhile or not afterwards, or an unused image stays while the disk is short |
| `storage-limits` | a pod above the size of an `emptyDir` or its `ephemeral-storage` limit stays |
| `node-lost` | with the agent cut off the network, a Deployment's pod is not replaced, a StatefulSet's pod is, or a static, a DaemonSet's or a tolerating pod goes; or an old pod still runs when the agent is back |
| `all-silent` | a pod is evicted while no node is ready |
| `drain` | `kubectl drain` ends against a PodDisruptionBudget, or does not once the budget allows it |
| `restarted` | a restart of the agent or the server stops a container |
| `shutdown` | in a reboot of the agent, then of the server, a pod that takes 10 s to stop does not get to its last act or finds no API then, a critical pod stops before an ordinary one, their status does not say why they ended, or the node does not run its pods again |

After each step it runs `converge-check --compare-only`, if there is one beside it.
For the pressure steps it restarts the agent with thresholds just below what the
machine has free: the pod then takes 250 MiB of memory, 400 MiB of disk or 300
processes. It restores the machines when it ends. It has not been run yet.

## Convergence

`nix/tests/converge-check` runs about 60 pods with volumes, services, host ports
and network policies on the cluster of `vm up` and disturbs them behind the back
of server and agent: processes killed, containers, sandboxes, nftables rules,
links, network namespaces, pod directories and mounts removed, limits changed,
the agent cut off, the clock moved, the disk full, and several of these at once
while objects change. After each it waits until the store takes no writes but
the leases and compares the objects with what containerd, the kernel and systemd
hold on both nodes. A row per disturbance tells how long that took; it ends at
the first that leaves a difference. `converge-check --compare-only` looks once
at whatever runs, for instance after the conformance suite. It takes about an
hour and has not been run yet.

## Network

`nix/tests/vm network-check` proves the agent's network on the kernels of the
running VM pair, without `vibernetes` itself. It needs the test binary of
`v8s-node` and the `proxy-check` example of `v8s-proxy`
(`cargo test -p v8s-node --no-run`, `cargo build -p v8s-proxy --example
proxy-check`), finds both in the cargo target directory and copies them in;
`nix/tests/network-check <test binary> <example>` takes other paths. It removes
what it built when it ends.

`V8S_FAMILIES=dual nix/tests/vm network-check` runs it on a cluster with an
IPv6 pod range beside the IPv4 one: the same steps on pods that have an address
of each family, and the IPv6 steps as well (pod to pod through the tunnel, the
source check, policies with an IPv6 block, neighbour discovery under a
deny-all policy, a Service with an IPv6 cluster IP). Run both.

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
  service, a host port and a node port with the same number;
- the node's own listeners beside a pod or a Service that asks for the same port:
  the proxy's health endpoint, a health-check node port, containerd's streams.

`nix/tests/stream-check` checks health-check node ports and containerd's streams with
`vibernetes` itself, on a cluster of `vm up`:

| Step | Fails when |
| --- | --- |
| `streams` | `kubectl exec`, `attach` or `port-forward` does not reach its container while another pod of the node has containerd's streaming port as host port, or that host port does not reach its pod from another machine |
| `containerd-restart` | the same after containerd took another port |
| `health-check-first` | a pod whose host port is a health-check node port in use does not get it, the Service gets no Event `HealthCheckPortTaken`, or the health check does not answer again without the pod |
| `host-port-first` | a Service that comes later and names the number as health-check node port takes the host port from the pod |

## Storage

`nix/tests/csi-check` runs the CSI driver TopoLVM on a cluster of `vm up`: chart
and image pinned by digest, one volume group `csi-check` on the empty second
disk of each machine. It prints a row per step and ends at the first that fails:

| Step | What it shows |
| --- | --- |
| `driver` | the driver registers on every node, and every node reports its capacity |
| `wait-for-consumer` | a claim stays unbound until a pod uses it and is provisioned on that pod's node |
| `write` | the volume belongs to the `fsGroup`; a user who is not root writes |
| `pod-restart` | another pod finds the data; nothing of the first stays mounted |
| `agent-restart` | the container keeps running with its volume |
| `node-restart` | after a reboot of the machine the pod runs again on the same volume |
| `expand` | a mounted volume grows from 1 to 2 GiB, the filesystem with it |
| `statistics` | `kubelet_volume_stats_*` has the claim |
| `too-large` | a pod whose claim no node has room for is unschedulable |
| `delete` | with the claim go the volume and the logical volume |
| `retain` | with `Retain` both stay and serve a new claim with the data in them |

It pulls about 230 MB of images per machine and removes what it made; `--keep`
leaves it. It has not been run yet.

## Monitoring

`nix/tests/monitoring-check` runs Prometheus and kube-state-metrics on a cluster
of `vm up`, with the recording rules, the alerts and the dashboard queries of
kube-prometheus, pinned by hash. Kubelets are scraped at
`/api/v1/nodes/<node>/proxy/metrics` of the API server and its siblings, so the
kubelet port stays closed to pods; Prometheus needs `get` on `nodes/proxy` for
it. The API server's `/metrics` serves the scheduler and the controllers too and
is scraped once more under each of the jobs `kube-scheduler` and
`kube-controller-manager`, which is what the dashboards ask for.

| Step | Fails when |
| --- | --- |
| `deploy` | Prometheus, kube-state-metrics or a workload with limits and a quota does not run |
| `targets` | a target is missing or does not answer |
| `rule-evaluation` | a rule cannot be evaluated |
| `dashboards` | one of the about 400 queries of the dashboards "Kubernetes / …" returns nothing, unless `EXPECTED_EMPTY` in the script has the reason |
| `alerts` | an alert says that the API server, a kubelet, the scheduler, the controllers or the proxy is gone |

`EXPECTED_EMPTY` holds only what follows from the setup or from upstream. It has
not been run yet: queries that return nothing on the first run are gaps to look
into, not entries to add.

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

The workflow `conformance` runs `rung full` on GitHub with the binary linked
against glibc and with the static one: on every release pull request, weekly on
`main` and when started by hand.

## Consensus

Three layers, each with a history check; all run in `cargo nextest` with few seeds and take a count from the environment
for long runs.

- The pure core under the simulator (`v8s-consensus`, `sim::scenarios`): virtual time, message loss, duplication and
  reordering, partitions, crashes that lose unsynced writes, slow disks, skewed clocks, compaction, leadership transfer
  and membership changes, alone and all at once on three and five servers. Every run is checked for one leader per
  term, identical applied logs, no acknowledged write lost, and linearizability of all client calls. A violation prints
  the seed. The servers begin with state that is in no entry of the log: those that
  lack it never lead one that holds it, and one that holds it keeps it against a majority that does not. A write that
  waited while another server led is refused. `V8S_SIM_SEEDS=<n>` sets the seeds per scenario, `V8S_SIM_FIRST=<seed>` the first.
- Driver and protocol on an in-memory network that is cut and healed (`tests/partition.rs`): a leader without a
  majority steps down, refuses writes and confirms no read; random cuts never fork the logs or break what was promised
  about a write. `V8S_NET_SEEDS=<n>` sets the number of random schedules.
  `.config/nextest.toml` ends these tests after 20 minutes, any other after 5: raise that limit for long runs.
- The real binary, three processes, real files and TLS, through the Kubernetes API: `nix/tests/chaos` below.

The log store is killed at random points and its file damaged in `tests/crash.rs`; three processes are killed in turn
in `tests/processes.rs`.

## Chaos

`nix/tests/chaos [scenario…] --binary <vibernetes>` runs three control-plane
servers (five in `kill-two-of-five`) as local processes on loopback ports (no root, no virtual machine),
writes and watches through all of them, and breaks one thing per scenario:
`leader-kill`, `follower-kill`, `partition`, `rolling-restart` (an upgrade
with `--next-binary`), `corrupt-tail`, `torn-write`, `member-replace` (the replacement has another id and another pinned key), `all-down`, `restore` (a join token the snapshot held lets nobody in afterwards), `grow-from-one` (one server alone, with writes going on, is restored alone from its snapshot, is killed several times while it starts with `--cluster-init` on that directory, takes two more in, and is killed; every object keeps its revision and none goes back, on each server), `grow-unrestored` (the same without the snapshot), `rotate-after-removal` (a server makes join tokens until the moment it is removed through a follower, the control plane is restored with every key made anew, and neither the tokens, before and after the restore, nor the removed server's directory nor the old administrator certificate get anywhere), `removed-member-with-ca-key` (a removed server certifies itself, with the servers' authority key it kept, as each live member and under its old id, and is refused; the same question over a member's own key is answered; needs `openssl`), `minority-survivor` (two of three servers are gone for good; the survivor is reset to a control plane of its own, refuses that while it runs, serves everything it held, turns away an old server that comes back, and takes two new ones), `kill-two-of-five` (writes go on without two of five servers and stop without a third), `clock-skew` (one clock minutes ahead and fast, one minutes behind and slow, while leadership moves; needs `--faketime=<libfaketimeMT.so.1>`, in nixpkgs as `libfaketime`), `lossy-link` (first 5 %, then 20 % of the packets between the servers are lost and the rest come late and out of order; runs in a network namespace of its own, with `unshare`, `ip` and `tc`), `image-kill` (a server far behind is killed at several points while it takes an image of the state from the leader; alone on a copy of its directory it holds the old state or the new one and never a mixture, and it catches up; same namespace), `image-full-disk` (the same with a data directory that has no room for the image, and room again later; also mounts a `tmpfs` in the namespace).
It prints one row per scenario (result, seconds until writes resumed, writes
acknowledged and lost) and fails if an acknowledged write is gone or listed
twice, the servers disagree on an object or its revision, a read does not find
a write acknowledged before it, a watch missed an event or delivered
revisions out of order, or two servers lead.
