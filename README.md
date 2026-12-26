# Vibernetes

A Kubernetes distribution written from scratch in Rust. One binary, `vibernetes`,
holds the API server, an embedded datastore, the controllers, the scheduler, the
node agent (CRI to containerd), the pod network and the service proxy.

## Status

1.0.0-rc.1, a release candidate: until 1.0.0 file formats and flags may still
change. What is measured:

- Conformance: 467 of 467 `[Conformance]` tests of Kubernetes v1.38.0 passed
  on 2026-12-26, over protobuf, on two nodes (one server, one agent, x86-64
  virtual machines), with the release binary of 1.0.0-rc.1, built from the
  sources of commit 53bc127f. Harness: `nix/tests/rung full`
  ([docs/testing.md](docs/testing.md)).
- Replicated control plane: `nix/tests/chaos` runs three servers as processes
  and kills, partitions, restarts, damages and restores them while it checks
  every acknowledged write, read and watch.
- Consensus: the simulator in `crates/v8s-consensus` (`sim::scenarios`) drives
  the Raft core through loss, reordering, partitions, crashes and membership
  changes and checks linearizability.

Not measured: the static binary, which releases carry from 1.0.0 on, the
plain-Linux install path below, and aarch64 (built, never run in a cluster
test). The NixOS module, whose binary is linked against glibc, is the tested
install. What is missing against upstream is in
[docs/differences.md](docs/differences.md).

## Quick start

One server that is also a node, and one agent. `192.0.2.10` and `192.0.2.11`
stand for the machines' addresses. Requirements and every other topic are in
[docs/install.md](docs/install.md).

### NixOS

Server:

```nix
{
  inputs.vibernetes.url = "github:arnemileswinter/vibernetes";
  # in the NixOS configuration, with `vibernetes` the flake input:
  imports = [ vibernetes.nixosModules.default ];
  services.vibernetes = {
    enable = true;
    role = "server";
    nodeIp = "192.0.2.10"; # unset: the address on the default route
    openFirewall = true;
  };
  environment.systemPackages = [ pkgs.kubectl ];
}
```

```sh
export KUBECONFIG=/var/lib/vibernetes/admin.kubeconfig   # as root, on the server
kubectl get nodes
vibernetes token create --out=/root/node.token           # copy this file to the agent
```

Agent, with the token file at `/var/lib/vibernetes/node.token`:

```nix
{
  imports = [ vibernetes.nixosModules.default ];
  services.vibernetes = {
    enable = true;
    role = "agent";
    serverUrl = "https://192.0.2.10:6443";
    nodeIp = "192.0.2.11";
    tokenFile = "/var/lib/vibernetes/node.token";
    openFirewall = true;
  };
}
```

### Any Linux

Needs containerd with crun, the CNI plugins, `nft` and the kernel features
listed in [docs/install.md § Requirements](docs/install.md#requirements). This
path is not tested.

A release candidate has no files to download: build the static binary at its tag
with `nix build .#vibernetes-static`, which makes `result/bin/vibernetes`, and
take the unit from [dist/vibernetes.service](dist/vibernetes.service). From 1.0.0
on a release has a static binary for each architecture,
`vibernetes-<tag>-<arch>-linux`, the unit `vibernetes.service` and `SHA256SUMS`.
As root, on every machine:

```sh
install -m 0755 vibernetes-<tag>-x86_64-linux /usr/local/bin/vibernetes
install -m 0644 vibernetes.service /etc/systemd/system/vibernetes.service
install -d /etc/vibernetes
```

The unit reads role and flags from `/etc/vibernetes/env`. On the server:

```sh
V8S_ROLE=server
V8S_FLAGS=--data-dir=/var/lib/vibernetes --node-ip=192.0.2.10
```

```sh
systemctl enable --now vibernetes
export KUBECONFIG=/var/lib/vibernetes/admin.kubeconfig
kubectl get nodes
vibernetes token create --out=/root/node.token
```

[kubectl](https://kubernetes.io/docs/tasks/tools/install-kubectl-linux/) is not
part of the release; use 1.37 to 1.39, distributions often have older ones.

On the agent, make the state directory with `install -d -m 0700
/var/lib/vibernetes` and copy the token file into it, mode 0600 and owned by
root. Its `/etc/vibernetes/env`:

```sh
V8S_ROLE=agent
V8S_FLAGS=--data-dir=/var/lib/vibernetes --server=https://192.0.2.10:6443 --node-ip=192.0.2.11 --token-file=/var/lib/vibernetes/node.token
```

```sh
systemctl enable --now vibernetes
```

## Documentation

| Page | Content |
| --- | --- |
| [docs/install.md](docs/install.md) | requirements, ports, single server, agents, three servers, DNS, NetworkPolicy, data directories, uninstall |
| [docs/operations.md](docs/operations.md) | upgrade, backup and restore, certificates, tokens, logs, health, metrics, troubleshooting |
| [docs/differences.md](docs/differences.md) | what differs from upstream Kubernetes |
| [docs/architecture.md](docs/architecture.md) | design |
| [docs/security.md](docs/security.md) | vulnerability response, rotation model |
| [docs/testing.md](docs/testing.md) | test ladder, VM cluster, conformance rungs |

## Build

Requires [Nix](https://nixos.org) with flakes enabled.

```sh
nix build .#vibernetes          # result/bin/vibernetes, linked against glibc
nix build .#vibernetes-static   # linked statically against musl
nix develop -c cargo build -p vibernetes --release
```

Both packages exist for `x86_64-linux` and `aarch64-linux`. Development
commands and rules are in [CONTRIBUTING.md](CONTRIBUTING.md).

## Layout

| Path | Content |
| --- | --- |
| `crates/v8s-crypto` | keys, certificates, TLS policy, sealing |
| `crates/v8s-store` | embedded revisioned key-value store with watches |
| `crates/v8s-consensus` | Raft replication of the store's log between servers |
| `crates/v8s-metrics` | metric families and the Prometheus text formats |
| `crates/v8s-heap` | gives memory that is free inside the heaps of glibc back |
| `crates/v8s-api` | API machinery: schemas, object metadata, selectors, patch, server-side apply |
| `crates/v8s-cel` | CEL for admission policies, CRD validation and device selection |
| `crates/v8s-apiserver` | HTTP API server: authn, authz, admission, registry, CRDs, aggregation |
| `crates/v8s-client` | HTTP client of the API, node join and certificate renewal |
| `crates/v8s-controllers` | built-in controllers |
| `crates/v8s-scheduler` | pod scheduler |
| `crates/v8s-node` | node agent: CRI, pod lifecycle, volumes, probes, pod network |
| `crates/v8s-proxy` | service proxy (nftables) |
| `crates/vibernetes` | the binary |
| `nix/module.nix` | NixOS module |
| `dist/vibernetes.service` | systemd unit for other distributions |

## Licence

Apache-2.0, see [LICENSE](LICENSE).
