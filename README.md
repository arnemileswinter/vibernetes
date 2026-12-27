<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/logo-dark.svg">
    <img src="docs/images/logo.svg" alt="Vibernetes" width="415">
  </picture>
</h1>

[![conformance](https://github.com/arnemileswinter/vibernetes/actions/workflows/conformance.yml/badge.svg?branch=main)](https://github.com/arnemileswinter/vibernetes/actions/workflows/conformance.yml)
[![ci](https://github.com/arnemileswinter/vibernetes/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/arnemileswinter/vibernetes/actions/workflows/ci.yml)
[![release](https://img.shields.io/github/v/release/arnemileswinter/vibernetes?include_prereleases&sort=semver)](https://github.com/arnemileswinter/vibernetes/releases)
[![Kubernetes v1.38](https://img.shields.io/badge/Kubernetes-v1.38-326ce5?logo=kubernetes&logoColor=white)](docs/differences.md)
[![licence](https://img.shields.io/badge/licence-Apache--2.0-blue)](LICENSE)

**A lean Kubernetes distribution in Rust.** API server, datastore, controllers,
scheduler, node agent, pod network and service proxy are one program written from
scratch, `vibernetes`. No etcd, and nothing to install into the cluster before the
first pod runs.

- **Small.** The budget is 300 MB of memory for a server on 2 cores and 2 GB, and
  100 MB for an agent.
- **Conformant.** The files of a release are published once every conformance test
  of its Kubernetes version has passed with the one for x86-64. The
  [conformance workflow](.github/workflows/conformance.yml) also runs them once a
  week.
- **Closed by default.** Secrets are encrypted at rest, pod traffic between nodes
  goes through WireGuard, NetworkPolicy is enforced, and the kubelet port is
  closed to pods.
- **One server or several.** State is replicated by an embedded Raft; a single
  server can grow to three or more and back.
- **The usual tools work.** kubectl, CSI drivers, custom resources, admission
  webhooks, Prometheus and Argo CD.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/arnemileswinter/vibernetes/charts/memory-dark.svg">
  <img src="https://raw.githubusercontent.com/arnemileswinter/vibernetes/charts/memory.svg" alt="Memory of the server and the agent during all conformance tests, each against its budget" width="640">
</picture>

The chart is drawn from the [weekly run](.github/workflows/memory-chart.yml) of the
conformance tests.

> [!NOTE]
> Before 1.0.0, file formats and flags may change. A downgrade is not supported.
> Vibernetes is not certified by the CNCF.

## Quick start

One server that also runs pods, and one agent. `192.0.2.10` and `192.0.2.11`
stand for the machines' addresses.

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

The NixOS module is the install that goes through every test; by hand, a single
machine with Ubuntu 24.04 is tested. A machine needs systemd,
containerd with crun, the CNI plugins and `nft`
([requirements](docs/install.md#requirements)). On every machine, as root:

```sh
version=<tag>   # from https://github.com/arnemileswinter/vibernetes/releases
file=vibernetes-$version-$(uname -m)-linux
curl -fL --remote-name-all \
  "https://github.com/arnemileswinter/vibernetes/releases/download/$version/{$file,vibernetes.service,SHA256SUMS}"
sha256sum --check --ignore-missing SHA256SUMS
install -m 0755 "$file" /usr/local/bin/vibernetes
install -m 0644 vibernetes.service /etc/systemd/system/vibernetes.service
install -d /etc/vibernetes
```

[docs/security.md](docs/security.md#checking-a-release) says how to check who
signed the release and where its files were built.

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
part of the release. It may be one minor version older or newer than the server;
distributions often have older ones.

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

## What it leaves to you

There is no load balancer, ingress controller, storage provisioner or Helm
controller inside; install the ones you like. Windows nodes are not supported.
Everything that is not as in upstream Kubernetes is listed in
[docs/differences.md](docs/differences.md).

## What is tested

| What | How |
| --- | --- |
| Conformance | the upstream suite over protobuf, on a server and an agent in virtual machines ([docs/testing.md](docs/testing.md)) |
| Replicated control plane | `nix/tests/chaos` kills, partitions, restarts, damages and restores servers and checks every acknowledged write |
| Consensus | a simulator with loss, reordering, crashes and membership changes checks linearizability |
| aarch64 | a server that is also a node, installed by hand on Ubuntu, passes the conformance tests of pods and volumes |

## Documentation

| Page | Content |
| --- | --- |
| [docs/install.md](docs/install.md) | requirements, ports, single server, agents, three servers, DNS, NetworkPolicy, data directories, uninstall |
| [docs/from-k3s.md](docs/from-k3s.md) | coming from k3s: what to bring along, how to move, what is called what |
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

Both packages exist for `x86_64-linux` and `aarch64-linux`;
`.#vibernetes-aarch64` cross-compiles the first for aarch64 on x86-64. Development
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

## Contributing

Bug reports, ideas and pull requests are welcome; [CONTRIBUTING.md](CONTRIBUTING.md)
has the setup and the rules. Report a vulnerability in private, as described in
[SECURITY.md](SECURITY.md).

## Licence

Apache-2.0, see [LICENSE](LICENSE). What comes from other projects is in
[THIRD_PARTY.md](THIRD_PARTY.md).
