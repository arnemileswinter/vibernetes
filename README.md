# Vibernetes

A Kubernetes distribution written from scratch in Rust. One binary, `vibernetes`,
holds the API server, an embedded datastore, the controllers, the scheduler, the
node agent (CRI to containerd), the pod network and the service proxy.

## Status

Pre-1.0. The binary runs single-server and replicated clusters. The upstream
v1.38 conformance suite is being run against it; no result is claimed. File
formats and flags may change between commits. The NixOS module is the only
install path that is tested; the plain-Linux path below is not.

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
    openFirewall = true;
    extraArgs = [ "--node-ip=192.0.2.10" ]; # needed when the host has several addresses
  };
  environment.systemPackages = [ config.services.vibernetes.package pkgs.kubectl ];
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
    openFirewall = true;
    extraArgs = [
      "--server=https://192.0.2.10:6443"
      "--node-ip=192.0.2.11"
      "--token-file=/var/lib/vibernetes/node.token"
    ];
  };
}
```

### Any Linux

Needs containerd with crun, the CNI plugins, `nft` and the kernel features
listed in [docs/install.md § Requirements](docs/install.md#requirements).

`/etc/systemd/system/vibernetes.service` on the server:

```ini
[Unit]
Description=Vibernetes server
Wants=network-online.target
Requires=containerd.service
After=network-online.target containerd.service

[Service]
ExecStart=/usr/local/bin/vibernetes server --data-dir=/var/lib/vibernetes --node-ip=192.0.2.10
Restart=on-failure
RestartSec=2
UMask=0077
Delegate=true
KillMode=process
TimeoutStopSec=60
TasksMax=infinity
LimitNOFILE=1048576
OOMScoreAdjust=-999

[Install]
WantedBy=multi-user.target
```

```sh
systemctl enable --now vibernetes
export KUBECONFIG=/var/lib/vibernetes/admin.kubeconfig
kubectl get nodes
vibernetes token create --out=/root/node.token
```

On the agent the same unit with this command, after copying the token file:

```ini
ExecStart=/usr/local/bin/vibernetes agent --root-dir=/var/lib/vibernetes --server=https://192.0.2.10:6443 --node-ip=192.0.2.11 --token-file=/var/lib/vibernetes/node.token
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

## Licence

Apache-2.0, see [LICENSE](LICENSE).
