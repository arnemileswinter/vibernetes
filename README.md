# Vibernetes

A Kubernetes distribution written from scratch in Rust. One binary contains the
API server, an embedded datastore, the controllers, the scheduler, the node
agent (CRI to containerd) and the service proxy.

**Status: pre-alpha.** The repository is a skeleton; nothing runs a cluster yet.

## Goals

In priority order:

1. Full CNCF Kubernetes conformance.
2. Strong security defaults: TLS everywhere, deny by default, least privilege.
3. Minimal memory: a control plane within about 300 MB RSS on a 2-core, 2 GB
   x86_64 machine (baseline x86-64, no x86-64-v2 required); workers on 1 GB
   aarch64 boards.
4. Simplicity: one binary, one datastore, installable as a Nix flake
   (package and NixOS module).

## Development

Requires [Nix](https://nixos.org) with flakes enabled.

```sh
nix develop
cargo check --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo nextest run --workspace
cargo fmt --all
```

`nix flake check` runs everything CI runs. See [CONTRIBUTING.md](CONTRIBUTING.md).

## NixOS

```nix
{
  inputs.vibernetes.url = "github:arnemileswinter/vibernetes";
  # in a NixOS configuration:
  # imports = [ vibernetes.nixosModules.default ];
  # services.vibernetes = { enable = true; role = "server"; };
}
```

## Layout

| Path | Content |
| --- | --- |
| `crates/v8s-store` | embedded MVCC key-value store with revisions and watches |
| `crates/v8s-api` | API machinery: GVK/GVR, object metadata, schemas, selectors, patch, server-side apply |
| `crates/v8s-apiserver` | HTTP API server: authn, authz, admission, registry, CRDs, aggregation |
| `crates/v8s-controllers` | built-in controllers |
| `crates/v8s-scheduler` | pod scheduler |
| `crates/v8s-node` | node agent: CRI, pod lifecycle, volumes, probes, streaming |
| `crates/v8s-proxy` | service proxy (nftables) |
| `crates/vibernetes` | the binary |
| `nix/module.nix` | NixOS module |
| `docs/` | architecture and design documents |

## Licence

Apache-2.0, see [LICENSE](LICENSE).
