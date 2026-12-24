# Krustynetes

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
  inputs.krustynetes.url = "github:<owner>/krustynetes";
  # in a NixOS configuration:
  # imports = [ krustynetes.nixosModules.default ];
  # services.krustynetes = { enable = true; role = "server"; };
}
```

## Layout

| Path | Content |
| --- | --- |
| `crates/krusty-store` | embedded MVCC key-value store with revisions and watches |
| `crates/krusty-api` | API machinery: GVK/GVR, object metadata, schemas, selectors, patch, server-side apply |
| `crates/krusty-apiserver` | HTTP API server: authn, authz, admission, registry, CRDs, aggregation |
| `crates/krusty-controllers` | built-in controllers |
| `crates/krusty-scheduler` | pod scheduler |
| `crates/krusty-node` | node agent: CRI, pod lifecycle, volumes, probes, streaming |
| `crates/krusty-proxy` | service proxy (nftables) |
| `crates/krustynetes` | the binary |
| `nix/module.nix` | NixOS module |
| `docs/` | architecture and design documents |

## Licence

Apache-2.0, see [LICENSE](LICENSE).
