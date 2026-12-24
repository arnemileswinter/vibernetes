# Krustynetes

A Kubernetes distribution written from scratch in Rust. One binary: API server,
embedded datastore, controllers, scheduler, node agent (CRI to containerd),
service proxy. Installable as a Nix flake (package and NixOS module).

This file is the guide for every agent and contributor. Personas for agents are
in `.claude/agents/`.

## Goals, in priority order

1. **Correctness and conformance.** Full CNCF Kubernetes conformance. Behaviour
   visible through the API matches upstream exactly.
2. **Security.** Secure by default; no opt-in hardening.
3. **Memory.** Control plane within about 300 MB RSS on a 2-core, 2 GB x86_64
   machine; workers on 1 GB aarch64 boards.
4. **Simplicity.** The least code and the fewest concepts that meet 1 to 3.

When goals conflict, the higher one wins.

## Engineering rules

- Green field. No backwards-compatibility shims. Delete rather than deprecate.
- No speculative abstraction. Build what the current unit needs.
- Each feature lives in one module behind a narrow seam. Do not spread a
  feature across crates.
- Comments only where the code does not speak. Never put dates, PR numbers,
  history or "owner decided" in code or docs.
- Docs describe only what is in force. Git holds history; remove superseded text.
- Inherit no technical debt from other projects. When borrowing a design, state
  the invariant, not the lineage.
- Errors are typed (`thiserror`) in library crates. No `unwrap`/`expect`
  outside tests and provably infallible spots; mark the latter with
  `#[expect(clippy::expect_used, reason = "...")]`.
- `unsafe` is forbidden workspace-wide. A crate that needs it opts out in its
  own `Cargo.toml` with a written justification next to every `unsafe` block.
- Dependencies are a liability. Each new one needs a stated reason; prefer std
  and what is already in the tree. Declare versions once in
  `[workspace.dependencies]`.
- The async runtime is tokio, and it must stay usable on the current-thread
  runtime. No second runtime in the tree.
- No OpenSSL.
- Target baseline x86-64 and aarch64. Do not raise `target-cpu` or require
  x86-64-v2 features.

### Memory

- Never hold deserialised objects where serialised bytes suffice.
- Share buffers (`Bytes`, `Arc`); no per-watcher copies.
- Bound every queue and every cache.

### Security

- TLS everywhere. Deny by default. Least privilege.
- Compare secrets in constant time. No secrets in logs.
- Validate all input at the API boundary.

## Git

- Conventional Commits: `feat(scope):`, `fix(scope):`, `docs:`, `test:`,
  `refactor:`, `perf:`, `build:`, `ci:`, `chore:`. Scope is the crate's short
  name (`store`, `api`, `apiserver`, `controllers`, `scheduler`, `node`,
  `proxy`, `bin`) or `nix`.
- Small atomic commits. Linear history: rebase, no merge commits.
- Work on short-lived branches in git worktrees.
- Never commit generated or scratch files.
- release-please owns versions and `CHANGELOG.md`. Never edit them by hand.

## Build and test

Run everything inside the dev shell (`nix develop`, or prefix with
`nix develop -c`).

```sh
cargo check --workspace -j2
cargo clippy --workspace --all-targets -j2 -- -D warnings
cargo nextest run --workspace -j2
cargo fmt --all            # --check to verify
cargo deny check
nix flake check --no-build # evaluates package, checks, module
```

Machine constraints:

- Use the shared target dir the dev shell exports (`CARGO_TARGET_DIR`,
  default `~/.cache/krustynetes-target`). Never create a second target dir,
  also not in worktrees, and never run cargo outside the dev shell.
- Keep debug info lean: the dev profile uses line tables only and none for
  dependencies. Do not raise it.
- Disk is scarce. Do not `nix build` the Rust package locally (it duplicates
  every dependency in the Nix store); CI does that. Check free space before
  anything large.
- Builds share the machine with other agents: pass `-j2` to cargo.
- nixpkgs is pinned in `flake.nix`; the toolchain comes from it. No overlays,
  no further flake inputs.

## Testing ladder

Climb only as far as the change requires; each rung must be green before the
next. Details follow in `docs/testing.md`.

1. Unit tests in the crate.
2. Store and API server integration tests.
3. kubectl smoke tests against a running binary.
4. Conformance subsets.
5. Full conformance in KVM virtual machines.
