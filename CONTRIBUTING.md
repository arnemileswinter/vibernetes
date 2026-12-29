# Contributing

Engineering rules live in [CLAUDE.md](CLAUDE.md). They apply to humans and
agents alike; read them before writing code.

## Setup

```sh
nix develop
```

The shell provides the Rust toolchain, cargo-deny, cargo-nextest, kubectl and
QEMU, and sets `CARGO_TARGET_DIR` to a shared directory outside the checkout.

## Before opening a pull request

```sh
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
cargo nextest run --workspace
cargo deny check
nix flake check
```

## Dependencies

Adding one follows the checklist in [CLAUDE.md](CLAUDE.md#dependencies).
Cryptography goes through `v8s-crypto`; `cargo deny check` rejects a crypto
library anywhere else.

## Commits

Use [Conventional Commits](https://www.conventionalcommits.org/). release-please
derives version numbers and the changelog from them, so the type matters:

- `feat(scope): ...` for a user-visible capability, `fix(scope): ...` for a bug fix.
- `docs`, `test`, `refactor`, `perf`, `build`, `ci`, `chore` for everything else.
- The scope is the crate's short name: `store`, `api`, `apiserver`,
  `controllers`, `scheduler`, `node`, `proxy`, `crypto`, `bin`; or `nix`.
- Mark a breaking change with `!` after the scope and a `BREAKING CHANGE:` footer.

Keep commits small and atomic. Do not edit `CHANGELOG.md` or version numbers by
hand.

## From a pull request to a release

1. Branch from `main` and open a pull request. Its title is a Conventional Commit:
   it becomes the one commit on `main` when the pull request is squashed.
2. It can be merged when the checks are green. The conformance tests do not run here;
   run the rungs that concern the change ([docs/testing.md](docs/testing.md)).
   A change to the documentation alone skips the Rust checks.
3. release-please collects what was merged in a release pull request. All conformance
   tests run there.
4. A maintainer merges it with a signed merge commit, which publishes the release.
   Fixes go to `main` and into the next release; there are no branches for older
   versions.

No DCO sign-off or CLA is required. Contributions are licensed under Apache-2.0.

## Conduct and security

See [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) and [SECURITY.md](SECURITY.md).
