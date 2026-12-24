# Security

The threat model and the defaults are in [architecture.md § Security model](architecture.md#security-model). Only the latest release receives fixes.

## Vulnerability response

1. **Intake.** Reports arrive through GitHub private vulnerability reporting ([SECURITY.md](../SECURITY.md)).
2. **Triage.** A maintainer confirms the report in the draft security advisory and sets severity and affected versions.
3. **Fix.** The fix lands on `main` as `fix(scope): ...`; for an embargoed issue it is prepared in the advisory's private fork.
4. **Release.** The maintainer merges the release-please pull request; the release workflow publishes binaries, SBOMs, `SHA256SUMS` and attestations.
5. **Disclosure.** The maintainer requests a CVE from GitHub (the CNA) in the advisory and publishes it with the release.

Automated:

- Every pull request: `cargo deny check bans licenses sources`, actionlint, zizmor, CodeQL (Rust, Actions).
- Daily and on every `Cargo.lock` change on `main`: `cargo deny check advisories`. Each finding gets one issue labelled `security` and `advisory`, closed again when the finding is gone.
- Dependabot: security updates as they appear; weekly version updates grouped as cargo patch, cargo minor and actions, after a 7-day cooldown. Patch updates and security updates merge themselves once CI is green; the rest waits for a maintainer.
- Weekly: a pull request moving the nixpkgs pin to the head of its channel.
- Merged `fix(deps)` commits appear in the release pull request.

Needs a human: triage, minor and major updates, the nixpkgs pull request, merging the release pull request, publishing the advisory. To release dependency fixes without a human, enable auto-merge on the release pull request; this is off.

Verify a download: `gh attestation verify <file> --repo <owner>/krustynetes`.

## Rotation

Every key, certificate and sealed value names its algorithm and key, and verification accepts sets (see [architecture.md § Cryptography](architecture.md#cryptography)).

- **Key or CA:** add the new one to the set, issue and seal with it, let old artefacts expire or be resealed on write, remove the old one.
- **Algorithm:** add its identifier and implementation in `krusty-crypto`, then rotate as for a key. No other crate changes.
- **Provider or library:** swap it inside `krusty-crypto` and adjust the wrappers in `deny.toml`.

## Repository settings

The workflows depend on these and cannot set them:

- Code security: private vulnerability reporting, Dependabot alerts, Dependabot security updates, grouped security updates, secret scanning with push protection. CodeQL default setup stays off (`codeql.yml` is the advanced setup).
- Branch protection on `main`: required status checks `check`, `deny`, `workflows`, `analyze (rust)`, `analyze (actions)`; linear history. Without required checks auto-merge has nothing to wait for.
- General: allow auto-merge; allow squash merging; delete head branches. Immutable releases stay off: assets are attached after release-please creates the release.
- Secret `RELEASE_PLEASE_TOKEN`, as an Actions secret: a GitHub App installation token or fine-grained token with contents and pull-requests write. Pull requests opened with the default workflow token do not start CI; with this secret the release and nixpkgs pull requests do. Without it, close and reopen such a pull request to run CI.
- Scheduled workflows stop after 60 days without repository activity; re-enable them under Actions.
