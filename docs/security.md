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

Verify a download: `gh attestation verify <file> --repo <owner>/vibernetes`.

## What a node can read

To enforce NetworkPolicy a node lists the pods, namespaces and policies of the
whole cluster, and every node holds the mesh's preshared key. A compromised
node therefore reads every pod spec, which upstream's node authorizer would
keep from it. Secrets and ConfigMaps stay limited to the node's own pods.

## Rotation

Every key, certificate and sealed value names its algorithm and key, and verification accepts sets (see [architecture.md § Cryptography](architecture.md#cryptography)).

- **Key or CA:** add the new one to the set, issue and seal with it, let old artefacts expire or be resealed on write, remove the old one.
- **Algorithm:** add its identifier and implementation in `v8s-crypto`, then rotate as for a key. No other crate changes.
- **Provider or library:** swap it inside `v8s-crypto` and adjust the wrappers in `deny.toml`.

## Removing a control-plane server

`vibernetes member remove <id>` ends the server's part in the control plane: the other servers close its connections and
refuse its certificate, because its id is no longer in the configuration. Ids are random and never reused.

Removal rotates nothing. The removed server's disk still holds what every control-plane server holds: the key of the peer
authority, the keys of the cluster authorities, the service-account signing key and the sealing key. With the peer
authority's key it can certify itself under the id of a server that is still a member. Wipe the disk when the server is
taken out in trusted hands. When it is not (theft, compromise), those keys are compromised and are replaced together:

1. `vibernetes snapshot save` on a remaining server.
2. Stop all servers. On one of them remove `peer/`, `pki/` and `join-token` from the data directory, and replace
   `sealing.key` after unsealing and resealing the Secrets with the new key.
3. `vibernetes snapshot restore` there: it founds a new control plane with a new peer authority and a new join token.
4. Join the other servers anew from empty data directories, each with its own token; nodes and clients receive the new
   cluster authority as at first installation.

There is no rotation of these keys in a running control plane.

## Known limitations

- **Serving certificates of nodes.** A `kubernetes.io/kubelet-serving` request is approved for the addresses and names in the requesting Node's `status.addresses`, which the node writes itself. Names of other Nodes and of the API server are refused. A compromised node can therefore obtain a server certificate, signed by the cluster CA, for a name or address no Node and no API server uses. Open: the API server stamps each CertificateSigningRequest with the source address of the connection that created it, and the approver accepts only that address and the node's own name.

## Repository settings

The workflows depend on these and cannot set them:

- Code security: private vulnerability reporting, Dependabot alerts, Dependabot security updates, grouped security updates, secret scanning with push protection. CodeQL default setup stays off (`codeql.yml` is the advanced setup).
- Branch protection on `main`: required status checks `check`, `deny`, `workflows`, `analyze (rust)`, `analyze (actions)`; linear history. Without required checks auto-merge has nothing to wait for.
- General: allow auto-merge; allow squash merging; delete head branches. Immutable releases stay off: assets are attached after release-please creates the release.
- Secret `RELEASE_PLEASE_TOKEN`, as an Actions secret: a GitHub App installation token or fine-grained token with contents and pull-requests write. Pull requests opened with the default workflow token do not start CI; with this secret the release and nixpkgs pull requests do. Without it, close and reopen such a pull request to run CI.
- Scheduled workflows stop after 60 days without repository activity; re-enable them under Actions.
