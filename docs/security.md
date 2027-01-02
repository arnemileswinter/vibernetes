<a href="../README.md"><img src="images/icon.svg" alt="Vibernetes" width="64"></a>

# Security

The defaults and the design are in
[architecture.md § Security model](architecture.md#security-model). Only the latest release
receives fixes. Report a vulnerability as in [SECURITY.md](../SECURITY.md).

## What pods reach on nodes

- Pods get no answer on the kubelet port (10250), the server-to-server port (6444) and the
  WireGuard port of any node, whatever the host's firewall allows.
- `--allow-pods-to-kubelet` (NixOS: `podsReachKubelet`) opens 10250 to the pods of a node.
  The kubelet's authentication and authorization are then its only protection.
- `--kubelet-token-auth` lets callers of 10250 use a bearer token in place of a client
  certificate, as upstream does by default. Everyone who reaches the port can then start a
  handshake, and the node sees every token sent to it.
- The API (6443) is open to pods and authenticates every request.
- A pod sends only from its own addresses. With `--disable-pod-network` that is up to the CNI
  plugin.
- Pods in the host's network are the node and are not filtered.

## What a node can read

The Secrets and ConfigMaps of its own pods, and, to enforce NetworkPolicy, all namespaces and
policies, and of other nodes' pods the labels, addresses and ports. Every node holds the
mesh's preshared key.

## Service-account tokens in pods

- The token a pod finds in `/var/run/secrets/kubernetes.io/serviceaccount/token` is good for
  3607 seconds and ends earlier with its pod. The API server refuses it one minute after its
  end at the latest.
- The node writes a new one into the file after 80% of that time, about every 48 minutes.
  Programs have to read the file again; client libraries do.
- Upstream's API server gives these tokens a year by default and only notes the use of an old
  one. Here nothing extends them, so a token copied out of a pod is worth an hour.
- A program that reads the file once works for an hour and is then answered `401
  Unauthorized`. The server logs `authentication failed` with the reason `service account
  token has expired` and the `namespace`, the `service_account` and the `pod` of the token,
  and counts it in `serviceaccount_expired_tokens_total`. Alert on that counter.
- For such a program, in order of preference:
  1. make it read the file for every use, where it has a setting for that;
  2. give its pod a token with a lifetime you choose: `automountServiceAccountToken: false`
     and a projected volume of your own at the same path, with `serviceAccountToken`
     (`expirationSeconds` up to 2³² seconds), the ConfigMap `kube-root-ca.crt` and the
     namespace. It still ends with the pod;
  3. restart the pod before the hour is over.

## Identities inside the server

Controllers, scheduler and the server's own parts are authorized for each call under
upstream's names. The parts upstream does not have are the users and roles `vibernetes:…`:
`kubectl get clusterroles,roles -A`. They are restored at every start unless annotated
`rbac.authorization.kubernetes.io/autoupdate: "false"`.

- `system:masters` is all-powerful, as upstream, but no credential with it is issued. The
  admin kubeconfig is in the group `vibernetes:cluster-admins`, whose binding you can remove.
  Requests of that group are never queued or refused under load.
- Whoever can write into a directory of [manifests](install.md#manifests) is a cluster
  administrator.

## Node join tokens

A node token does one thing: ask for a node's first certificate. It reads nothing, makes
nobody a server and takes no name from a node that has joined.

| | Short-lived (the default) | Standing (`--agent-token-file`) |
| --- | --- | --- |
| Made by | `vibernetes token create` | `vibernetes token generate` |
| Good for | 24 hours | as long as it is in the servers' file, or until `--agent-token-expires` |
| Withdrawn by | `vibernetes token delete` | removing it from the file on every server |

- Limit every token to a node (`--node-name`). Once that node has joined, it is worth nothing
  to anybody else. One for any name lets its holder join as a new node, which is given pods
  and their Secrets.
- Use standing tokens only for machines that are declared before the cluster exists.
- Never make one up. The server refuses evident ones only.
- An address that sends wrong secrets is slowed down after 20.

The file of `--server-ca-file` holds the key of the server authority: whoever has it can pass
for the API server.

## Users and permissions from other systems

None of this is on unless [configured](install.md#users-and-permissions-from-other-systems).

- A token of another issuer whose user or group starts with `system:` or `vibernetes:` is
  refused.
- A client certificate of a further authority (`--extra-client-ca-file`) is refused the
  same way: it names no node, no part of the control plane and no `system:masters`. Whoever
  holds the key of such an authority can still be any other user and group, so their rights
  are what RBAC gives those names. The server only verifies with the bundle: it signs
  nothing with it, hands it to nobody, and `vibernetes certificate rotate-ca` leaves it alone.
  A certificate that was withdrawn counts until it expires, so keep them short-lived.
- While an issuer cannot be reached its last known keys stay good. To drop them at once, take
  the issuer out of the file.
- A token webhook may name any user and group, `system:masters` too, and its answers are kept
  for the cache time. Tokens of this cluster and of configured issuers are never sent to it.
- An authorization file replaces Node and RBAC. With `failurePolicy: NoOpinion` a webhook that
  fails passes the decision on to the next authorizer.
- Webhooks and issuers are reached over TLS 1.3 only.
- The bundle given for a webhook, an aggregated API or a scheduler extender (`caBundle`, or
  the authority in its file) may hold the server's own certificate in place of its authority.
  That certificate is then accepted from the server that holds its key, for the name called
  and while it is valid; no other certificate of the same authority is.

## Node identity

A node name belongs to the machine that joined under it first: the cluster records its key,
and a certificate for the name counts only with a recorded key, whoever signed it.

- Another machine that asks for the name is denied with `NodeKeyMismatch`. Look into it: it is
  a machine that was set up anew, or somebody with a join token.
- `vibernetes node revoke` takes the name away, `node allow` gives it to the next machine that
  joins. No role in the API can do that.
- Deleting the Node object takes nothing from a node: it registers again.
- A server claims the name of its own machine. Start it before anybody has a token that is
  good for that name.

A node's serving certificate is approved by itself, for its own name and the addresses it
reports. Nothing checks that it is reachable there, only that no other node or server has the
name or address.

## When a node, a token or a server is stolen

**A node.** Whoever has it can act as the node and as its pods. They cannot read the Secrets of
other nodes' pods or pass for another node or the API server.

1. `vibernetes node revoke <name>`: within seconds its certificates and the tokens of its pods
   are refused.
2. `kubectl delete node <name>`: its pods are replaced elsewhere, and it leaves the mesh. What
   runs on the machine goes on until it is switched off.
3. Delete the join token that was on it, if it was good for other names.
4. Replace the contents of the Secrets its pods had, and look in the audit log for what
   `system:node:<name>` did.
5. Check `/readyz` of every server. One that is cut off has not heard of the revocation: stop it.
6. Extension API servers check client certificates themselves and take the node's until it
   expires, unless you [replace the client authority](operations.md#replacing-an-authority).

**A join token.** Delete it, compare `vibernetes node list` with your machines, and revoke what
is not yours.

**A server.** Its disk holds the keys of every authority: replace all of them, as below.

## Certificate authorities

The server authority signs the API server's certificate, the kubelet authority what nodes
serve, the client authority every client certificate, and a fourth one what servers show each
other. None is trusted in another's role. Whoever may update ClusterTrustBundles and `attest`
for their signer decides whom nodes trust.

## Rotation

- **Authorities:** `vibernetes certificate rotate-ca`
  ([operations.md § Replacing an authority](operations.md#replacing-an-authority)).
- **Encryption keys of your own:**
  [operations.md § Encryption at rest](operations.md#encryption-at-rest).
- **Everything at once**, with `sealing.key`, the service-account key and the authority of the
  servers: a restore with `--new-keys`, below. There is no command for one of these alone.
- **Algorithms:** in `v8s-crypto` only; keys and certificates name theirs
  ([architecture.md § Cryptography](architecture.md#cryptography)).

## Removing a control-plane server

`vibernetes member remove <id>` shuts a server out: the others refuse it from then on, and all
one-time join tokens end. It does not change the keys on its disk. Wipe the disk.

If the server is **not trusted**:

1. Cut it off the network of the other servers first, port 6444 both ways.
2. If the servers share a standing join token, replace the file on those that stay.
3. `member remove <id>`, then compare `member list` with your servers: it may have added one.
4. If its disk is not in trusted hands, replace every key. The control plane stops for this:

   1. Make the files anew that the servers were given: standing tokens and `--server-ca-file`.
      Put them on the hosts only when all servers are stopped.
   2. On a remaining server `vibernetes snapshot save <file>`, and keep its `sealing.key`. A
      snapshot from before the compromise is better, if you have one.
   3. Stop all servers. On one, empty the data directory and restore:

      ```sh
      vibernetes snapshot restore <file> --new-keys --sealing-key=<old sealing.key> \
        --cluster-init --node-ip=<ip>
      ```

      A single server: without the last two flags.
   4. Start it and look for what is not yours, before anything joins: bindings to
      `cluster-admin`, webhooks, APIServices, DaemonSets, CronJobs, privileged pods,
      service-account token Secrets, ClusterTrustBundles, and names in `vibernetes node list`.
   5. Join the other servers from empty data directories, and every node with an empty
      `<data-dir>/agent` and a new token. Hand out new kubeconfigs.
   6. Change every password and key that was stored in a Secret: the removed server could read
      them.

## Join tokens

These let a **server** in; those for nodes are [above](#node-join-tokens).

| | One-time (`vibernetes member token`) | Standing (`vibernetes member standing-token`) |
| --- | --- | --- |
| Lets in | one server, within an hour | any number, while a server's file holds it |
| Whoever obtains it | has nothing once it is used | can become a server and gets every key of the cluster |

A standing token is for servers declared before the cluster exists. Give the joining servers
`--server-ca-file` as well: without it, whoever has the token can also pose as the cluster.
Every cluster needs its own, kept apart from node tokens.

## Containers that write to the node's directories

A container that runs as root and can write to `/var/lib/kubelet` through a `hostPath` volume
is as good as root on the node, as upstream. The node follows no links it finds there when it
deletes, unmounts or writes, but mount helpers, CSI drivers and the runtime get paths.

## The systemd unit

It runs as root with few capabilities, filtered system calls, no new privileges and no memory
that is both writable and executable: see [`dist/vibernetes.service`](../dist/vibernetes.service).
On a node this stops mistakes and simple exploits, not somebody who has taken over the process,
because a kubelet needs `CAP_SYS_ADMIN` and containerd's socket. To keep a server apart from
pods, run it with `--disable-agent`: the unit then has a read-only filesystem and next to no
capabilities.

## Checking a release

A release hangs on a maintainer's signature on its commit: the merge of the release pull
request, signed with one of these OpenPGP keys, which are in
[`.github/release-keys.asc`](../.github/release-keys.asc) and at
<https://github.com/arnemileswinter.gpg>:

- `F48C D191 3351 3A92 47C9 E507 3108 2D27 5F6F 31F9`
- `7C4F E9DF CEF2 4196 1008 C8DA 3D02 E7D5 7B53 5A09`

The release workflow builds nothing for a commit without such a signature, and makes the tag
on that commit when it publishes the files. A maintainer can also sign a tag, which is
released the same way. Whoever can write to the repository can change that workflow, so check
for yourself, in a clone, that the signature is good and from one of these keys, and that the
files were built from the commit of the tag:

```sh
gpg --import .github/release-keys.asc
git verify-commit '<tag>^{commit}'
gh attestation verify <file> --repo arnemileswinter/vibernetes \
  --source-digest "$(git rev-parse '<tag>^{commit}')"
```

`git cat-file -t <tag>` prints `tag` for a tag that is signed itself; `git verify-tag <tag>`
checks that one.

## Vulnerability response

1. A report arrives through GitHub's private vulnerability reporting. A maintainer confirms it
   and sets severity and affected versions.
2. The fix lands on `main`; for an embargoed issue it is prepared in the advisory's private fork.
3. The maintainer merges the release pull request with a
   [signed merge commit](#checking-a-release), which publishes the files.
4. The advisory is published with a CVE.

Automated: `cargo deny` and CodeQL on every pull request, advisories every day (each becomes an
issue), Dependabot updates, and a weekly pull request for the nixpkgs pin.

## Repository settings

The workflows depend on these and cannot set them:

- Private vulnerability reporting, Dependabot alerts and security updates, secret scanning with
  push protection. CodeQL default setup stays off, as `codeql.yml` is the advanced one.
- Rules for `main`: pull requests only, squashed or merged, no force push, required checks
  `check`, `deny`, `workflows`, `conformance-passed`, `analyze (rust)`, `analyze (actions)`.
- Rules for tags `v*`: never moved or deleted. Releases are immutable.
- Actions secret `RELEASE_PLEASE_TOKEN`: a fine-grained token with write access to contents and
  pull requests. Without it the release and nixpkgs pull requests start no checks.
- Scheduled workflows stop after 60 days without activity in the repository; enable them again
  under Actions.
