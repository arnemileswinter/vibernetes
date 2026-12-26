# Security

The threat model and the defaults are in [architecture.md § Security model](architecture.md#security-model). Only the latest release receives fixes.

## Vulnerability response

1. **Intake.** Reports arrive through GitHub private vulnerability reporting ([SECURITY.md](../SECURITY.md)).
2. **Triage.** A maintainer confirms the report in the draft security advisory and sets severity and affected versions.
3. **Fix.** The fix lands on `main` as `fix(scope): ...`; for an embargoed issue it is prepared in the advisory's private fork.
4. **Release.** The maintainer merges the release-please pull request, and the fixed version is installed from the flake. The release workflow, which does not run yet, publishes binaries, SBOMs, the systemd unit, `SHA256SUMS` and attestations.
5. **Disclosure.** The maintainer requests a CVE from GitHub (the CNA) in the advisory and publishes it with the release.

Automated:

- Every pull request: `cargo deny check bans licenses sources`, actionlint, zizmor, CodeQL (Rust, Actions).
- Daily and on every `Cargo.lock` change on `main`: `cargo deny check advisories`. Each finding gets one issue labelled `security` and `advisory`, closed again when the finding is gone.
- Dependabot: security updates as they appear; weekly version updates grouped as cargo patch, cargo minor and actions, after a 7-day cooldown. Patch updates and security updates merge themselves once CI is green; the rest waits for a maintainer.
- Weekly: a pull request moving the nixpkgs pin to the head of its channel.
- Merged `fix(deps)` commits appear in the release pull request.

Needs a human: triage, minor and major updates, the nixpkgs pull request, merging the release pull request, publishing the advisory. To release dependency fixes without a human, enable auto-merge on the release pull request; this is off.

Verify a file that the release workflow published: `gh attestation verify <file> --repo <owner>/vibernetes`.

## Administrator requests under load

Requests of the group `vibernetes:cluster-admins` are exempt from API Priority and Fairness (FlowSchema `vibernetes-cluster-admins`), as upstream exempts `system:masters`: an administrator is never queued or refused, and a leaked administrator credential is not slowed either.

## What pods reach on nodes

The consensus port of a server and the tunnel port of a node are closed to pods
at the numbers those machines name, not only at the defaults: every server
keeps its consensus port and its addresses in the ConfigMap
`kube-system/vibernetes-control-ports`, every node its tunnel endpoint in an
annotation of its Node, and each node closes those address and port pairs. A
node gives no pod a network before it has read them. The entry of a server
goes when its lease in the `kubernetes` Service does: the remaining servers
remove it.

The node agent's own nftables rules decide this, on every node and for IPv4 and IPv6 alike, whatever the host firewall allows:

- **Kubelet (10250), consensus port (6444) and WireGuard port (51820):** dropped from pods towards every node of the cluster — on the pod's own node where the packet arrives, towards other nodes where it leaves the pod, before it takes the node's address. A Service or EndpointSlice that points at such a port is caught too.
- **Kubelet for metrics collectors in pods:** `--allow-pods-to-kubelet` on a node (NixOS: `podsReachKubelet`) leaves 10250 open to that node's pods. The kubelet's authentication and authorization are then the only protection of that port. The built-in resource metrics do not need it: the server process reads the kubelets from the host.
- **Tokens on the kubelet port:** a caller of 10250 needs a certificate of the client CA; the TLS handshake fails without one. `--kubelet-token-auth` on a node (NixOS: `kubeletTokenAuth`) also lets callers without a certificate in with a bearer token the API server accepts, as upstream does by default. The node asks the API server whose the token is (TokenReview, a good one is remembered for two minutes) and whether that user may do what it asks (SubjectAccessReview on `nodes/<subresource>`). A request without a good token is answered 401 and its connection closed. The flag opens the handshake to everyone who reaches the port and hands the node every token sent to it.
- **The API (6443):** reachable from pods; it authenticates and authorizes every request.
- **Pods in the host network** are the node and are not filtered.
- A pod sends only from the addresses assigned to it; anything else is dropped at its interface.
- **With `--disable-pod-network`** the last point is up to the CNI plugin in use, and pods are told by a source address in `--cluster-cidr` alone. A forged address passes the rules above unless the plugin drops it; 10250 and the consensus port authenticate every caller all the same ([install.md § Another pod network](install.md#another-pod-network)).

## What a node can read

To enforce NetworkPolicy a node lists the pods, namespaces and policies of the
whole cluster, and every node holds the mesh's preshared key. Of pods it does
not run the API server shows a node only what policies match on: name,
namespace, labels, node, host-network flag, container names and ports, phase
and addresses. Whole pods it gets only from a list or watch selecting
`spec.nodeName=<itself>`, or by name when the pod is bound to it. Secrets and
ConfigMaps stay limited to the node's own pods. Namespaces and NetworkPolicies
a compromised node reads in full.

## Identities inside the server

The control loops and the server's own parts call the API in process. Each call is authorized for the identity of its caller like a request over HTTP, and admission sees that identity.

| Who | Identity | Allowed by |
|---|---|---|
| Each controller | `system:serviceaccount:kube-system:<controller>`, upstream's names | upstream's `system:controller:<controller>` ClusterRole |
| Controller manager itself: informers, events, token Secrets | user `system:kube-controller-manager` | upstream's ClusterRole of that name |
| Scheduler | user `system:kube-scheduler` | upstream's `system:kube-scheduler` and `system:volume-scheduler` |
| `kubernetes` Service reconciler | user `system:apiserver` | Roles `vibernetes:kubernetes-service` in `default` and `kube-system` |
| Join token of `--token-file` | user `vibernetes:join-token` | Role `vibernetes:join-token` in `kube-system` |
| Cluster DNS addon and node settings | user `vibernetes:addons` | ClusterRole and Role `vibernetes:addons`: its workload objects by name, no RBAC objects |
| Manifests of the server's directory | user `vibernetes:manifests` | ClusterRoleBinding `vibernetes:manifests` to `cluster-admin`, removed at start with `--disable-manifests` |
| A server's own node agent | `system:node:<name>`, once the name is the server's ([Node identity](#node-identity)) | node authorizer, as any node |
| Service proxy and pod network of that node | `system:node-network:<name>` | ClusterRole `vibernetes:node-network`, Roles `vibernetes:mesh-secret` and `vibernetes:control-ports` in `kube-system` |

- **Beyond upstream.** Where a controller here uses a verb upstream's role lacks, the rule is in a ClusterRole `vibernetes:controller:<name>`: approving kubelet serving certificates, `patch` on Deployments, `get` on Pods for the workload controllers and pod garbage collection, `patch` on PersistentVolumeClaims for StatefulSets.
- **Extension API servers.** A controller reaches what they serve through this server's HTTP endpoint with a ten-minute token of its service account, which the controller manager requests and renews. No client certificate is issued for control loops.
- **Fixed names.** The server parts change only objects of fixed names. The ConfigMaps they keep state in (`vibernetes-control-ports`, `vibernetes-token-file`) are created empty at bootstrap, so none of them may create ConfigMaps. The join token part may create Secrets in `kube-system` and change none; a token Secret that already exists stays as it is.
- **Manifests.** Who can write into a directory of [manifests](install.md#manifests) is a cluster administrator. The server refuses a directory or file that belongs to anyone but root or its own user, or that group or others can write; it checks the file it has open, also behind a link. What a file created is recorded on the server and not in the cluster, so writing to the API makes the server delete nothing.
- **`system:masters` in process.** Only the API server's own loopback has it, as upstream: the bootstrap that writes the namespaces, the default policy and the ConfigMaps above at each start, the registration and status of APIServices, and the aggregation layer's discovery and availability requests to extension API servers.
- **Tokens kept in Secrets.** A token without expiry counts only while its Secret holds exactly that token. Its use is named in the audit record; deleting the Secret revokes it.

What CoreDNS reads (`system:coredns` and its binding) is part of the default policy only while the server deploys the addon; with `--disable-coredns` the server removes both at start, unless they are not the policy's own or are annotated as below.

All of these roles are objects of the default policy: visible with `kubectl get clusterroles,roles -A`, restored at each start unless annotated `rbac.authorization.kubernetes.io/autoupdate: "false"`.

## Node join tokens

A node joins with a bearer token that may do one thing: ask for the first
client certificate of a node. It lets nobody join as a server, read an object
or take over the name of a node that has joined.

A token can be for certain nodes only: `token create --node-name=<name>`, or
`node=<name>[,<name>...]` after the token in a token file. A machine that asks
with it for another name is denied (`NodeNameNotAllowed`). A standing token has
to say which nodes it is for; one for any name is written `node=*`. A token
without a limit gives whoever has it every name nobody has joined under yet.

| | Short-lived (the default) | Standing (`--agent-token-file`) |
|---|---|---|
| Made by | `vibernetes token create`, or `--token-file` for a day | the operator, outside the cluster |
| Good for | 24 hours unless told otherwise | as long as the servers' file holds it, or until `--agent-token-expires` |
| Kept | as a Secret in `kube-system`, as upstream | as a SHA-384 digest, in the state for good and in the memory of a server |
| Withdrawn by | `vibernetes token delete`, or its end | removing it from the file on every server |

Whoever obtains a standing token can join under a name it is for, if no machine
has, at any later time, and a machine that is a node runs pods and is given the
Secrets of those pods. It lies on every host that has it, for as long as it is
good. Give every host a token for its own name: once that host has joined, the
token is worth nothing to anybody else. Use
short-lived tokens unless hosts are declared before the cluster exists;
otherwise set an end, exchange the token regularly and when a host is lost, and
look at `kubectl get nodes` for names that are not yours.

The strength of any token is that it was drawn at random. `vibernetes token
generate` and `token create` do that. A server refuses to start with a token
that is evidently made up (few different characters, a repeated part, a run such
as `0123456789abcdef`); it cannot recognise every guessable one.

An address may present 20 wrong secrets for a join token, then one every two
seconds. Beyond that its requests with that token are answered with 429 before
the secret is looked at, a right one included; an agent waits and tries again.
Other tokens from the same address are not affected, and what names no token of
the cluster is refused and not counted. An IPv6 network of 64 bits counts as one
address. Client certificates and service account tokens are not affected.

The file of `--server-ca-file` holds the key of the server authority. Whoever
has it can pass for the API server to every node and client.

## Users and permissions from other systems

None of this is on unless configured
([install.md](install.md#users-and-permissions-from-other-systems)).

- **Tokens of other issuers.** Issuer and audience are matched exactly. The
  signature algorithm has to be an allowed one and fit the type of the
  issuer's key; symmetric algorithms and `none` do not exist. `exp` gets no
  leeway, `nbf` five minutes. A token whose user name or group starts with
  `system:` or `vibernetes:` is refused as a whole, whether claims, prefixes or
  expressions make it so; upstream leaves that to the validation rules.
- **Withdrawn keys.** The keys of a configured issuer are fetched every ten
  minutes, and earlier for a token none of them verifies. While the issuer
  cannot be reached the last ones stay good, for as long as that lasts, also
  when its `discoveryURL` or `certificateAuthority` was changed meanwhile. To
  drop them at once, take the issuer out of the file. A changed `url` makes it
  another issuer, without any keys at first. The keys of an issuer that only the
  source of a claim named are dropped after ten minutes.
- **Changed rules.** New audiences, rules and mappings of an issuer
  replace the old ones as soon as the file is read again, whether or not the
  issuer can be reached.
- **Groups from elsewhere.** A verified token can name a source for its groups
  instead of holding them. The source and its issuer must not be on this
  machine, at a link-local address or in the Service and pod ranges, unless
  the configuration names that host as an issuer or its `discoveryURL`.
  Addresses of nodes other than this server's are not known here and not
  refused.
- **A token webhook** is trusted like the client CA: it may name any user and
  group, `system:masters` among them, as upstream. An answer holds for the
  cache time, so a revoked token works that much longer.
- **What a token webhook sees.** Upstream sends it every token that no
  authenticator before it accepted. Here one that names this cluster or a
  configured issuer as its issuer, and one with the form of a bootstrap token,
  is never sent to it, also when it is refused.
- **An authorization file** replaces the chain Node, RBAC. A webhook in it can
  allow what RBAC does not, and with `failurePolicy: NoOpinion` its failure
  passes the decision on to the next authorizer. That a webhook was not asked
  because too many calls are waiting is no such failure: the request is denied.
  Whoever is refused, or asks with an access review (`evaluationError`), is told
  which authorizer failed; why is in the server's log only, where upstream
  passes the error on.
  `system:masters` stays ahead of every configured authorizer. Reloading cannot
  take `Node` or `RBAC` out.
- Webhooks and issuers are reached over TLS 1.3 only, and redirects are not
  followed.

## Node identity

A node name belongs to the machine that joined under it first. The first client
certificate issued for `system:node:<name>` records the SHA-384 of its key, and
from then on:

- The API server takes a certificate of `system:node:<name>` or
  `system:node-network:<name>` only for a recorded key, and sends nothing to a
  kubelet that serves with another one. That of a server's own node is the key
  the server made at its last start and recorded with its name. A certificate alone, whoever signed
  it, is not enough.
- Only the node itself, with a certificate that is taken, adds a key: that is
  its renewal. The same key may ask again through a join token, as a node does
  whose certificate has expired.
- Any other key is denied, with a join token or by hand: condition `Denied`
  with reason `NodeKeyMismatch`, a Warning event on the
  CertificateSigningRequest, a warning in the log of the leading server, and
  exit code 3 with the reason at the machine that asked.

Look into such a denial. It is a machine that was set up anew under its old name,
or somebody with a join token.

`vibernetes node list` prints the names, `node revoke <name>` takes one from its
machine, `node allow <name>` gives it to the machine that joins next. The
records are part of the replicated state and of a snapshot, and are no objects
of the API: no role and no node reads or changes them. When a server cannot read
a record it takes no certificate of that node; the other nodes are served as before.

A server claims the name of its own machine at every start, before it serves the
API, with everything it is reached under, and looks every minute whether it still
has it. While it is a member of the control plane, `node revoke` and `node allow`
of its name are refused. A server that is started with another `--node-name`
gives its former name up: while the Node of that name exists nobody joins under
it (`NodeExists`), and a name the server had from `node allow` is revoked. No
machine joins under the name (`NodeIsServer`), on whichever server, and no node
gets a serving certificate for any of the names and addresses. If another machine
has joined under the name before the server's first start, the control plane runs
and the server is no node: it warns every five minutes until
`vibernetes node allow <name>` gives it the name. Of two servers started under one name the second is no node: give it
a `--node-name` of its own. A server that cannot ask, because no leader is there,
goes by the last answer; without one it is the node. Join a server before anybody
has a token that is good for its name.

The name of a node that has not joined yet is free. Whoever has a token that is
good for it can take it first, and the real machine is then denied. A token
limited to the node's own name leaves only the holder of that one token able to.
With tokens for any name at most 256 machines join under new names in a day
(`TooManyNewNodes`): `node allow <name>` lets a further one in. A name nothing is
left of, no Node and no valid certificate, is dropped and free again.

Deleting a Node object takes nothing from a node: it registers again, as
upstream.

## Node serving certificates

A node's serving certificate (`kubernetes.io/kubelet-serving`) is approved
without an administrator when the node itself asks, for its own name and for
the addresses on its Node object. Those addresses are the node's own report:
nothing checks that the node is reachable at them. What is checked is that
each is a plain host name in lower case or an IP address, never a wildcard, and
that none is the name or an address of another Node, of the API server or of
any server of the control plane. An address in the node's last serving
certificate stays its own when another Node reports it too: the node that came
first renews, the other gets no certificate for it. A
compromised node can therefore obtain a certificate for an address no other
node has reported, and for no other node's name. Every address family the node
reports is covered. Requests for this signer from anyone else wait for
`kubectl certificate approve`.

## When a node, a token or a server is stolen

**A node.** Its disk holds its keys, the certificates and the Secrets and
ConfigMaps its pods mounted; the machine can act as `system:node:<name>` and as
its pods, on any server: it reads the Secrets of pods bound to it and what
[every node can read](#what-a-node-can-read). It cannot certify itself for
another node, pass for the API server or read Secrets of other nodes' pods.

1. `vibernetes node revoke <name>` on any server. Within seconds no server takes
   the node's certificates or the tokens of its pods, its open watches and
   streams end, no exec, log or proxy request goes to it, and it gets no
   certificate with any token. This holds after restarts and on every server.
2. `kubectl delete node <name>`: its pods are replaced elsewhere. What runs on
   the machine goes on running there until it is switched off.
3. Remove the join token that was on it (`vibernetes token delete <id>`, or its
   line in the `--agent-token-file`) if it was good for other names.
4. Replace what its pods had: the contents of their Secrets, and long-lived
   token Secrets of their service accounts. Look at the audit log for what
   `system:node:<name>` did.
5. If the cluster has extension API servers, look at what they let a node do, or
   take the node's rights there away. They verify client certificates themselves
   with the client authority from `kube-system/extension-apiserver-authentication`,
   know nothing of the records of node names, and take a revoked node's certificate
   on a direct connection until it expires. Only
   [replacing the client authority](operations.md#replacing-an-authority) ends it
   sooner. Requests that come through the API server are refused there.
6. Every node holds the mesh's preshared key, and a revoked node is out of the
   mesh once its Node object is deleted.

A machine that comes back under the name joins after `vibernetes node allow
<name>`. The keys the old one had stay worthless unless it asks first with a
join token: remove its token before.

A revocation is a write and reaches a server with the state. A server that is cut
off from the others at that moment does not hear of it: it answers no read of
current state and no write, but takes the node's certificates for watches, cached
reads, logs and exec until it is connected again. Its `/readyz` fails. When a
node is revoked because it was stolen, check `/readyz` of every server, and stop
one that is cut off.

**A join token.** Whoever has it can join under the names it is for that nobody
has joined under. It takes no name from a node or a server and reads nothing. Withdraw
it, then compare `vibernetes node list` with your machines: `node revoke` what
is not yours, and `node allow` the name for the machine it belongs to. Requests
that were denied show in `kubectl get events` and `kubectl get csr`.

**A server.** Its disk holds the keys of every authority, so whoever has it can
make an administrator's certificate; no record of node names helps against
that. Follow [Removing a control-plane server](#removing-a-control-plane-server)
to the end, new keys included. The names of the nodes are open again
afterwards, those that were revoked stay revoked.

## Certificate authorities

The server CA signs the API server's certificate and nothing else: no request
of the certificates API reaches it, whoever approves it. The kubelet CA signs
what the nodes serve, the client CA every client certificate. Clients and nodes
verify the API server with the first, the API server verifies kubelets with
the second and clients with the third, and none is trusted in another's role:
a node's serving certificate, whatever names it holds, is nothing a client
takes for the API server, and never authenticates to it. A certificate counts
only for a usage it names, so one without `client auth` is no client
certificate even from the client CA, and the signers refuse a request that
names both usages or neither.

A node pins the server CA when it joins. The client CA it learns from the API
server, over that verified connection; both are published as
ClusterTrustBundles (`kubernetes.io:kube-apiserver-serving:authorities`,
`vibernetes.io:kube-apiserver-client:authorities`), and a node reads them once
after every start; until a server answers it goes on with the copies it kept.
The kubelet CA is published beside them
(`kubernetes.io:kubelet-serving:authorities`) for collectors that read kubelets
themselves. Whoever may write these objects (update on
`clustertrustbundles` and `attest` on their signer) decides whom nodes trust.

A data directory with a single `pki/ca.key` is from before the split and is
refused at start; the cluster is set up anew.

## Rotation

Every key, certificate and sealed value names its algorithm and key, and verification accepts sets (see [architecture.md § Cryptography](architecture.md#cryptography)).

- **Key or CA:** add the new one to the set, issue and seal with it, let old artefacts expire or be resealed on write, remove the old one. For the server, kubelet, client and front-proxy CA this is `vibernetes certificate rotate-ca` ([operations.md § Replacing an authority](operations.md#replacing-an-authority)).
- **Keys of an EncryptionConfiguration:** the first provider of a resource seals, all of them open. A KMS v2 plugin wraps a data key for each key of its service; the wrapped key travels in the envelope, and the plugin sees neither names nor values. What was sealed before a key was exchanged is sealed anew when it is next written, or all of it by a StorageVersionMigration ([operations.md § Encryption at rest](operations.md#encryption-at-rest)).
- **Algorithm:** add its identifier and implementation in `v8s-crypto`, then rotate as for a key. No other crate changes.
- **Provider or library:** swap it inside `v8s-crypto` and adjust the wrappers in `deny.toml`.

## Removing a control-plane server

`vibernetes member remove <id>` ends the server's part in the control plane: the other servers close its connections and
refuse its certificate, because its id is no longer in the configuration. Ids are random and never reused. Every server
that a join token let in and that is not a member yet loses that at the same time, and every one-time token that waits to
be used ends, because the removed one may have made it: make a new one for a server that is to join.

Cut a server that is not trusted any more off the network of the servers first, port 6444 both ways, and keep it cut off
until every other server names the same members. Only the leader can record a removal, and a compromised leader need not
hand over: cut off, it stops leading within seconds and the others elect another.

A server that was compromised could also add a member itself for as long as it was one. After the removal compare
`vibernetes member list` with your servers, address and key, and remove what is not yours: a member that stays holds
every key.

Where the servers have a standing join token, replace its file on the servers that stay, and only then remove the member:
with the old file it is let in again as a new one.

Every control-plane server has one key of its own for the other servers (`peer/server.key`), made on that server when it
founds or joins the cluster and sent nowhere. The agreed configuration holds, for each member, the SHA-384 of that key's
public half. A server accepts a connection under a member's id, and connects to a member, only when the certificate is for
the pinned key; certificates are renewed over the same key. A server whose key is lost or must change is removed and joins
anew, under a new id.

Removal rotates nothing. The removed server's disk still holds what every control-plane server holds: the key of the peer
authority, the keys of the cluster authorities, the service-account signing key and the sealing key. The peer authority's
key gets it nowhere among the servers: a certificate it makes for a member's id is for a key that member is not pinned to,
and its own id and key are in no configuration any more. With the cluster authority's key it can certify any API client.
Wipe the disk when the server is taken out in trusted hands.

When the disk is not in trusted hands (theft, compromise), every one of those keys is replaced together. The control plane
stops for it:

0. Make every credential anew that the servers were given in files: the standing `--join-token-file`, the
   `--agent-token-file` and `--token-file`, and the `--server-ca-file`, or leave that flag out. The lost server has the old
   ones: with the server authority in `--server-ca-file` it would still pass for the API server, and with a token join the
   new control plane. Put the new files on the hosts only when all servers are stopped (step 2): a server that runs takes
   them into use, and they are then retired with the old ones. Agents that join get the new token and the new hash.
1. `vibernetes snapshot save <file>` on a remaining server; keep a copy of its `sealing.key`.
2. Stop all servers and put the new files of step 0 in place on every host. On the server to start from, empty the data
   directory.
3. `vibernetes snapshot restore <file> --data-dir=<dir> --new-keys --sealing-key=<the copy> --cluster-init --node-ip=<ip>`
   (a single server: without `--cluster-init` and `--node-ip`). The directory must hold no key, `pki/` or `peer/`.
   It checks the
   snapshot against the old sealing key, makes a new sealing key, seals every sealed value with it, and founds a new control
   plane with a new peer authority and a new key of this server. The first start makes the cluster authorities and the service-account
   signing key anew. The old sealing key opens nothing in the restored state.
   The restored state holds no token a node or a server could join with (`vibernetes token create`, `vibernetes member
   token`).
   It lists in `pki/retired` the digests of the server authorities and of the tokens from files that the old control plane
   had in use, the kubelet authority among them. Every server of the new one has that list, refuses what is in it and names the file to replace. A file that
   was handed out and never used is not in the list, nor is anything in a snapshot of a version that kept no such digests.
   The state can name at most 4096, those recorded first: the restore warns when the lost server had added more.
4. Start the server, then join the other servers anew from empty data directories, each with its own token
   (`vibernetes member token`).

   The removed server's node name stays its own until `vibernetes node allow <name>` frees it, for a machine that takes its
   place as an agent; a new server under the same name claims it by itself.

What follows from new keys: every node joins again under its name (its certificate and the authority it pinned are of the old
cluster; the restore opens the names, except those that were revoked), with an empty `<data-dir>/agent`,
kubeconfigs are issued again, and service account tokens signed with the old key are refused until pods have new ones.

What is not replaced: the contents of the state. The removed server held a copy of it and the key to its Secrets, so every
credential stored there (registry and application passwords, keys in Secrets) is known to it and is
changed by its owner. Objects that embed the old authority (kubeconfigs in Secrets, `caBundle` fields) keep it until
rewritten. There is no replacement of these keys in a running control plane.

Nor is anything taken out that was put into the state. Whoever had a server could write every object and every record, and a
restore with new keys brings them back. Restore a snapshot from before the compromise if there is one. Otherwise look,
before the nodes and the other servers join, for what is not yours:

- ClusterRoleBindings and RoleBindings, above all to `cluster-admin`, and ClusterRoles with `*`, `escalate`, `bind` or
  `impersonate`;
- ValidatingWebhookConfigurations and MutatingWebhookConfigurations, conversion webhooks of CustomResourceDefinitions,
  APIServices and admission policies: they see or change what others write;
- workloads, above all DaemonSets, CronJobs and pods with `hostPath`, `hostNetwork` or `privileged`: they
  run as soon as nodes join;
- ServiceAccounts nobody uses and Secrets of the type `kubernetes.io/service-account-token`;
- ClusterTrustBundles, which tell nodes and pods whom to trust;
- `vibernetes node list`: names of servers and nodes that do not exist, and those marked `unreadable`.

## Join tokens

`vibernetes member token` prints a token and keeps nothing of it on the server but the SHA-384 of its secret, in the
replicated state, with the time it stops being good (one hour). The token names the authority the new server is to trust
and the pinned keys of the servers that were members when it was made; the new server shows the secret to one of those and
to nobody else. Using the token deletes the digest and records the new server's id and key pin in one commit, so a token
lets in one server, through any of the servers it names. At most 16 tokens wait at a time. No server takes a token that
says it is good for longer than an hour from now. Removing a server ends every token that waits. A snapshot holds the
digests that waited when it was taken, also of tokens that were used or ended since: no restore brings them back. A
control plane restored with `--cluster-init` ends them at its first start, and lets no server in until that is done. The
bootstrap tokens agents join with (`vibernetes token create`) are Secrets and come back with an ordinary restore as they
were, with `--new-keys` not at all.

A standing token (`vibernetes member standing-token`, the same `--join-token-file` on every server) is for hosts declared
before the control plane exists. Both servers prove over the TLS connection that they hold its 256-bit secret, bound to
that one connection (RFC 8446 exporter, HMAC-SHA-384), and neither shows it. The token is all they prove: whoever holds it
can also answer a new server in the cluster's place and hand it keys of their own. A new server that is started with
`--server-ca-file` as well refuses that before it writes anything it was sent: only the cluster has the key of that
authority. Two clusters never share a standing token: each would take the other's servers. The difference to a token of `member token`:

| | One-time (the default) | Standing |
|---|---|---|
| Lets in | one server, within an hour | any number, for as long as a member's file holds it |
| Lies | in one file until it is used | on every server, for good |
| Kept in the cluster | as a digest | as a digest, for good, to refuse it after a loss |
| Whoever obtains it | has nothing once it is spent | can make a server of the control plane of any machine that reaches port 6444, and receives every authority's key and the sealing key |
| Before `member remove` | nothing to do | replace the file on the servers that stay: the removed one has it |

A standing server token and a standing node token are separate credentials: neither is accepted for the other, and they do
not belong in the same place.

## Containers that write to the node's directories

A container with a `hostPath` volume on `/var/lib/kubelet` or `/var/log` can put
symbolic links there. The node follows none below its own directories when it
deletes, unmounts, creates, writes its state and records or reads logs, and
only those links in their place that were there when the agent started
([install.md](install.md#data-directories)). Behind such a link it deletes only
what is named with a UUID or the hash of a static pod. Mount helpers, CSI
drivers and the container runtime get paths, and the node reads its state, the
records of CSI and SAN volumes, the size of a memory volume and termination
messages by path too, as the kubelet does upstream. The path of a local volume
is the administrator's: the directory a link there leads to is given to the
pod's `fsGroup`. Give such a volume only to workloads you trust with the machine: one
that runs as root with write access to `/var/lib/kubelet` is as good as root on
the node.

## The systemd unit

The NixOS module and `dist/vibernetes.service` run the binary as root with
these limits:

| Limit | On a node | On a server with `--disable-agent` |
| --- | --- | --- |
| Capabilities | `CAP_SYS_ADMIN` (mounts), `CAP_NET_ADMIN` (pod network, nftables), `CAP_NET_BIND_SERVICE`, `CAP_CHOWN`, `CAP_FOWNER`, `CAP_FSETID` and `CAP_DAC_OVERRIDE` (volume files) | `CAP_NET_BIND_SERVICE` |
| System calls | systemd's `@system-service` and `@mount`; no kernel modules, no `bpf`, no `ptrace`, no clock, no reboot | `@system-service` without `@privileged` and `@resources` |
| Socket families | Unix, IPv4, IPv6, netlink | the same |
| Filesystem | the host's | read-only but for the data directory and the snapshot directory; no `/home`, no `/dev` beyond the pseudo devices, own `/tmp` |
| Kernel settings, cgroups, other processes | reachable | read-only, read-only, hidden |
| Devices | the host's; before systemd 252 the pseudo devices only ([install.md](install.md#systemd-before-253)) | the pseudo devices |
| Kernel log | read, through a file that systemd opens; no `CAP_SYSLOG` | hidden |
| Sockets of containerd, D-Bus and systemd | reachable | hidden |

Both: no new privileges, no new namespaces, no memory both writable and
executable, no realtime scheduling, native system calls only.

On a node these limits stop mistakes and simple exploits, not somebody who has
taken over the process: `CAP_SYS_ADMIN` and containerd's socket are each as good
as root on the machine, and a kubelet can do without neither. A server that is
to be kept apart from pods runs with `--disable-agent`. It stays root without
capabilities, not a user of its own, as the commands that work on a stopped
server's data directory run as root and leave files behind that it must read.

## Control sockets

`vibernetes member`, `vibernetes node` and `vibernetes snapshot save` reach the running server through Unix sockets under `control/` in the
data directory. The directory is 0700 and the sockets 0600, of the user the server runs as; the server does not start them
on a directory that is another user's or open to others. On every connection it asks the kernel who connected and answers
only that user and root.

## Damaged files

A server refuses to start on a damaged log or state file rather than open it short of its last commit: a replicated
server that came back one commit short would take back a vote or an entry the others rely on, a single server an
acknowledged write. The operator's path is in [operations.md § Damaged files](operations.md#damaged-files): remove and
rejoin a replicated server, restore a single one from a snapshot.


The workflows depend on these and cannot set them:

- Code security: private vulnerability reporting, Dependabot alerts, Dependabot security updates, grouped security updates, secret scanning with push protection. CodeQL default setup stays off (`codeql.yml` is the advanced setup).
- Branch protection on `main`: required status checks `check`, `deny`, `workflows`, `analyze (rust)`, `analyze (actions)`; linear history. Without required checks auto-merge has nothing to wait for.
- General: allow auto-merge; allow squash merging; delete head branches. Immutable releases stay off: assets are attached after release-please creates the release.
- Secret `RELEASE_PLEASE_TOKEN`, as an Actions secret: a GitHub App installation token or fine-grained token with contents and pull-requests write. Pull requests opened with the default workflow token do not start CI; with this secret the release and nixpkgs pull requests do. Without it, close and reopen such a pull request to run CI.
- Scheduled workflows stop after 60 days without repository activity; re-enable them under Actions.
