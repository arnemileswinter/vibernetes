# Architecture

Vibernetes is one binary that is a complete Kubernetes: API server, datastore, controllers, scheduler, node agent and service proxy. It targets Kubernetes v1.38 conformance on very small machines. Priorities, in order: conformance, security, memory, simplicity.

## Budget

The control plane (role `server`, including its own node agent) stays under 300 MB RSS on a 2-core, 2 GB x86-64 machine with no x86-64-v2 instructions and slow flash. An agent-only node stays under 100 MB on a 1 GB aarch64 board. Every design choice below is judged against these numbers; they are measured, not estimated.

## Process model

```
vibernetes server   control plane + node agent in one process
vibernetes agent    node agent + service proxy, joins a server
```

Inside `server` all components share one object cache and call each other in-process. There are no informers over HTTP and no per-component caches.

A control plane is one server or an odd number of replicated servers. Replication happens in the store and nowhere else: the server that holds store leadership runs the controllers and the scheduler, so there is no separate leader election. Every server serves the API; a follower forwards writes to the leader and answers a read that asks for current state only after consensus confirmed that its own state is current.

```
            HTTP/2 + TLS                     in-process
 kubectl ───────────────┐          ┌──────────────────────────┐
 agents  ───────────────┤          │ controllers  scheduler   │
                        ▼          ▼            node agent    │
                  ┌──────────────────────┐                    │
                  │      apiserver       │◄───────────────────┘
                  │ authn→authz→admission│
                  │       registry       │
                  └──────────┬───────────┘
                             ▼
                  ┌──────────────────────┐
                  │        store         │  current state on disk,
                  └──────────────────────┘  watch history in RAM
```

In-process callers use the same `registry` entry point as HTTP requests, each with an identity of its own that the cluster's policy authorizes: a controller is its service account in `kube-system`, and `docs/security.md` lists the others. Defaulting, validation and admission therefore hold for every write, whoever makes it. Nothing but the registry writes to the store.

## Crates

| Crate | Owns | Must not |
|---|---|---|
| `v8s-crypto` | Algorithm identifiers, key generation, signing and verification over key sets, certificate issuance and trust bundles, random, constant-time compare, the rustls provider and suite policy, `seal` | Do I/O or know Kubernetes |
| `v8s-store` | Revisioned key-value state, compare-and-swap, range at a revision, watch, TTL, durability classes, encryption at rest | Know what a Kubernetes object is |
| `v8s-metrics` | Metric families of `prometheus-client` with a fixed number of series, a reader of the text format | Depend on another crate of the tree |
| `v8s-heap` | Giving memory that is free inside the heaps of glibc back to the kernel; the only crate with `unsafe` | Depend on another crate of the tree |
| `v8s-consensus` | Raft over the store's log: core, driver, transport, log store | Depend on a crate of the tree other than `v8s-crypto` |
| `v8s-api` | The type system: schema tables, object metadata, validation, pruning, defaulting hooks, selectors, quantities, patch, server-side apply, JSON⇄protobuf; which connections a listener keeps | Do I/O |
| `v8s-cel` | CEL: parsing, checking, cost, evaluation | Depend on a crate of the tree other than `v8s-api` |
| `v8s-apiserver` | TLS, authn, authz, admission, registry, CRDs, aggregation, discovery, OpenAPI, watch serving, PKI | Contain controller logic |
| `v8s-client` | The `Client` trait over HTTP/2, kubeconfig, node join, certificate renewal | Depend on the apiserver crate outside tests |
| `v8s-controllers` | Built-in controllers | Touch the store directly |
| `v8s-scheduler` | Pod placement | Touch the store directly |
| `v8s-node` | CRI client, pod lifecycle, volumes, probes, node status, kubelet API, pod network | Depend on the apiserver crate |
| `v8s-proxy` | Service dataplane in nftables | Depend on the apiserver crate |
| `vibernetes` | CLI, configuration, wiring, process lifecycle; server membership and join, snapshot files, the cluster DNS addon, the manifests of the server's directory | Contain Kubernetes API logic |

`v8s-controllers`, `v8s-scheduler`, `v8s-node` and `v8s-proxy` depend on one `Client` trait defined in `v8s-api` (get, list, watch, create, update, patch, delete, subresources). The server implements it in-process over the registry; agents implement it over HTTP/2. No component can tell which one it has.

`v8s-api` logic (selectors, patch, apply, validation, quantities, transcoding) is pure: no I/O, no clock, no global state. Keep it `alloc`-only where that costs nothing.

## Source layout

- One crate per component, one module per feature. A module's top file starts with its public surface.
- A resource's behaviour lives in exactly one strategy file named after the resource. A controller lives in one file or module named after it. Admission plugins are one per file.
- There are no `utils`, `common` or `helpers` modules; a function lives with the type it serves.
- Each crate's public API is small and re-exported from `lib.rs`.
- The dependency direction is fixed and Cargo enforces it:

| Crate | Depends on |
|---|---|
| `v8s-store`, `v8s-crypto`, `v8s-api`, `v8s-metrics`, `v8s-heap` | nothing of the tree |
| `v8s-consensus` | `v8s-crypto` |
| `v8s-cel` | `v8s-api` |
| `v8s-apiserver` | `v8s-api`, `v8s-cel`, `v8s-crypto`, `v8s-metrics`, `v8s-store` |
| `v8s-client` | `v8s-api`, `v8s-crypto`, `v8s-metrics` |
| `v8s-controllers` | `v8s-api`, `v8s-metrics` |
| `v8s-scheduler` | `v8s-api`, `v8s-cel`, `v8s-metrics` |
| `v8s-proxy` | `v8s-api`, `v8s-metrics` |
| `v8s-node` | `v8s-api`, `v8s-crypto`, `v8s-metrics`, `v8s-proxy` |
| `vibernetes` | every crate above except `v8s-cel` and `v8s-metrics` |

`v8s-store`, `v8s-crypto` and `v8s-api` depend on no other crate of the tree. `v8s-metrics` is a leaf that the apiserver, the client and the component crates depend on; the three above do not, and report through plain values instead.

## Store

The store persists **current state and one revision counter**. It keeps no history on disk and never compacts.

- Every write takes the next revision. A key holds value bytes, create revision and mod revision.
- Writes are compare-and-swap on mod revision. A transaction is one or more such operations committed atomically.
- Recent events live in a bounded in-memory ring. A watch from a revision inside the ring replays from it; a revision older than the ring, or from before a restart, gets "compacted" and the client relists. The API layer maps that to HTTP 410.
- A paginated list reads from a copy-on-write snapshot pinned at the first page's revision; snapshots expire after a bound and expired continue tokens get 410 with a fresh token.
- Durability classes per key prefix: `durable` (acknowledged after fsync; writers are group-committed by one dedicated thread) and `volatile` (bounded, TTL; RAM only on a single server). Events are volatile, 32 MiB of them: what is above goes in the log as deletes of the oldest Events of the namespace that holds most. Leases are volatile, 4 MiB for each namespace except that of the nodes, and re-established after a restart that lost them.
- Which values are sealed, and with which key, is decided for every key by the rules in `v8s-apiserver`'s `encryption`: Secrets by default, whatever an EncryptionConfiguration names besides. A value is sealed with XChaCha20-Poly1305 before it reaches the log, the backend or a dump. Every replica opens it for itself, so every replica needs the keys. A sealed value nothing opens fails the start, the restore or the replica.
- A store error is returned to the caller. The process never exits because the disk was slow.
- The write path is a log: the writer turns each transaction into one self-contained, deterministic batch (keys, values, the revision it takes) and applies batches strictly in order. A single server applies its own log; replicated servers agree on the log by consensus before applying it, and a follower that applies the same batches holds the same state and emits the same watch events. Nothing outside the store depends on which of the two is in use.

The backend is one trait with two operations: load everything at start, and apply an atomic durable batch. The on-disk engine behind it is redb, one file, one fsync per commit. Without a log a commit is in two phases, so that a damaged file is refused at the next open instead of silently opened one commit short: that commit is all there is of an acknowledged write. Behind a log a commit is in one phase and without sync: a file that goes back one commit goes back with its log position, and the log is applied again from there. After a restart the store continues above every revision it handed out before, so clients relist rather than resume.

Volatile keys take revisions from the same sequence and go through the same log. A single server keeps them out of the backend, so they do not survive its restart. Replicated servers write them to the backend like every other key, so that every replica restarts with the same state. A server that joins installs a dump of all state at one revision and applies the log from there. Expiry is a delete written to the log by the leader, never a timer on each server.

Backup and restore. `vibernetes snapshot save <file> --data-dir=<dir>` asks the running server for a consistent image of
its state and writes it with a digest sealed with `sealing.key`; sealed values stay sealed, so `sealing.key` and `pki/` are
kept with the file, apart from where the file is stored. `vibernetes snapshot restore <file> --data-dir=<dir>` fills an empty
data directory that holds those keys, and refuses a file whose contents the holder of that sealing key did not write. A replicated
control plane is restored on one server with `--cluster-init --node-ip=<ip>`: that server becomes the only member of a
new cluster with the old state, and every other server joins it anew from an empty data directory.
A single server started with `--cluster-init` founds a cluster on the state it has: the log begins after the index the store
stands at, never at zero, so that a server that joins is sent the state and not only the log. The state gets a new revision
in the same write that gives the store its index, and the log gets its identity last, so an interrupted start is repeated.
A server that joins is sent an image of the state in any case, also when the log still has its first entry, and votes only
once it holds that. Every entry, every vote request and every image names the state it stands for by a digest: 16 random
bytes from founding or restoring, then the first 16 bytes of SHA-384 over the last name and the write, at every write. The
store keeps the name in the transaction that keeps its index. A follower whose name for the same entry differs from the
leader's confirms nothing of that term and keeps what it has, and so does one that knows an entry as agreed on which the
leader has in another term or lacks. What a follower cannot compare, because its log begins later, it does not confirm. A
voter refuses a candidate with another state, and a server whose store and
log differ does not start. An image is taken only from the same founding, except by a server that never held anything.
The floor of a log and an image carry where each of the last 1024 terms began. Nothing is decided by that: a server takes an
image that lacks what it holds as agreed on, and logs the names of the state it gave up and of the one it took.
A write carries the term its state was read in, and the log takes it in no other.
The log file and the snapshot file carry a format version, and a server opens only the version it writes: data of another
version is refused with a message that says so. A store file and a snapshot file are read by every later version, a log is not:
servers whose log changed its format go over by a snapshot that the old version took.

## Consensus

Replicated servers agree on the store's log with Raft, implemented in `v8s-consensus` as a pure state machine (`core`) that takes
events and returns effects, a driver (`node`) that performs the effects, and a transport (`net`) behind a trait.

- The core has no clock, no I/O and no randomness of its own, so a simulator drives it through any interleaving from a seed.
- Elections use pre-vote and check-quorum: a server that cannot reach a majority neither raises the term nor keeps leading. The
  election timeout is randomised and grows with the slowest recent disk sync, so slow flash does not cause elections.
- An entry is acknowledged once a majority holds it durably. One log sync per server covers every entry that arrived meanwhile.
  Every commit of the log file is in two phases: after a kill a damaged file is refused, never opened one commit short, which
  would take back entries, a term or a vote that other servers rely on. Every record carries its own checksum;
  the state file is written without sync and checkpointed, and a restart replays the log from the last checkpoint.
- A read that must be current passes a read barrier: the leader confirms its leadership with a majority and the server waits until
  it applied everything committed before. There are no leases; a server whose clock runs wrong cannot serve a stale read.
- Membership changes one server at a time: a new server receives the state as a learner and becomes a voter once it has caught
  up. A leader that is told to stop hands the lead over first. Messages, snapshot chunks, queues and the in-memory log tail
  are bounded in bytes.
- Servers speak to each other on a port of their own (6444) over TLS 1.3 with certificates of an authority that signs nothing but
  control-plane servers. A certificate the API accepts does not open this port, and neither does a certificate of that
  authority alone: a server is heard, and spoken to, only while the agreed configuration lists its id as voter or learner
  and the certificate is for the key the configuration pins for that id. Every server holds the authority's key; none holds
  another's own key. A removed server's connections are closed and its questions refused from the moment the removal is
  known, before anything they carry is read. The configuration keeps the ids of removed servers for good, and no server is
  given one of them again. A server that was away while the configuration changed may not know the one that leads now: it
  asks the members it knows, and one of them has a word for a server if the majority confirms the membership, or if it
  has heard of no leader for longer than an election takes and its own configuration lists the server. That word opens the
  stream of the protocol's messages and nothing else, and does not count for a server whose removal the listener holds
  unless the majority confirms it. A new server presents a join token: the secret it proves, the authority it trusts and the pinned keys of the
  members it may show the secret to, so it trusts nothing on first contact. A token lets one server in within an hour
  (`vibernetes member token`); the server that takes it accepts the newcomer's request to be added, with the key the
  newcomer named, and passes it to the leader. The newcomer receives the cluster's authorities, the sealing key and the
  current configuration over that connection; the keys never enter the log, and of a token the replicated state holds
  only a digest. Servers declared before the cluster exists share a standing token instead (`vibernetes member
  standing-token`), which both sides prove to hold without sending it.
- A server takes an image of the state from a leader only up to a bound (8 GiB), told its length first, and stages it in a
  file of its data directory until it is whole. It then goes from that file into the state file entry by entry, in one
  transaction. Reads go on from the old state until that is durable, so in memory the old state and the new one overlap:
  values that are the same in both are kept once.
- A worker that is behind (a slow disk, a state machine that is applying) is no fault: the driver hands it work as it has
  room, takes on nothing new meanwhile and answers callers with "busy", so what waits stays bounded and followers that fall
  behind catch up. A member fails for good only on an error from its log store or state machine or when one of its tasks
  or its log thread ends; the process then exits and is started again.
- The listener keeps half of its handshake places for the addresses of members; all other addresses share the rest, four at
  most each (an IPv6 network of 64 bits counts as one), and a connection has three seconds to prove who it is. After that
  every member has places of its own, and all who are none share 16, four at most each. Writes a follower passes to the leader travel on
  connections that are kept open.
- Node and cluster identifiers are random and never reused. Log and state file carry them; a server refuses a peer of another
  cluster and a file of another server.

What the tests establish is in `docs/testing.md` § Consensus.

## Type system

One mechanism describes every resource, built-in or custom: a **schema table**.

- Built-in tables are generated at build time from the vendored upstream v1.38 OpenAPI v3 documents and `generated.proto` files into compact static data. A CustomResourceDefinition produces the same structure at run time.
- A table drives: strict decoding, pruning of unknown fields, structural validation, list-type and map-key semantics for server-side apply, merge keys for strategic merge patch, JSON⇄protobuf transcoding, and published OpenAPI and discovery.
- Behaviour that upstream expresses in code rather than schema (defaulting, semantic validation, update rules, status and scale subresources, selectable fields, table columns) is a per-resource `Strategy`. A resource without special behaviour needs no code at all.
- Objects on the request path are a dynamic value. Controllers, scheduler and node agent decode the typed view they need, when they need it.

The registry is generic over tables and strategies. Adding a resource means adding schema input and, only if it has behaviour, a strategy.

## Memory rules

1. Objects at rest are canonical JSON bytes plus extracted metadata (namespace, name, UID, labels, selectable fields, owner references, deletion state). GET returns stored bytes. LIST streams stored bytes. Selectors run on the extracted metadata.
2. A watch event is allocated once and shared by reference with every watcher. Each wire encoding of an event is produced at most once. Watcher queues are bounded; a watcher that falls behind is closed.
3. Decoding happens for writes, conversion, table output and protobuf responses, and nowhere else.
4. Discovery and OpenAPI documents are precomputed, compressed, and invalidated only by CRD and APIService changes.
5. Every queue, cache, buffer and connection count has a bound stated in code.
6. Tokio: a small fixed worker count, one OS thread for the store writer, one for the renewal of the node's lease, a capped blocking pool.

## Security model

- TLS 1.3 only (rustls; no OpenSSL). ChaCha20-Poly1305 is preferred because target CPUs have no AES acceleration. Key exchange prefers the hybrid X25519MLKEM768, then X25519, then secp384r1. The only plaintext listeners are the health-check node ports of Services, the health endpoint of the service proxy, on loopback unless `--proxy-healthz-bind-address` says otherwise, and, on request, `/healthz` of the node agent on 127.0.0.1 (`--kubelet-healthz-port`).
- The server creates its own CA hierarchy on first start: a server CA for the API server's serving certificate, a kubelet CA for what the nodes serve, a client CA for every client certificate, a front-proxy CA, and the service-account signing key. None is trusted in another's role, and a certificate counts only for a usage it names. Keys are files readable by the service user only. The server's leaf certificates live 90 days; the server issues them at every start and renews them after four fifths of their lifetime while it runs ([operations.md § Certificates](operations.md#certificates)).
- Authentication: client certificates, bound service-account tokens (with issuer discovery and JWKS), bootstrap tokens, front-proxy headers for aggregation; where configured, tokens of other issuers and those a webhook vouches for. A request without credentials is refused; `--anonymous-health-checks` opens `/healthz`, `/livez`, `/readyz` and `/version` to it and nothing else.
- Authorization: Node authorizer, then RBAC, deny by default; `--authorization-config` can name another order and webhooks. RBAC escalation and bind checks are enforced.
- Admission: a chain of the upstream plugins, then admission policies (CEL), webhooks and ResourceQuota; the order is in [differences.md § Admission](differences.md#admission).
- Nodes join with a short-lived bootstrap token and obtain client and serving certificates through the CertificateSigningRequest API; a node renews both by itself. The replicated state records which keys a node name belongs to, and a node certificate counts only while its key is recorded, so a node can be revoked ([security.md § Node identity](security.md#node-identity)).
- The group `system:masters` may do everything: an authorizer ahead of RBAC allows it, as upstream, and removing its ClusterRoleBinding does not revoke it. The server issues no credential with that group; an identity carries it through a client certificate of the client CA with that organization, front-proxy headers, the answer of a token webhook or impersonation. The admin kubeconfig is written to a root-only file on the server; its certificate names the group `vibernetes:cluster-admins`, which a ClusterRoleBinding binds to `cluster-admin`, so the access is visible in RBAC and revocable there.
- Request size, header size, connection count and watch count are limited. Audit logging never blocks a request.

## Cryptography

- Every primitive lives behind `v8s-crypto`. No other crate depends on a crypto library; `deny.toml` enforces it.
- Algorithms are identifiers in data, not types in signatures. No code path assumes a key or signature size or an elliptic-curve key; identifiers for ML-DSA-65 and ML-DSA-87 are reserved.
- Signatures default to ECDSA P-384 with SHA-384: CAs, certificates, service-account tokens (`ES384`). P-256, Ed25519 and RSA-2048 are named alternatives.
- The provider is aws-lc-rs. Only `v8s-crypto/src/provider.rs` names it; `alg.rs` holds the identifiers and the preference orders.
- `seal` is a versioned, self-describing AEAD envelope: format version, algorithm id, key id, ciphertext.
- Every persisted or transmitted cryptographic artefact names its algorithm and its key. Verification and opening accept sets of keys and algorithms.
- Algorithms, keys and CAs therefore rotate without a flag day: add the new one, verify both, reseal or reissue lazily, remove the old one.

## Node

The node agent speaks CRI (`runtime.v1`, bindings generated from the vendored proto) to an unmodified containerd with crun and never embeds a runtime. The runtime owns images, sandboxes, CNI invocation and log files. The agent owns pod lifecycle, volumes, probes, hooks, environment, `/etc/hosts`, pod cgroups (cgroup v2 only), node status and the kubelet API.

Container state comes from CRI container events with a slow periodic relist as the safety net; neither alone is trusted.

The kubelet API serves logs, exec, attach and port-forward over WebSocket (`v5.channel.k8s.io`) with client-certificate authentication, on request also with bearer tokens (`--kubelet-token-auth`), and delegates authorization to the API server. Towards the runtime's streaming server the agent is an SPDY/3.1 client; that client is the only SPDY code in the tree.

## Pod network

The agent builds the pod network itself, in three parts.

- **Pod interfaces.** A node-IPAM controller assigns each node a pod CIDR. The agent writes the CNI configuration from it: the stock `ptp` plugin with `host-local` address management, then the `bandwidth` plugin, which enforces the annotations `kubernetes.io/ingress-bandwidth` and `kubernetes.io/egress-bandwidth` (the runtime adds loopback). Every pod has a routed point-to-point link to its node; there is no bridge. Before anything runs in a pod the agent puts the node's end of that link into interface group 30264; the rules for what pods send apply to this group, not to an interface name that links of other programs have too.
- **Mesh.** Nodes form a kernel WireGuard mesh on the interface `v8s-wg`, configured over netlink. A node creates its private key on first start and publishes the public key and its endpoint as annotations on its own Node object (`node.vibernetes.io/wireguard-public-key`, `node.vibernetes.io/wireguard-endpoint`); the Node authorizer and NodeRestriction let a node write only that object. A peer's allowed IPs are exactly its pod CIDRs, and only when they lie inside the cluster's pod network and overlap no other node's; of two nodes claiming the same range the one registered first keeps it. A cluster-wide secret (`kube-system/vibernetes-mesh`, key `psk`, readable by nodes and nothing else of theirs) adds a preshared key per pair of nodes, which keeps recorded traffic safe from a later break of the key exchange. It is rotated by adding `psk-next` and `psk-next-not-before` (Unix seconds): every node switches when its clock reaches that time, and open tunnels keep their session. A node without peers needs no WireGuard.
- **Tables.** The agent owns the nftables tables `v8s-node` (masquerading of pod traffic that leaves the cluster's pod network, and HostPort as destination NAT ahead of the service proxy's) and `v8s-policy` (NetworkPolicy).

Other programs can delete these tables and the service proxy's: a firewall that reloads commonly flushes the whole ruleset. The agent follows the kernel's nftables notifications and also looks every 5 s; a table that is gone, or is another one of the same name, is written again at once, at most once a second. `v8s-policy` comes first, and the others wait until it is in force, so services and host ports never come back ahead of the policies. A table is told apart by the kernel's handle for it, so the agent's own writes cause no further write.

A connection that the policies let pass carries that in its connection mark: bit 31 for the sender's egress policies, bit 30 for the receiver's ingress policies; the other bits are left alone. A connection with the bit stays open when the policies change. One without it was opened while `v8s-policy` was missing: its packets, answers included, are judged by the policies as they are now, so a permitted connection continues, translated or not, and a forbidden one stops. When no table is left that needs connection tracking, the kernel tracks nothing new, and who opened a TCP connection in that time cannot be told afterwards: it continues only if the policies allow it both ways round.

What is encrypted: every packet between a pod and a pod on another node, and between a node and a pod on another node (the node sends from an address in its own pod CIDR). Traffic addressed to a node's own address (the API, the kubelet API, host ports, node ports, host-network pods) travels the node network and is protected by TLS where the protocol is.

The MTU of pod interfaces and of the tunnel is the MTU of the node's network interface less the WireGuard overhead (60 bytes over IPv4, 80 over IPv6).

NetworkPolicy (`networking.k8s.io/v1`) is enforced by the agent on forwarded packets, after the service proxy's address translation: egress rules on the sender's node, ingress rules on the receiver's. Policies decide the chains; pods and namespaces only change set elements. A pod is in the sets before its containers start and until its sandbox has stopped, and a starting agent leaves the previous table in force until it has listed pods, namespaces, policies and the sandboxes that run already, so there is no moment in which a selected pod is open. The addresses of a node's own pods are those the runtime gave their sandboxes; the pod status counts for pods of other nodes only. An address that several of those claim is let in only where the policies allow every one of them. So that the status is right soon, a node reports the address of a new sandbox before anything starts in it, and that a pod has none any more before its volumes are set up; the API gets three seconds for that, then the pod goes on. After a boot addresses are given out from behind the last one, so that those of before the boot come last. For this every node may list and watch all namespaces and policies, and all pods in a reduced form: of a pod on another node it is shown the labels, addresses and ports, not the rest of the spec.

A pod's own node always reaches it. Traffic that another node forwards to a pod through a node port arrives from that node's mesh address and counts as none of the pod's peers; only `ipBlock` rules admit it.

## Services and DNS

The service proxy owns one nftables table and writes only what changed per sync. At start it rewrites the table it finds in place, so the affinity sets keep their clients, and a rewrite too large for one netlink message goes in pieces ordered so that no service is ever half written. It holds verdict maps from service IP and port to per-service chains, random endpoint selection, timeout sets for session affinity, mark-based masquerade, reject rules for services without endpoints, and conntrack cleanup for removed UDP endpoints.

Cluster DNS is CoreDNS, deployed by the server as an ordinary addon behind the `kube-dns` Service.

## Observability

- A metric is a `static` family in `v8s-metrics`, which wraps `prometheus-client` and is the only crate that names it: the wrapper limits a family to a fixed number of series, the client writes Prometheus text 0.0.4, or OpenMetrics when the scraper asks. Names and labels are upstream's wherever upstream has the metric, and checked against the families kube-prometheus queries; what has no upstream counterpart is named `vibernetes_*`. etcd metrics are not imitated.
- API server, `/metrics` and `/metrics/slis`, authorized as those non-resource URLs: `apiserver_*`, authentication, authorization and admission, `vibernetes_store_*`, `process_*`, `kubernetes_build_info`, and from the control loops of the same process `workqueue_*`, `node_collector_*`, `endpoint_slice_controller_*`, `endpoint_slice_mirroring_controller_*`, `job_controller_*`, `cronjob_controller_*`, `horizontal_pod_autoscaler_controller_*`, `volume_operation_*`, `running_managed_controllers`, `scheduler_*` and `leader_election_master_status`.
- Kubelet API, authorized as `nodes/metrics` and `nodes/stats`: `/metrics` (`kubelet_*`, `volume_manager_*`, `storage_operation_*`, `rest_client_*`, `kubeproxy_*`), `/metrics/resource`, `/metrics/cadvisor`, `/metrics/probes` and `/stats/summary`.
- `metrics.k8s.io/v1beta1` is served by the API server itself, so `kubectl top` and the HorizontalPodAutoscaler need no metrics-server. Every server reads each kubelet's `/metrics/resource` every 15 s, keeps the last two readings of each container and states rates as metrics-server does. Servers scrape independently: the readings are small, any server answers, and a new leader's autoscaler has rates at once.
- The HorizontalPodAutoscaler controller reads resource metrics from that store in the process, and custom and external metrics through the aggregated APIs when they are registered.

## External interfaces

Only upstream-defined interfaces are exposed: the Kubernetes API, CRI, CNI, and the kubelet API. Vibernetes adds no API groups; it sets annotations only on objects the writing component owns.

## Supply chain

- Dependencies are minimal and audited by cargo-deny: advisories, licences, bans, sources.
- `Cargo.lock` and `flake.lock` are committed; every build is from locked inputs.
- A release is installed from the flake and has no files to download yet. The release workflow, which does not run yet, makes them: static binaries for x86-64 and aarch64, a CycloneDX SBOM per binary, `vibernetes.service`, `SHA256SUMS`, and build provenance attestations.
- Vendored upstream inputs (Kubernetes OpenAPI and proto, CRI proto) are versioned directories, replaced wholesale on a Kubernetes bump.
- The response process is in [security.md](security.md).
