<a href="../README.md"><img src="images/icon.svg" alt="Vibernetes" width="64"></a>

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

## Store

The store holds **current state and one revision counter**. It keeps no history on disk and never compacts.

- Every write takes the next revision and is a compare-and-swap on the revision of the key. A transaction is one or more of them, committed atomically.
- Recent events are in a bounded ring in memory. A watch from before the ring or before a restart gets 410 and the client lists again. A paginated list reads from a snapshot pinned at its first page.
- Writes are `durable` (acknowledged after fsync, committed in groups by one thread) or `volatile` (Events, which expire, and the Leases of nodes). A single server keeps volatile keys in memory only, replicated servers write them to disk like all others. All other Leases are durable: a client that finds a missing Lease, or one with an old `renewTime`, may lead beside the holder. Expiry is a delete the leader writes, never a timer on each server.
- Secrets, and what an EncryptionConfiguration names, are sealed with XChaCha20-Poly1305 before they reach the log, the disk or a snapshot. Every replica opens them for itself. A sealed value that nothing opens fails the start.
- The write path is a log of self-contained, deterministic batches, applied strictly in order. A single server applies its own; replicated servers agree on it first. Nothing outside the store knows which of the two is in use.
- A store error goes to the caller. The process never ends because the disk was slow.

The backend is a trait with two operations: load everything, and apply an atomic durable batch. Behind it is redb, one file. A single server commits in two phases, so that a damaged file is refused at the next start and not opened one commit short. Behind a log the file is written without sync, and the log is applied again from its position.

Every state has a name: random at founding or restoring, then a digest over the last name and the write. Servers compare names before a follower confirms, a voter votes or a server starts, so that a server set back to an older disk is noticed. An image of the state is taken only from the same founding.

A snapshot is an image of the state with a digest sealed with `sealing.key`. The log and the snapshot carry a format version. Later versions read older snapshots and store files, but not an older log.

## Consensus

Replicated servers agree on the log with Raft, in `v8s-consensus`: a pure state machine (`core`) that takes events and returns effects, a driver (`node`) that performs them, and a transport (`net`).

- The core has no clock, I/O or randomness of its own, so a simulator drives it through any interleaving from a seed.
- Elections use pre-vote and check-quorum. The timeout is random and grows with the slowest recent disk sync, so slow flash causes no elections.
- An entry is acknowledged once a majority holds it durably. One sync covers all that arrived meanwhile. Every record has a checksum, and a damaged log file is refused.
- A read of current state waits until the leader has confirmed with a majority that it leads. There are no leases, so a wrong clock cannot cause a stale read.
- Membership changes one server at a time. A new server gets the state as a learner and votes once it has caught up. A leader that is told to stop hands over first.
- Servers talk on a port of their own over TLS 1.3, with an authority that signs nothing else. A certificate alone opens nothing: the agreed configuration pins the key of every member, and a removed id is never used again. A connection whose other end acknowledges nothing for 5 seconds is replaced, so lost packets hold a server up no longer than that once the path carries them again.
- A join token holds the secret, the authority and the pinned keys of the members, so a new server trusts nothing on first contact. The cluster's keys go over that connection and never enter the log.
- Messages, queues, images and handshakes are bounded, and members have places of their own among the connections. A slow disk makes a server answer "busy"; only an error of the log store or the state machine ends the process.

The tests are in [testing.md § Consensus](testing.md#consensus).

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

The agent builds the pod network itself.

- **Pod interfaces.** Each node gets a pod CIDR. The agent writes a CNI configuration for the stock plugins `ptp`, `host-local` and `bandwidth`: a routed link from every pod to its node, without a bridge. The node's ends are in interface group 30264, which the rules for pod traffic go by.
- **Mesh.** Nodes form a WireGuard mesh on `v8s-wg`. Each publishes its public key and endpoint as annotations on its own Node, which no other node can write. A peer may use exactly its own pod CIDRs. The Secret `kube-system/vibernetes-mesh` adds a preshared key for each pair of nodes; it is rotated with `psk-next` and `psk-next-not-before` (Unix seconds).
- **Tables.** The agent owns the nftables tables `v8s-node` (masquerading, host ports, what pods may reach on nodes) and `v8s-policy` (NetworkPolicy). When another program deletes them it writes them again at once, `v8s-policy` first.

All traffic between pods on different nodes is encrypted. Traffic to a node's own address travels the node network.

NetworkPolicy is enforced after the service proxy's translation, egress on the sender's node and ingress on the receiver's. A pod is in the sets before its containers start and until its sandbox has stopped, and a starting agent leaves the old table in force until it knows the cluster: no selected pod is ever open. Connections that passed are marked (bits 30 and 31 of the connection mark) and stay open when policies change; one that was opened while the table was missing is judged by the policies as they are.

## Services and DNS

The service proxy owns the nftables table `v8s-proxy` and writes only what changed. At start it takes over the table it finds, so session affinity survives, and no service is ever half written.

Cluster DNS is CoreDNS, deployed by the server as an ordinary addon behind the `kube-dns` Service.

## Observability

- A metric is a `static` family in `v8s-metrics` with a fixed number of series. Names and labels are upstream's where upstream has the metric, otherwise `vibernetes_*` or `v8s_*`. etcd metrics are not imitated.
- The API server's `/metrics` covers the controllers and the scheduler too, as they are one process. The kubelet API has `/metrics`, `/metrics/resource`, `/metrics/cadvisor`, `/metrics/probes` and `/stats/summary`.
- `metrics.k8s.io/v1beta1` is served by the API server: every server reads each kubelet every 15 s and keeps the last two readings. The HorizontalPodAutoscaler reads them in the process.

## External interfaces

Only upstream-defined interfaces are exposed: the Kubernetes API, CRI, CNI, and the kubelet API. Vibernetes adds no API groups; it sets annotations only on objects the writing component owns.

## Supply chain

- `cargo deny` checks advisories, licences, bans and sources. `Cargo.lock` and `flake.lock` are committed.
- The release workflow makes static binaries for x86-64 and aarch64, an SBOM for each, `vibernetes.service`, `SHA256SUMS` and attestations of where they were built.
- Vendored upstream inputs (Kubernetes OpenAPI and proto, CRI proto) are versioned directories, replaced as a whole.
