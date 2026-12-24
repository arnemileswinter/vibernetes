# Architecture

Placeholder. Krustynetes is one binary composed of these components: an embedded
MVCC key-value store with revisions and watches (`krusty-store`); API machinery
(`krusty-api`); the HTTP API server with authentication, authorisation,
admission, registry, CRDs and aggregation (`krusty-apiserver`); the built-in
controllers (`krusty-controllers`); the pod scheduler (`krusty-scheduler`); the
node agent speaking CRI to containerd (`krusty-node`); and the nftables service
proxy (`krusty-proxy`). The `krustynetes` crate links them into the binary.
