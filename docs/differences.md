# Differences from upstream Kubernetes

The API implemented is Kubernetes v1.38. This page lists what a kubectl
user or an operator meets that is not as in a kubeadm cluster: first what is
missing, then what works in another way.

## Missing

- No load balancer: a Service of type LoadBalancer gets a node port and no
  external address, unless a load balancer that you install gives it one.
- No StorageClass and no volume provisioner. CSI drivers can be installed.
- No ingress controller.
- No Helm controller. A directory of manifests is applied
  ([install.md § Manifests](install.md#manifests)); the only addon that comes
  with the server is CoreDNS.
- No Windows nodes.
- No alpha or beta version of a built-in API, and nothing that upstream deprecated
  ([below](#deprecated-upstream-and-not-supported)).
- Feature gates: none can be set. What upstream keeps behind a gate that is off
  by default is absent, among it the CPU manager options `align-by-socket` and
  `distribute-cpus-across-cores`, the topology manager options
  `numa-allocation-strategy` and `numa-score-weights`, and resource managers
  for pod-level resources (the pod resources API leaves a pod's own `cpu_ids`
  and `memory` empty).
- cgroup v2 with the `cpu`, `memory` and `pids` controllers and the systemd
  cgroup driver are required: on another setup the node does not start.
- No iptables or IPVS: the service proxy and NetworkPolicy use nftables.
- No node has run on aarch64 yet. The program is built and started there.

## Known problems

- The first liveness or startup probe is sent as soon as a container runs, up to one
  period earlier than upstream sends it. With a `failureThreshold` of 1 a container
  that needs a moment is restarted; `initialDelaySeconds` prevents that.
- A container that ignores SIGTERM can hold up the shutdown of its machine for up to
  90 seconds after the time for pods is over.

## One binary

- `vibernetes server` is kube-apiserver, the datastore, kube-controller-manager,
  kube-scheduler and, unless `--disable-agent`, kubelet and kube-proxy in one
  process. `vibernetes agent` is kubelet and kube-proxy. There are no
  control-plane pods and no static pods for them in `kube-system`.
- Controllers and scheduler run on the server that leads the store; there is no
  separate leader election for them.
- The pod network (routed `ptp` links, a WireGuard mesh, NetworkPolicy) is part
  of the node agent and needs nothing installed into the cluster. It can be
  turned off for another CNI plugin
  ([install.md § Another pod network](install.md#another-pod-network)).
- `/version` reports `gitVersion` `v1.38.0`, compiler `rustc`, an empty
  `goVersion` and, in `gitCommit`, the commit of this distribution.

## Store

- No etcd: the state is one redb file, replicated between servers by an
  embedded Raft. No etcdctl, no etcd metrics. Backup is `vibernetes snapshot`.
- The store keeps no history on disk. A watch from a resource version older
  than the in-memory window, or from before a restart of the server, gets 410
  and the client lists again.
- A single server holds Events and Leases in memory and loses them at a
  restart; replicated servers keep them on disk.
- Events take at most 32 MiB. Above that the oldest Events of the namespace
  that holds most are deleted before their hour is over; no Event is refused.
  The Leases of a namespace take at most 4 MiB, a write above that gets 429.
  The Leases of nodes have no such limit.
- Secrets are encrypted at rest without any configuration (XChaCha20-Poly1305,
  key in `sealing.key`). `--encryption-provider-config` takes upstream's
  EncryptionConfiguration for other resources and other keys, with these
  differences ([operations.md § Encryption at rest](operations.md#encryption-at-rest)):
  - The keys of `aescbc`, `aesgcm` and `secretbox` are taken as they are, but
    the cipher is always XChaCha20-Poly1305, under a key derived from them.
    What upstream wrote to etcd is not read.
  - `kms` is KMS v2. KMS v1 is refused, as upstream does without its feature
    gate. An abstract socket (`unix:///@name`) is refused.
  - Secrets are stored in the clear only if `identity` comes first in an entry
    that names `secrets`; a wildcard keeps them sealed with `sealing.key`.
  - A server that cannot open a stored value does not start, where upstream
    serves everything else and fails the reads of that value. A changed file
    is not taken up if it leaves a stored value unreadable.
  - Two keys of one name and one provider must be the same key.
- A file with a secret (the EncryptionConfiguration, a kubeconfig or scheduler
  configuration that holds a credential or key itself, a key or token file that
  one names) is refused if group or others can reach it, if it belongs to
  another user or if it is in the Nix store. Every other configuration file, a
  certificate authority, a manifest of a static pod or of an admission policy
  and the program of an image credential provider are refused if they belong to
  another user or if group or others can write them. Upstream takes them
  whatever their owner and mode.

## APIs served

- Every built-in group at its stable versions (`v1`, `v2`), from the vendored
  v1.38 definitions: core, `admissionregistration.k8s.io`,
  `apiextensions.k8s.io`, `apiregistration.k8s.io`, `apps`,
  `authentication.k8s.io`, `authorization.k8s.io`, `autoscaling` (`v2`, `v1`),
  `batch`, `certificates.k8s.io`, `coordination.k8s.io`, `discovery.k8s.io`,
  `events.k8s.io`, `flowcontrol.apiserver.k8s.io`, `networking.k8s.io`,
  `node.k8s.io`, `policy`, `rbac.authorization.k8s.io`, `resource.k8s.io`,
  `scheduling.k8s.io`, `storage.k8s.io`, `storagemigration.k8s.io`.
- No alpha or beta version of a built-in group is served, and no flag turns one
  on. Groups that have only such versions (`internal.apiserver.k8s.io`,
  `lifecycle.k8s.io`) are absent.
- `metrics.k8s.io/v1beta1` is served by the API server itself; `kubectl top`
  works without metrics-server.
- CustomResourceDefinitions, and Services behind webhooks and APIServices, are
  held to stricter rules than upstream in these points:
  - embedded resources are validated on status writes too;
  - rules under the metadata of an embedded resource, other than on `name` and
    `generateName`, are enforced;
  - validation rules on a schema node without a type are refused;
  - an array is not accepted for a string that has a format;
  - numeric bounds are compared exactly, and a number next to an integer, such as
    `4.00000001`, is not accepted for one;
  - an `ExternalName` that resolves to a loopback, link-local or group address
    is refused.
- Aggregated APIServices are served and proxied. As upstream, namespace
  deletion, garbage collection, quota and PodDisruptionBudgets include the
  objects that an extension API server holds.
- A deletion with `--cascade=orphan` waits while a built-in or custom resource
  cannot be listed, and for up to 30 seconds while an extension API server that
  may hold dependents cannot be asked. If that server stays away longer, the
  owner goes, and its dependents there are deleted when the server returns.
  Upstream lets the owner go at once, and then deletes the dependents it had
  not seen. The event `OrphaningDelayed` on the owner names what is missing,
  `OrphaningIncomplete` what was not looked at.

## Deprecated upstream and not supported

"Refused" is an error, which names the replacement where there is one; "no
effect" means that the value is stored and nothing reads it. There is no
exception for objects already stored.

| What | Here |
| --- | --- |
| `componentstatuses` (`kubectl get cs`), paths under `/api/v1/watch/` and `/api/v1/proxy/` | not served |
| Tables and partial metadata in `meta.k8s.io/v1beta1`; `/statusz` and `/flagz` in `v1alpha1` | 406, unless the client accepts another form |
| Reviews of admission, conversion, authentication and authorization webhooks | `v1` only. `admissionReviewVersions` has to include it and `subjectAccessReviewVersion` has to be `v1`; a CustomResourceDefinition whose `conversionReviewVersions` lack it gets a warning, and its webhook a `v1` review. There is no `--authentication-token-webhook-version` |
| Configuration files of the server and of credential providers in a version before `v1`, where there is a `v1`; KMS plugins that answer `v2beta1` | refused |
| Service `spec.externalIPs`, `trafficDistribution: PreferClose` | refused |
| Service annotation `service.kubernetes.io/topology-aware-hints` | no effect, with a warning |
| Service annotation `service.beta.kubernetes.io/load-balancer-source-ranges` | refused |
| EndpointSlice `deprecatedTopology`, address type `FQDN` | refused |
| Volumes `awsElasticBlockStore`, `azureDisk`, `azureFile`, `cephfs`, `cinder`, `flexVolume`, `flocker`, `gcePersistentDisk`, `gitRepo`, `glusterfs`, `photonPersistentDisk`, `portworxVolume`, `quobyte`, `rbd`, `scaleIO`, `storageos`, `vsphereVolume` | refused, in static pods too |
| Reclaim policy `Recycle` | refused |
| Annotation `volume.beta.kubernetes.io/storage-class` | refused |
| Annotation `storageclass.beta.kubernetes.io/is-default-class` | no effect, with a warning |
| AppArmor and seccomp annotations | refused, by the node too. Pod Security still reads them |
| `tcpSocket` in lifecycle hooks | refused, in static pods too |
| Node `spec.configSource`, `spec.externalID`, `status.config` | refused |
| ServiceAccount annotation `kubernetes.io/enforce-mountable-secrets` | refused, except that an account being deleted may keep it while its finalizers are removed; the server names stored accounts that have it in its log at each start. The list `secrets` has no effect |
| IP addresses and CIDRs with leading zeros | refused, also in an update of an object that has one |
| Signer `kubernetes.io/legacy-unknown` | refused |
| Evictions that call themselves `policy/v1beta1` | refused |
| Deletes with `orphanDependents: true` | refused; `false` is accepted |
| Node labels `beta.kubernetes.io/{os,arch,instance-type}`, `failure-domain.beta.kubernetes.io/{zone,region}`, `node-role.kubernetes.io/master` | not set; a pod or template that selects by one gets a warning |
| Annotations `deprecated.deployment.rollback.to`, `deprecated.daemonset.template.generation`, `scheduler.alpha.kubernetes.io/{critical-pod,preferAvoidPods,taints,tolerations}`, `pod.{alpha,beta}.kubernetes.io/init-container*`, `flowcontrol.k8s.io/v1beta3-preserve-zero-concurrency-shares` | no effect |
| Labels `kubernetes.io/legacy-token-last-used` and `legacy-token-invalid-since` on token Secrets | not written, no effect: deleting the Secret revokes its token |
| Admission plugins `AlwaysAdmit`, `AlwaysDeny` | unknown |
| Roles for the cloud provider, the cleaner of token Secrets, Heapster and the approver of `kubernetes.io/legacy-unknown`, rules for the group `extensions` | absent |
| Device health of DRA drivers in `v1alpha1` | not read; the devices are of unknown health |
| Metrics `apiserver_admission_webhook_rejection_count`, `…_fail_open_count`, `apiserver_storage_objects`, `endpoint_slice_controller_changes` | under the names that replace them |

## Limits and stricter checks

- The CEL expressions of admission policies, webhooks and CRD validation rules
  are checked with their types when they are stored, as upstream does. One that
  an object already holds keeps being accepted when the object is updated, and the
  type checker has no part in loading or running it; the estimated cost of such a
  CRD validation rule takes the smaller reading where a type is not known, so it can
  be below upstream's. Messages leave out upstream's guesses at a misspelt name, and
  `google.protobuf` messages cannot be constructed.
- A CEL evaluation also ends when it does far more work than its cost says:
  writing out, comparing or sorting lists that share their parts, or long texts
  against large regular expressions. Upstream counts no such work and goes on. What
  an expression builds is bounded in memory and nests at most 500 levels. In
  admission `failurePolicy: Ignore` does not cover an evaluation that ends at one of
  these limits: a match condition counts as true, for an authorization webhook
  as well, and a policy refuses the request.
- An object nests at most 127 levels deep, its `managedFields` included, and the
  schemas of a CustomResourceDefinition at most 64. Custom resources that a webhook
  converts nest at most 111 levels, which leaves room for what it adds.
- A user who has 256 undecided CertificateSigningRequests, or 8192 in all, is
  answered 429 on creating another; of the 8192 the oldest denied ones make way.
  Upstream has no bound.
- CertificateSigningRequests with a P-224 key or an RSA key below 2048 bits
  are refused when they are created.

## Scheduler

- Without `--scheduler-config` one profile, `default-scheduler`,
  that looks at every node of the cluster for each pod and for each search for
  pods to evict. Pods are placed one at a time, so `filterTimeout` of
  `DynamicResources` is the time a pod has for all nodes together, not for each.
  A pod whose resource claims, with the requests and devices of those to
  allocate, come to more than 4096 is not scheduled.
- `--scheduler-config` takes the plugins and extension points that upstream's
  default feature gates give; the plugin configuration of one that does not exist
  is refused, not ignored.
  `DefaultBinder` cannot be off at `bind`. Combinations with which every pod
  would fail are refused at the start: `VolumeBinding` or `DynamicResources`
  at `filter`, `reserve` or `preBind` without `preFilter`, and `VolumeBinding`
  at `preBind` without `reserve`. `leaderElection`, `clientConnection`,
  `parallelism`, `enableProfiling`, `enableContentionProfiling` and
  `delayCacheUntilActive` have no effect, as the scheduler runs inside the
  leading server; a warning names those that are not at their defaults.
- Extenders of `--scheduler-config` are called over TLS 1.3 only, and always
  verified: against `tlsConfig.caFile` or `caData`, else against the authorities
  the system trusts. An `http://` URL and `tlsConfig.insecure` are refused at the
  start. Upstream does not verify an extender that `enableHTTPS` is set for
  without an authority. While a pod is placed, all extenders
  together get 30 seconds, or the longest `httpTimeout` if that is longer. At
  most 256 pods are being bound at a time.

## Admission

The default chain is, in this order: NamespaceLifecycle, LimitRanger,
ServiceAccount, NodeRestriction, TaintNodesByCondition, PodSecurity, Priority,
DefaultTolerationSeconds, DefaultStorageClass, StorageObjectInUseProtection,
OwnerReferencesPermissionEnforcement, PersistentVolumeClaimResize,
RuntimeClass, CertificateApproval, CertificateSigning,
ClusterTrustBundleAttest, CertificateSubjectRestriction, DefaultIngressClass,
PodTopologyLabels, NodeDeclaredFeatureValidator, PodResizeValidator,
MutatingAdmissionPolicy, MutatingAdmissionWebhook, ValidatingAdmissionPolicy,
ValidatingAdmissionWebhook, ResourceQuota.

`--enable-admission-plugins` and `--disable-admission-plugins` change it as for
kube-apiserver. NodeRestriction and OwnerReferencesPermissionEnforcement run
here by default, upstream only when enabled. DenyServiceExternalIPs can be named
and changes nothing: the field is always refused. Disabling a plugin that
protects the cluster is a warning in the log at every start.

`PodGroupProtection` and `AuthorizationConditionsEnforcer` can be named and do
nothing. Upstream they act only with the feature gates `GenericWorkload` and
`ConditionalAuthorization`, which are off.

An `AdmissionConfiguration` file is read strictly for every plugin: an unknown
or repeated field stops the server.

## Service addresses

- Only a Service in `kube-system` gets the cluster DNS address, and only when it
  asks for it. Any other is told that the address is allocated, also when no
  Service has it; upstream gives it to the first that asks.
- The service proxy never answers for a load-balancer ingress address that
  lies in a Service range or a pod range, or is the cluster IP of a Service,
  an address of a node or an address of the API server. Of two Services that
  ask for the same address, protocol and port the older keeps it. Each refusal
  is an Event `AddressRefused` on the Service.
- A load balancer may report node addresses as ingress addresses. The service
  proxy leaves them alone, without an Event: what listens there, such as the
  load balancer's own pods with host ports, gets the traffic. Upstream
  programs the Service itself on them. `loadBalancerSourceRanges` is then
  the load balancer's to apply.

## Defaults that differ

| Topic | Here |
| --- | --- |
| TLS | 1.3 only, on every listener; older clients cannot connect. ChaCha20-Poly1305 preferred; key exchange X25519MLKEM768, X25519, secp384r1 |
| Keys and signatures | ECDSA P-384: authorities, certificates, service-account tokens (`ES384`) |
| Service range | `10.43.0.0/16`; cluster DNS at `10.43.0.10` |
| Pod range | `10.42.0.0/16` |
| Listeners | API, consensus and kubelet listen on all addresses of both IP families, as upstream's `0.0.0.0` does in effect; `--bind-address` narrows the first two. The health endpoint of the service proxy (10256) listens on loopback, upstream's on all addresses |
| IP families | one or both, chosen by the ranges given; the `kubernetes` Service and cluster DNS have one address, in the primary family |
| Pods to node ports | pods reach the kubelet (10250), consensus and WireGuard ports of no node; `--allow-pods-to-kubelet` opens 10250 |
| Node ports | 30000-32767 (`--service-node-port-range`) on every address of the node, and on 127.0.0.0/8 for the node itself, TCP and UDP; not on `::1`. Upstream's nftables mode uses the primary addresses unless `--nodeport-addresses` names more, and serves loopback over TCP only. A port the servers or the node use themselves is no node port, whatever the range |
| Service proxy | nftables only, table `v8s-proxy`; no iptables or IPVS mode |
| Pod traffic between nodes | always encrypted (WireGuard, with a preshared key) |
| NetworkPolicy | enforced without an addon |
| Seccomp | containers without a profile run under the runtime's default profile |
| Admin identity | user `vibernetes-admin`, group `vibernetes:cluster-admins`, bound by a ClusterRoleBinding; `system:masters` is all-powerful as upstream, but no credential with it is issued. Users and groups named `vibernetes:…` are the server's own: a request for a client certificate and constrained impersonation are refused for them as for `system:masters` |
| Audit | always on: without `--audit-policy-file` level Metadata for every request, in `<data-dir>/audit.log`, a request that failed authentication included. An object above 1 MiB is left out of its event, which `audit.k8s.io/truncated` says. `--audit-log-maxsize` and `--audit-log-maxbackup` take no `0`. `responseStatus` holds the code alone |
| Node join | bootstrap token plus CA pin; the pin is `sha384:` of the authority's public key, not kubeadm's `sha256:` |
| Node identity | a node name belongs to the keys of the machine that joined first; a certificate of `system:node:<name>` for another key is refused, whoever signed it, and signers issue none; `vibernetes node revoke` and `allow` change it ([security.md](security.md#node-identity)) |
| Kubelet serving certificates | approved for the node's own names and addresses, by an authority of their own; upstream leaves them to an administrator |
| Server certificates | 90 days, renewed by the server itself; `admin.kubeconfig` is rewritten with them ([operations.md](operations.md#certificates)) |
| Health checks | `ping`, `log`, `etcd` (the store takes writes), `consensus` on a replicated server, and on `/readyz` `etcd-readiness`, `leader`, `replica` (a server that waits for a KMS service), `informer-sync` and `shutdown`; `kms-providers` with a KMS plugin. `autoregister-completion` and upstream's `poststarthook/…` are there under upstream's names for what this server does too; hooks of what it does not have, such as the identity leases of API servers, are not. The checks of the controller manager, one for each controller under its name there such as `deployment-controller`, are on `/readyz` instead of a port of their own, and fail until the controller has begun to work; upstream's always pass |
| Request limits | `--max-requests-inflight`, `--max-mutating-requests-inflight`; 60 s request timeout, fixed |
| Host ports | 6443, 10250, the WireGuard port, the server-to-server port, the port of `--kubelet-healthz-port` and that of the service proxy's health endpoint (10256), loopback or not, cannot be host ports of pods. `kubectl exec`, `attach` and `port-forward` reach containerd although a pod has its streaming port as host port |
| API Priority and Fairness | always on; seats are divided anew every 10 s by the demand of the last period; FlowSchema `vibernetes-cluster-admins` exempts the admin group |
| Resource manager state | `cpu-assignments.json`, `memory-assignments.json` and `device-plugins/device-allocations.json` under `/var/lib/kubelet`, in a format of their own; the kubelet's `cpu_manager_state`, `memory_manager_state` and `kubelet_internal_checkpoint` are neither read nor written |
| Resource manager misconfiguration | the node starts and refuses every pod with the reason; the kubelet does not start |
| Eviction for disk space or inodes | what the pods hold is measured anew before one is chosen, stopped containers included, and nobody is evicted while it is uncertain who comes first, for up to 2 minutes; an emptyDir with more or deeper directories than can be measured (paths over 4096 bytes, or over 2 MiB of them below level 64) counts as over every limit on it and puts its pod first within its priority; upstream goes by figures up to a minute or more old |
| Logs | plain text, or with `--logging-format=json` JSON whose keys are `timestamp`, `level`, `target` and `fields` and not klog's; level by `--log-level` or `V8S_LOG` |

## Flags that do not exist

The complete flag lists are `vibernetes server --help` and
`vibernetes agent --help`; `--config` reads the same flags from a file.
Upstream's own configuration files are read by `--authentication-config` and
`--authorization-config`
([install.md § Users and permissions from other systems](install.md#users-and-permissions-from-other-systems)),
`--admission-control-config-file`, `--encryption-provider-config`,
`--audit-policy-file`, `--scheduler-config` and
`--image-credential-provider-config`. In particular there is no equivalent of:

- `--feature-gates`, `--runtime-config`
- `--audit-log-mode`, `--audit-log-format`, `--audit-webhook-mode`,
  `--audit-webhook-version` and the audit batching, backoff and truncation flags:
  the webhook works in batches with upstream's default bounds, one at a time
  ([operations.md § Logs](operations.md#logs))
- `--etcd-servers` and every other etcd flag
- `--authorization-mode` (use `--authorization-config`), `--anonymous-auth`
- `-v`, `--v` (the level is `--log-level`)
- KubeletConfiguration files, and kubelet flags other than those for labels,
  taints, pod and process limits, eviction, image collection, container logs,
  shutdown, swap, kernel settings, reservations and the CPU, memory and topology
  managers
  ([install.md § Node registration and limits](install.md#node-registration-and-limits),
  [install.md § Node reservations and resource managers](install.md#node-reservations-and-resource-managers))
- kube-proxy flags, `--proxy-mode`; `--healthz-bind-address` is
  `--proxy-healthz-bind-address`
