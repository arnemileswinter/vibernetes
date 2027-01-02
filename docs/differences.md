<a href="../README.md"><img src="images/icon.svg" alt="Vibernetes" width="64"></a>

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
- On aarch64 a single node is tested, not a cluster of several, and no Raspberry Pi yet.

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

- No etcd: the state is one redb file, replicated between servers by an embedded Raft.
  Backup is `vibernetes snapshot`.
- No history on disk. A watch from before the in-memory window or before a restart gets
  410 and the client lists again.
- A single server holds Events and the Leases in `kube-node-lease` in memory and loses them
  at a restart.
- Events take at most 32 MiB: above that the oldest go, from the namespace that holds
  most. The Leases of a namespace take at most 4 MiB, those of nodes have no limit.
- Secrets are always encrypted. With an EncryptionConfiguration:
  - the cipher is XChaCha20-Poly1305 whatever the provider is called, under a key derived
    from the one given. What upstream wrote to etcd is not read;
  - KMS is v2 only;
  - Secrets are stored in the clear only if `identity` comes first in an entry that names
    `secrets`, not through a wildcard;
  - a server that cannot open a stored value does not start; upstream fails the reads of
    that value.
- Files with secrets are refused if others than their owner can reach them, and other
  configuration files if others can write them
  ([install.md](install.md#flags-from-a-file)).

## APIs served

- Every built-in group of v1.38 at its stable versions, and no alpha or beta version. Groups
  that have only such versions (`internal.apiserver.k8s.io`, `lifecycle.k8s.io`) are absent.
- `metrics.k8s.io/v1beta1` is served by the API server itself.
- CustomResourceDefinitions are held to stricter rules in these points:
  - embedded resources are validated on status writes too, and rules under their metadata
    are enforced;
  - validation rules on a schema node without a type are refused;
  - an array is not accepted for a string that has a format;
  - numeric bounds are compared exactly, and `4.00000001` is no integer.
- A webhook or APIService whose `ExternalName` resolves to a loopback, link-local or group
  address is refused.
- A deletion with `--cascade=orphan` waits while a resource cannot be listed, up to 30 seconds
  for one of an extension API server. The events `OrphaningDelayed` and
  `OrphaningIncomplete` say so. Upstream does not wait, and deletes dependents it had not seen.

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

- CEL: an evaluation also ends when it does far more work than its cost says, and what it
  builds nests at most 500 levels. `failurePolicy: Ignore` does not cover that: the policy
  refuses the request, and a match condition counts as true.
- CEL: `google.protobuf` messages cannot be constructed.
- An object nests at most 127 levels, the schema of a CustomResourceDefinition 64, and custom
  resources that a webhook converts 111.
- A user with 256 undecided CertificateSigningRequests is answered 429 on another; 8192 are
  kept in all.
- CertificateSigningRequests with a P-224 key or an RSA key below 2048 bits are refused.

## Scheduler

- Pods are placed one at a time, and all nodes are looked at. `filterTimeout` of
  `DynamicResources` is for all nodes together.
- A pod whose resource claims come to more than 4096 requests and devices is not scheduled.
- `--scheduler-config` is read strictly: the configuration of a plugin that does not exist, and
  combinations with which every pod would fail, are refused. `leaderElection`,
  `clientConnection`, `parallelism`, the profiling options and `delayCacheUntilActive` have no
  effect.
- Extenders are called over TLS 1.3 only and always verified. All together get 30 seconds for a
  pod, or the longest `httpTimeout`.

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

ResourceQuota charges a quota in the transaction that stores the object. A write
that fails after admission is not charged, and `status.used` never counts an
object that cannot be read yet. Upstream charges first and leaves the difference
to the next recalculation.

## Service addresses

- Only a Service in `kube-system` gets the cluster DNS address, and only when it asks for it.
- The service proxy does not answer for a load-balancer address that lies in a Service or pod
  range or belongs to the API server. Of two Services with the same address and port the older
  keeps it. Each refusal is an event `AddressRefused`.
- A load balancer may report node addresses. The service proxy leaves them alone, so its own pods
  with host ports get the traffic, and `loadBalancerSourceRanges` is for it to apply.

## Defaults that differ

| Topic | Here |
| --- | --- |
| TLS | 1.3 only; older clients cannot connect |
| Keys and signatures | ECDSA P-384, service-account tokens `ES384` |
| Pod and Service ranges | `10.42.0.0/16`, `10.43.0.0/16`; cluster DNS at `10.43.0.10` |
| Pods to node ports | pods do not reach 10250; `--allow-pods-to-kubelet` opens it |
| Kubelet port | client certificates only; `--kubelet-token-auth` adds bearer tokens |
| Client certificates of another PKI | `--extra-client-ca-file` adds authorities to the cluster's own, where upstream's `--client-ca-file` replaces it. Users and groups that begin with `system:` or `vibernetes:` are refused from them; upstream takes any name from any authority of its bundle |
| Node ports | on every address of the node, but not on `::1` |
| Service proxy | nftables only |
| Pod traffic between nodes | always encrypted (WireGuard) |
| NetworkPolicy | enforced without an addon |
| Seccomp | the runtime's default profile for containers that name none |
| Admin identity | group `vibernetes:cluster-admins`, bound by a ClusterRoleBinding. No credential with `system:masters` is issued. Users and groups named `vibernetes:…` are the server's own |
| Audit | always on, level Metadata without a policy. An object above 1 MiB is left out of its event |
| Service-account tokens in pods | end when they say: an hour after the node asked for them. Upstream's default accepts them for a year (`--service-account-extend-token-expiration`). A program that reads its token file once gets `401` after an hour ([security.md](security.md#service-account-tokens-in-pods)) |
| Node join | the hash in a token file is `sha384:`, not kubeadm's `sha256:` |
| Node identity | a node name belongs to the machine that joined first ([security.md](security.md#node-identity)) |
| Kubelet serving certificates | approved for the node's own name and addresses |
| Health checks | need credentials unless `--anonymous-health-checks`. The controllers' checks are on `/readyz` and fail until the controller works |
| Host ports | ports of the cluster itself cannot be host ports of pods |
| Request timeout | 60 s, fixed |
| Priority and Fairness | always on; the admin group is exempt |
| Resource managers | state files have a format of their own. With a configuration the machine cannot honour the node starts and refuses every pod |
| Eviction for disk space | what pods hold is measured anew first, for up to 2 minutes |
| Logs | plain text, or JSON with other keys than klog's |

## Flags that do not exist

`vibernetes server --help` and `vibernetes agent --help` are complete. There is no equivalent of:

- `--feature-gates`, `--runtime-config`
- the `--etcd-*` flags
- the audit flags for mode, format, version, batching and truncation
- `--authorization-mode` (use `--authorization-config`), `--anonymous-auth`
- `--service-account-extend-token-expiration`, `--service-account-max-token-expiration`
- `-v` (use `--log-level`)
- KubeletConfiguration files, and kubelet flags that `--help` does not list
- kube-proxy flags; `--healthz-bind-address` is `--proxy-healthz-bind-address`
