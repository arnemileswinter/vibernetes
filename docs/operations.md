<a href="../README.md"><img src="images/icon.svg" alt="Vibernetes" width="64"></a>

# Operations

Paths assume the data directory `/var/lib/vibernetes`; elsewhere give every command
`--data-dir`. Commands that talk to the running server are run on it as root.

## Upgrade

Replace the binary and restart the unit, one machine at a time: all servers first, each
once the one before serves again, then the agents.

- One minor version at a time. Agents may be one minor version behind the servers, never
  ahead. Nothing checks this.
- There is no downgrade. Take a snapshot first.
- Pods keep running while the unit restarts. A single server does not answer the API for
  that time, and loses its Events and the Leases of nodes, which renew them.
- A server start restores the default RBAC objects. Put your own grants in objects of your
  own, not in `vibernetes:*`.

### Another version of the log

If a new version changes the format of the replicated log, its server says so, changes
nothing and ends. Then the control plane goes over by a snapshot:

1. Find a server that has all your objects (`kubectl --server=https://<server>:6443 get
   deployments,secrets -A`). Stop the others, one after the other.
2. On that one: `vibernetes snapshot save <file>`, copy its keys, stop it.
3. [Restore](#backup-and-restore) with the new version and `--cluster-init` into an empty
   data directory. Start no server of the old version again.
4. Check your objects, join the other servers from empty data directories, then delete the
   old ones.

A single server without `consensus.redb` is not affected.

## The data directory of a member is never set back

Never restore the data directory of one of several servers from a copy, a disk image or a
VM snapshot: it has forgotten writes it confirmed, and they can be lost. Instead:

- A server lost its disk: `vibernetes member remove <id>` on another one, then join it from
  an empty data directory.
- The whole control plane is to go back: [restore a snapshot](#backup-and-restore).

A server that notices ends with `this server confirmed entries to the leader that its data
directory does not hold`. Replace it as above.

## A server that does not hold the state

Servers compare their states. One that differs either does not start (`this server does not
hold the state that its log goes on from`) or does not follow the leader (`the two hold
different states`). Neither tells which side lacks something. Keep every data directory
until you know:

1. Ask the servers that serve for objects you know, old ones too.
2. They have them all: remove the server that differs and join it from an empty directory.
3. They lack some: the server that differs has them. Stop the others and make it a control
   plane of its own, as under [Most servers lost](#most-servers-lost).

After a server was set back to an older disk, copy `snapshots/` of a server that was away
before you start it: it may take over the state of the others in place of its own.

## When a machine goes down

`systemctl reboot` and `poweroff` stop the pods first: ordinary ones get up to 20 s,
critical ones then up to 10 s (`--shutdown-grace-period`,
`--shutdown-grace-period-critical-pods`). The API of a server answers until its pods are
gone. systemd ends the unit after 90 s in any case.

- After a loss of power, or with `reboot -f`, nothing is stopped in order and no status is
  reported.
- If something like a VPN gives the node its address, add its unit to `After=` of
  `vibernetes.service`.

## Most servers lost

When most servers are gone for good, a survivor becomes the first of a new control plane:

1. Make sure the lost servers stay off. If most of them still run somewhere, stop here:
   both sides would take writes.
2. Stop the survivor. Of several, take the one that reports the highest log entry in step 3.
3. `vibernetes member reset` tells what would be lost and changes nothing.
   `vibernetes member reset --confirm` does it.
4. Start it and check your objects.
5. Move the data directories of all other servers aside and join each anew.

Lost are writes that had not reached this server. The keys stay the same: if a lost disk is
not in trusted hands, go on with
[security.md](security.md#removing-a-control-plane-server).

## Backup and restore

A backup is a snapshot **and** the keys, `sealing.key` and `pki/`. Without the keys the
snapshot cannot be read. The keys change only when you
[replace an authority](#replacing-an-authority). With `--encryption-provider-config` keep
that file too, apart from the snapshots.

```sh
vibernetes snapshot save /backup/v8s.snap
cp -a /var/lib/vibernetes/sealing.key /var/lib/vibernetes/pki /backup/keys/
```

Restore into a new directory, then make it the data directory and start the server:

```sh
systemctl stop vibernetes
mkdir -m 700 /var/lib/vibernetes.new
cp -a /backup/keys/sealing.key /backup/keys/pki /var/lib/vibernetes.new/
vibernetes snapshot restore /backup/v8s.snap --data-dir=/var/lib/vibernetes.new
```

- **Several servers:** restore on one, with `--cluster-init --node-ip=<ip>`. The others join
  it anew from empty data directories with new tokens.
- **Volumes and images are not in a snapshot.**
- **Nodes:** run `vibernetes node list` afterwards, and `node revoke` again what was revoked
  since the snapshot. A node denied with `NodeKeyMismatch` needs `node allow <name>` and a
  good token. If logs or exec of a node fail, restart its agent.

Every server also saves a snapshot by itself at 00:00 and 12:00 UTC into
`<data-dir>/snapshots` and keeps five (`--snapshot-schedule`, `--snapshot-retention`,
`--snapshot-dir`, `--disable-snapshots`). They are on the same disk as the state: copy them
elsewhere. `v8s_snapshot_last_success_timestamp_seconds` and `v8s_snapshot_failures_total`
are for alerts. None is saved when the disk has too little room.

## Encryption at rest

Secrets are always encrypted, with `sealing.key`. For other resources, keys of your own or a
key management service, give every server `--encryption-provider-config=<file>` with an
[EncryptionConfiguration](https://kubernetes.io/docs/tasks/administer-cluster/encrypt-data/).
The first provider encrypts, all of them decrypt.

- A KMS plugin (v2) has to be a unit that starts before `vibernetes`, not a pod. A server
  does not start without it. While it is away reads go on; after three minutes writes of
  the resources it seals fail, and `/readyz` shows `kms-providers`.
- With `--encryption-provider-config-automatic-reload` a changed file is taken up within a
  minute, otherwise at a restart.

To exchange a key:

1. Add the new key behind the old one, on every server.
2. Put it first, on every server.
3. Rewrite each resource:

   ```sh
   kubectl create -f - <<EOF
   apiVersion: storagemigration.k8s.io/v1
   kind: StorageVersionMigration
   metadata: {name: secrets}
   spec:
     resource: {group: "", resource: secrets}
   EOF
   kubectl wait --for=condition=Succeeded storageversionmigration/secrets
   ```

4. Remove the old key once every server has been up since. When a KMS service exchanges its
   key by itself, only step 3 is yours.

## Damaged files

A server does not start on a damaged file and repairs nothing.

- `the log file is damaged`, or another message about `log storage`: on a healthy server
  `member remove <id>`, then join the damaged one from an empty data directory.
- `the store file is damaged`, on a single server: [restore](#backup-and-restore) the latest
  snapshot. Later writes are lost.

## Certificates

| Certificate | Lifetime | Renewed |
| --- | --- | --- |
| Authorities in `pki/` | 10 years | by you, see below |
| Authority in `peer/` | 10 years | never |
| Server certificates and `admin.kubeconfig` | 90 days | by itself, and at every start |
| Between servers | 365 days | by itself, and at every start |
| Node certificates | 90 days | by itself |

A copy of `admin.kubeconfig` ends after 90 days. An agent that was off for longer than its
certificate lived needs a fresh token file. Alert on
`vibernetes_certificate_authority_expiration_seconds`.

### Replacing an authority

```sh
vibernetes certificate rotate-ca <step> --authority=<server|kubelet|client|front-proxy>
```

Run the steps `prepare`, `activate` and `finish` on one server, always the same. After
**every** step copy `pki/` to the other servers, restart the servers one after the other,
then restart every agent.

- `prepare`: everyone trusts the old and the new authority.
- `activate`: the new one signs.
- `finish`: the old one is refused.

Before `finish`:

- every agent has logged `client certificate renewed` or `serving certificate renewed`;
- kubeconfigs and `--ca-file` files you handed out are replaced (server and client
  authority), and join tokens made before `activate` too (server authority);
- collectors that read kubelets directly have the new ClusterTrustBundle
  `kubernetes.io:kubelet-serving:authorities` (kubelet authority);
- extension API servers that do not watch `kube-system/extension-apiserver-authentication`
  are restarted (client and front-proxy authority).

Until `finish` a stolen old key still signs what everyone trusts: do the steps in a row then.

## Node names

A name belongs to the machine that joined under it first
([Node identity](security.md#node-identity)).

```sh
vibernetes node list
vibernetes node revoke <name>   # lost or not trusted: then kubectl delete node <name>
vibernetes node allow <name>    # set up anew, or replaced: the next machine that joins gets it
```

Switch the old machine off before `allow`. Keep the clocks of the servers in step: they
decide what was issued before a change.

## Tokens

```sh
vibernetes token list
vibernetes token create --ttl=1h --node-name=node-c --out=/root/c.token
vibernetes token delete <id>
```

Deleting a token does not affect nodes that have joined.

## Logs

- `journalctl -u vibernetes`. `--log-level` or `V8S_LOG` sets the level, also for one part:
  `warn,v8s_store=debug`. `--logging-format=json` writes JSON.
- The audit log is `<data-dir>/audit.log`, always on: who did what, no bodies, up to 256 MiB.
  `--audit-policy-file` and `--audit-webhook-config-file` are upstream's.
- Container logs are in `/var/log/pods`.

| Exit code | Meaning |
| --- | --- |
| 0 | done, or a clean stop |
| 1 | failed; the last line says why |
| 2 | a mistake on this machine: a flag or a file it names. The unit stays failed until you restart it |
| 3 | the cluster turned this machine away. The unit goes on asking |
| 101 | a panic |

If a file or directory of the unit is on a mount of its own, add `RequiresMountsFor=<path>`
to it and to containerd; the NixOS module does.

## Health and metrics

```sh
kubectl get --raw='/readyz?verbose'     # also /livez, /healthz
kubectl get --raw=/metrics
kubectl top nodes
```

- All of it needs credentials. `--anonymous-health-checks` opens the health endpoints and
  `/version` for a load balancer that has none.
- `/readyz/<check>` says why a check fails.
- Kubelet metrics are at `/api/v1/nodes/<node>/proxy/metrics`, `…/metrics/cadvisor`,
  `…/metrics/resource` and `…/metrics/probes`. That needs `get` on `nodes/proxy`, which is as
  good as root on every node: give it to Prometheus alone. The alternative is
  `--allow-pods-to-kubelet`. Both are below.
- `kubectl top` and the HorizontalPodAutoscaler need no metrics-server.
- Alert on `v8s_panics_total` and on `vibernetes_nftables_table_recoveries_total`: the second
  counts how often another program deleted the node's nftables rules.

### kube-prometheus-stack

The chart's kubelet monitor scrapes port 10250 of every node with the token of Prometheus'
service account. Pods get no answer on that port and the kubelet takes no bearer tokens
([security](security.md#what-pods-reach-on-nodes)), so the monitor has no target that is up.
These values scrape the kubelets by way of the API server instead, with the labels the chart's
rules and dashboards ask for:

```yaml
kubelet:
  enabled: false
kubeControllerManager:
  enabled: false
kubeScheduler:
  enabled: false
kubeEtcd:
  enabled: false
kubeProxy:
  enabled: false
prometheus:
  prometheusSpec:
    additionalScrapeConfigs:
      - &kubelet
        job_name: kubelet/metrics
        metrics_path: /metrics
        scheme: https
        honor_labels: true
        authorization:
          credentials_file: /var/run/secrets/kubernetes.io/serviceaccount/token
        tls_config:
          ca_file: /var/run/secrets/kubernetes.io/serviceaccount/ca.crt
        kubernetes_sd_configs:
          - role: node
        relabel_configs:
          - target_label: job
            replacement: kubelet
          - source_labels: [__metrics_path__]
            target_label: metrics_path
          - source_labels: [__address__]
            target_label: instance
          - source_labels: [__meta_kubernetes_node_name]
            target_label: node
          - source_labels: [__meta_kubernetes_node_name, __metrics_path__]
            regex: (.+);(.+)
            target_label: __metrics_path__
            replacement: /api/v1/nodes/$1/proxy$2
          - target_label: __address__
            replacement: kubernetes.default.svc:443
      - <<: *kubelet
        job_name: kubelet/metrics/cadvisor
        metrics_path: /metrics/cadvisor
      - <<: *kubelet
        job_name: kubelet/metrics/probes
        metrics_path: /metrics/probes
      - job_name: kube-proxy/metrics
        scheme: https
        honor_labels: true
        authorization:
          credentials_file: /var/run/secrets/kubernetes.io/serviceaccount/token
        tls_config:
          ca_file: /var/run/secrets/kubernetes.io/serviceaccount/ca.crt
        kubernetes_sd_configs:
          - role: node
        relabel_configs:
          - target_label: job
            replacement: kube-proxy
          - target_label: metrics_path
            replacement: /metrics
          - source_labels: [__address__]
            target_label: instance
          - source_labels: [__meta_kubernetes_node_name]
            target_label: node
          - source_labels: [__meta_kubernetes_node_name]
            target_label: __metrics_path__
            replacement: /api/v1/nodes/$1/proxy/metrics
          - target_label: __address__
            replacement: kubernetes.default.svc:443
        metric_relabel_configs:
          - source_labels: [__name__]
            action: keep
            regex: kubeproxy_.+|process_.+|rest_client_.+|workqueue_.+
```

Prometheus' service account needs `get` on `nodes/proxy` as well. Its name depends on the
release name: `kubectl get serviceaccounts -n <namespace>` shows it.

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: prometheus-kubelet-proxy
rules:
  - apiGroups: [""]
    resources: [nodes/proxy]
    verbs: [get]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: prometheus-kubelet-proxy
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: prometheus-kubelet-proxy
subjects:
  - kind: ServiceAccount
    name: <service account>
    namespace: <namespace>
```

- `get` on `nodes/proxy` is as good as root on every node: bind the role to this account alone.
- Controllers and scheduler are in the API server's process and its `/metrics`, and there is
  no etcd, so the chart's three monitors for them have nothing to scrape.
- The service proxy is in the kubelet's process and its metrics, `kubeproxy_*`, are in the
  kubelet's `/metrics`. The chart's monitor for kube-proxy finds no pod; the last job reads
  them as `job="kube-proxy"`.
- With `kubelet.enabled: false` the chart leaves out its Kubelet dashboard and the recording
  rules `kubelet.rules`; its other kubelet rules and dashboards stay. With
  `kubeProxy.enabled: false` it leaves out its Proxy dashboard and the alert `KubeProxyDown`.
- The alternative is the chart's own monitor: start every node with `--allow-pods-to-kubelet`
  and `--kubelet-token-auth`, leave `kubelet` and `additionalScrapeConfigs` out of the values
  and do without the role. That opens to pods the port and the authentication the monitor
  uses, at the cost [security](security.md#what-pods-reach-on-nodes) names. The Kubelet
  dashboard and `kubelet.rules` are then there, and `kubeproxy_*` is under `job="kubelet"`.
- `nix/tests/monitoring-check` installs the chart both ways, with the values and the role as
  they stand here.

## Load limits

When a limit is reached, whoever uses the most is held back first: with 429 and
`Retry-After`, or by the loss of the newest connection.

| What | Limit |
| --- | --- |
| Nodes per server | about 200 with up to 2 GiB of memory, 100 for each GiB of a larger one, 1600 at most |
| Requests at once | 600 (`--max-requests-inflight`, `--max-mutating-requests-inflight`), shared out by FlowSchemas |
| Request bodies and objects being written | a quarter of the memory each |
| Connections | 512 of clients, 256 of nodes, 64 local; more above 2 GiB |
| Watches | 4096 of clients, 3072 of nodes; more above 2 GiB |
| A request that is no watch | 60 s |
| Calls to one webhook | 128 at once; waiting counts against its timeout |

The memory is that of the machine or of the unit's cgroup limit.
`vibernetes_apiserver_connections_closed_total` and `apiserver_flowcontrol_*` show who is cut
off, and `kubectl get --raw /debug/api_priority_and_fairness/dump_requests` what waits.

## Version

`vibernetes version` prints version and commit; `kubectl version` shows those of a running
server.

## Disk and clock

- Keep the state's disk from filling up: what a server does on a full disk is not tested.
- A node short of space removes unused images, then evicts pods, and reports `DiskPressure`.
- Keep all clocks within 5 minutes of each other. Servers further apart refuse each other's
  certificates.

## Troubleshooting

**The server or agent asks for `--node-ip`, or the node has a wrong InternalIP.** The machine
has no usable default route, or several addresses: [Node address](install.md#node-address).

**`cannot listen on …`.** The port is taken; the message names the flag.

**`… is accessible to others (mode …)`.** `chmod 600` the file. If somebody may have read it,
replace the key.

**`this machine cannot be a node: …`.** Usually containerd is not at `--cri-socket`.

**A node is NotReady.** `kubectl describe node <name>` gives the reason. Common ones:

- a CNI plugin is missing, or containerd's `conf_dir` is not `<data-dir>/cni/net.d`;
- `nft` or `mount` is not on the unit's `PATH`, or a kernel module is missing
  ([Requirements](install.md#requirements)).

**An agent does not join.** Its log says why:

| Message | Do |
| --- | --- |
| `not joined yet`, again and again | make the server reachable on 6443 under a name its certificate holds |
| `… is not of the certificate authority whose hash was given` | wrong cluster or old token file: compare with `vibernetes token ca-hash` |
| `the server refused the join token` | it has ended: `vibernetes token create` |
| `the server cannot be authenticated` | the token file lacks the `sha384:` part |
| `no valid certificate in …` | the certificate expired while it was off: give it a fresh token file |
| `NodeKeyMismatch`, `NodeExists` | the same machine set up anew: `vibernetes node allow <name>`. Otherwise [somebody else has the name](security.md#when-a-node-a-token-or-a-server-is-stolen) |
| `NodeRevoked` | `vibernetes node allow <name>`, if it is trusted again |
| `NodeIsServer` | give the agent another `--node-name` |
| `NodeNameNotAllowed` | the token is for other nodes |
| `TooManyNewNodes` | 256 new names in a day. Not yours? Delete the token and revoke the names |
| `RequestOutdated` | wait for the next try; if it stays, the servers' clocks differ |

**`the cluster does not take this node's certificate any more`.** The node was revoked, or the
cluster restored from before it joined. See `vibernetes node list`, and give it a good token.

**A server warns that another machine has joined under its node name.** After an agent became a
server this is expected: `vibernetes node allow <name>`. Otherwise find that machine and
replace the join tokens.

**A server does not join: `<server> did not let this server in`.** The token was used, has
ended or is of another cluster: `vibernetes member token`. `cannot ask <server>`: port 6444
is closed.

**A program in a pod gets `401 Unauthorized` about an hour after its start.** It read its
service-account token once. The server's log names the pod:
[Service-account tokens in pods](security.md#service-account-tokens-in-pods).

**No DNS in pods.** Look at the CoreDNS pods. If they run on another node, UDP 51820 has to be
open between the nodes and `wireguard` loaded. The event `ClusterCIDRMismatch` means that an
agent has another `--cluster-cidr` than the servers.

**`no server to ask at …`.** Wrong `--data-dir`, wrong user, or the server does not run.
