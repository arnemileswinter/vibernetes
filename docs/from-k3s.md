<a href="../README.md"><img src="images/icon.svg" alt="Vibernetes" width="64"></a>

# Coming from k3s

Much will look familiar: one binary, the same default ranges for pods and
Services, a directory of manifests the server applies. This page says what to
bring along, how to move, and what things are called here.

There is no conversion in place. Vibernetes does not read the datastore of k3s:
you set up a new cluster, on the same machines or beside the old one, and apply
your workloads to it again.

## What to bring along

k3s comes with components that you choose and install yourself here:

| In k3s | Here |
| --- | --- |
| Traefik | install an ingress controller or a Gateway API implementation |
| ServiceLB | install a load balancer such as MetalLB, or use node ports or host ports |
| local-path provisioner | install [the same provisioner](https://github.com/rancher/local-path-provisioner) from its own manifest, or a CSI driver. Make the StorageClass the default if your claims name none |
| Helm controller (`HelmChart`, `HelmChartConfig`) | run `helm` yourself or through a tool such as Argo CD or Flux |
| metrics-server | nothing to do: the API server answers `kubectl top` |
| CoreDNS | nothing to do: it comes with the server |
| Network policy controller | nothing to do: part of the node |
| containerd, runc, CNI plugins | install containerd, crun and the CNI plugins on the machine ([requirements](install.md#requirements)); the NixOS module does |

## Moving

1. **Collect the manifests.** Those in git or in a chart can be applied as they are.
   Look for objects that exist only in the cluster, Secrets above all.
2. **Look for what is not supported.** Old fields and annotations that upstream has
   deprecated are refused: [the list](differences.md#deprecated-upstream-and-not-supported).
   `kubectl apply --dry-run=server` against a test server shows them.
3. **Back up the data in the volumes** with a tool that works on files or in the
   application, and try to restore it. Volumes of the local-path provisioner are
   directories below `/var/lib/rancher/k3s/storage`, and the uninstall script of k3s
   deletes them.
4. **Keep a way back:** a snapshot of the k3s datastore together with
   `/var/lib/rancher/k3s/server/token`, or a disk image.
5. **Take k3s off the machine** with `k3s-uninstall.sh`, on agents
   `k3s-agent-uninstall.sh`, and reboot. The two cannot run on one machine at a time:
   they use the same ports and manage the same cgroups.
6. **Set up the server, then the agents:** [install.md](install.md#single-server).
   Every node gets a new identity and a new token.
7. **Install the components** from the table above, restore the volumes and apply the
   workloads.
8. **Hand out new credentials.** Kubeconfigs and service account tokens of the old
   cluster are not valid in the new one.

## Files and commands

| k3s | Vibernetes |
| --- | --- |
| `/etc/rancher/k3s/config.yaml` | any file, named by `--config=<file>` |
| `/etc/rancher/k3s/k3s.yaml` | `/var/lib/vibernetes/admin.kubeconfig` |
| `/etc/rancher/k3s/registries.yaml` | containerd's `hosts.toml` files ([install.md](install.md#requirements)) |
| `/var/lib/rancher/k3s/server/manifests` | `/var/lib/vibernetes/server/manifests` ([Manifests](install.md#manifests)) |
| `/var/lib/rancher/k3s/server/token` | `vibernetes token create`: tokens end after a day unless you say otherwise |
| `k3s kubectl` | `kubectl`, installed on its own |
| `k3s crictl` | `crictl`, installed on its own |
| `k3s etcd-snapshot save` | `vibernetes snapshot save <file>` ([Backup](operations.md#backup-and-restore)) |
| `k3s-uninstall.sh` | `vibernetes uninstall` ([Uninstall](install.md#uninstall)) |

A manifest that is removed from the directory takes the objects it created with it;
in k3s they stay. The annotation `vibernetes.io/manifest` marks them: remove it from
an object that is to stay.

## Flags

These are the same: `--cluster-cidr`, `--cluster-dns`, `--cluster-domain`,
`--service-node-port-range`, `--node-name`, `--node-ip`, `--node-external-ip`,
`--node-label`, `--node-taint`, `--tls-san`, `--advertise-address`, `--bind-address`,
`--data-dir`, `--resolv-conf`, `--protect-kernel-defaults`, `--cluster-init`,
`--disable-network-policy`.

| k3s | Vibernetes |
| --- | --- |
| `--service-cidr` | `--service-cluster-ip-range` |
| `--https-listen-port` | `--secure-port` |
| `--server` and `--token` on an agent | `--server` and `--token-file` |
| `--server` and `--token` on a further server | `--join` and `--join-token-file` |
| `--container-runtime-endpoint` | `--cri-socket` |
| `--flannel-backend=none` | `--disable-pod-network` with `--disable-network-policy` ([Another pod network](install.md#another-pod-network)) |
| `--flannel-backend=wireguard-native` | the default |
| `--disable-kube-proxy` | `--disable-service-proxy` |
| `--disable=coredns` | `--disable-coredns` |
| `--secrets-encryption` | always on; `--encryption-provider-config` for keys of your own |
| `--etcd-snapshot-schedule-cron`, `--etcd-snapshot-retention`, `--etcd-snapshot-dir` | `--snapshot-schedule`, `--snapshot-retention`, `--snapshot-dir` |
| `--etcd-s3…` | copy the files of `--snapshot-dir` yourself |
| `--kube-apiserver-arg=client-ca-file=…` with authorities of your own added | `--extra-client-ca-file` with those authorities alone ([install.md](install.md#users-and-permissions-from-other-systems)) |
| `--kubelet-arg`, `--kube-apiserver-arg` and the like | many upstream flags exist under their own names: `vibernetes server --help` |

## What else is different

- TLS 1.3 only: a client that speaks nothing newer than 1.2 cannot connect.
- Services and NetworkPolicy use nftables. Rules of your own belong in tables of
  their own.
- Every control-plane server holds the state in its own embedded store. There is no
  external datastore.
- `--node-external-ip` sets the `ExternalIP` addresses of the node and, on a server, puts
  them in the serving certificate of the API. It does not change the advertise address,
  which k3s takes from the flag: give `--advertise-address` if the cluster is to use it.
  The node's own serving certificate holds only its `--node-ip`. There is no
  `--flannel-external-ip`: WireGuard between nodes always goes to `--node-ip`. There is
  no `k3s.io/external-ip` annotation, and a start without the flag takes the address off
  the node.

The complete list is in [differences.md](differences.md).
