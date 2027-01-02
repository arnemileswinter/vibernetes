<a href="../README.md"><img src="images/icon.svg" alt="Vibernetes" width="64"></a>

# Install

`vibernetes server` runs a control plane and, unless told otherwise, a node on
the same machine. `vibernetes agent` runs a node that joins a server.
`vibernetes <command> --help` describes every flag.

The NixOS module (`nixosModules.default` of the flake) is the tested install. On
another distribution you set up the requirements by hand; that path is tested with
a single machine on Ubuntu 24.04. Moving a cluster: [Coming from k3s](from-k3s.md).

## Requirements

| What | Detail |
| --- | --- |
| Architecture | x86-64 (baseline) or aarch64 |
| Service manager | systemd, best 253 or newer ([older versions](#systemd-before-253)) |
| cgroups | v2, systemd cgroup driver in the runtime |
| Kernel modules | `overlay`, `nf_tables`, `nf_conntrack`, `nf_nat`, `wireguard`, `veth`; for bandwidth annotations also `ifb`, `sch_tbf`, `sch_ingress`, `cls_u32`, `act_mirred` |
| sysctl | `net.ipv4.ip_forward=1`; the agent sets the others the kubelet sets |
| Container runtime | containerd on `/run/containerd/containerd.sock` with crun; runc is not tested |
| CNI plugins | `ptp`, `host-local`, `bandwidth`, `loopback` in a directory containerd's `bin_dirs` names |
| On the unit's `PATH` | `nft`, `mount` |
| For `iscsi` and `fc` volumes | `blkid`, `blockdev`, `fsck`, `mkfs.<type>`; a running `iscsid` or `multipathd` |
| User | root |

A server with `--disable-agent` is no node and needs none of the runtime, CNI and
kernel parts.

The module sets all of this up. Elsewhere, write `/etc/containerd/config.toml` with
the directories your packages use, and restart containerd:

```toml
version = 3

[plugins."io.containerd.cri.v1.runtime"]
disable_hugetlb_controller = false

[plugins."io.containerd.cri.v1.runtime".containerd]
default_runtime_name = "crun"

[plugins."io.containerd.cri.v1.runtime".containerd.runtimes.crun]
runtime_type = "io.containerd.runc.v2"

[plugins."io.containerd.cri.v1.runtime".containerd.runtimes.crun.options]
BinaryName = "/usr/bin/crun"
SystemdCgroup = true

[plugins."io.containerd.cri.v1.runtime".cni]
bin_dirs = ["/opt/cni/bin"]
conf_dir = "/var/lib/vibernetes/cni/net.d"
```

- Name the kernel modules in `/etc/modules-load.d/vibernetes.conf` and the sysctl in
  `/etc/sysctl.d/90-vibernetes.conf`.
- Turn off a service that empties the whole nftables ruleset when it reloads, as
  `nftables.service` does with `flush ruleset`. The agent puts its tables back, but
  until then no NetworkPolicy and no Service holds.
- Stop and clean up any other kubelet on the machine first. The agent kills what runs
  below `kubepods.slice` and is not its own.
- The unit is [`dist/vibernetes.service`](../dist/vibernetes.service), its settings are
  in `/etc/vibernetes/env` ([README](../README.md#any-linux)). Do not add options that
  give it a mount namespace of its own (`ProtectSystem`, `PrivateTmp` and the like) or
  `RestrictSUIDSGID`: pod volumes would break. For a server with `--disable-agent`,
  `dist/server-only.conf` adds them.

### Ubuntu 24.04

Its crun 1.14.1 cannot start containers with containerd 2.4 (`unknown version
specified`). Install the binary from
[crun's releases](https://github.com/containers/crun/releases), 1.32 is tested, and
set `BinaryName` to it. `containernetworking-plugins` puts the plugins in
`/usr/lib/cni`, the package of Microsoft's repository in `/opt/cni/bin`.

### Debian 13

```sh
apt-get install containerd crun containernetworking-plugins nftables
```

This is containerd 1.7: write `version = 2` and
`plugins."io.containerd.grpc.v1.cri"` in place of `version = 3` and
`plugins."io.containerd.cri.v1.runtime"`, and `bin_dir = "/usr/lib/cni"` in place of
`bin_dirs`.

### systemd before 253

The node sends no `SystemOOM` events where `kernel.dmesg_restrict` is 1. Versions 245
to 251 also keep the agent from block devices. Only there, and only for `iscsi` or
`fc` volumes, add a drop-in to the unit, with `sd_mod` and `dm_mod` loaded at boot:

```ini
[Service]
DeviceAllow=block-sd rw
DeviceAllow=block-device-mapper rw
```

### NixOS module

The options are described in [`nix/module.nix`](../nix/module.nix). Most are a flag
in camel case (`nodeIp`, `clusterCidr`); `extraFlags` takes the rest. What is more
than a flag:

- **Firewall.** `openFirewall` opens the [ports](#ports) of the role, and
  `openFirewallFrom = [ "192.0.2.0/24" ]` limits them to these sources: list all nodes
  and clients. Node ports are limited by this option alone, because they are forwarded
  before the rules of `networking.firewall` apply. `publicNodePorts.tcp = [ 30080 ]` and
  `publicNodePorts.udp` name the node ports that every source reaches all the same;
  give a Service such a number as its `nodePort`. `podHostPorts` are the ports of the
  machine itself that its pods may reach.
- **Registries.** `registries.<name>` sets mirrors, authorities and credentials:

  ```nix
  services.vibernetes.registries."docker.io".mirrors = [
    { url = "https://mirror.example.org"; credentialsFile = "/run/secrets/mirror"; }
  ];
  ```

  The file holds one line, `<user>:<password>`. Registries that exchange it for a token
  (Docker Hub, ghcr.io) need `imagePullSecrets` or a credential provider instead. A
  mirror decides which image a tag means: name only mirrors you trust.
- **Images.** `preloadImages` imports image archives at boot, for machines without a
  registry; include the pause image and CoreDNS. Give new content a new tag, as a pod
  may start before the import is done.
- **Manifests.** `manifests` are applied as in [Manifests](#manifests). No Secrets: the
  Nix store is readable by everyone.
- **One small machine.** `slice.enable` runs the unit beside the pods in a slice of its
  own, so that it keeps CPU, disk and memory when pods want them all.
- **aarch64 from an x86-64 machine.** Set `package` to
  `vibernetes.packages.x86_64-linux.vibernetes-aarch64`, which is cross-compiled. The
  building machine also needs `boot.binfmt.emulatedSystems = [ "aarch64-linux" ]`.

## Ports

| Port | Open to | Flag |
| --- | --- | --- |
| 6443 TCP | clients, agents, pods | `--secure-port` |
| 6444 TCP | the other servers, with several servers | `--cluster-port` |
| 10250 TCP | servers, metric scrapers | none |
| 51820 UDP | all nodes | `--wireguard-port`, the same everywhere |
| 30000-32767 TCP, UDP | clients of node ports | `--service-node-port-range` |
| 10256 TCP, loopback only | load balancers that check the node | `--proxy-healthz-bind-address` |

All but the node ports and 10256 are TLS 1.3 or WireGuard and authenticate the caller.
Pods do not reach 10250 unless `--allow-pods-to-kubelet` is set
([security](security.md#what-pods-reach-on-nodes)).

A pod can take any other port of its node as a host port, also one that a service of the
machine listens on: a pod on port 22 stands in the place of the SSH server. Name such
ports with `--reserved-host-ports=22,53`. A pod that asks for one runs without its host
ports and gets the event `FailedHostPorts`.

## Single server

```sh
vibernetes server --node-ip=192.0.2.10
export KUBECONFIG=/var/lib/vibernetes/admin.kubeconfig
kubectl get nodes
```

The state is in `--data-dir`, by default `/var/lib/vibernetes`. For a look at the API
without root or containerd:

```sh
vibernetes server --ephemeral-store --disable-agent --data-dir=/tmp/v8s
```

### Node address

`--node-ip` is the address of the machine in the cluster. Without it the address on the
default route is taken; set it when the host has several. `--advertise-address` changes
only what clients of the API are told, and `--tls-san=<name|ip>` adds a name to the
serving certificate.

`--node-external-ip=<ip>[,<ip>]` names the addresses the machine is reached at from
outside the cluster, IPv4, IPv6 or both, on a server and on an agent; in the NixOS
module `nodeExternalIps`. The node reports them as `ExternalIP` in its status, where
`kubectl get nodes -o wide` shows the first and controllers that publish node addresses
read them. A start without the flag takes them off the node. On a server the serving
certificate of the API holds them from the next start, so clients and joining agents can
use `https://<external-ip>:6443` without `--tls-san`. The flag opens no port and does not
change the advertise address. An address others cannot reach the machine at (loopback,
unspecified, multicast) or one given twice is refused.

A machine behind NAT or with a public address beside its private one gets the private
address as `--node-ip` and the public one as `--node-external-ip`. The cluster keeps
using the node addresses: the `kubernetes` Service leads to the advertise address,
WireGuard between the nodes goes to each node's `--node-ip`, and the servers reach a
node's API at it. All nodes therefore have to reach one another at their node addresses;
for nodes that see each other only at public addresses, make that address the `--node-ip`
of a private network that joins them.

### Admin kubeconfig

`<data-dir>/admin.kubeconfig` belongs to `cluster-admin` and ends after 90 days. The
server writes a new one at every start and every 72 days. To use it from another machine,
copy it and replace `127.0.0.1` by an address the certificate holds.

### Flags from a file

`--config=<file>` is YAML with the names of flags as keys. A flag on the command line
counts instead of the same key.

```yaml
node-ip: 192.0.2.10
tls-san: [api.example.org, 192.0.2.100]
```

Files with secrets (tokens, keys, kubeconfigs with credentials, the encryption
configuration) must be mode 0600 or 0400, belong to root or the server's user, and not
lie in the Nix store. Other configuration files may be read by all, but written only by
their owner. The server refuses them otherwise.

### Users and permissions from other systems

All off unless given; several servers need the same flags and files.

| Flag | Takes |
| --- | --- |
| `--oidc-issuer-url`, `--oidc-client-id`, further `--oidc-*` | one OpenID Connect issuer |
| `--authentication-config` | an `AuthenticationConfiguration` with any number of issuers |
| `--authentication-token-webhook-config-file` | a kubeconfig of a webhook for `v1` TokenReviews |
| `--extra-client-ca-file` | a PEM bundle of further authorities for client certificates |
| `--authorization-config` | an `AuthorizationConfiguration`: the authorizers and their order |

```yaml
apiVersion: apiserver.config.k8s.io/v1
kind: AuthenticationConfiguration
jwt:
  - issuer:
      url: https://login.example.com
      audiences: [vibernetes]
    claimMappings:
      username: {claim: sub, prefix: "oidc:"}
      groups: {claim: groups, prefix: "oidc:"}
```

The two configuration files are read again when they change; one that is not valid is
logged and changes nothing. Replace them with `mv`, so that no half-written file is read.
What such tokens can grant is in
[security.md](security.md#users-and-permissions-from-other-systems).

`--extra-client-ca-file` (NixOS: `extraClientCaFile`) is for people whose certificates come
from a PKI of your own, for a day at a time for example:

```sh
vibernetes server --extra-client-ca-file=/etc/vibernetes/people-ca.crt
```

- The common name of such a certificate is the user, its organizations are the groups. It
  needs the extended key usage `clientAuth`. Give the user or a group rights with RBAC.
- Every certificate of the bundle is an authority by itself. Put in the intermediate that
  issues to people and not the root above it: then nothing else under that root counts, and
  clients send their certificate alone. With the root in it, clients send the intermediate
  along, which then needs `clientAuth` itself.
- The file is read when the server starts: restart every server after changing it.
- It adds to the cluster's own client authority and replaces nothing. Nodes and extension
  API servers do not take these certificates.

### Admission plugins

The default chain is in [differences.md](differences.md#admission).
`--enable-admission-plugins` adds upstream's optional plugins,
`--disable-admission-plugins` takes some away, and `--admission-control-config-file`
names an `AdmissionConfiguration` as for kube-apiserver. The level that namespaces
without labels get, for example:

```yaml
apiVersion: apiserver.config.k8s.io/v1
kind: AdmissionConfiguration
plugins:
- name: PodSecurity
  configuration:
    apiVersion: pod-security.admission.config.k8s.io/v1
    kind: PodSecurityConfiguration
    defaults: {enforce: baseline, warn: restricted}
    exemptions: {namespaces: [kube-system]}
```

`EventRateLimit` and `ImagePolicyWebhook` do not start without a configuration. The
webhook and policy plugins take `staticManifestsDir`: webhooks and policies that hold
from the first request on and cannot be changed through the API.

### IPv4 and IPv6

`--node-ip`, `--cluster-cidr` and `--service-cluster-ip-range` take one value or one of
each family. The first is the primary family.

```sh
vibernetes server --node-ip=192.0.2.10,2001:db8::10 \
    --cluster-cidr=10.42.0.0/16,fd00:42::/48 \
    --service-cluster-ip-range=10.43.0.0/16,fd00:43::/112
```

- Decide before the first start: nodes keep the pod ranges they have.
- An IPv6 Service range is no wider than a /64.
- A node with IPv6 pods ignores router advertisements. If the host gets its address or
  route from them, set `net.ipv6.conf.<uplink>.accept_ra=2` (NixOS:
  `routerAdvertisementsOn`; systemd-networkd: `IPv6AcceptRA=yes`), for the uplink only.

## Adding an agent

1. On the server, make a token for the node:

   ```sh
   vibernetes token create --node-name=node-b --out=/root/node-b.token
   ```

   It is good for 24 hours (`--ttl`) and holds the hash of the cluster's certificate
   authority, which the agent checks before it sends anything.

2. Copy the file to the agent, mode 0600 and owned by root, and start it:

   ```sh
   vibernetes agent --server=https://192.0.2.10:6443 --node-ip=192.0.2.11 \
     --token-file=/var/lib/vibernetes/node-b.token
   ```

- The name now belongs to the keys in `<data-dir>/agent`
  ([Node identity](security.md#node-identity)). A machine that was set up anew is denied
  its old name until `vibernetes node allow <name>` is run on a server.
- An agent that has joined needs no token any more, unless its certificate expires while
  it is off.
- With another `--cluster-cidr` on the servers, give agents the same.

### Machines declared before the cluster exists

Make the files up front; neither command needs a cluster:

```sh
vibernetes certificate create-ca --out=server-ca.pem
vibernetes token generate --node-name=node-a --ca-file=server-ca.pem --out=node-a.token
```

- `server --server-ca-file=server-ca.pem` gives a new cluster that authority.
- `server --agent-token-file=agent-tokens` holds the lines of all token files. Agents can
  join with them for as long as they are in the file, which is read again within 10 s of
  a change.
- `agent --token-file=node-a.token` is all an agent needs.

Never make up a token yourself, and read what a standing token means in
[security.md § Node join tokens](security.md#node-join-tokens).

## Three control-plane servers

An odd number of servers: three tolerate the loss of one, five the loss of two. There is no
upper limit, but every write waits for a majority, so more than five seldom pay off. Each
serves the API, one leads.

```sh
vibernetes server --node-ip=192.0.2.10 --cluster-init              # the first
vibernetes member token --out=/root/join-token                     # on it, one for each further server
vibernetes server --node-ip=192.0.2.20 --join=192.0.2.10:6444 \
  --join-token-file=/root/join-token                               # the second, on an empty data directory
```

- A token lets one server in, within an hour. TCP 6444 has to be open between the servers.
- Later starts need neither `--cluster-init` nor `--join`; keeping them does no harm.
- Agents learn all servers from the cluster and move to another one within about half a
  minute when theirs is gone. For the first join, repeat `--server`, or use a name that
  leads to all of them and is in every server's `--tls-san`.
- Servers declared before the cluster exists share one standing token:
  `vibernetes member standing-token --out=server-token`, given to every server as
  `--join-token-file`. Give the joining ones `--server-ca-file` too. This file is worth
  every key of the cluster ([Join tokens](security.md#join-tokens)).

### From one server to several, and back

Take a snapshot, stop the single server and start it on the same directory with
`--cluster-init` and `--node-ip`; the others join as above. Back: `member remove <id>`
for every other server.

To make an agent a server, start it with `--join` and `--join-token-file` on its data
directory, then run `vibernetes node allow <name>` on a server. Its pods keep running.

### Members

```sh
vibernetes member list
vibernetes member remove <id>
```

`remove` is for good: a replacement joins with an empty data directory. It refuses when
too few of the remaining servers answer. If the removed server's disk is not in trusted
hands, see [security.md](security.md#removing-a-control-plane-server).

### Quorum loss

Without a majority nothing can be written; pods keep running.

- Servers that are only stopped: start them.
- One gone for good: `member remove`, then join a replacement.
- Most gone for good: [operations.md § Most servers lost](operations.md#most-servers-lost).

## Cluster DNS

The server deploys CoreDNS with one replica. With more than one node run two, or names
stop resolving for about six minutes when its node dies:

```sh
kubectl -n kube-system scale deployment coredns --replicas=2
```

To run your own, start every server with `--disable-coredns` and give your Service in
`kube-system` the address of `--cluster-dns` (`10.43.0.10`). `--cluster-dns=none` is a
cluster without DNS.

## Node registration and limits

Labels, taints, pod limits, eviction, image collection and log rotation have the kubelet's
flags and defaults, for each node by itself. Different from what you may expect:

- `--node-label` and `--node-taint` count only when a node registers for the first time.
  Labels such as `node-role.kubernetes.io/...` are refused there; set them with
  `kubectl label`.
- `--eviction-hard` replaces all defaults when given.
- Keep `--shutdown-grace-period` 30 s below the unit's `TimeoutStopSec`, on a server 60 s.

## Manifests

The leading server applies `*.yaml`, `*.yml` and `*.json` in
`<data-dir>/server/manifests` and below, with server-side apply. It looks every 15 s.

- Whoever can write there is cluster-admin. Files that others than root or the server's
  user can write are refused.
- A file is applied when it changes and when a server starts or takes the lead. What it
  sets is set back then; fields it does not name stay.
- **When a file is removed, the objects it created are deleted**, and all that is in a
  Namespace it created. To keep an object, remove its annotation
  `vibernetes.io/manifest` first.
- An object may come before its namespace or CustomResourceDefinition: what fails is tried
  again.
- `<name>.skip` beside a file makes the server ignore it.
- With several servers keep the directories the same: that of the leader counts.
- Failures are events: `kubectl get events -n default --field-selector
  involvedObject.name=kube-system`.

`--manifests-dir` names other directories, `--disable-manifests` turns this off.

## Node reservations and resource managers

`--system-reserved`, `--kube-reserved` and the CPU, memory and topology managers have the
kubelet's flags; nothing is reserved or pinned by default.

- The static CPU policy needs `--reserved-cpus`.
- With `--memory-manager-policy=Static`, `--reserved-memory` has to add up to the memory
  the node keeps from pods, 100Mi of eviction included.
- With a configuration the machine cannot honour, pods are refused with
  `UnexpectedAdmissionError` and the reason.

Device plugins and the pod resources API are at the kubelet's paths.

## NetworkPolicy

Enforced by every node, with nothing to install. Traffic that comes through a node port of
another node matches no pod or namespace selector, only an `ipBlock`. A policy a node
cannot read or apply allows nothing, and gets the event `UnreadableNetworkPolicy`.

Traffic between pods on different nodes is always encrypted (WireGuard).

## Another pod network

For Cilium, Calico and others, the same on every server and agent:

| Flag | The node then |
| --- | --- |
| `--disable-pod-network` | builds no pod network and forwards no host ports; needs the next one too |
| `--disable-network-policy` | enforces no NetworkPolicy |
| `--disable-service-proxy` | programs no Services |

- containerd's `conf_dir` and `bin_dirs` have to be the plugin's directories, usually
  `/etc/cni/net.d` and `/opt/cni/bin`. The module sets them with `disablePodNetwork`.
- The plugin has to take pod addresses from `--cluster-cidr`, best from the node's own pod
  range.
- Encryption, NetworkPolicy, host ports and dropping forged source addresses are up to the
  plugin. The rules that keep pods from 10250 and 6444 know pods by their address only.
- If it uses a bridge and the service proxy stays on, load `br_netfilter` and set
  `net.bridge.bridge-nf-call-iptables=1` and `net.bridge.bridge-nf-call-ip6tables=1`.

To switch a cluster over, drain and reboot every node with the new settings, servers
first. Nodes of the two kinds do not reach each other's pods.

## Data directories

| Path | Content |
| --- | --- |
| `<data-dir>/store.redb`, `consensus.redb` | cluster state; the log, with several servers |
| `<data-dir>/sealing.key`, `pki/`, `peer/` | the cluster's keys |
| `<data-dir>/admin.kubeconfig` | cluster-admin |
| `<data-dir>/server/manifests/` | [Manifests](#manifests) |
| `<data-dir>/snapshots/`, `audit.log` | backups, audit log |
| `<data-dir>/agent/`, `network/`, `cni/net.d/` | the node's keys and network |
| `/var/lib/kubelet`, `/var/log/pods` | pod volumes, container logs |

The data directory, `/var/lib/kubelet` and `/var/log/pods` may be links or filesystems of
their own, if root owns them and nobody else can write there.

## Uninstall

`vibernetes uninstall` has not been run against a node yet.

1. `systemctl disable --now vibernetes`. The pods keep running.
2. `vibernetes uninstall`, as root, with containerd running: stops and removes all pods,
   their mounts, the pod network and the nftables tables. If it reports an error, run it
   again.
3. `vibernetes uninstall --remove-data` also deletes volumes, logs and the data directory.
   On a server this destroys the cluster's keys: keep a [backup](operations.md#backup-and-restore).
4. Remove the unit file, and the Node: `kubectl delete node <name>`.
