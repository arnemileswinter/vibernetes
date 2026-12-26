# Install

`vibernetes server` runs a control plane and, unless told otherwise, a node on
the same machine. `vibernetes agent` runs a node that joins a server.
`vibernetes <command> --help` prints the flags of a command; `--help` and
`-h` are understood in any position.

The NixOS module (`nix/module.nix`, `nixosModules.default` of the flake) is the
tested install. On any other distribution the prerequisites below are set up by
hand; that path is not tested.

## Requirements

Every machine, server or agent, runs a node unless the server has
`--disable-agent`. A node needs:

| What | Detail |
| --- | --- |
| Architecture | x86-64 (baseline, no x86-64-v2) or aarch64 |
| Service manager | systemd, 253 or newer for all features ([older versions](#systemd-before-253)). The unit needs `Delegate=true`, `KillMode=process` and a `LimitNOFILE` whose hard limit is 8192 or more, up to which the process raises its own; the agent has systemd make the slices of pods and asks it whether the machine goes down, as root on `/run/systemd/private` |
| cgroups | cgroup v2 at `/sys/fs/cgroup`, systemd cgroup driver in the runtime (`SystemdCgroup = true`) |
| Kernel modules | `overlay`, `nf_tables`, `nf_conntrack`, `nf_nat`, `wireguard`, `veth`; for pods with bandwidth annotations also `ifb`, `sch_tbf`, `sch_ingress`, `cls_u32` and `act_mirred`, which the kernel loads on demand |
| sysctl | `net.ipv4.ip_forward=1`. The agent sets the others at its start, as the kubelet does: `vm.overcommit_memory=1`, `vm.panic_on_oom=0`, `kernel.panic=10`, `kernel.panic_on_oops=1`, and `kernel.keys.root_maxkeys` and `root_maxbytes` to at least 1000000 and 25000000. It logs each change, and warns where it may not, as on a read-only `/proc/sys`. With `--protect-kernel-defaults` it changes none and does not start where one differs. With `vm.panic_on_oom=2` a container at its own memory limit would panic the machine |
| Container runtime | containerd serving CRI `runtime.v1` on `/run/containerd/containerd.sock` (`--cri-socket` names another path), with crun as the OCI runtime |
| CNI plugins | `ptp`, `host-local` and `bandwidth` (the configuration the agent writes, CNI spec 1.0.0) and `loopback` (containerd, unless it runs with `use_internal_loopback`), executable in a directory that containerd's `bin_dirs` names. All of them are needed whatever the pods ask for: the agent looks when it starts and every 30 s, and while one is missing the node is NotReady with a reason that names it and the directories. The NixOS module provides them |
| On `PATH` of the unit | `nft` (nftables), `mount` (util-linux) |
| For `iscsi` and `fc` volumes, also on `PATH` | `blkid`, `blockdev` and `fsck` (util-linux), `mkfs.<type>` and `fsck.<type>` of the filesystems in use, `iscsiadm` with a running `iscsid` (open-iscsi) for `iscsi`, its records in `/var/lib/iscsi` or `/etc/iscsi` if volumes use CHAP, `multipath` with a running `multipathd` where disks have several paths. The module adds them from `services.openiscsi`, `services.multipath` and `boot.supportedFilesystems` |
| User | root |

The code checks no version of containerd, crun or the CNI plugins. What is
tested is what the nixpkgs revision pinned in `flake.nix` ships. runc in place
of crun is not tested.

containerd reads the CNI configuration from a directory the agent writes to,
`<state directory>/cni/net.d` ([another one](#another-pod-network) for a pod
network of your own). The module configures containerd like this. On another
distribution write it into `/etc/containerd/config.toml`, with the directories
its packages use, and restart containerd. Every containerd 2 reads
`version = 3`; 1.7 does not, see [Debian 13](#debian-13):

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

By default containerd leaves out the limits on huge pages, and a container may
use more than it asks for. With `disable_hugetlb_controller = false` it sets
them, and only logs a warning for each container where the kernel has no
`hugetlb` controller.

Load the kernel modules and set the sysctls at every boot, the modules in
`/etc/modules-load.d/vibernetes.conf`, one name in a line, and the sysctls in
`/etc/sysctl.d/90-vibernetes.conf`; `systemctl restart systemd-modules-load` and
`sysctl --system` apply both at once.

Leave a service off that empties the whole nftables ruleset when it starts or
reloads, as `nftables.service` does where `/etc/nftables.conf` has `flush
ruleset`. The agent puts its tables back, but until then no NetworkPolicy and no
Service holds.

The agent removes every pod slice below `kubepods.slice` that belongs to no pod
it or its runtime knows, and kills what runs there. Stop and clean up a k3s or
kubelet on the machine before the first start.

The systemd unit for other distributions is `dist/vibernetes.service`; it
reads `V8S_ROLE` and `V8S_FLAGS` from `/etc/vibernetes/env`
([README](../README.md#any-linux)). Do not add options that give the unit a
private mount namespace (`ProtectSystem`, `ProtectHome`, `PrivateTmp`,
`ReadWritePaths`) or `RestrictSUIDSGID`: the agent mounts pod volumes that
containerd must see and sets the setgid bit on volume directories. For a server
with `--disable-agent`, which does neither, `dist/server-only.conf` adds them.
What the unit may do is in [security.md § The systemd unit](security.md#the-systemd-unit).

### Debian 13

```sh
apt-get install containerd crun containernetworking-plugins nftables
```

These are containerd 1.7, which knows `version = 2` and other names, and the CNI
plugins in `/usr/lib/cni`. `/etc/containerd/config.toml`:

```toml
version = 2

[plugins."io.containerd.grpc.v1.cri"]
disable_hugetlb_controller = false

[plugins."io.containerd.grpc.v1.cri".containerd]
default_runtime_name = "crun"

[plugins."io.containerd.grpc.v1.cri".containerd.runtimes.crun]
runtime_type = "io.containerd.runc.v2"

[plugins."io.containerd.grpc.v1.cri".containerd.runtimes.crun.options]
BinaryName = "/usr/bin/crun"
SystemdCgroup = true

[plugins."io.containerd.grpc.v1.cri".cni]
bin_dir = "/usr/lib/cni"
conf_dir = "/var/lib/vibernetes/cni/net.d"
```

### systemd before 253

Versions before 253 do not know `OpenFile=`, through which the agent gets the
kernel log. It then opens the log itself, which the kernel refuses where
`kernel.dmesg_restrict` is 1 and systemd 245 to 251 refuses always. The agent
logs that, and the node sends no `SystemOOM` events.

Versions 245 to 251 keep a unit with `ProtectClock=yes` from every device but
the pseudo devices, so from every block device. `iscsi` and `fc` volumes fail there with an event that names the device
policy, and raw block volumes have no capacity in the statistics. On these
versions, and only if the node uses `iscsi` or `fc` volumes, allow the agent
their disks in `/etc/systemd/system/vibernetes.service.d/disks.conf`:

```ini
[Service]
DeviceAllow=block-sd rw
DeviceAllow=block-device-mapper rw
```

`block-device-mapper` is for disks with several paths; leave it out without
`multipathd`. systemd looks the names up in `/proc/devices` when the unit
starts, so `sd_mod` and `dm_mod` have to be loaded by then. From 252 on leave
the file out: `ProtectClock=` closes no block device there, and any
`DeviceAllow=` closes all devices it does not name, `/dev/kmsg` among them.

### NixOS module

The module enables containerd with the configuration above, loads the kernel
modules, sets the sysctls, puts `vibernetes` on `PATH` and runs the unit with
`--data-dir=<dataDir>`. Options of `services.vibernetes`:

| Option | Role | Flag or effect |
| --- | --- | --- |
| `enable`, `package` | both | for aarch64 see [Building for aarch64 on x86-64](#building-for-aarch64-on-x86-64) |
| `role` | both | `server` (default) or `agent` |
| `disableAgent` | server | `--disable-agent`; no containerd, no kernel modules, no node ports in the firewall, and a unit with far fewer rights ([security](security.md#the-systemd-unit)) |
| `slice.enable`, `slice.cpuWeight`, `slice.ioWeight`, `slice.memoryLow` | both | run the unit in `vibernetes.slice` beside the pods, with these shares; see [One small machine](#one-small-machine) |
| `dataDir` | both | `--data-dir`, default `/var/lib/vibernetes` |
| `nodeIp` | both | `--node-ip`; a loopback address is refused |
| `tokenFile` | both | `--token-file`; an agent needs it to join; keep it out of the Nix store |
| `clusterDns`, `clusterDomain` | both | `--cluster-dns`, `--cluster-domain` |
| `clusterCidr` | both | `--cluster-cidr`, a list: one range or one of each IP family |
| `routerAdvertisementsOn` | both | uplink interfaces that keep accepting IPv6 router advertisements, see [IPv4 and IPv6](#ipv4-and-ipv6) |
| `serviceCidr` | server | `--service-cluster-ip-range`, a list likewise |
| `disablePodNetwork`, `disableNetworkPolicy`, `disableServiceProxy` | both | `--disable-pod-network`, `--disable-network-policy`, `--disable-service-proxy`, see [Another pod network](#another-pod-network) |
| `podsReachKubelet` | both | `--allow-pods-to-kubelet`; see [security](security.md#what-pods-reach-on-nodes) |
| `proxyHealthzBindAddress` | both | `--proxy-healthz-bind-address`; `openFirewall` does not open its port |
| `reservedHostPorts` | both | `--reserved-host-ports` |
| `systemReserved`, `kubeReserved` | both | `--system-reserved`, `--kube-reserved` |
| `cpuManagerPolicy`, `cpuManagerPolicyOptions`, `reservedCpus` | both | `--cpu-manager-policy`, `--cpu-manager-policy-options`, `--reserved-cpus` |
| `memoryManagerPolicy`, `reservedMemory` | both | `--memory-manager-policy`, `--reserved-memory` (one per list entry) |
| `topologyManagerPolicy`, `topologyManagerPolicyOptions`, `topologyManagerScope` | both | `--topology-manager-policy`, `--topology-manager-policy-options`, `--topology-manager-scope` |
| `serverUrl` (one URL or a list), `caCertHash` | agent | `--server` (required, repeatable), `--ca-cert-hash` |
| `wireguardPort`, `mtu` | both | `--wireguard-port`, `--mtu` |
| `advertiseAddress`, `tlsSans` | server | `--advertise-address`, `--tls-san` |
| `agentTokenFile`, `agentTokenExpires`, `serverCaFile` | server | `--agent-token-file`, `--agent-token-expires`, `--server-ca-file`; see [Machines declared before the cluster exists](#machines-declared-before-the-cluster-exists) |
| `clusterInit`, `join`, `joinTokenFile` | server | `--cluster-init`, `--join`, `--join-token-file`; `join` needs `joinTokenFile` and excludes `clusterInit` |
| `securePort` | server | `--secure-port`, default 6443; firewall |
| `clusterPort` | server | `--cluster-port`, default 6444 |
| `disableCoredns`, `corednsImage` | server | `--disable-coredns`, `--coredns-image` |
| `admissionControlConfigFile` | server | `--admission-control-config-file` |
| `enableAdmissionPlugins`, `disableAdmissionPlugins` | server | `--enable-admission-plugins`, `--disable-admission-plugins` (lists) |
| `nodePortRange` | both | `--service-node-port-range` on a server; firewall |
| `openFirewall`, `openFirewallFrom`, `controlPlanePeers`, `podHostPorts` | both | firewall, below |
| `resolvConf` | both | `--resolv-conf`; default: the first of `/etc/resolv.conf` and `/run/systemd/resolve/resolv.conf` that names no resolver on the machine itself; none found is a warning in the log and in the node's Ready condition, and no public resolver is put in its place |
| `failSwapOn` | both | `--fail-swap-on`; refuse to start on a machine with swap on (default: start and warn) |
| `protectKernelDefaults` | both | `--protect-kernel-defaults`; refuse to start where the kernel settings under [Requirements](#requirements) differ, and name them, instead of setting them (default: set them). Higher key limits are no difference |
| `swapBehavior` | both | `--swap-behavior`; `NoSwap` (default) keeps the machine's swap from pods, `LimitedSwap` shares it among burstable pods |
| `registries`, `preloadImages` | both | where containerd gets images, see [Registries and images](#registries-and-images) |
| `nodeName`, `nodeLabels`, `nodeTaints`, `nodeExternalIps`, `maxPods`, `podMaxPids`, `allowedUnsafeSysctls` | both | `--node-name`, `--node-label`, `--node-taint`, `--node-external-ip`, `--max-pods`, `--pod-max-pids`, `--allowed-unsafe-sysctls` |
| `eviction.{hard,soft,softGracePeriod,minimumReclaim,maxPodGracePeriod,pressureTransitionPeriod}` | both | `--eviction-*`; `hard` replaces all defaults |
| `imageGc.{highThreshold,lowThreshold,minimumAge,maximumAge}` | both | `--image-gc-high-threshold`, `--image-gc-low-threshold`, `--minimum-image-ttl-duration`, `--maximum-image-ttl-duration` |
| `containerLogMaxSize`, `containerLogMaxFiles` | both | `--container-log-max-size`, `--container-log-max-files` |
| `shutdownGracePeriod`, `shutdownGracePeriodCriticalPods` | both | `--shutdown-grace-period`, `--shutdown-grace-period-critical-pods`, in seconds; the unit's `TimeoutStopSec` follows |
| `audit.{policyFile,logPath,maxSize,maxBackups,maxAge,webhookConfigFile}` | server | `--audit-policy-file`, `--audit-log-path`, `--audit-log-maxsize`, `--audit-log-maxbackup`, `--audit-log-maxage`, `--audit-webhook-config-file` |
| `authenticationConfig` | server | `--authentication-config`; excludes `oidc`, see [Users and permissions from other systems](#users-and-permissions-from-other-systems) |
| `oidc.{issuerUrl,clientId,caFile,usernameClaim,usernamePrefix,groupsClaim,groupsPrefix,signingAlgs,requiredClaims}` | server | `--oidc-*`; `issuerUrl` and `clientId` both or neither |
| `anonymousHealthChecks` | server | `--anonymous-health-checks` |
| `encryption.{configFile,automaticReload}` | server | `--encryption-provider-config`, `--encryption-provider-config-automatic-reload`; keep the file out of the Nix store, see [operations.md § Encryption at rest](operations.md#encryption-at-rest) |
| `maxRequestsInflight`, `maxMutatingRequestsInflight` | server | `--max-requests-inflight`, `--max-mutating-requests-inflight` |
| `authorizationConfig`, `tokenWebhook.{configFile,cacheTtl}` | server | `--authorization-config`, `--authentication-token-webhook-*` |
| `defaultNotReadyTolerationSeconds`, `defaultUnreachableTolerationSeconds` | server | `--default-not-ready-toleration-seconds`, `--default-unreachable-toleration-seconds` |
| `manifests`, `disableManifests` | server | objects the cluster is to have, as files or Nix values, in `/etc/vibernetes/manifests`; `--manifests-dir`, `--disable-manifests`. No Secrets: the Nix store is readable by every user |
| `logLevel`, `loggingFormat` | both | `--log-level`, `--logging-format` |
| `extraFlags` | both | further flags, appended; `extraArgs` is its former name and still accepted |

`openFirewall` opens, for IPv4 and IPv6 alike:

- UDP `wireguardPort`;
- TCP 10250, not from pods unless `podsReachKubelet`;
- TCP and UDP 30000-32767, the node ports and their health checks;
- on a server TCP `securePort`;
- on a server TCP `clusterPort`, not from pods, and from the addresses in
  `controlPlanePeers` only when that list is set.

Pods are forwarded freely. On the host itself they reach the API, the node
ports and the TCP ports in `podHostPorts`, nothing else.

`openFirewallFrom = [ "192.0.2.0/24" ]` lets only these source ranges connect to
the ports above, and pods as before. List the addresses of all nodes and of the
clients, a VPN's too. It is also what limits node ports: one with endpoints is
forwarded to a pod before the rules of `networking.firewall` apply, so without
this option every address reaches it, with `openFirewall` off as well.

A Service whose endpoints are pods with `hostNetwork` leads to a port of the
machine they run on. Open that port in `networking.firewall` for the other nodes
and for clients from outside, and in `podHostPorts` for the pods of that machine.

- `nodePortRange` (`from`, `to`; default 30000-32767) is passed to a server as
  `--service-node-port-range` and opened in the firewall. Set it the same on
  every machine.
- `kubectl` is not installed by the module.
- `dataDir` does not hold everything, see [Data directories](#data-directories).
- Whether the NixOS reverse-path filter passes pod and mesh traffic with the
  firewall on is not tested; the test cluster runs with the firewall off.

### Building for aarch64 on x86-64

`packages.x86_64-linux.vibernetes-aarch64` is the package for aarch64,
cross-compiled. The default on an aarch64 machine is compiled on aarch64: on an
x86-64 machine that means through QEMU, many times slower. In the configuration
of the aarch64 machine, with `vibernetes` the flake input:

```nix
services.vibernetes.package = vibernetes.packages.x86_64-linux.vibernetes-aarch64;
```

Small files of the system are still built for aarch64, so the x86-64 machine
needs `boot.binfmt.emulatedSystems = [ "aarch64-linux" ]` or an aarch64 builder.

### Registries and images

`registries.<name>` tells containerd how to reach the registry `<name>`, as it
stands in the image reference; `_default` stands for every other one.

```nix
services.vibernetes.registries = {
  "docker.io".mirrors = [
    {
      url = "https://mirror.example.org";
      caFile = ./mirror-ca.crt;
      credentialsFile = "/run/secrets/mirror"; # one line, <user>:<password>
    }
  ];
  "registry.example.org:5000".credentialsFile = "/run/secrets/registry";
};
```

- Mirrors are asked in their order, then the registry itself (`server`, by
  default https and the name) unless `fallback = false`. A mirror says which
  digest a tag has, so name only mirrors you trust with that.
- `credentialsFile` is read when the machine starts, by
  `vibernetes-registries.service`, which writes the result to
  `/run/vibernetes-registries`, readable for root only. A file in the Nix store
  is refused, and so are credentials for an `http://` address. After a change
  restart that service; containerd reads its files at every pull.
- The credentials are sent as basic authentication. Registries that exchange
  them for a token (Docker Hub, ghcr.io) need `imagePullSecrets` or a
  credential provider (`imageCredentialProviderConfig`). containerd offers the
  credentials of a pod's `imagePullSecrets` to the mirrors of that registry too.
- When a credentials file is missing the registry is asked without credentials,
  the service fails and tries again every 30 s.

`preloadImages` is a list of image archives (`docker save` or OCI layout, plain
or `.gz` or `.zst`), for example from `pkgs.dockerTools.pullImage`.
`vibernetes-images.service` imports them, so that a machine without a registry
can run them, and pins them, so that image collection leaves them. An archive
whose images containerd still has, with the same digests, is not imported again.
For a machine that never reaches a registry, include the pause image containerd
names (`containerd config default | grep sandbox`) and CoreDNS.

Neither the API nor pods wait for the import:

- Give new content a new tag. Under a tag that containerd already has, a pod
  that starts before the import is done gets the old image and keeps it until it
  is restarted.
- With `imagePullPolicy: Never`, a pod that comes before its image is tried again
  every 10 s. With `IfNotPresent` the node asks the registry first, and takes the
  imported image once that pull has failed.
- If such a pull succeeds with a secret, the image counts as pulled, and pods
  without that secret cannot use it. `Never` on the pods avoids the pull.
- `Always`, also the default for `:latest` and for no tag, asks a registry
  before every start, and a pod does not start without its answer.

On other distributions write `hosts.toml` files and name their directory in
containerd's `config_path`, and import images with `ctr -n k8s.io images import`.

### One small machine

On a single board that runs the control plane and pods, both compete for the
CPU and for the one disk, and a store that waits for its disk makes the API
slow. `slice.enable` moves the unit out of `system.slice` into
`vibernetes.slice`, on the same level as `kubepods.slice`, which holds all pods:

- `cpuWeight` (500) and `ioWeight` (500) are shares under contention only. All pods
  together weigh about 39 for each CPU of the machine, `system.slice` 100. The I/O weight has an effect only with the
  scheduler `bfq` (`services.udev.extraRules` sets it) or with iocost.
- `memoryLow` (300M on a server, 100M on an agent) is what the kernel leaves
  the unit while it finds memory elsewhere. It reserves nothing: name the same
  amount in `kubeReserved`, so that pods are not given it.

On other distributions write the same into `vibernetes.slice` and set
`Slice=vibernetes.slice` in a drop-in of the unit. The effect has not been
measured.

## Ports

| Port | Protocol | Listens on | Who connects | Flag |
| --- | --- | --- | --- | --- |
| 6443 | TCP, TLS 1.3 | servers, `--bind-address` (default `::`, all addresses of both IP families) | kubectl, agents, pods, extension API servers | `--secure-port` |
| 6444 | TCP, TLS 1.3 | servers started with `--cluster-init` or `--join`, `--bind-address` | the other servers | `--cluster-port` |
| 10250 | TCP, TLS 1.3, client certificate (or token with `--kubelet-token-auth`) | every node, all addresses of both IP families | servers (logs, exec, port-forward, metrics every 15 s), metric scrapers on hosts, in pods only with `--allow-pods-to-kubelet` | none |
| 51820 | UDP, WireGuard | every node | every other node | `--wireguard-port`, the same on every node |
| 30000-32767 | TCP, UDP | every node | clients of NodePort and LoadBalancer Services | `server --service-node-port-range` |
| 10256 | TCP, plain HTTP | every node, 127.0.0.1 (`::1` when its first address is IPv6) | external load balancers, once it listens for them | `--proxy-healthz-bind-address` |
| health-check node ports | TCP, plain HTTP | every node, all addresses | external load balancers | none |

A pod cannot take the API, consensus, kubelet, WireGuard or a `/healthz` port of
its node as a host port, whatever numbers the flags give them: such a pod runs
without its host ports and gets the event `FailedHostPorts` with the port named.
The two `/healthz` ports are kept although they listen on loopback: a host port
without an address, or on 127.0.0.1, catches what the node sends to itself too.

Other services of the machine are not known to the node: a pod that asks for
their port as host port gets it, and with it what clients send there, although the
service still listens. Name such ports with `--reserved-host-ports` on every node
that has them. Examples:

- 22: a pod in the place of the SSH server locks administrators out, and
  receives the password of one who accepts its host key;
- 53: a pod in the place of a resolver on the machine answers the machine's own
  lookups as it likes.

A pod that asks for a reserved port runs without its host ports, as above. A
server also gives no Service a node port that is reserved on itself.

containerd serves `kubectl exec`, `attach` and `port-forward` on a port of
127.0.0.1 that it picks when it starts. A pod may have the same number as host
port: from the first such session on, connections of the node to 127.0.0.1 at
that port go to containerd, all others to the pod. A session whose rule cannot be
written fails instead of reaching the pod.

A node port range may cover ports of the cluster itself. The API server gives
none of its own to a Service, nor the defaults of the other nodes, and refuses a
Service that names one. A node on which a flag moved a port leaves out a node port
of that number and reports it once as Event `NodePortRefused` on the Service.

Health-check node ports are taken from the node port range, one per Service
that has one. A host port wins over a node port, that of health checks included:
the pod keeps it, whichever came first, and the health check is not answered at
the addresses of that node that the host port covers: all of them, or its
`hostIP`. The Event `HealthCheckPortTaken` on the Service names them. Give one of
the two another number.

Metrics and health of the API server are paths on 6443, of a node on 10250.
`--kubelet-healthz-port` adds a plaintext port: `/healthz` of the node agent on
127.0.0.1, which says that the process answers.

The service proxy answers on 10256 of the machine itself: `/healthz` is 503 while
the rules of Services lag behind by a minute or the node is being deleted or has
the taint `ToBeDeletedByClusterAutoscaler`, `/livez` only for the first. A load
balancer outside the cluster that is to check it needs
`--proxy-healthz-bind-address=<ip>[:<port>]`, such as `::` for all addresses, and
the port open in the firewall for it alone.

`--bind-address=0.0.0.0` narrows the API and consensus listeners to IPv4, a
specific address to that address. On a host without IPv6 the default is all
IPv4 addresses. The listeners do not depend on `net.ipv6.bindv6only`.

A server that cannot bind a port ends with a message that names the address
and the flag: `cannot listen on <address> (--bind-address, --secure-port)`,
`cannot listen for the other servers on <address> (--cluster-port)`.

## Single server

```sh
vibernetes server --data-dir=/var/lib/vibernetes --node-ip=192.0.2.10
```

`--data-dir` defaults to `/var/lib/vibernetes` on every command. The server
creates the directory with mode 0700 and closes one that is open to others. It
does not start when `sealing.key`, a `pki/*.key` or a `peer/*.key` is accessible
to group or others or belongs to another user, and names the file. It makes `sealing.key` where there is no
store yet; a directory with a `store.redb` and without the key is refused.

### Node address

`--node-ip` is the address of this machine in the cluster: the node's
InternalIP, the WireGuard endpoint, the endpoint of the `kubernetes` Service
and, on a replicated server, the address the other servers are told. Set it
explicitly when the host has several addresses.

Without it, a server or agent takes the address of the interface that carries
the default route, IPv4 before IPv6, and logs it (`this machine's address, from
its default route`). A machine without a default route, or whose address would
be loopback or link-local, does not start and names `--node-ip`. A server with
`--advertise-address` or a specific `--bind-address` and no `--node-ip` uses
that address instead. With `--cluster-init` or `--join` a server whose
advertised address is loopback, link-local, unspecified or multicast does not
start.

`--advertise-address` overrides the address clients are told for the API alone.
`--tls-san=<name|ip>` (repeatable) adds names to the serving certificate. It
already holds the advertised address, `--node-ip`, the host name, `--node-name`,
`localhost`, `127.0.0.1`, `::1`, the `kubernetes` Service names and the first
address of the Service range.

### Admin kubeconfig

Every start writes `<data-dir>/admin.kubeconfig`, mode 0600, owned by the user
the server runs as. Its server is `https://127.0.0.1:<secure-port>`. Its
client certificate is user `vibernetes-admin` in group
`vibernetes:cluster-admins`, bound to `cluster-admin` by a ClusterRoleBinding,
and is valid for 90 days from when the file was written; the server rewrites
it at every start and every 72 days while it runs
(see [operations.md § Certificates](operations.md#certificates)).

To use it from another machine, copy it and replace the server URL by a name or
address the serving certificate holds. There is no command that writes a
kubeconfig for another address or another user.

### Flags from a file

`vibernetes server` and `vibernetes agent` take `--config=<file>`: YAML with
the names of flags as keys, without the dashes. A flag that can be repeated
takes a list, a switch takes `true` or `false`.

```yaml
node-ip: 192.0.2.10
cluster-init: true
tls-san:
  - api.example.org
  - 192.0.2.100
```

A flag on the command line counts instead of the same key in the file, a list
as a whole. A key that is no flag, a key without a value and a key that occurs
twice are errors that end the start with exit code 2. Put a text in quotes
that YAML reads as something else, such as `"no"` or `"1.10"`. The NixOS module
turns its options into flags, which therefore count instead of a file named in
`extraFlags`.

### Other server flags

| Flag | Default | Meaning |
| --- | --- | --- |
| `--node-name` | host name, lower case | name of this machine's Node |
| `--disable-agent` | off | control plane only; the machine is no node and runs no pods |
| `--service-cluster-ip-range` | `10.43.0.0/16` | Service addresses; the first is the `kubernetes` Service. One range or two, see [IPv4 and IPv6](#ipv4-and-ipv6) |
| `--cluster-cidr` | `10.42.0.0/16` | Pod addresses, likewise |
| `--allow-pods-to-kubelet` | off | pods of this node reach port 10250 of every node; see [security](security.md#what-pods-reach-on-nodes) |
| `--kubelet-token-auth` | off | port 10250 of this node also takes bearer tokens; see [security](security.md#what-pods-reach-on-nodes) |
| `--kubelet-healthz-port` | 0, off | port of 127.0.0.1 that answers `/healthz` without TLS or credentials; upstream's is 10248 |
| `--proxy-healthz-bind-address` | 127.0.0.1:10256, or `[::1]:10256` | `<ip>[:<port>]` at which the service proxy answers `/healthz` and `/livez` without TLS or credentials; see [Ports](#ports) |
| `--reserved-host-ports` | none | `<port>[,<port>...]`, repeatable: ports of other services of the machine that no pod gets as host port and no Service as node port; see [Ports](#ports) |
| `--wireguard-port` | 51820 | UDP port of the mesh; the same on every node |
| `--mtu` | from the uplink | MTU of the pod network |
| `--cluster-domain` | `cluster.local` | DNS domain |
| `--token-file` | none | see [Adding an agent](#adding-an-agent) |
| `--agent-token-file`, `--agent-token-expires`, `--server-ca-file` | none | see [Machines declared before the cluster exists](#machines-declared-before-the-cluster-exists) |
| `--scheduler-config` | none | a KubeSchedulerConfiguration (`kubescheduler.config.k8s.io/v1`), read at the start; every server of a control plane needs the same one ([differences](differences.md)) |
| `--service-node-port-range` | `30000-32767` | ports of NodePort Services, `<first>-<last>`; those the cluster itself uses are left out, see [Ports](#ports) |
| `--log-level` | `$V8S_LOG`, else `info` | `error`, `warn`, `info`, `debug` or `trace`; per target as `<target>=<level>`, parts separated by commas |
| `--logging-format` | `text` | `json` writes the log as one JSON object per line |
| `--admission-control-config-file` | none | configuration of admission plugins, see [Admission plugins](#admission-plugins) |
| `--enable-admission-plugins`, `--disable-admission-plugins` | none | plugins to add to or take from the default chain, by name and separated by commas; repeatable |
| `--manifests-dir` | `<data-dir>/server/manifests` | directory of manifests the server applies, repeatable; see [Manifests](#manifests) |
| `--disable-manifests` | off | apply no manifests |
| `--default-not-ready-toleration-seconds` | 300 | how long a pod that sets no toleration of its own stays bound to a node that is not ready |
| `--default-unreachable-toleration-seconds` | 300 | the same for a node that is unreachable |
| `--max-requests-inflight` | 400 | with the next, the requests served at once: the sum is what the priority levels share; both `0` lifts the bound |
| `--max-mutating-requests-inflight` | 200 | see above |
| `--snapshot-schedule` | `0 */12 * * *` | when the server saves a snapshot of its state: five cron fields in UTC ([operations.md § Backup and restore](operations.md#backup-and-restore)) |
| `--snapshot-retention` | 5 | how many scheduled snapshots stay |
| `--snapshot-dir` | `<data-dir>/snapshots` | where they go |
| `--disable-snapshots` | off | save no snapshots on a schedule |
| `--ephemeral-store` | off | all state in memory, lost on exit; excludes `--cluster-init` and `--join` |

The cheapest cluster for a look at the API, without root or containerd:

```sh
vibernetes server --ephemeral-store --disable-agent --data-dir=/tmp/v8s
kubectl --kubeconfig=/tmp/v8s/admin.kubeconfig get namespaces
```

### Users and permissions from other systems

Every one of these flags is off unless given. With several control-plane
servers, give each the same flags and files.

| Flag | Meaning |
| --- | --- |
| `--authentication-config` | an `AuthenticationConfiguration` (`apiserver.config.k8s.io/v1`): the issuers whose JSON Web Tokens are accepted, with their claim mappings and rules |
| `--oidc-issuer-url`, `--oidc-client-id` | one OpenID Connect issuer instead of that file; both together |
| `--oidc-ca-file`, `--oidc-username-claim`, `--oidc-username-prefix`, `--oidc-groups-claim`, `--oidc-groups-prefix`, `--oidc-signing-algs`, `--oidc-required-claim` | details of that issuer, with upstream's defaults |
| `--authentication-token-webhook-config-file` | a kubeconfig of a webhook that answers `v1` TokenReviews; `--authentication-token-webhook-cache-ttl` (`2m`) goes with it |
| `--authorization-config` | an `AuthorizationConfiguration` (`apiserver.config.k8s.io/v1`): the authorizers and their order; types `Node`, `RBAC`, `Webhook` and `AlwaysDeny` |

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

- Both configuration files are read again when their content changes. Content
  that is not valid is logged and changes nothing. Valid content of the
  authentication file counts at once and as a whole: an issuer that is no
  longer in it is gone, and changed audiences, rules and mappings apply to the
  next token. A new issuer, which includes one with a changed `url`, works from
  the moment it is discovered, which is tried until it succeeds. An
  authorization file that names a kubeconfig which cannot be used is likewise
  tried again until it can be; until then the authorizers stay as they were.
- Replace these files in one step: write the new content beside the file and
  rename it over the old one (`mv`). A file written in place can be read half
  written, and half a list of issuers can be a valid one.
- `anonymous.enabled: true` and `egressSelectorType` are refused in the
  authentication file; for the former there is `--anonymous-health-checks`.
- The kubeconfig of a webhook names an `https` server and a token, token file
  or client certificate. `insecure-skip-tls-verify`, `proxy-url`, `exec`,
  basic authentication, impersonation (`as` and what goes with it) and fields
  that are not known are refused.
- A kubeconfig of a webhook, also of an admission plugin, is secret if it holds
  a token, a password or a key itself, and so are the key and token files it
  names: mode 0600 or 0400, of root or of the user the server runs as, and not
  in the Nix store. A kubeconfig that only names files, the authentication and
  the authorization file may be read by all; the server refuses one that
  belongs to another user, or that group or others can write. For a link, as
  secret managers make them, the file it leads to counts.
- The same two rules hold for every other file with credentials or settings
  that a flag or a configuration file names. Secret are token, key and
  `--server-ca-file` files and a scheduler configuration with `keyData`. The
  rest may be read by all: `--config`, the admission, audit and scheduler
  configurations, certificate authorities, manifests, and the configuration and
  programs of image credential providers. `--resolv-conf` is taken from any
  owner.
- What tokens and webhooks can and cannot grant is in
  [security.md](security.md#users-and-permissions-from-other-systems).

### Admission plugins

[differences.md § Admission](differences.md#admission) lists the plugins that
run by default. `--enable-admission-plugins` adds upstream's optional ones,
`--disable-admission-plugins` takes plugins away. An unknown name, or one in
both lists, stops the server. The optional ones are `AlwaysPullImages`,
`EventRateLimit`, `ExtendedResourceToleration`, `ImagePolicyWebhook`,
`LimitPodHardAntiAffinityTopology`,
`NamespaceAutoProvision`, `NamespaceExists`, `PodNodeSelector` and
`PodTolerationRestriction`.

`--admission-control-config-file` names an `AdmissionConfiguration`, as for
kube-apiserver. A plugin's configuration stands in it, or in a file named by
`path`, looked for from the directory of the first file. Give every server of a
replicated control plane the same. Files are read at start only unless said otherwise.

`PodSecurity` takes the levels of namespaces without `pod-security.kubernetes.io`
labels, and who is exempt:

```yaml
apiVersion: apiserver.config.k8s.io/v1
kind: AdmissionConfiguration
plugins:
- name: PodSecurity
  configuration:
    apiVersion: pod-security.admission.config.k8s.io/v1
    kind: PodSecurityConfiguration
    defaults:
      enforce: baseline
      warn: restricted
    exemptions:
      namespaces: [kube-system]
```

`PodNodeSelector` and `PodTolerationRestriction` take what holds for
namespaces without the annotations `scheduler.alpha.kubernetes.io/node-selector`,
`scheduler.alpha.kubernetes.io/defaultTolerations` and
`scheduler.alpha.kubernetes.io/tolerationsWhitelist`:

```yaml
- name: PodNodeSelector
  configuration:
    podNodeSelectorPluginConfig:
      clusterDefaultNodeSelector: pool=general
      team-a: pool=a,arch=arm64    # the labels pods of team-a may select by
- name: PodTolerationRestriction
  configuration:
    apiVersion: podtolerationrestriction.admission.k8s.io/v1alpha1
    kind: Configuration
    default: []
    whitelist:
    - {key: pool, operator: Exists}
```

`ResourceQuota` takes what may be used only under a quota that covers it, by
parts of the names it is measured in or by scope:

```yaml
- name: ResourceQuota
  configuration:
    apiVersion: apiserver.config.k8s.io/v1
    kind: ResourceQuotaConfiguration
    limitedResources:
    - resource: persistentvolumeclaims
      matchContains: [fast.storageclass.storage.k8s.io/requests.storage]
    - resource: pods
      matchScopes:
      - {scopeName: PriorityClass, operator: In, values: [cluster-services]}
```

`EventRateLimit` does not start without its limits. `type` is `Server`,
`Namespace`, `User` or `SourceAndObject`; `cacheSize` is how many namespaces,
users or sources are told apart at a time (default 4096):

```yaml
- name: EventRateLimit
  configuration:
    apiVersion: eventratelimit.admission.k8s.io/v1alpha1
    kind: Configuration
    limits:
    - {type: Server, qps: 50, burst: 100}
    - {type: Namespace, qps: 5, burst: 20, cacheSize: 2000}
```

`ImagePolicyWebhook` asks another server about the images of every pod and does
not start without its address, that of the current context of a kubeconfig. How
long an answer holds is given in seconds, the first wait before asking again in
milliseconds; -1 stands for no time. `defaultAllow: true` admits pods while the
server does not answer:

```yaml
- name: ImagePolicyWebhook
  configuration:
    imagePolicy:
      kubeConfigFile: /etc/vibernetes/image-policy.kubeconfig
      allowTTL: 300
      denyTTL: 30
      retryBackoff: 500
      defaultAllow: false
```

`MutatingAdmissionWebhook` and `ValidatingAdmissionWebhook` take a kubeconfig
whose users are what the API server presents to webhooks: a token or a client
certificate. A user is named after the server it is for, `<service>.<namespace>.svc`
or a host, with the port unless it is 443; `*` stands for any first labels or any
server. Certificates and tokens in files are read again every minute.

```yaml
- name: ValidatingAdmissionWebhook
  configuration:
    apiVersion: apiserver.config.k8s.io/v1
    kind: WebhookAdmissionConfiguration
    kubeConfigFile: /etc/vibernetes/webhooks.kubeconfig
```

Kubeconfigs of admission plugins may not use credential plugins, basic authentication or
impersonation.

The two webhook plugins, and `ValidatingAdmissionPolicy` and
`MutatingAdmissionPolicy` with the kinds `ValidatingAdmissionPolicyConfiguration` and
`MutatingAdmissionPolicyConfiguration`, take `staticManifestsDir`: a directory with
webhook configurations, or policies and their bindings, that hold from the first
request on and that nobody can change through the API. They also see writes of
webhook configurations and policies. Each plugin needs a directory of its own.
Their names end in `.static.k8s.io`, which the API then refuses; webhooks are
reached by `url`, and policies take no parameters. A file with a mistake stops the
server when it starts; later changes are taken over within seconds, and one with a
mistake is logged and left out. `staticOrder` places the mutating webhooks among
those of the API: `StaticFirst` (default), `StaticLast` or `ByName`.

```yaml
- name: ValidatingAdmissionPolicy
  configuration:
    apiVersion: apiserver.config.k8s.io/v1
    kind: ValidatingAdmissionPolicyConfiguration
    staticManifestsDir: /etc/vibernetes/validating-policies
```

### IPv4 and IPv6

A cluster has one IP family or both. `--service-cluster-ip-range`,
`--cluster-cidr` and `--node-ip` each take one value, or two of different
families separated by a comma or given twice. The first names the primary
family: the `kubernetes` Service, cluster DNS and a pod's `status.podIP` are
in it.

```
vibernetes server --node-ip=192.0.2.10,2001:db8::10 \
    --cluster-cidr=10.42.0.0/16,fd00:42::/48 \
    --service-cluster-ip-range=10.43.0.0/16,fd00:43::/112
```

- Every node gets a pod range of each family (a /24 and a /64), every pod an
  address of each, and the mesh carries both through one tunnel, whose
  endpoint is the node's first address.
- Services follow `spec.ipFamilyPolicy` as upstream: `SingleStack` (default)
  in the primary family, `PreferDualStack` and `RequireDualStack` in both. On
  a cluster of one family `RequireDualStack` is refused.
- An IPv6 Service range is no wider than a /64.
- An agent takes the same `--cluster-cidr` values as the servers and an
  address of each family in `--node-ip`.
- A range cannot be added to a running cluster by changing the flags alone:
  nodes keep the pod ranges they have. Add nodes anew after the change.
- A node with an IPv6 pod range forwards IPv6, and a forwarding host ignores
  router advertisements. A host that learns its address or default route from
  them must keep accepting them on its uplink:
  `net.ipv6.conf.<uplink>.accept_ra=2`, which the NixOS module sets for the
  interfaces in `routerAdvertisementsOn`; under systemd-networkd set
  `IPv6AcceptRA=yes` on the uplink's network instead. Never set it for all
  interfaces: a pod could then advertise routes to its node. A host with
  static IPv6 configuration needs nothing.

## Adding an agent

An agent authenticates the server before it sends anything. It needs a
bootstrap token and the hash of the cluster's certificate authority.

1. On the server, as the user the server runs as:

   ```sh
   vibernetes token create --kubeconfig=/var/lib/vibernetes/admin.kubeconfig --out=/root/node.token
   ```

   `--out` writes the token file with mode 0600 and refuses to overwrite.
   Without `--out` the line is printed. `--ttl=<n>s|m|h|d` sets how long nodes
   can join with it (default `24h`; `0` for no end). `--node-name=<name>`,
   repeatable, limits it to these nodes; use it whenever you know the name.
   `--kubeconfig` defaults to
   `$KUBECONFIG`, then `/var/lib/vibernetes/admin.kubeconfig`.

2. The token file is one line:

   ```
   <id>.<secret> node=<name> sha384:<hex>
   ```

   `<id>` is 6 and `<secret>` 16 characters of `[a-z0-9]`. `node=` is there
   when the token is for certain nodes. The last word is
   the CA pin: the digest of the authority's public key.
   `vibernetes token ca-hash --ca-file=/var/lib/vibernetes/pki/server-ca.crt` prints
   it. Copy the file to the agent and keep it readable by root only: an agent
   and a server take a token from no file that group or others have access to,
   that belongs to another user than root or their own, or that is in the Nix
   store.

3. On the agent:

   ```sh
   vibernetes agent --data-dir=/var/lib/vibernetes \
     --server=https://192.0.2.10:6443 \
     --node-ip=192.0.2.11 \
     --token-file=/var/lib/vibernetes/node.token
   ```

   `--server` takes `https` only and must name the server by something its
   serving certificate holds; it is repeatable, see
   [Three control-plane servers](#three-control-plane-servers). `--node-ip` is repeatable,
   one per address family, the primary first.

The pin can also come from `--ca-cert-hash=sha384:<hex>`, or the authority's
certificate from `--ca-file=<file>` in place of a pin. Without any of the three
the agent does not join.

The agent files a CertificateSigningRequest for a client and a serving
certificate, which the server approves and signs, and keeps them under
`<data-dir>/agent`. Once joined it needs `--server` and `--node-ip` but no
token, unless its certificate expires while it is off: a `--token-file` that is
gone or of no use is a warning in its log then. The node name belongs to
the keys in that directory from then on
([security.md § Node identity](security.md#node-identity)).

Notes:

- `token create --print-join-command` prints an agent command. Give it
  `--server=<url>`: without it the command carries the server of the
  kubeconfig, `https://127.0.0.1:6443`. The command lacks `--node-ip`; add it.
- `server --token-file=<file>` provisions the token in that file
  (`<id>.<secret>`, without a pin) once: it is valid for 24 hours from the
  first start of any server that sees it. Later starts neither extend it nor
  bring it back; put a new token in the file, or use `token create`.
- **Setting a node up anew.** A machine whose state directory is gone, after
  a new installation or `vibernetes uninstall --remove-data`, has other keys
  and is denied its old name (`NodeKeyMismatch`), as is any other machine. Run
  `vibernetes node allow <name>` on a server first; the agent, which asks again
  every 5 s, joins then. Keep `<data-dir>/agent` to avoid that. Deleting the
  Node does not free the name.
- An agent on a machine that runs `vibernetes server --disable-agent` needs a
  `--node-name` of its own: the machine's name is the server's.
- An agent on a cluster with another `--cluster-cidr` needs the same
  `--cluster-cidr` (repeatable, one per address family). An agent that was
  given others than the cluster has keeps running, says so in its log every
  ten minutes and records the event `ClusterCIDRMismatch` about its node
  (`kubectl get events -n default`). Cluster DNS settings are read from the
  cluster.
- `agent --kubeconfig=<file>` runs with that identity and does not join. Such
  a node has no node API: no logs, exec or port-forward. It also needs
  `--network-kubeconfig=<file>`, the identity its proxy and pod network read the
  cluster with: a user in the group `system:node-networks`. Without it the agent
  exits at start with `--kubeconfig needs --network-kubeconfig`, before it
  contacts the cluster; nothing of the node runs. The two must be two users:
  the agent exits with `--kubeconfig and --network-kubeconfig name the same
  identity` at start when both are the same file. Two files of one user are
  found out while the node runs: the agent asks the cluster who each is (a
  SelfSubjectReview, again every 5 s until it answers) and exits with the same
  message then. It does not wait for that answer to run its pods, so a node
  starts while the API server is down. Key and token files, and a kubeconfig
  that holds a key or token itself, are secret: mode 0600 or 0400, of root or of
  the user the agent runs as. Another kubeconfig may be read by all, belongs to
  one of the same two and is written by its owner alone.

### Machines declared before the cluster exists

A token of `token create` needs a running cluster and ends after a day. Hosts
whose configuration is declared up front, as with NixOS, are given files that
exist before the first server starts:

```sh
vibernetes certificate create-ca --out=server-ca.pem            # prints the hash
vibernetes token generate --node-name=node-a --ca-file=server-ca.pem --out=node-a.token
```

Neither command talks to a cluster. Keep both files with the secrets of the
hosts, mode 0600 or 0400 and not in the Nix store. Only what these commands make
is safe to use: they draw it at random. A server refuses a token somebody
evidently made up, as `abcdef.0123456789abcdef`, but cannot recognise every one.

- `server --server-ca-file=server-ca.pem`, on every server, gives a new cluster that certificate
  authority, so its hash is known. A cluster that has an authority keeps it;
  the server warns when it is another one.
- `server --agent-token-file=agent-tokens`, the same on every server, lets
  agents join with the tokens for as long as the file holds them, or until
  `--agent-token-expires=<time>`. It holds the lines of all token files, one
  for each node:

  ```
  <id>.<secret> node=node-a sha384:<hash>
  <id>.<secret> node=node-b sha384:<hash>
  ```

  A server refuses a token that does not say which node it is for. With
  `node=*` (`token generate --any-node`) one token serves every machine, and
  whoever obtains it joins under any name that is free.
- `agent --token-file=node-a.token` on the agent. The file carries the hash;
  nothing else names the authority.

A file that is named and missing, empty or malformed ends the start with a
message that names it, and the unit stays failed until it is started again
([operations.md § Logs](operations.md#logs)). An agent whose token the servers
do not have yet goes on asking. A file that others than the owner can read is
refused the same way.

To exchange the token, put a second line with a new token into the servers'
file, give the agents a file with the new one alone, then remove the old line.
Servers read the file again within 10 s of a change and need no restart. An
agent that has joined does not use its token again. While a running server
cannot read the file, no standing token is accepted.

What a standing token means for security is in
[security.md § Node join tokens](security.md#node-join-tokens).

## Three control-plane servers

A replicated control plane is an odd number of servers; three tolerate the loss
of one. Every server serves the API; one leads and runs the controllers and the
scheduler.

First server, on an empty data directory:

```sh
vibernetes server --data-dir=/var/lib/vibernetes --node-ip=192.0.2.10 --cluster-init
```

A join token lets one server in, once, within an hour of being made. Make one
on a member, as the user the server runs as:

```sh
vibernetes member token --data-dir=/var/lib/vibernetes --out=join-token   # on 192.0.2.10
```

The token is kept nowhere on the server; without `--out` it is printed. Take the
file to the second server, mode 0600 and owned by root, and start it:

```sh
vibernetes server --data-dir=/var/lib/vibernetes --node-ip=192.0.2.20 \
  --join=192.0.2.10:6444 --join-token-file=/root/join-token
```

Every further server needs a token of its own.

Servers that are declared before the control plane exists are given one
standing token instead. Make it anywhere, keep it with the secrets of the
hosts (mode 0600 or 0400), and start every server with the same file:

```sh
vibernetes member standing-token --out=server-token              # mode 0600
vibernetes server --node-ip=192.0.2.10 --cluster-init --join-token-file=server-token ...
vibernetes server --node-ip=192.0.2.20 --join=192.0.2.10:6444 --join-token-file=server-token ...
```

Give the joining servers the `--server-ca-file` of the first one, if it has one:
they then join no cluster with another certificate authority. After the server
authority was replaced, the file holds an old one and is replaced or left out.
Every cluster has a standing token of its own.

A new server refuses to start when the file is missing, empty or open to
others. To exchange the token, replace the file on every server; it is read
for each server that asks, without a restart. A standing token is worth every
key of the cluster:
[security.md § Join tokens](security.md#join-tokens).

- `--join` names the cluster port (default 6444, `--cluster-port`) of a
  server that was a member when the token was made. TCP 6444 must be open
  between the servers; the NixOS module's `openFirewall` opens it. The port
  answers members only, and a server with a good token.
- The join token of `member token` holds a secret, the certificate of the authority that signs
  control-plane servers and the key pins of the members. A joining server
  receives `sealing.key`, `pki/` and the authority in `peer/` over that
  connection, and makes `peer/server.key`, its own key, itself. The token is
  spent by that join.
- `vibernetes member list` shows each server with the start of its key pin.
  A server whose `peer/server.key` is lost does not start; remove it and join
  it anew from an empty data directory.
- A server that has joined is a member by its data directory: later starts
  need neither `--cluster-init` nor `--join`, and repeating them does no harm.
- `--join` refuses a data directory that holds `store.redb` or `sealing.key`
  of a server that ran alone, and changes nothing in it: joining would replace
  the key its state is sealed with. Name an empty directory.
- A joining server that is not a voting member yet logs
  `not a voting member yet; trying again` with the reason every five minutes
  and goes on. A token lets it ask for an hour. After that it reads
  `--join-token-file` again and asks to be let in anew under the id it has: a
  standing token suffices, a one-time token has to be replaced in the file with
  a new one, which the log says. No restart is needed.
- Each server needs its own `--node-ip`; the address is recorded in the member
  list.
- A server that ran alone becomes the first of several on the directory it has:
  [From one server to several, and back](#from-one-server-to-several-and-back).
- An agent that has joined learns the servers from the cluster (the endpoints
  of the `kubernetes` Service, read every 30 to 60 s), keeps them in
  `<data-dir>/agent/servers` and turns to the next one when the server it talks
  to is not reachable; a restart begins with `--server` and goes on with that
  file. Every connection is verified against the cluster's authority, whichever
  server it reaches.
- How fast it turns: a server that refuses or closes connections is left at
  once. When the node's status update or lease renewal, each on a connection of
  its own, gets no answer for 13 s, the server has vanished or is slow. The other
  servers are then dialled together, a quarter of a second apart and each with
  10 s for it, and the first that is ready takes over, unless the answer comes
  sooner. So a slow server is not left for a dead one, and keeps its nodes when
  there is no other. A renewal that waits for a slow disk is not given up as long
  as the server says that it is ready and no server at another address does; it
  has up to 32 s then. The lease is renewed every 10 s, and a Node stays `Ready`
  until it was silent for 50 s, so also a renewal that takes nearly 32 s is in
  time. After the loss of a server the next renewal arrives about 24 s after the
  last one: 10 s to the next renewal, 13 s without an answer, a moment to connect
  and repeat it. It is about 34 s where the next server needs all of its 10 s to
  connect, and about 37 s where the lost server still takes connections and is
  known under a second name, which is asked first.
  Only those two requests carry the 13 s limit, which leaves time for an
  admission webhook that hangs for its default of 10 s: any other request may
  wait in a server's queue for as long as a request may take, and a vanished
  server is noticed by them through keepalive, after 45 s at most.
- A server that accepts connections but answers `503` three times in a row is
  left for the next one and tried last for 30 s.
- A write that was on its way when the server was lost is not repeated, as it
  may have been carried out; the caller sees one error and the next attempt
  goes to another server.
- The first join knows only what `--server` names. Repeat `--server` for
  several servers, or give a name that reaches a live one and add that name to
  every server with `--tls-san`.
- An agent started with `--kubeconfig` has the one server of that file and
  does not fail over.

### From one server to several, and back

Stop the single server and start it on the same data directory with
`--cluster-init` and `--node-ip`. It makes its state the beginning of the
control plane's log and serves again; the others join it as above. This works
the same for a server that was restored from a snapshot. Take a snapshot first,
as before every change of this kind.

- Every object keeps its `resourceVersion`, and new ones are higher than any
  before. As after every restart of a single server, watches from before get 410
  and clients list again, and Events and Leases start empty.
- If the server is stopped or crashes before it logs `created a cluster`, start
  it with `--cluster-init` again: it starts over from the same state. Without
  the flag it does not start, and says so.

An agent can become one of the servers on the data directory it has. Give it the
role `server` with `--join` and `--join-token-file` in place of the agent's
options. It joins and serves the API, but its machine's name still belongs to the
agent it was: the node stays NotReady, and the log says that another machine has
joined under the name. Run `vibernetes node allow <name>` on a server; the node is
Ready some seconds later. Its pods keep running throughout. Their tokens are
replaced, so for some seconds the API refuses them. Do this for one machine at a
time.

Back to one server: `member remove <id>` for every other server
([Members](#members)). The one that is left is a control plane with a single
member, which needs no other server to accept writes, and others can join it at
any time. There is nothing more to do.

To run it without a log as well, take a snapshot of it, stop it, and restore the
snapshot into a new directory without `--cluster-init`
([operations.md § Backup and restore](operations.md#backup-and-restore)). Do not
delete `consensus.redb` instead: `store.redb` may lack the last writes, which are
then only in the log.

### Members

Run these on a member, as the user the server runs as:

```sh
vibernetes member list --data-dir=/var/lib/vibernetes
vibernetes member token --data-dir=/var/lib/vibernetes
vibernetes member remove <id> --data-dir=/var/lib/vibernetes
```

`list` prints id (16 hex digits), role (`leader`, `voter`, `learner`) and
address of every server. `remove` takes a server out for good, so that it no
longer counts for the majority, and prints `removed <id>`. It refuses while too
few of the voters that would be left answer to be a majority: with one of three
servers down, only that one can be removed. The answer names the silent ones,
and the join tokens stay good. After an error it can be repeated. If the id was no member, because it was removed before or is
mistyped, the answer begins with `nothing removed:` and lists the members; the
exit code is 0 then too, so scripts look at the answer. The removed server's
data directory must not be started again; a replacement joins with an empty one.
Its disk still holds the keys every server has; what to do when that disk is not
in trusted hands is in
[security.md § Removing a control-plane server](security.md#removing-a-control-plane-server).

### Quorum loss

Writes and reads of current state need a majority of the members: two of three.
Without it the remaining servers accept no writes and keep no leader;
running pods keep running.

- Servers that are only stopped: start them again.
- One server gone for good while a majority runs: `member remove <id>`, then
  join a replacement with an empty data directory.
- The majority gone for good: restore the latest snapshot as a new cluster with
  `snapshot restore --cluster-init`
  ([operations.md § Backup and restore](operations.md#backup-and-restore)).
  Or make a surviving server the first of a new control plane with the state it
  holds: [operations.md § Most servers lost](operations.md#most-servers-lost).
  `snapshot save` also answers on a server without a majority. The snapshot holds
  what that server had when it lost the others; a write that was acknowledged and
  had not reached it yet is missing.

## Cluster DNS

The server applies CoreDNS at every start: Deployment `coredns`, Service
`kube-dns`, ConfigMap `coredns`, ServiceAccount and RBAC in `kube-system`.
Fields the server applies are reset at the next start; fields set beside them
stay.

It starts with one replica. With more than one node, run at least two:

```sh
kubectl -n kube-system scale deployment coredns --replicas=2
```

The server never sets the number, so what you or an autoscaler set stays across
restarts and upgrades. Replicas are spread evenly over the nodes. When the node
of the only replica dies, names do not resolve in the cluster for about six
minutes: the node counts as unreachable after 50 s without a sign of life, and
its pods are replaced 300 s later (`--default-unreachable-toleration-seconds`,
for all pods that say nothing else). Of two, the other goes on answering. The
lost one is replaced after the same time on a live node that has none; without
such a node it waits until the dead one is back or its Node object is deleted.

| Flag (`server`) | Default | Meaning |
| --- | --- | --- |
| `--cluster-dns=<ip>` | tenth address of the Service range (`10.43.0.10`) | address pods resolve at; `none` for a cluster without DNS, whose pods resolve as their node does (needs `--disable-coredns`) |
| `--cluster-domain=<domain>` | `cluster.local` | DNS domain |
| `--coredns-image=<image>` | `registry.k8s.io/coredns/coredns:v1.15.0` | image of the addon |
| `--disable-coredns` | off | deploy no DNS; run your own at `--cluster-dns`, which nodes are told also when nothing answers there. In the Service range that takes a Service in `kube-system`; no other gets the address |

To run your own DNS, start every server with `--disable-coredns` and give your
DNS Service the address of `--cluster-dns` as its `clusterIP`. The server
removes CoreDNS's RBAC then; a Deployment and Service an earlier start applied
are yours to delete.

The server publishes address and domain, or that there is no DNS, in the
ConfigMap `kube-system/kubelet-config` at every start. `agent --cluster-dns`
and `agent --cluster-domain` override it on one node. The node must be able to
pull the image.

- An agent that joins for the first time holds pods back until it has read
  these settings, because a pod keeps those it was made with. Until then it
  logs the reason every 30 seconds and its node is not ready. Only pods in the
  host's network run, unless their DNS policy is `ClusterFirstWithHostNet`: they
  resolve as the node does. So a static pod that gives the API its address, such
  as keepalived or kube-vip, starts before the node has joined through it.
- An agent that was told once keeps the settings in
  `<data-dir>/agent/cluster-dns.json`. When it starts while no server answers,
  it starts with those: existing pods are taken up and static pods run.
- A change reaches running agents within a minute and holds for new pods.

## Node registration and limits

How a node registers and what it lets its pods use. The flags are the
kubelet's, on `server` and `agent`, and concern that node only;
`--node-label` and `--node-taint` are other names of `--node-labels` and
`--register-with-taints`.

| Flag | Default | Meaning |
| --- | --- | --- |
| `--node-label=<key>=<value>[,...]` | none | labels a new node registers with; repeatable |
| `--node-taint=<key>=<value>:<effect>[,...]` | none | taints a new node registers with; repeatable |
| `--node-external-ip=<ip>[,...]` | none | reported as the node's `ExternalIP`; repeatable |
| `--max-pods=<n>` | 110 | pods the node takes; its `/24` of the pod range has 254 addresses |
| `--pod-max-pids=<n>` | -1 | processes per pod, -1 for no limit |
| `--allowed-unsafe-sysctls=<name>[,...]` | none | sysctls, or patterns ending in `*`, pods may set although they are not in the safe set |
| `--eviction-hard=<signal><<value>[,...]` | `memory.available<100Mi`, and 5 % of space and inodes of `nodefs` and `imagefs` | evict at once; given, it replaces all of the defaults. One on `containerfs` is ignored, as with the kubelet: containers have those of the filesystem they are on, `nodefs` or `imagefs` |
| `--eviction-soft=<signal><<value>[,...]` | none | evict once the signal's `--eviction-soft-grace-period=<signal>=<duration>` is over, which it needs |
| `--eviction-minimum-reclaim=<signal>=<value>[,...]` | 10 % of the space of `nodefs` and `imagefs` | how much more than the threshold is freed; given, it replaces the defaults |
| `--eviction-max-pod-grace-period=<seconds>` | 0 | longest a pod evicted by a soft threshold has to stop; negative for as long as it asks for |
| `--eviction-pressure-transition-period=<duration>` | `5m` | how long a pressure condition outlasts its cause |
| `--image-gc-high-threshold`, `--image-gc-low-threshold` | 85, 80 | percent of disk usage at which unused images go, and down to which |
| `--minimum-image-ttl-duration`, `--maximum-image-ttl-duration` | `2m`, never | how long an unused image stays at least and at most |
| `--container-log-max-size`, `--container-log-max-files` | `10Mi`, 5 | when a container log is rotated, and into how many files |
| `--shutdown-grace-period`, `--shutdown-grace-period-critical-pods` | `30s`, `10s` | how long the machine's shutdown waits for pods, and which last part of it is for critical ones ([order](operations.md#when-a-machine-goes-down)); keep it 30 s below the unit's `TimeoutStopSec`, on a server 60 s |

A node may not give itself every label: in the `kubernetes.io` and `k8s.io`
namespaces only the well-known ones for zone, region and instance type and
those below `kubelet.kubernetes.io` and `node.kubernetes.io`. The node refuses
to start with others, `node-role.kubernetes.io/...` among them; set these with
`kubectl label`. Labels and taints are applied when the node registers for the
first time. On a node that exists they are the administrator's, except zone,
region and instance type, which follow the flags at every start.

A server gives its own node the label `node-role.kubernetes.io/control-plane=true`
at every start, without a taint, so one that is removed by hand is back after the
next start; `vibernetes member remove` takes it from the node of the server that
left.

## Manifests

The server that leads applies every file `*.yaml`, `*.yml` and `*.json` in
`<data-dir>/server/manifests` and its subdirectories, by server-side apply with
the field manager `vibernetes-manifests`. It looks at the directory every 15 s.

- **Who may write there.** A manifest may hold any object, so a file there is
  cluster-admin. Directories and files must belong to root (or the user the
  server runs as) and must not be writable by group or others; anything else is
  refused. Links are followed, and what they lead to must meet the same rule.
- **Order.** Files go by path, objects by their place in the file. An object
  that fails holds up no other; it alone is applied again after 2 s, then after
  twice as long each time, up to 60 s. An object may therefore stand before its
  CustomResourceDefinition or its namespace. A file with a syntax error is not
  applied at all.
- **Change.** A changed file is applied again; so is every file when the server
  starts or takes over leadership. The fields a file sets are its own: values
  set by hand are overwritten then, fields the file does not name stay. An
  object that something deletes comes back with the file's next change or the
  next server start.
- **Removal.** When a file is removed, or an object is taken out of it, the
  server deletes the objects this file **created**; with a Namespace or a
  CustomResourceDefinition go all objects in it. An object that existed before
  the file named it stays. Objects a file created carry the annotation
  `vibernetes.io/manifest`; remove it from an object to keep the object. k3s
  leaves the objects of a removed file in place.
- **While something cannot be read.** Nothing is deleted while any file or
  directory is refused or has a syntax error, as that file may name the object.
- **Skipping.** With a file `<name>.skip` beside it, `<name>` is ignored: not
  applied, and nothing of it deleted.
- **Failures** are in the server's log and Events of the namespace
  `kube-system`: `kubectl get events -n default --field-selector
  involvedObject.name=kube-system`. Of a Secret only the kind of failure is
  told.
- An object without a namespace goes to `default`. A `List` is taken apart.
  Kinds that an extension API server serves cannot be applied from a file.

On a replicated control plane **the directory of the leading server counts**, so
keep the directories of all servers the same. Two servers never apply at the
same time. A file only some servers have is applied when one of them leads, and
the others leave its objects alone: a server deletes only what it created or
took over from the same file itself. A server whose data directory was lost
deletes nothing.

`--manifests-dir=<dir>` names another directory and is repeatable; the default
one is read only if it is named too. What came from a directory that is no
longer named stays. `--disable-manifests` applies and deletes nothing.

## Node reservations and resource managers

What of a node is kept from pods, and where its containers get CPUs, memory and
devices from. Nothing is reserved or pinned unless configured. The flags are
the kubelet's, on `server` and `agent`, and concern that node only.

| Flag | Default | Meaning |
| --- | --- | --- |
| `--system-reserved=<resource>=<quantity>[,...]` | none | `cpu`, `memory`, `ephemeral-storage` and `pid` kept for the system; repeatable |
| `--kube-reserved=<resource>=<quantity>[,...]` | none | the same, kept for the node's own services; both add up |
| `--cpu-manager-policy=<policy>` | `none` | `static`: containers of Guaranteed pods that ask for whole CPUs get them for themselves |
| `--cpu-manager-policy-options=<name>=<value>[,...]` | none | `full-pcpus-only`, `distribute-cpus-across-numa`, `strict-cpu-reservation`, `prefer-align-cpus-by-uncorecache` |
| `--reserved-cpus=<list>` | none | CPUs of the system, such as `0-1`; the static CPU policy needs them |
| `--memory-manager-policy=<policy>` | `None` | `Static`: memory and huge pages of Guaranteed pods are set aside on NUMA nodes |
| `--reserved-memory=<node>:<type>=<quantity>[,...][;...]` | none | memory or huge pages of a NUMA node that are the system's; repeatable |
| `--topology-manager-policy=<policy>` | `none` | `best-effort`, `restricted` or `single-numa-node`: how far CPUs, memory and devices must share NUMA nodes |
| `--topology-manager-policy-options=<name>=<value>[,...]` | none | `prefer-closest-numa-nodes`, `max-allowable-numa-nodes` (8 or more) |
| `--topology-manager-scope=<scope>` | `container` | `pod`: one choice of NUMA nodes for all containers of a pod |

Reserved CPU, memory and storage are taken off the node's allocatable, memory
and storage together with what eviction keeps free (100Mi of memory). All pods
together are bound to the machine's memory and process IDs less what is
reserved of them. A node of which more is reserved than it has does not start.

With `--memory-manager-policy=Static` the memory reserved node by node must add
up to what the node keeps from pods: the memory of `--system-reserved` and
`--kube-reserved` plus the 100Mi of eviction. Without reservations a node with
one NUMA node takes `--reserved-memory=0:memory=100Mi`. Huge pages cannot be
reserved for the node as a whole, as with the kubelet, so huge pages in
`--reserved-memory` have nothing to add up to and are refused.

A configuration the machine cannot honour does not stop the node: every pod is
refused with `UnexpectedAdmissionError` and the reason, until it is put right.
Options behind alpha feature gates upstream (`align-by-socket`,
`distribute-cpus-across-cores`, `numa-allocation-strategy`,
`numa-score-weights`) are refused at start.

Device plugins register at `/var/lib/kubelet/device-plugins/kubelet.sock`, and
the pod resources API is served at
`/var/lib/kubelet/pod-resources/kubelet.sock`, as with the kubelet. So is the
pods API (`v1alpha1`), at `/var/lib/kubelet/pods-api/pods-api.sock`: the pods of
the node with the status the agent gives them, whether or not a server answers.

## NetworkPolicy

`networking.k8s.io/v1` NetworkPolicy is enforced by every node in the nftables
table `v8s-policy`, unless `--disable-network-policy` is given; nothing is
installed or enabled. Traffic that another node
forwards to a pod through a node port arrives from that node's mesh address and
matches no pod or namespace selector; only an `ipBlock` rule admits it.
What a node cannot read of a policy, such as a field of a later API server,
allows nothing: the policy still isolates the pods it selects, or all of its
namespace when the selector is what cannot be read, and gets the event
`UnreadableNetworkPolicy`. A policy that a node can read but fails to apply
gets the same event, and the node isolates all pods of its namespace in both
directions.

Every node also keeps pods away from its own services, in the table
`v8s-node`, whatever the policies say:

- a packet from a pod's link whose source address is not routed to that link is dropped;
- pods get no answer on the server-to-server port and the WireGuard port of a
  node; 6443 and 10250 stay reachable and authenticate;
- a pod that asks for host port 6443, 10250, the WireGuard port, the
  server-to-server port, 10256 or the port `--proxy-healthz-bind-address` names,
  the port of `--kubelet-healthz-port` or one of `--reserved-host-ports` runs
  without its host ports and gets the event `FailedHostPorts`.

Traffic between pods on different nodes travels the WireGuard mesh `v8s-wg` and
is always encrypted.

## Another pod network

Three switches, off by default, leave a part to a program you install. Each has
to be the same on every server and agent. A node that differs from the server
started last is NotReady and takes no pods into the pod network; it says so in its
log and gets the event `PodNetworkMismatch`.

| Flag | The node then | k3s has |
| --- | --- | --- |
| `--disable-pod-network` | writes no CNI configuration, builds no mesh, forwards no host ports, masquerades nothing | `--flannel-backend=none` |
| `--disable-network-policy` | enforces no NetworkPolicy | `--disable-network-policy` |
| `--disable-service-proxy` | programs no Services | `--disable-kube-proxy` |

`--disable-pod-network` alone is refused: some CNI plugins carry packets past
the kernel's packet filter, where this node enforces policies, and it cannot
tell which do. The service proxy works over the links of others and stays on
unless it is disabled too, as for Cilium in place of kube-proxy.

With the pod network off:

- containerd's `conf_dir` has to be the directory the plugin writes its
  configuration to, usually `/etc/cni/net.d`, and `bin_dirs` has to name the one
  it installs its programs in, usually `/opt/cni/bin`. The NixOS module sets both
  with `disablePodNetwork`.
- A node is NotReady, with the runtime's reason, until the plugin is installed.
  Pods in the host's network run before that, so the plugin can be a DaemonSet
  that tolerates `node.kubernetes.io/not-ready`. Without the service proxy it has
  to be told the address of the API server.
- Every node still gets a pod CIDR. Have the plugin take pod addresses from it,
  or at least from `--cluster-cidr`: the service proxy and the rules below know
  pods by these ranges.
- If the plugin connects pods with a bridge and the service proxy stays on, load
  `br_netfilter` and set `net.bridge.bridge-nf-call-iptables=1` and
  `net.bridge.bridge-nf-call-ip6tables=1`. The module does.
- Encryption between nodes, NetworkPolicy, host ports (the `portmap` plugin) and
  the way out of the cluster are the plugin's, and so are the ports and
  forwarding rules it needs in the host's firewall. A plugin that enforces no
  policies leaves every pod open, whatever NetworkPolicy objects exist.
- Pods still get no answer on 10250 and the server-to-server port of any node,
  but the rules know them by source address only: a pod that forges its address
  passes unless the plugin drops such packets, and so does one with an address
  outside `--cluster-cidr` or with a plugin that goes past the packet filter.
  Both ports authenticate in any case.

To switch a node over, or back, drain it, change the flags and containerd's
configuration, and reboot it. When it starts, the agent removes the tables of
what is off, the mesh interface and its own CNI configuration. While a pod still
runs over a link of the other kind, or the servers have other switches, all of
that stays as the last agent left it, and the node is NotReady with that reason.
Nodes of the two kinds do not reach each other's pods, so switch a cluster over
in one go: the servers first, then the agents.

## Data directories

Server, under `--data-dir`:

| Path | Content |
| --- | --- |
| `store.redb` | cluster state |
| `sealing.key` | key Secrets are sealed with at rest |
| `pki/` | `server-ca.crt`, `server-ca.key`, `kubelet-ca.crt`, `kubelet-ca.key`, `client-ca.crt`, `client-ca.key`, `front-proxy-ca.crt`, `front-proxy-ca.key`, `sa.key`, and after a restore with new keys `retired`; directory 0700, files 0600, looser modes are refused |
| `admin.kubeconfig` | cluster-admin identity, rewritten at every start |
| `server/manifests/` | manifests the server applies, see [Manifests](#manifests) |
| `server/manifests.json` | which objects this server created from them |
| `audit.log` | audit log and up to 3 rotated files of 64 MiB each, unless the `--audit-log-*` flags say otherwise |
| `control/` | sockets `snapshot` and `member` talk to; owner only |
| `consensus.redb`, `peer/` | replicated control plane only: log, server-to-server authority (`ca.crt`, `ca.key`) and this server's own key for the other servers (`server.key`) |
| `agent/`, `cni/net.d/`, `network/` | the server's own node, as on an agent |

Agent, under `--data-dir`:

| Path | Content |
| --- | --- |
| `agent/` | `ca.crt` (the server authorities), `client-ca.crt` (the client authorities), the node's keys and certificates; owner only |
| `cni/net.d/` | CNI configuration, written once the node has its pod CIDR |
| `network/wireguard.key` | private key of the mesh |
| `network/addresses/` | the pod address given out last, where the next one follows after a boot |

Every node, at fixed paths outside the state directory:

| Path | Content |
| --- | --- |
| `/var/lib/kubelet` | pod volumes, plugin sockets, seccomp profiles |
| `/var/log/pods` | container logs |
| containerd's own directories | images and containers |

The state directory, `/var/lib/kubelet`, `pods` and `plugins` in it, and
`/var/log/pods` may each be a symbolic link or a filesystem of their own. The
link and the directory it leads to, or the root of the filesystem, have to
belong to root, and nobody else may be able to write to that directory. The agent
looks at this when it starts: restart it after a change, until then no pod
starts there. Further down the node accepts no link and no mount but its own,
because a container that can write there could lead it elsewhere.

## Uninstall

`vibernetes uninstall` takes a node off a machine. It has not been run against
a node yet.

1. `systemctl disable --now vibernetes`, or `services.vibernetes.enable = false`
   on NixOS. Stopping the unit leaves the pods running; a running server or
   agent would start again what the next step stops.
2. `vibernetes uninstall`, as root, with the container runtime running and
   `nft` on the search path. It stops and removes every pod sandbox and
   container of the runtime, removes `kubepods.slice` with all below it, killing
   what still runs there, unmounts everything below `/var/lib/kubelet`,
   removes the interface `v8s-wg`, the nftables tables `v8s-node`, `v8s-policy`
   and `v8s-proxy`, and the CNI configuration. It tries every step, lists what
   failed and exits with an error then; run it again.
3. `vibernetes uninstall --remove-data` also deletes `/var/lib/kubelet`, the
   logs of pods in `/var/log/pods` and, when nothing failed, the state directory
   (`--data-dir`). A directory that is a filesystem of its own is emptied and
   stays mounted; other files in `/var/log/pods` stay. Where `pods` or `plugins`
   in `/var/lib/kubelet` is a link or a filesystem of its own, the volumes are
   unmounted, as is that filesystem, but the files stay: delete them yourself.
   A directory in which something is still mounted stays as it is, and the error
   names the mount: unmount it first.
4. Remove the unit files. Remove containerd's images and its configuration if
   nothing else uses it. The Node object stays in the cluster until it is
   deleted there.

Removing a server's data directory destroys the cluster's authorities and the
sealing key; keep a backup if the state may be needed again.

## Coming from k3s

Nothing reads k3s state; workloads are applied anew. Stop and uninstall k3s
first: it uses the same ports (6443, 10250), the same default pod and Service
ranges and its own containerd. What k3s ships and this does not is listed in
[differences.md](differences.md#not-included).
