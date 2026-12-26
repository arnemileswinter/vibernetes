# Operations

Paths assume the state directory `/var/lib/vibernetes` and the unit
`vibernetes`; every command's `--data-dir` defaults to that directory.

## Upgrade

Replace the binary and restart the unit, one machine at a time; on NixOS,
switch to the new configuration.

- Restart servers one after the other and wait for each to serve again. Three
  servers keep a majority while one restarts. The chaos scenario
  `rolling-restart --next-binary` (`docs/testing.md`) does this between two
  binaries.
- The servers of a replicated control plane speak one version of their protocol and write one version of their log. Between
  binaries that differ in either there is no upgrade in place and no mixed operation, see
  [Another version of the log](#another-version-of-the-log). A server that runs alone, without `consensus.redb` in its
  data directory, is upgraded in place.
- Then restart the agents.
- Supported while versions are mixed: servers of two neighbouring minor
  versions, for the time of the rolling restart; agents at the servers' minor
  version or one below, never above. So upgrade all servers first, then the
  agents, one minor version at a time.
- Nothing checks this. A server and an agent of any two versions talk to each
  other, and what happens outside the supported range is not tested. Only the
  server-to-server protocol carries a version: a server refuses a peer that
  speaks another one (`protocol version` in its log), and such a peer then
  counts as down.
- Downgrade is not supported.

What a restart does:

- Containers keep running. The unit stops only the `vibernetes` process
  (`KillMode=process`); the next start takes up the pods, the nftables tables
  and the mesh as they are.
- A server ends watches at once and gives the other requests 30 s. `exec`,
  `attach`, `port-forward`, logs and proxied connections are cut 1 s after the
  last of those is answered, so a server without work is down in about a second.
- When the whole machine goes down, its pods are stopped first, see
  [When a machine goes down](#when-a-machine-goes-down).
- A single server does not answer the API while it restarts. Watches opened
  before the restart get 410 and clients list again.
- A single server keeps Events and Leases in memory and loses them at a
  restart. Replicated servers keep them on disk.
- A replicated server that leads hands the lead to another one before it stops,
  to one that answers and has caught up. It waits for that 2 s at most, and not
  at all after a second signal.
- A restart reissues every certificate the process holds, see
  [Certificates](#certificates).
- A server start reconciles the default RBAC policy. Objects upstream defines
  (`system:*`) get back the rules and subjects they lost and keep what was
  added. Objects named `vibernetes:*` are made exactly what the policy says:
  rules and subjects added to them are removed, and those the policy no longer
  has are deleted. The annotation
  `rbac.authorization.kubernetes.io/autoupdate: "false"` on an object that is
  still in the policy keeps it as it is. Put grants of your own in objects of
  your own, not in `vibernetes:*`.
- An agent that cannot read the mesh secret configures no tunnel at all. Its
  Node is `Ready=False` and the condition's message carries the reason the read
  failed; it tries again every 5 s.

### Another version of the log

A server that finds the log of another version in its data directory says so, changes nothing there and ends. The way
over is a snapshot. Every step keeps the old data directories.

1. With the old version, ask each server by itself for objects you know (`kubectl --server=https://<server>:6443 get
   deployments,secrets -A`), and choose one that has them all.
2. Stop the other servers, one after the other with a minute between, and leave the chosen one running. Alone it takes no
   write, so nothing is acknowledged that the snapshot would lack. What a server acknowledged in the moment it was
   stopped may be missing: end what writes much first.
3. On the chosen one run `vibernetes snapshot save <file>`, copy its keys as in
   [Backup and restore](#backup-and-restore), and stop it. Restore the snapshot with the new version in an empty data
   directory, as a replicated control plane, and start that server. Whatever is written to a server of the old version
   after the snapshot is lost, so none of them is started again.
4. Look at the same objects again. Only when they are all there, join the other servers, each from an empty data directory.
   Move the old directories aside and delete them when the control plane has all its servers.

## The data directory of a member is never set back

Do not restore the data directory of a member of a replicated control plane from a copy, a disk image or a snapshot of
its virtual machine. A member confirms writes and gives its vote on what its disk holds; set back to an earlier disk it
has forgotten both, and a write that was acknowledged can be lost. No check finds every case. Do this instead:

- A member lost its disk, or its disk is an old one: `vibernetes member remove <id>` on another member, then join it
  from an empty data directory. It gets the state from the others.
- The control plane is to go back to an earlier state: restore a snapshot made with `vibernetes snapshot save`
  ([Backup and restore](#backup-and-restore)) and join the other servers afresh.

A member that hears from the leader of entries it confirmed and does not hold ends with
`this server confirmed entries to the leader that its data directory does not hold`, and with exit code 2 whenever it is
started again, so that systemd leaves it stopped. Look at the objects on the servers that serve, and when they are all
there replace it as above. In a control plane of two servers the other one cannot go on alone: `vibernetes member reset`
there makes it a control plane of its own.

## A server that does not hold the state

The state has a name, picked at random when a control plane is founded or restored, that changes with every write and
reaches another server only together with the state. The servers compare it: a follower with its leader before it confirms
anything, a voter with the candidate, and a server at start with its own log. A leader that lacks what was agreed on here
is turned away too. Nothing is written on top of a state that differs, and the server that holds one keeps it. It shows
in one of two ways:

- A server does not start: `this server does not hold the state that its log goes on from`, exit code 2, so that
  systemd leaves it stopped.
- A server runs and does not follow the leader: `the two hold different states` in its log and in
  `kubectl get --raw=/readyz/leader`, with the id of the leader and the log entry at which they differ. It confirms
  nothing to it and serves nothing. The others go on while they are a majority.

One case does not stop a server. Servers that were set back to an earlier disk and servers that never got the last writes
can be a majority together: of three, one that was set back and one that was behind are enough. They elect a leader and
go on, and once their log no longer reaches back to where they part, the server that holds the last writes takes their
state in place of its own when it comes back. What it held is gone then. So after a server was set back:

- Before a server that was away meanwhile is started, copy `<data-dir>/snapshots` of it to another place. The snapshots
  it saved by itself are all that is left of its state afterwards.
- Look for `took the state of the leader in place of its own` in its log. It names both states and the log entries they
  are after. It is usual for a server that was behind for long; here, compare the objects with those in the snapshots.

Neither says which of the two lacks objects. Keep the data directory of every server until that is known:

1. Ask the servers that serve for objects you know, and for some from long ago:
   `kubectl --server=https://<server>:6443 get deployments,secrets -A`.
2. If they have them all, the other server is the one that lacks state: `vibernetes member list` on one that serves shows
   its id, `vibernetes member remove <id>` removes it, and it joins again from an empty data directory. Move its old one
   aside and delete it once it has joined.
3. If they lack some, the server that does not follow holds them. Stop the others, and make that one a control plane of
   its own, as in the next section. `member reset` refuses on a server whose state is not the one of its log.

## When a machine goes down

`systemctl reboot`, `poweroff`, `halt` and `kexec` stop the pods of the machine
in order. systemd says `stopping` for the whole machine then
(`systemctl is-system-running`); a stop, restart or upgrade of the unit alone
leaves the pods running. The times are those of `--shutdown-grace-period=30s`
and `--shutdown-grace-period-critical-pods=10s`:

1. The node reports not ready and takes no new pod. Ordinary pods get SIGTERM
   and the time they ask for, at most 20 s, then SIGKILL.
2. When they have stopped and their volumes are unmounted, or after those 20 s,
   the same with the critical pods (priority 2000000000 and above,
   `system-node-critical` and `system-cluster-critical` among them), for at most
   10 s.
3. Each pod gets the phase `Failed` with the reason `Terminated` in the API, once
   its containers have stopped and its volumes are unmounted. While one of these
   does not succeed or the API does not take the report, the agent tries again
   every second, until 35 s after the start. A pod without a report by then starts
   again on the machine when that is back.
4. The networks of the pods are taken down after their reports, four pods at a
   time. What is left of them after the 35 s goes with the machine, and the next
   start of the agent clears it up.
5. A server that is a node serves its API all that time. Only then it leaves the
   `kubernetes` Service and ends its requests, which takes 47 s at most.

containerd, the network, name resolution and the mounts of remote filesystems
stay until the unit has stopped. That holds for a network that is ordered before
`network.target` or `network-online.target`, as with systemd-networkd,
NetworkManager, ifupdown, dhcpcd and the interfaces of `networking.interfaces`
on NixOS. If something else gives the node its address, a VPN for instance, add
its unit to `After=` of `vibernetes.service`.

The machine goes down in bounded time whether or not the API, containerd or a
pod answers: systemd ends the unit after `TimeoutStopSec`, 90 s, or 60 s on NixOS
where no server and node share the unit. If containerd does not answer,
containers may be left over. systemd ends those at the very end, with SIGTERM
and, after `DefaultTimeoutStopSec` (90 s), SIGKILL.

What does not hold:

- After a loss of power, a crash, a reset or `systemctl reboot -ff` no pod is
  stopped and none is reported. A single `-f` leaves out the units too, so that
  pods get SIGTERM all at once and at the end.
- A status that did not reach the API within the 35 s is lost. The pod is
  `Running` in the API until the machine is back or the pod is evicted, and the
  agent starts it again after the boot.
- A shutdown in the moment in which the unit is just being started or has just
  stopped finds no agent to stop the pods. They end as with `-f`.
- systemd stops a pod slice at the start of the shutdown, with all that runs in
  it, if the slice was made without the drop-ins
  `kubepods.slice.d/10-vibernetes.conf` and
  `kubepods-.slice.d/10-vibernetes.conf` in `/run/systemd/system`. The agent
  writes them before the first slice, and again with the next slice when they are
  gone; `vibernetes uninstall` removes them. A slice made without them is cured by
  `systemctl daemon-reload`, which replacing the unit file needs anyway, or by a
  boot, not by a restart of the agent.

## Most servers lost

A replicated control plane agrees on nothing while fewer than a majority of its servers run: of three, two must. When the
missing servers are gone for good, a surviving server is made the first server of a new control plane with the state
it holds.

1. Make sure the lost servers are off and stay off. If a majority of the old servers is still running anywhere, do not
   do this: both sides would take writes.
2. Stop the surviving server. With several survivors, take the one whose `member reset` (next step, without `--confirm`)
   reports the highest log entry.
3. `vibernetes member reset --data-dir=<dir>` prints the servers that stop being members and what is lost, and changes
   nothing. `vibernetes member reset --confirm --data-dir=<dir>` does it. It refuses while the server runs, and on a
   server that was removed, had not caught up, was in the middle of taking over the leader's state, or does not hold the
   state its log goes on from. Two servers whose states differ are told apart by looking at the objects, see the section
   before: the higher log entry says nothing about that.
4. Start the server. It is the only member; it serves, and nodes and clients go on with the certificates they have.
5. Look at the objects. When they are there, move the data directory of every other server aside, also of survivors, and join each anew with a token of its own
   ([install.md § Three control-plane servers](install.md#three-control-plane-servers)).

What is lost: writes the lost servers acknowledged that this server had not received yet. What becomes final: writes at
the end of this server's log that had not been confirmed by a majority and so were never acknowledged. The new control
plane has a new id; a server of the old one is refused by it with everything it holds, so an old data directory
that comes back cannot rejoin or vote. The first start after the reset ends every join token made before it, and lets no
server in until that is done. No key changes: the lost servers' disks hold the keys every server shares, and
when those disks are not in trusted hands the keys are replaced as in
[security.md § Removing a control-plane server](security.md#removing-a-control-plane-server).

## Backup and restore

A backup is three things: a snapshot file, `sealing.key` and `pki/`, and with
`--encryption-provider-config` that file and the service behind it too. The
snapshot leaves the two out; Secrets in it stay sealed and are unreadable
without `sealing.key`. No command copies the keys: copy them yourself, once,
to a place as protected as the server. They do not change while the cluster
lives.

```sh
vibernetes snapshot save /backup/v8s.snap --data-dir=/var/lib/vibernetes
cp -a /var/lib/vibernetes/sealing.key /var/lib/vibernetes/pki /backup/keys/
```

`save`:

- asks the running server through `<data-dir>/control/snapshot.sock`; run it as
  the user the server runs as. Without a server it fails with
  `no server to ask at …/control/snapshot.sock`.
- works on any member of a replicated control plane.
- writes the file with mode 0600 under a temporary name
  (`<file>.<random>.partial`), checks it, and renames it.
- closes the file with a digest over all of it, sealed with `sealing.key`.
  Only a data directory with the same `sealing.key` accepts the file; any other
  refuses it as `damaged, or not written by a server of this cluster`.
- A snapshot file written by a build before the sealed digest is refused as
  `not a snapshot file`. Take a new snapshot after upgrading.

Restore into a data directory that has no `store.redb` and no
`consensus.redb`:

```sh
systemctl stop vibernetes
mkdir -m 700 /var/lib/vibernetes.new
cp -a /backup/keys/sealing.key /backup/keys/pki /var/lib/vibernetes.new/
vibernetes snapshot restore /backup/v8s.snap --data-dir=/var/lib/vibernetes.new
```

Then make that directory the server's state directory and start the server.

- `restore` refuses a directory that holds state, a file that does not match
  its digest, and a directory that lacks one of `sealing.key`, `pki/server-ca.crt`,
  `pki/server-ca.key`, `pki/kubelet-ca.crt`, `pki/kubelet-ca.key`, `pki/client-ca.crt`, `pki/client-ca.key`, `pki/front-proxy-ca.crt`, `pki/front-proxy-ca.key`,
  `pki/sa.key`; it names the missing file.
- The key files must be mode 0600: the server does not start on keys that
  group or others can read.
- What an EncryptionConfiguration sealed is restored with the same
  `--encryption-provider-config=<file>`, and with the KMS plugins in it
  running. Without, the restore ends with the name of the first value, key or
  provider it lacks.
- A replicated control plane is restored on one server:

  ```sh
  vibernetes snapshot restore /backup/v8s.snap --data-dir=/var/lib/vibernetes.new \
    --cluster-init --node-ip=192.0.2.10
  ```

  `--node-ip` is the address the other servers reach this one at. Always give
  it: `restore` does not detect it and defaults to `127.0.0.1`.
  `--cluster-port` is its port (default 6444). The server becomes
  the only member of a new cluster. Every join token of `vibernetes member
  token` from before the restore has ended, used or not: make a new one on this
  server for every other one, which joins anew from an empty data directory
  ([install.md § Three control-plane servers](install.md#three-control-plane-servers)).
- The snapshot holds the API state only: no container images, no volume
  contents, no node state.
- It holds which machine each node name belongs to, as of the time it was
  taken. After a restore run `vibernetes node list`, and `vibernetes node
  revoke <name>` again for every node that was revoked since. A node that
  joined since asks for its name again by itself with the token in its
  `--token-file`, if the token is still good. One that renewed its certificate
  since is denied with `NodeKeyMismatch`: `vibernetes node allow <name>`, with
  a good token on the node. When logs and exec of a node that is `Ready` fail
  after a restore, restart its agent: the key it serves with is newer than the
  snapshot, and the agent makes it known when it starts.

Every server saves a snapshot by itself:

- at 00:00 and 12:00 UTC (`--snapshot-schedule="0 */12 * * *"`). The schedule
  is five cron fields, minute hour day-of-month month day-of-week, in UTC,
  each `*`, a number, `a-b`, a list with commas, or one of these with `/step`;
  names of months or days and `@daily` are not read. A time that passes while
  the server is down is not made up for. Each server waits a random time after
  it, less than 10 minutes and than a tenth of the time to the next one, so that
  not all save at once.
- into `<data-dir>/snapshots` (`--snapshot-dir`), as
  `<YYYYMMDD>T<HHMMSS>Z.snap`, the same file `snapshot save` writes.
- keeping the newest 5 (`--snapshot-retention`); older ones go only after a
  new one is kept. Files with other names in the directory stay.
- only if the disk has room for a file as large as `store.redb` and 256 MiB
  beside it: on a full disk the store cannot grow and the server ends. A
  finished snapshot is never removed to make that room. `snapshot save` to the
  disk of the data directory is held to the same. Subvolumes of btrfs and
  datasets of ZFS count as disks of their own although they share the room, so
  a `snapshot save` from one to another is not checked. A save that fails leaves
  nothing; what a killed one left (`*.<16 hex digits>.partial`) goes before the
  next save and at the next start.
- on every server of a replicated control plane, each into its own directory.
- `--disable-snapshots` turns this off.

`v8s_snapshot_last_success_timestamp_seconds` on `/metrics` is the time of the
last scheduled snapshot of that server (0 before the first),
`v8s_snapshot_failures_total` counts those it could not save, also for want of
room; a failure is logged as `could not save a scheduled snapshot`.

The snapshots lie on the disk of the data directory and are lost with it: copy
them off the machine, or point `--snapshot-dir` at another disk.

## Encryption at rest

Secrets are sealed with `sealing.key` without any configuration. For other
resources, other keys or a key management service, give every server
`--encryption-provider-config=<file>` with an
[EncryptionConfiguration](https://kubernetes.io/docs/tasks/administer-cluster/encrypt-data/):

```yaml
apiVersion: apiserver.config.k8s.io/v1
kind: EncryptionConfiguration
resources:
  - resources: [secrets, configmaps]
    providers:
      - kms:
          apiVersion: v2
          name: vault
          endpoint: unix:///run/kms/vault.sock
      - identity: {}
```

- The first provider seals, all of them open. `identity` at the end lets
  values be read that were stored in the clear before; leave it out once they
  are migrated. Secrets sealed with `sealing.key` are always read.
- A name that no served resource has, such as `configmap` for `configmaps`,
  seals nothing; the server warns of it at the start and at each reload. For a
  custom resource that is so until its CustomResourceDefinition is there.
- The file holds or guards keys: owner root, mode 0600, never on the same
  backup medium as the snapshots. The server refuses one that group or others
  can reach, that belongs to another user, or that is in the Nix store.
- A KMS plugin is a unit of the machine that starts before `vibernetes`. It
  cannot be a pod, not even a static one: pods start after the store is open.
  The server waits 30 seconds for it and then ends with
  `kmsv2 Provider <name> is not healthy`. While it runs, a plugin that is gone
  shows as `kms-providers` on `/healthz` and `/readyz`; objects are still
  read, and after three minutes writes of the resources it seals fail.
- Each server of a replicated control plane seals with a data key of its own
  once it leads. It tells the others the wrapped key when it starts and when
  the service exchanged its key, and they have the service unwrap it, once,
  within 20 s. After that a change of leader takes no answer of the service.
- A server that misses a key while the service cannot be reached waits with
  the first change it cannot open: it still votes and keeps the log, confirms
  no read as current and is not ready (`/readyz/replica` names the object and
  the reason). It asks again every 1 to 10 s and catches up by itself. A
  leader in that state hands the lead to another server. After 16 MiB of
  changes that wait it takes no more until the service is back, and with a
  majority of such servers no write is accepted from then on.
- A server that is started during such an outage is not up before the service
  answers: opening the store takes the service.
- A server waits like that on every failure of the plugin, without a limit,
  also when the service refuses it the key: see to the permission, and the
  server goes on by itself. Only a value that does not open with the key the
  plugin returned, or that is malformed, ends the server.
- With `--encryption-provider-config-automatic-reload` a changed file is taken
  up within a minute, if its plugins are healthy and it opens everything that
  is stored. Otherwise the server logs why and keeps the one in use. Without
  the flag, restart the server.

To exchange a key in the file:

1. Add the new key behind the old one, on every server. A server of a
   replicated control plane has to open what another one seals.
2. Put the new key first, on every server.
3. Write everything anew, for each resource the entry names:

   ```sh
   kubectl create -f - <<EOF
   apiVersion: storagemigration.k8s.io/v1
   kind: StorageVersionMigration
   metadata:
     name: secrets
   spec:
     resource:
       group: ""
       resource: secrets
   EOF
   kubectl wait --for=condition=Succeeded storageversionmigration/secrets
   ```

4. Remove the old key, once every server has been up since the migration. A
   server that needs it still says so, by the name of the key and of the value;
   give it the old file back.

When a KMS service exchanges its key, each server notices within a minute and
seals with a new data key from then on; step 3 replaces the older ones. The
log says how many values are not sealed with the key in use.

## Damaged files

A server checks its files when it starts and refuses to start on a damaged
one. It does not repair and does not open a file short of its last commit.

- **Replicated server, `consensus.redb`.** The start ends with `log storage:`
  and `the log file is damaged`, the engine's own
  `Primary is corrupted despite 2-phase commit`, or `log entry <n> is damaged`.
  The other servers hold everything. On a healthy member run
  `vibernetes member remove <id>` for the damaged server and
  `vibernetes member token`; empty the damaged server's data directory and
  join it as a new member
  ([install.md § Three control-plane servers](install.md#three-control-plane-servers)).
  This needs a majority of the other servers running.
- **Single server, `store.redb`.** The start ends with
  `the store file is damaged` or the engine's message. Restore the latest
  snapshot into a new data directory ([Backup and restore](#backup-and-restore)).
  Every write since that snapshot is lost; running pods keep running and are
  reconciled against the restored state.

## Certificates

Algorithms: ECDSA P-384, TLS 1.3 only.

| Certificate | Lifetime | Renewed |
| --- | --- | --- |
| Server CA, kubelet CA, client CA, front-proxy CA (`pki/`) | 10 years | never; replaced by hand, see [Replacing an authority](#replacing-an-authority) |
| Server-to-server CA (`peer/`) | 10 years | never |
| API serving certificate | 90 days | at start, and every 72 days while the server runs |
| API server's client certificate towards nodes | 90 days | the same |
| Front-proxy client certificate (aggregation) | 90 days | the same |
| `admin.kubeconfig` | 90 days | rewritten at the same times |
| Server-to-server certificates | 365 days | at start, and every 292 days while the server runs |
| Serving certificate of a server's own node | 90 days | by itself, after 72 days of uptime, and at start |
| Agent client and serving certificates | at most 90 days | by itself, after 70 to 90 % of the lifetime |

A server renews its own certificates after four fifths of their lifetime and
logs `renewed`; open connections stay. It goes by the end written in the
certificate and the wall clock, looked at every minute, so a host that was
suspended or whose clock was set renews within a minute of being back. A failed renewal is logged
(`renewal failed; trying again`) and repeated after an hour.

- A copy of `admin.kubeconfig` ends with the certificate in it, 90 days after
  the server wrote the file. Take a new copy from the server before that.
- Server-to-server certificates are renewed the same way, after four fifths of
  their 365 days.
- A restart issues every certificate of the server anew.
- An authority with less than 180 days left is logged at start and at every
  renewal: `a certificate authority of the cluster expires soon; replace it`.
  The time left is also a metric, see [Health and metrics](#health-and-metrics).

An agent that was off for longer than its client certificate lives joins again
with a bootstrap token: give it a fresh token file.

No command rotates the service-account key, `sealing.key` or the
server-to-server CA. `pki/sa.key` accepts several keys, as
[security.md § Rotation](security.md#rotation) describes; a procedure with
commands does not exist for them.

### Replacing an authority

`vibernetes certificate rotate-ca <step> --authority=<server|kubelet|client|front-proxy>`
replaces one authority in three steps. No valid certificate is refused at any
point: everyone trusts the successor before it signs, and the old authority
stays trusted until its certificates are gone. Run each step on one server as
the user the server runs as; it changes files in `<data-dir>/pki` only.

After **every** step:

1. Copy `<data-dir>/pki/` to every other control-plane server (owner only,
   as it is).
2. Restart the servers, one after the other.
3. Restart every agent. An agent starts with the authorities it kept, asks the
   cluster for the published ones once after its start and uses them from then
   on, without waiting for the answer to run its pods. While no server answers
   it logs `using the authorities kept earlier` and asks again.

| Step | What it changes | After the restarts |
| --- | --- | --- |
| `prepare` | Makes the successor. Its certificate is added to `<authority>.crt`, its key waits in `<authority>-next.key`. | Everyone trusts both. The old authority still signs. |
| `activate` | The successor's key becomes `<authority>.key`; the old key is deleted. | The successor signs. Servers issue their certificates anew at start; an agent whose certificate is of the old authority asks for a new one at start. |
| `finish` | Removes every other certificate from `<authority>.crt`. | Certificates of the old authority are refused. |

Before `finish`, make sure nothing of the old authority is still in use:

- Every agent was restarted after `activate` and logged
  `client certificate renewed` (client authority) or
  `serving certificate renewed` (kubelet authority).
- Kubeconfigs with client certificates you handed out were issued again
  (client authority), and every kubeconfig and every `--ca-file` holds the
  new server authority (server authority): take a new copy of
  `admin.kubeconfig`, which names both from `prepare` on.
- Join tokens made before `activate` carry the hash of the old server
  authority. Make new ones after `activate`; `vibernetes token ca-hash
  --ca-file=<data-dir>/pki/server-ca.crt` prints the new hash.
- Collectors that read kubelets without the API server between take the kubelet
  authorities from the ClusterTrustBundle
  `kubernetes.io:kubelet-serving:authorities` again (kubelet authority).
- Extension API servers read the client and front-proxy authorities from
  `kube-system/extension-apiserver-authentication`; restart those that do not
  watch it.

A server of a replicated control plane that has lost `pki/kubelet-ca.crt` does not
start and names the file: copy `pki/` from another server.

Pods are not restarted: `kube-root-ca.crt` follows the server authorities.
A step can be repeated on another server only by copying the files; running
`prepare` twice makes two different successors. If the old key is believed
stolen, the three steps in a row with the restarts between them are the
fastest way to end its use; until `finish` it still signs what everyone trusts.

## Node names

```sh
vibernetes node list
vibernetes node revoke <name>
vibernetes node allow <name>
vibernetes node forget <name>
```

On any server, as the user the server runs as or root (`--data-dir=<dir>` when
the state is elsewhere). `list` prints each name with its state:

| State | Meaning |
| --- | --- |
| `bound` | a machine has joined under it; with the start of the SHA-384 of its keys |
| `open` | the next machine that joins under it gets it |
| `revoked` | nobody is this node |
| `server` | the node of a control-plane server |
| `unreadable` | the record is damaged and nobody is this node: `allow` or `revoke` replaces it. A restore with `--new-keys` makes it `revoked` |

- A node is lost or not trusted: `revoke`, then `kubectl delete node <name>`
  ([security.md § When a node, a token or a server is stolen](security.md#when-a-node-a-token-or-a-server-is-stolen)).
- A machine is set up anew, or another takes its place under the name:
  switch the old one off, then `allow`. The machine whose name it was is not the
  node any more, and the tokens of the pods that ran there end. Pods that stay
  on a machine that gets its name back have new tokens within seconds of its
  new certificate. Those that read the token file once only are to be restarted,
  and so are those with a CSI volume whose driver takes tokens and does not set
  `requiresRepublish`.
- A node is taken out for good: `kubectl delete node <name>` and `revoke`, so
  that its keys are worth nothing. A server's name is freed with `allow` after
  `vibernetes member remove`.
- The clocks of the servers decide, in whole seconds, what was issued before a
  change. Keep them synchronised.

## Tokens

```sh
vibernetes token list
vibernetes token create --ttl=1h --node-name=node-c --out=/root/c.token
vibernetes token delete <id>
```

All three take `--kubeconfig=<file>` (default `$KUBECONFIG`, then
`/var/lib/vibernetes/admin.kubeconfig`). `list` prints id, expiry, the nodes a
token is for and description, never the secret. `delete` takes the six characters before the
dot. A token is a Secret `bootstrap-token-<id>` of type
`bootstrap.kubernetes.io/token` in `kube-system`. Joined nodes hold
certificates and are not affected by deleting a token.

To rotate: create a new token, delete the old one. A token given to the server
with `--token-file` is made valid once, for 24 hours from the first start that
sees it; deleting it retires it for good.

The join token of control-plane servers is single-use and good for an hour;
`vibernetes member token` writes a new one
([install.md § Three control-plane servers](install.md#three-control-plane-servers)).

## Logs

- Plain text on stderr, one line per event, without colour; under systemd
  `journalctl -u vibernetes`. With `--logging-format=json`, on `server` and
  `agent`, each line is a JSON object with `timestamp`, `level`, `target` and
  `fields`, the text of the event being `fields.message`. The error a process
  ends with and the text of a panic stay plain.
- `--log-level=<level>` on `server` and `agent` sets the level: `error`,
  `warn`, `info`, `debug` or `trace`. Without the flag the environment variable
  `V8S_LOG` does; without both it is `info`.
- Both also take `<target>=<level>` and several parts with commas between:
  `V8S_LOG=warn,v8s_store=debug,v8s_consensus::net=trace`. A target is a
  crate (`v8s_apiserver`, `v8s_store`, `v8s_consensus`, `v8s_controllers`,
  `v8s_scheduler`, `v8s_node`, `v8s_proxy`, `vibernetes`) or a module path
  below one, and covers everything under it; what no part names logs at the
  general level.
- Audit log: `<data-dir>/audit.log` or `--audit-log-path`, one
  `audit.k8s.io/v1` Event per line, always on. It rotates at 64 MiB
  (`--audit-log-maxsize`) and keeps 3 older files (`--audit-log-maxbackup`), so
  up to 256 MiB, however old they are unless `--audit-log-maxage` says.
  Without a policy every request is recorded at level Metadata: never a body.
  `--audit-policy-file` names an `audit.k8s.io/v1` Policy to use instead; it is
  read at the start. A policy that writes Secrets or tokens to the log is
  followed and warned about. Events are never waited for: those that do not fit
  the queue are lost and counted in `apiserver_audit_error_total`. What is queued
  when the server stops is written first.
- Audit webhook: `--audit-webhook-config-file` names a kubeconfig, under
  [the rules for webhooks](install.md#users-and-permissions-from-other-systems),
  of a server that gets the same events besides the log, as
  `audit.k8s.io/v1` EventLists by POST. A list goes when it has 400 events or
  1 MiB, or after 30 s; one is on its way at a time. After any failure it is
  sent again, up to five times in all with pauses from 10 s on, so an event can
  arrive twice: `auditID` and `stage` tell. Up to 10,000 events or 16 MiB wait;
  further ones, and lists that failed for good, are lost to the webhook and
  counted in `apiserver_audit_error_total{plugin="webhook"}`, while the log has
  them. A server that stops spends at most 5 s on what waits.
- Container logs are under `/var/log/pods`, rotated at 10 MiB, 5 files per
  container.

| Exit code | Meaning |
| --- | --- |
| 0 | a clean stop, or the command did what it was asked for |
| 1 | it failed; the last line says at what |
| 2 | a flag, or a file a flag names, cannot be used, or the pinned hash is of another authority: a mistake on this machine |
| 3 | the cluster turned this machine away: the join token is refused or the certificate request is denied |
| 101 | a task the process cannot work without panicked |

The unit restarts the process after 5 s, except after exit code 2: a mistake on
this machine leaves the unit failed, in `systemctl --failed`, until somebody
corrects it and runs `systemctl restart vibernetes`. A file that is missing at
boot counts as such a mistake. The NixOS module starts the unit after the file
systems its files and directories are on, and containerd after that of the state
directory; with `dist/vibernetes.service`, add `RequiresMountsFor=<path>` when
one is on a mount of its own. containerd needs it for the state directory: it
does not find the pod network's configuration in a file system mounted later.
The unit starts without the file systems of the audit log, the snapshots and the
static pods if they cannot be mounted, and then writes to the disk below; the
failed mount is in `systemctl --failed`.

A machine that was turned away (3) goes on asking every 5 s, because what lets
it in happens elsewhere: a server gets the token, or `vibernetes node allow` frees
its name. Until then the unit is `activating (auto-restart)`, not failed.

## Health and metrics

All on the TLS ports, with a credential:

```sh
kubectl get --raw='/readyz?verbose'
kubectl get --raw=/livez
kubectl get --raw=/metrics
kubectl top nodes
```

- A request without a credential is refused with 401, health included. For a
  load balancer that cannot present one, start the server with
  `--anonymous-health-checks`: `/healthz`, `/livez`, `/readyz` and `/version`
  then answer anyone, and nothing else does.
- API server: `/healthz`, `/livez`, `/readyz`. All three check `ping`, `log`
  and `etcd`; `etcd` is the name upstream tools know: the writer of the store
  answered within the last 20 s and the backend took the last write. On a
  replicated server all three also check `consensus` (its storage and tasks
  have not failed); a server where that fails exits and is to be started
  again. `/readyz` also checks `etcd-readiness` (the server could tell within
  the last 5 s that it is up to date, which takes the majority), `leader` on
  a replicated server (a leader is known), `replica` there (it does not wait
  for a KMS service to open a change), `informer-sync` (a server that
  starts as the leader is ready only once its controllers and scheduler have
  read the cluster; a server that was ready stays so when it takes over
  later, and `v8s_control_loops_synced` on `/metrics` and the log line
  `the control loops have read the cluster` tell when its loops are there)
  and `shutdown` (the server was not asked to stop). With a KMS plugin
  `/healthz` and `/readyz` check `kms-providers`, see
  [Encryption at rest](#encryption-at-rest).
  The first time all of `/readyz` passes is logged as `ready`. A server asked to stop
  Every server keeps itself in the endpoints of the `kubernetes` Service while
  it is ready, and leaves them before it stops accepting connections.
- `poststarthook/<name>` on all three are the steps of the start under
  upstream's names, `[-]` until a step is done: most before the server listens,
  `crd-informer-synced` and its like once every stored
  CustomResourceDefinition is served, `autoregister-completion` and the
  `apiservice-…` ones once every API group has its APIService.
  `kubectl get --raw='/readyz?verbose'` lists what is missing, and the path of
  one check, such as `/readyz/informer-sync`, says why: there, which resources
  the controllers have not read yet. `/readyz` also has one check for each
  controller, named as in kube-controller-manager (`deployment-controller`),
  which fails on a server that starts as the leader until that controller has
  begun to work.
- API server metrics: `/metrics` and `/metrics/slis`.
- `/statusz` and `/flagz` of the API server and of the node show the version, the
  uptime and the flags the process was given, for `system:monitoring`.
  `vibernetes_certificate_authority_expiration_seconds{authority="server"}`,
  `"kubelet"`, `"client"` and `"front-proxy"` are the seconds until the certificate of
  that authority ends, 0 once it has; a server sets them at start and every
  hour. Alert well before 0: the authorities are not renewed for you, see
  [Certificates](#certificates).
- Node (port 10250, client certificate, or bearer token with
  `--kubelet-token-auth`, authorized as `nodes/metrics`,
  `nodes/stats`, `nodes/healthz`): `/healthz`, `/metrics`, `/metrics/resource`,
  `/metrics/cadvisor`, `/metrics/probes`, `/stats/summary`.
  `container_sockets` needs `CAP_SYS_PTRACE`, which the units do not give: it is
  left out for a container that has a process the agent may not trace, and for one
  with more than 16384 open descriptors; processes that share a table count all of it
  each. Of a container with more than 4096 processes neither is reported, and with a
  kernel before 6.2 `container_file_descriptors` ends at the same 16384. Scrapes at the
  same time get the figures of one scan.
- A Prometheus in a pod reads both without the kubelet port open to pods: nodes
  through the API server at `/api/v1/nodes/<node>/proxy/metrics` and its
  siblings, with `get` on `nodes/proxy`. Treat that permission as root on every
  node: it opens the whole kubelet API to `GET`, and a WebSocket that runs a
  command in a container starts as one. Give it to no other account.
  `nix/tests/monitoring-check` has a configuration with the job names the common
  dashboards expect.
- `metrics.k8s.io/v1beta1` is served by the API server; no metrics-server is
  needed. The roles `view`, `edit` and `admin` include reading it, so
  `kubectl top pods` works for whoever holds one of them in a namespace.
- CoreDNS: port 9153 of its pods.

## Load limits

- The objects of all writes together, decoded, may take a quarter of the memory
  of the server process, that of the machine or its cgroup limit. A write waits
  for memory for up to 15 s and is then answered 429 with `Retry-After: 1`; one
  that needs more than there is runs without another large one beside it.
  A quarter of that is for the priority levels `exempt`, `system`, `node-high` and
  `leader-election` alone. Of either part, writes that need less than 4 MiB have
  an eighth to themselves, at least 64 MiB, and one user, or the service accounts
  of one namespace, at most half. A large write that waits for a webhook which
  itself makes a large write fails after the webhook's timeout.
- The bodies of requests are divided in the same way and count as they arrive. A
  client has 5 s to send one and a second more for every 32 KiB, at most 60 s, and
  is then answered 504.
- Requests in flight are bounded by the sum of `--max-requests-inflight` (400)
  and `--max-mutating-requests-inflight` (200). The FlowSchemas and
  PriorityLevelConfigurations divide these seats: a request waits in a queue
  of its priority level or is answered 429 with `Retry-After: 1`. Responses
  name the schema and the level in `X-Kubernetes-PF-FlowSchema-UID` and
  `X-Kubernetes-PF-PriorityLevel-UID`; `apiserver_flowcontrol_*` on `/metrics`
  shows seats, queues and refusals per level, and
  `kubectl get --raw /debug/api_priority_and_fairness/dump_requests?includeRequestDetails=1`
  (also `dump_queues`, `dump_priority_levels`) what runs and waits now, for
  cluster administrators. A list takes one seat per 100
  objects it goes through, a write holds one seat per 10 watches that see its
  change for 5 ms after it ended, both up to 10 seats; everything else takes
  one. Long-running requests are not counted, a watch only while it starts;
  members of `system:masters` and of `vibernetes:cluster-admins` are never
  refused.
- The server's own controllers, scheduler and node agent call the registry
  in-process and take no seats. Each controller runs a fixed number of
  workers, each on one object at a time, and retries with growing delay. The
  scheduler places one pod at a time. The node agent runs one worker per pod
  of its node, of which a node holds 110 at most. Every write of the server
  passes the store's one writer.
- Admission webhooks are called up to 128 times at once per target: the port
  of a Service, or the host and port of a URL, whichever webhooks name it.
  Further calls wait. The wait counts against `timeoutSeconds`, and one that
  takes all of it is a failed call like any other that got no answer: with
  `failurePolicy: Fail` the request is refused, with `Ignore` it goes on.
  Webhooks of other targets are not held up.
- A request that is not long-running ends after 60 s. Its answer may take longer
  to send, but ends when the client takes less than 64 KiB in 60 s.
- The server holds 512 connections of authenticated clients, 256 more of nodes
  and 64 more of programs on its own machine. For every 8 MiB of memory above
  2 GiB, that of the machine or its cgroup limit, it holds two more of
  authenticated clients and one more of nodes, as far as `LimitNOFILE` has nine
  open files for these three beside the first 8192. While there is room nobody is
  held to a share. When they are all taken, whoever has the most loses the
  newest one to a client that has fewer; the service accounts of a namespace
  count as one client. Who has the most itself is answered 429.
  Every node has three connections, its agent's, its lease's and its network's,
  so there is room for 256 nodes and nobody else up to 2 GiB, and for 128 more
  with each further GiB. An idle connection takes 40 to 50 KiB of memory.
- Clients may have 4096 watches open and nodes 3072 more. For every 8 MiB of
  memory between 2 GiB and 16 GiB there are 4 more for clients and 12 for nodes,
  each of which has 10 or 11. When they are all taken, whoever has the most loses
  the newest one to a client that has fewer, and is itself answered 429; a client
  that loses one watches again. An idle watch takes 4 to 9 KiB of memory.
- Count 200 nodes for a server with up to 2 GiB, 100 for each GiB of a larger
  one, and 1600 at most. Every change of a pod or a node wakes two watches of
  each node, about 10 ms of CPU for 1000 nodes.
- A client certificate counts from the handshake on, a token from the first
  request that is authenticated with it. Until then the server holds 512
  connections, 256 per IPv4 address or IPv6 /64; one more closes the oldest of
  its address, or of the address with the most, and of these first one that has
  not begun a handshake, while such ones hold more than a quarter of the places.
  A connection on which no request was authenticated yet is closed after 10 s
  without a request, and with its second 401, or the first after a client
  certificate. So a flood without credentials does not keep clients out, and
  clients behind one load balancer or node address do not hold each other up.
- `vibernetes_apiserver_connections_closed_total{reason}` on `/metrics` counts the
  connections the server ended because the client was slow or silent: `handshake`
  (no TLS handshake within 10 s), `unproven` (no request authenticated and 10 s
  without one) and `unread` (less than 64 KiB of an answer taken in 60 s; with
  HTTP/2 only that answer ends). `unproven` grows with clients that need no
  credentials, such as health checks that keep their connection. `handshake` that
  grows with slow nodes means that they are close to the limit. The log names
  the client's address at level `debug`, except for an HTTP/2 answer.
- The kubelet port holds 128 connections of the API server, 128 of other callers
  that made a request they are allowed to make, shared in the same way, and 256
  of everybody else, 128 per address or /64. One without a client certificate is
  closed after 10 s without a request.
- `vibernetes_nftables_table_recoveries_total{table}` on a node's `/metrics`
  counts how often another program deleted a table of the node and the node
  wrote it again; each time is also a warning in the log. NetworkPolicies and
  Services are not in force until then, so a firewall that flushes the whole
  ruleset when it reloads (`nftables.service` with `flush ruleset`) is better
  changed to replace only its own tables.
- `v8s_panics_total` on `/metrics` counts panics; one in a request ends that
  request only.

## Memory

The units set `MALLOC_TRIM_THRESHOLD_=131072`, which makes glibc return freed
memory to the kernel (on the CRD conformance rung 20.5 MiB of anonymous memory
instead of 55.7 MiB, for 3 % more CPU); set it yourself when you start a
glibc-linked binary without them. That returns only the end of a heap. A server
or an agent therefore looks every 5 s whether 16 MiB or more lie unused
anywhere in its heaps, and gives them back: a server that a burst of large
writes had grown to 353 MiB of anonymous memory was back at 15 MiB within 5 s.
When that frees less than 8 MiB, it waits a minute, or until 16 MiB more lie
unused. The static package is linked against musl and uses its allocator, which
does not read the variable and is left alone; its memory has not been measured.

## Version

`vibernetes version` prints `vibernetes <version> (commit <commit>),
Kubernetes v1.38.0`. `/version` reports `gitVersion` `v1.38.0`, the Kubernetes
release implemented, and the same commit in `gitCommit`; `kubectl version`
shows it for a running server. The commit is what the build was given in
`V8S_COMMIT`, or else what that variable holds when the binary starts. The
flake's static package is built with its revision. The flake's default package
is a launcher that sets the variable and starts a binary built without it, so
that a commit which leaves the Rust sources alone does not build the binary
again. A plain `cargo build` says `unknown`.

## Disk and clock

- What a server does on a full disk is not documented here: it has not been
  traced or tested.
- A node short of disk space or inodes first removes dead containers and unused
  images, then measures what its pods hold and evicts the one that comes first.
  While that is uncertain, because directories or containers are still being
  measured, it evicts nobody, says so once in its log and repeats all three
  every 10 s; after 2 minutes it goes by the last known figures and logs that.
  While the container runtime does not answer it does not evict at all. The node
  keeps the condition `DiskPressure` and takes no new pods but critical ones
  meanwhile. As long as the runtime stays away nothing frees the space: neither
  images and containers nor the volumes of running pods can go without it.
- Certificates are valid from 5 minutes before they are issued, so keep the
  clocks of all machines well within 5 minutes of each other. Control-plane
  servers further apart refuse each other (`CertificateExpired` or
  `certificate not valid yet` in the log) until the newer certificate is old
  enough for the clock that is behind; meanwhile they do not count towards
  each other's majority. Leadership, reads and writes do not depend on the
  clocks agreeing.
- Image garbage collection on a node starts above 85 % use of the image
  filesystem and frees down to 80 %.

## Troubleshooting

**Server or agent ends with `this machine has no default route to take its
address from; give --node-ip`, or `the address of this machine would be …`.**
Pass `--node-ip` ([install.md § Node address](install.md#node-address)).

**Server ends with `other servers cannot reach this one at …; give
--advertise-address`.** With `--cluster-init` or `--join` the advertised
address must be one the other servers reach: pass `--node-ip`.

**The node has the wrong InternalIP.** The host has several addresses and the
one on the default route is not the cluster's: pass `--node-ip`.

**`cannot listen on …` at server start.** The port is taken; the message
names address and flag. `node API on <address>: …` is port 10250.

**Server ends with `… is accessible to others (mode …)`.** A key file in the
data directory is readable by group or others. `chmod 600` it if nobody else
can have read it; otherwise the key is to be replaced.

**Server ends with `this machine cannot be a node: …`.** The node part failed:
usually no containerd at `--cri-socket`. Fix it, or pass `--disable-agent`.

**Node NotReady.**

- containerd does not read the CNI directory the agent writes:
  `conf_dir` in containerd's configuration must be `<state directory>/cni/net.d`,
  and `bin_dirs` must hold `ptp`, `host-local`, `bandwidth` and `loopback`. A
  plugin that is not there is named in the reason of the node's `Ready`
  condition (`no executable CNI plugin …`).
- The agent runs with another state directory than containerd reads the CNI
  configuration from: `--data-dir` defaults to `/var/lib/vibernetes`.
- containerd is not at `/run/containerd/containerd.sock`: pass `--cri-socket`.
- `nft` or `mount` is not on the unit's `PATH`.
- Kernel modules of [install.md § Requirements](install.md#requirements) are
  missing.

**`the node is not fit for pods yet: …`.** The line names what is waited for,
every 30 seconds. `the cluster has not published its DNS settings yet`: no
server of the cluster has finished a start, or the cluster is not one of
Vibernetes; `--cluster-dns=<ip>` or `--cluster-dns=none` on the agent ends the
wait.

**Agent logs `not joined yet` again and again.** It retries every 5 to 30 s
while the server is unreachable or answers with an error other than 401 or
403. The error in the line says which. `--server` must be reachable on 6443
and name the server as its certificate does (`--tls-san`).

**Agent ends with `… is not of the certificate authority whose hash was
given`.** The hash in the token file or in `--ca-cert-hash` is not this
cluster's, or `--server` names another cluster. Compare with
`vibernetes token ca-hash --ca-file=<data-dir>/pki/server-ca.crt` on the
server. The unit stays failed; restart it after the correction. While one of
several servers does not answer, the agent keeps trying and logs this for the
others.

**Agent ends with `the server refused the join token`.** The server answered
401 or 403: the token is unknown, expired or withdrawn (`vibernetes token
list`). Tokens last 24 hours by default; a `server --token-file` token lasts
24 hours from the first start that saw it. Make a new one with
`vibernetes token create`.

**Agent ends with `certificate signing request … was …` and `the cluster
refused this node's certificate request`.** See the CertificateSigningRequest
on the server; the message says what helps. The reasons:

- `NodeKeyMismatch`: another machine has joined under the name, or this one has
  lost the keys it joined with. If it is the same machine, set up anew,
  `vibernetes node allow <name>` on a server. If not, somebody else has the name:
  [security.md § When a node, a token or a server is stolen](security.md#when-a-node-a-token-or-a-server-is-stolen).
- `NodeRevoked`: `vibernetes node allow <name>` if it is trusted again.
- `RequestOutdated`: the request was filed before the name was last revoked,
  given free or restored with new keys. The agent files a new one when it starts
  again, which the unit does after 5 s; delete an old request that waits for
  `kubectl certificate approve` instead of approving it. If every new request is
  denied so, the clocks of the servers differ.
- `TooManyNewNodes`: 256 machines have joined under new names within a day with
  tokens for any name. If they are yours, `vibernetes node allow <name>` lets this
  one in, and tokens made with `--node-name` are not limited so. If not, delete
  the join token, then `node revoke` the names.
- `NodeIsServer`: the name is that of a server's machine. Give the agent another
  `--node-name`.
- `NodeNameNotAllowed`: the token is for other nodes.
- `NodeExists`: a Node of the name is registered and no machine is recorded for
  it: `vibernetes node allow <name>`.

An answer of 429 that speaks of certificate signing requests means that too many
machines ask with the same token, or one of them without end. Delete the token
and give the machines that are to join a new one: its requests are counted by
themselves.

**An agent logs `the cluster does not take this node's certificate any more`.**
The node is revoked, its name was given to another machine, or the cluster was
restored from a snapshot older than the node. `vibernetes node list` says which.
The agent asks for the name again with the token in its `--token-file`; put a
good one there if that has ended.

**A server warns that another machine has joined under its node name.** The
control plane runs, the server is no node. Find out who joined
(`kubectl get node <name> -o wide`): with a machine you know, change one of the
names; otherwise replace the join tokens. `vibernetes node allow <name>` gives the
name to the server, within 5 s. After an agent was made a server this is
expected: the other machine is the agent it was.

**Agent ends with `the server cannot be authenticated`.** No pin and no
`--ca-file`: the token file lacks the `sha384:` word.

**Agent ends with `no valid certificate in … and no bootstrap token to obtain
one`.** Its certificate expired while it was off: give `--token-file` with a
fresh token. It gets its name back, since it still has its key.

**A joining server ends with `<seed> did not let this server in`.** The seed
takes connections and does not take the token. Its log says why, at
`a server asked to join and was not let in`:

- `no such join token`: a one-time token that was used already, that a `member
  remove` ended, or that is of another control plane. Run `vibernetes member token` on a member and copy the new
  file.
- `the join token has ended, or says it lasts longer than any may`: the same.
- `its standing join token is not this server's`, `this server's
  --join-token-file holds no standing join token`: the two servers were not
  started with the same file.

`cannot ask <seed> to let this server in` means that TCP 6444 of the seed is
not reachable.

**No DNS in pods.**

- `kubectl -n kube-system get deploy coredns` and its pods: the image must be
  pullable from the node; `--disable-coredns` deploys none.
- The agent logged `the cluster has no DNS: pods resolve as the node does`:
  the servers run with `--cluster-dns=none`. Pods made before a change of that
  are to be deleted once.
- Pods on another node than CoreDNS need the mesh: UDP 51820 open between the
  nodes, the `wireguard` module loaded.
- An agent started with a `--cluster-cidr` that differs from the server's: its
  log names both, and its node has the event `ClusterCIDRMismatch`.

**`vibernetes snapshot save`, `node list` or `member list` says
`no server to ask at`.** `--data-dir` is not the server's, the server does not
run, or the caller is not the server's user. `member` works only on a server
of a replicated control plane.
