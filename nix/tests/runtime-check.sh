# Runs inside a VM (fed to sh over ssh by `vm runtime-check`). Proves the node
# prerequisites without vibernetes: image pull from registry.k8s.io, a pod
# sandbox on a CNI network, a container started by crun, traffic out of the pod.
set -eu

busybox=registry.k8s.io/e2e-test-images/busybox:1.38.0-1
conf=/var/lib/vibernetes/cni/net.d/00-runtime-check.conflist
work=$(mktemp -d)
pod=

cleanup() {
  [ -z "$pod" ] || { crictl stopp "$pod" && crictl rmp "$pod"; } >/dev/null 2>&1 || true
  rm -rf "$conf" "$work"
}
trap cleanup EXIT

cat >"$conf" <<JSON
{
  "cniVersion": "1.0.0",
  "name": "runtime-check",
  "plugins": [
    {
      "type": "ptp",
      "ipMasq": true,
      "ipam": {
        "type": "host-local",
        "ranges": [[{ "subnet": "10.199.0.0/24" }]],
        "routes": [{ "dst": "0.0.0.0/0" }]
      }
    }
  ]
}
JSON
until crictl info | jq -e '.status.conditions[] | select(.type == "NetworkReady") | .status' >/dev/null; do
  sleep 1
done

crictl pull "$busybox" >/dev/null

cat >"$work/pod.json" <<JSON
{
  "metadata": { "name": "runtime-check", "namespace": "default", "uid": "runtime-check", "attempt": 1 },
  "log_directory": "$work",
  "linux": { "cgroup_parent": "/runtimecheck.slice" }
}
JSON
cat >"$work/container.json" <<JSON
{
  "metadata": { "name": "busybox" },
  "image": { "image": "$busybox" },
  "command": ["sh", "-c", "ip -4 -o addr show eth0 && nc -z -w 10 registry.k8s.io 443; echo egress=\$?"],
  "log_path": "busybox.log",
  "linux": {}
}
JSON

pod=$(crictl -t 60s runp "$work/pod.json")
container=$(crictl create "$pod" "$work/container.json" "$work/pod.json")
crictl start "$container" >/dev/null
until [ "$(crictl inspect -o go-template --template '{{.status.state}}' "$container")" = CONTAINER_EXITED ]; do
  sleep 1
done

crictl logs "$container" 2>&1 | tee "$work/out"
grep -q 'inet 10\.199\.0\.' "$work/out"
grep -qx 'egress=0' "$work/out"
crictl inspectp "$pod" | jq -er '.info.runtimeOptions | select(.systemd_cgroup) | .binary_name | select(endswith("/crun"))'
crictl images | grep -E 'pause|busybox'
echo "runtime-check ok on $(hostname)"
