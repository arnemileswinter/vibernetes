# Proves the service proxy against a real kernel, without a cluster. Run as root:
#
#   sh proxy-check.sh <path of the proxy-check example binary>
#
# (`cargo build -p v8s-proxy --example proxy-check`; `nix/tests/network-check` runs it in
# the dev VMs.) Builds a node, two pods and an external client out of
# network namespaces, runs the proxy in the node and sends traffic through cluster IPs
# and node ports. Touches nothing outside its own namespaces.
set -eu

bin=$1
work=$(mktemp -d)
node=pc-node
pod_cidr=10.199.0.0/24
node_ip=192.168.77.1
client_ip=192.168.77.2
gateway=10.199.0.1

cleanup() {
  exec 3>&- || true
  for ns in $node pc-ep1 pc-ep2 pc-client; do
    for pid in $(ip netns pids $ns 2>/dev/null); do kill "$pid" 2>/dev/null || true; done
    ip netns del $ns 2>/dev/null || true
  done
  rm -rf "$work"
}
trap cleanup EXIT

fail() {
  echo "FAIL: $*" >&2
  sed 's/^/  proxy: /' "$work/err" >&2 || true
  ip netns exec $node nft list table ip v8s-proxy >"$work/table" 2>&1 || true
  echo "  table: $(wc -l <"$work/table") lines" >&2
  exit 1
}

at() {
  ns=$1
  shift
  ip netns exec "$ns" "$@"
}

ip netns add $node
at $node ip link set lo up
at $node sysctl -qw net.ipv4.ip_forward=1
at $node sysctl -qw net.ipv4.conf.all.route_localnet=1

# A pod: a namespace on a point-to-point veth. It answers HTTP on 8080 with its name and
# the address it sees the client at, and UDP on 5353 with its name.
pod() {
  name=$1 addr=$2
  ip netns add "pc-$name"
  ip link add "veth-$name" netns $node type veth peer name eth0 netns "pc-$name"
  at $node ip addr add $gateway/32 dev "veth-$name"
  at $node ip link set "veth-$name" up
  at $node ip route add "$addr/32" dev "veth-$name"
  at "pc-$name" ip link set lo up
  at "pc-$name" ip addr add "$addr/32" dev eth0
  at "pc-$name" ip link set eth0 up
  at "pc-$name" ip route add $gateway dev eth0
  at "pc-$name" ip route add default via $gateway
  at "pc-$name" "$bin" pod "$name" &
}
pod ep1 10.199.0.2
pod ep2 10.199.0.3

ip netns add pc-client
ip link add veth-client netns $node type veth peer name eth0 netns pc-client
at $node ip addr add $node_ip/24 dev veth-client
at $node ip link set veth-client up
at pc-client ip link set lo up
at pc-client ip addr add $client_ip/24 dev eth0
at pc-client ip link set eth0 up
at pc-client ip route add default via $node_ip
at $node ip route add default via $client_ip

mkfifo "$work/in"
at $node "$bin" proxy node $node_ip <"$work/in" >"$work/out" 2>"$work/err" &
exec 3>"$work/in"

send() {
  printf '%s\n' "$1" >&3
}

# Blocks until the proxy has programmed everything sent so far.
synced() {
  before=$(wc -l <"$work/out")
  send wait
  i=0
  until [ "$(wc -l <"$work/out")" -gt "$before" ]; do
    i=$((i + 1))
    [ $i -lt 100 ] || fail "the proxy did not sync"
    sleep 0.1
  done
}

service() {
  name=$1 spec=$2
  send "{\"apiVersion\":\"v1\",\"kind\":\"Service\",\"metadata\":{\"namespace\":\"default\",\"name\":\"$name\"},\"spec\":$spec}"
}

# slice <service> <protocol> <target port> <pod>...
slice() {
  name=$1 protocol=$2 port=$3
  shift 3
  endpoints=
  for ep in "$@"; do
    case $ep in ep1) addr=10.199.0.2 ;; ep2) addr=10.199.0.3 ;; esac
    endpoints="$endpoints${endpoints:+,}{\"addresses\":[\"$addr\"],\"nodeName\":\"node\"}"
  done
  send "{\"apiVersion\":\"discovery.k8s.io/v1\",\"kind\":\"EndpointSlice\",\"metadata\":{\"namespace\":\"default\",\"name\":\"$name-1\",\"labels\":{\"kubernetes.io/service-name\":\"$name\"}},\"addressType\":\"IPv4\",\"ports\":[{\"name\":\"\",\"protocol\":\"$protocol\",\"port\":$port}],\"endpoints\":[$endpoints]}"
}

# The pod that answers one request.
get() {
  at "$1" curl -sS -m 3 "http://$2/" | cut -d ' ' -f 1
}

# The address that pod sees the client at.
source_of() {
  at "$1" curl -sS -m 3 "http://$2/" | cut -d ' ' -f 2
}

# Which pods answer twenty requests, as a sorted list.
spread() {
  for _ in $(seq 20); do get "$1" "$2"; done | sort -u | tr '\n' ' '
}

# The curl exit code of one request without retries.
refusal() {
  code=0
  at "$1" curl -sS -m 2 -o /dev/null "http://$2/" 2>/dev/null || code=$?
  echo $code
}

expect() {
  what=$1 want=$2 got=$3
  [ "$got" = "$want" ] || fail "$what: expected '$want', got '$got'"
  echo "ok: $what"
}

send '{"apiVersion":"v1","kind":"Node","metadata":{"name":"node"},"spec":{"podCIDRs":["'$pod_cidr'"]}}'
send '{"apiVersion":"networking.k8s.io/v1","kind":"ServiceCIDR","metadata":{"name":"kubernetes"},"spec":{"cidrs":["10.96.0.0/16"]}}'
service web '{"type":"NodePort","clusterIP":"10.96.0.10","ports":[{"protocol":"TCP","port":80,"nodePort":30080}]}'
slice web TCP 8080 ep1 ep2
service single '{"clusterIP":"10.96.0.11","ports":[{"protocol":"TCP","port":80}]}'
slice single TCP 8080 ep1
service local '{"type":"LoadBalancer","externalTrafficPolicy":"Local","healthCheckNodePort":30090,"clusterIP":"10.96.0.12","ports":[{"protocol":"TCP","port":80,"nodePort":30081}]}'
slice local TCP 8080 ep2
service sticky '{"clusterIP":"10.96.0.13","sessionAffinity":"ClientIP","ports":[{"protocol":"TCP","port":80}]}'
slice sticky TCP 8080 ep1 ep2
service empty '{"type":"NodePort","clusterIP":"10.96.0.14","ports":[{"protocol":"TCP","port":80,"nodePort":30082}]}'
service dns '{"type":"NodePort","clusterIP":"10.96.0.15","ports":[{"protocol":"UDP","port":53,"nodePort":30053}]}'
slice dns UDP 5353 ep1 ep2
synced

expect "cluster IP balances over both pods" "ep1 ep2 " "$(spread pc-ep1 10.96.0.10)"
expect "cluster IP from the node" "ep1 ep2 " "$(spread $node 10.96.0.10)"
expect "node port from outside" "ep1 ep2 " "$(spread pc-client $node_ip:30080)"
expect "node port on loopback, on the node itself" "ep1 ep2 " "$(spread $node 127.0.0.1:30080)"
expect "node port on another node address" "ep1 ep2 " "$(spread pc-ep1 $gateway:30080)"

expect "a pod reaches itself through its service" "ep1" "$(get pc-ep1 10.96.0.11)"
expect "hairpin traffic is masqueraded" "$gateway" "$(source_of pc-ep1 10.96.0.11)"
expect "pod to pod keeps the pod address" "10.199.0.3" "$(source_of pc-ep2 10.96.0.11)"
expect "traffic from outside the pod network is masqueraded" "$gateway" "$(source_of pc-client 10.96.0.11)"
expect "node port traffic is masqueraded" "$gateway" "$(source_of pc-client $node_ip:30080)"

expect "node port, policy Local" "ep2" "$(get pc-client $node_ip:30081)"
expect "policy Local keeps the client address" "$client_ip" "$(source_of pc-client $node_ip:30081)"
expect "health check port reports local endpoints" '200 1' \
  "$(at pc-client curl -sS -m 3 -o "$work/health" -w '%{http_code}' http://$node_ip:30090/) $(jq .localEndpoints "$work/health")"

sticky=$(spread pc-ep1 10.96.0.13)
case $sticky in "ep1 " | "ep2 ") echo "ok: session affinity pins a client to $sticky" ;; *) fail "session affinity: $sticky" ;; esac

expect "no endpoints: cluster IP refuses" 7 "$(refusal pc-ep1 10.96.0.14)"
expect "no endpoints: node port refuses" 7 "$(refusal pc-client $node_ip:30082)"
expect "no endpoints: node port on loopback refuses" 7 "$(refusal $node 127.0.0.1:30082)"
expect "wrong port on a cluster IP refuses" 7 "$(refusal pc-ep1 10.96.0.10:81)"
expect "unallocated cluster IP is dropped" 28 "$(refusal pc-ep1 10.96.0.99)"

# A UDP flow sticks to its pod through conntrack; when that pod leaves the service the
# flow must be deleted, or its datagrams keep going to the pod that left.
datagram() {
  echo x | at pc-client nc -u -w 1 -p 5555 $node_ip 30053
}
first=$(datagram)
case $first in ep1) other=ep2 ;; ep2) other=ep1 ;; *) fail "the UDP node port answered '$first'" ;; esac
expect "a UDP flow stays with its pod" "$first" "$(datagram)"
slice dns UDP 5353 $other
synced
expect "a UDP flow moves when its pod leaves the service" "$other" "$(datagram)"

slice web TCP 8080 ep2
service sticky '{"clusterIP":"10.96.0.13","ports":[{"protocol":"TCP","port":80}]}'
synced
expect "removed endpoint gets no new connections" "ep2 " "$(spread pc-client $node_ip:30080)"
expect "affinity switched off balances again" "ep1 ep2 " "$(spread pc-ep1 10.96.0.13)"

at $node nft flush ruleset
sleep 1
expect "services are back a second after a flushed ruleset" "ep1" "$(get pc-ep1 10.96.0.11)"

send '-{"apiVersion":"v1","kind":"Service","metadata":{"namespace":"default","name":"web"}}'
synced
expect "deleted service: cluster IP is dropped" 28 "$(refusal pc-ep1 10.96.0.10)"
expect "deleted service: node port is closed" 7 "$(refusal pc-client $node_ip:30080)"

echo "proxy-check: all passed"
