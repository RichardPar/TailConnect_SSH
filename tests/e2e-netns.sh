#!/usr/bin/env bash
# End-to-end test without root: runs in unprivileged user + network namespaces.
#
#   ns A: tc-control on :443, machine "alpha" (account richard)
#   ns B: machine "bravo" (richard), reaching the hub over veth 10.99.0.0/24
#   ns C: machine "charlie" (alice), reaching the hub over veth 10.98.0.0/24
#
#   ns D: machine "delta" (alice), over veth 10.97.0.0/24
#   ns I: "the internet", linked only to ns A: a web address (203.0.113.10,
#         2001:db8:1::10) and a DNS server. alpha can be the exit node to it.
#
# Each machine needs its own namespace: two TUN devices in one namespace
# would both route the tailnet, and traffic would leave through either.
#
# Checks: joining, refusal of bad keys and TLS pins, ping/TCP/MagicDNS over
# the hub with end-to-end encryption, account isolation, a one-way share
# limited to some ports, access rules, suspending an account, direct SSH
# paths (with the packet filter still enforced on them), removal, and the web
# portal on the same port: sign-in, keys, tags, host and origin checks,
# sign-up with approval.
#
# Usage: tests/e2e-netns.sh   (after `cargo build`; BIN=target/release to test that)
# TAILNET=RANGE: the hub's --tailnet (default 172.31.0.0/16; 100.64.0.0/10,
# the hub's own default, is needed for an older tc-control or tcd).
set -euo pipefail

if [[ "${TC_E2E_INNER:-}" != 1 ]]; then
    exec env TC_E2E_INNER=1 unshare -Urn --fork "$0" "$@"
fi

ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN=${BIN:-$ROOT/target/debug}
# HIDE_SSH=0: run the hub without --hide-ssh (for an older tc-control in
# $BIN). BRAVO_TCD=PATH: bravo runs that tcd (an older one, say), to test
# mixed versions.
HIDE_SSH=${HIDE_SSH:-1}
TAILNET=${TAILNET:-172.31.0.0/16}
# MagicDNS's address, and the start of every machine's address.
read -r DNSIP NETPFX < <(python3 -c "
import ipaddress,sys; n=ipaddress.ip_network(sys.argv[1])
dns='100.100.100.100' if str(n)=='100.64.0.0/10' else str(n.broadcast_address-2)
print(dns, '.'.join(str(n.network_address).split('.')[:2])+'.')" "$TAILNET")
W=$(mktemp -d "${TMPDIR:-/tmp}/tc-e2e.XXXXXX")
PIDS=()
cleanup() {
    for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done
    sleep 0.5
    for p in "${PIDS[@]}"; do kill -9 "$p" 2>/dev/null || true; done
    pkill -9 -P $$ 2>/dev/null || true
    # Anything else started for this run has $W on its command line.
    pkill -9 -f -- "$W" 2>/dev/null || true
    if [[ "${KEEP:-}" != 1 ]]; then rm -rf "$W"; else echo "logs in $W"; fi
}
trap cleanup EXIT
# Unix socket paths are limited to 108 bytes: work in $W with relative paths.
cd "$W"

pass() { echo "PASS: $*"; }
fail() {
    echo "FAIL: $*"
    for f in "$W"/*.log; do echo "--- $f"; tail -n 30 "$f"; done
    exit 1
}
wait_for() { # tries cmd...
    local n=$1; shift
    for _ in $(seq "$n"); do "$@" >/dev/null 2>&1 && return 0; sleep 0.5; done
    return 1
}

ip link set lo up

# Namespace B, connected by veth.
unshare -n --fork --kill-child sleep infinity &
BPID=$!
PIDS+=("$BPID")
sleep 0.3
inB() { nsenter -n -t "$BPID" "$@"; }
ip link add vA type veth peer name vB netns "$BPID"
ip addr add 10.99.0.1/24 dev vA
ip link set vA up
inB ip link set lo up
inB ip addr add 10.99.0.2/24 dev vB
inB ip link set vB up

unshare -n --fork --kill-child sleep infinity &
CPID=$!
PIDS+=("$CPID")
sleep 0.3
inC() { nsenter -n -t "$CPID" "$@"; }
ip link add vA2 type veth peer name vC netns "$CPID"
ip addr add 10.98.0.1/24 dev vA2
ip link set vA2 up
inC ip link set lo up
inC ip addr add 10.98.0.2/24 dev vC
inC ip link set vC up

unshare -n --fork --kill-child sleep infinity &
DPID=$!
PIDS+=("$DPID")
sleep 0.3
ip link add vA4 type veth peer name vD netns "$DPID"
ip addr add 10.97.0.1/24 dev vA4
ip link set vA4 up
nsenter -n -t "$DPID" ip link set lo up
nsenter -n -t "$DPID" ip addr add 10.97.0.2/24 dev vD
nsenter -n -t "$DPID" ip link set vD up

unshare -n --fork --kill-child sleep infinity &
IPID=$!
PIDS+=("$IPID")
sleep 0.3
inI() { nsenter -n -t "$IPID" "$@"; }
ip link add vA3 type veth peer name vI netns "$IPID"
ip addr add 203.0.113.1/24 dev vA3
ip -6 addr add 2001:db8:1::1/64 dev vA3 nodad
ip link set vA3 up
inI ip link set lo up
inI ip addr add 203.0.113.10/24 dev vI
inI ip -6 addr add 2001:db8:1::10/64 dev vI nodad
inI ip link set vI up
inI ip route add default via 203.0.113.1
inI ip -6 route add default via 2001:db8:1::1
# The web: a TCP server answering with the address it sees the client at.
for a in 203.0.113.10 2001:db8:1::10; do
    nsenter -n -t "$IPID" python3 -c "
import socket,sys; fam = socket.AF_INET6 if ':' in '$a' else socket.AF_INET
s=socket.socket(fam); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(('$a', 8080)); s.listen(8)
while True:
    c,peer=s.accept(); c.sendall(peer[0].encode()); c.close()
# $W" &
    PIDS+=("$!")
done
nsenter -n -t "$IPID" python3 "$ROOT/tests/tiny_dns.py" 203.0.113.10 web.example=203.0.113.10 &
PIDS+=("$!")

# ns V: "a VPN provider", reached from ns A through interface vpn0. Both I
# (alpha's normal default route) and V host 192.0.2.80, a web server
# answering with the address it sees: which one answers shows the path.
unshare -n --fork --kill-child sleep infinity &
VPID=$!
PIDS+=("$VPID")
sleep 0.3
ip link add vpn0 type veth peer name vV netns "$VPID"
ip addr add 198.51.100.2/24 dev vpn0
ip link set vpn0 up
nsenter -n -t "$VPID" ip link set lo up
nsenter -n -t "$VPID" ip addr add 198.51.100.1/24 dev vV
nsenter -n -t "$VPID" ip link set vV up
nsenter -n -t "$VPID" ip addr add 192.0.2.80/32 dev lo
nsenter -n -t "$VPID" ip addr add 203.0.113.10/32 dev lo
inI ip addr add 192.0.2.80/32 dev lo
ip route add default via 203.0.113.10 dev vA3
for ns in "$IPID" "$VPID"; do
    nsenter -n -t "$ns" python3 -c "
import socket; s=socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(('192.0.2.80', 8080)); s.listen(8)
while True:
    c,peer=s.accept(); c.sendall(peer[0].encode()); c.close()
# $W" &
    PIDS+=("$!")
done
# The VPN side resolves too (the exit node's DNS goes out through vpn0).
nsenter -n -t "$VPID" python3 "$ROOT/tests/tiny_dns.py" 203.0.113.10 web.example=203.0.113.10 &
PIDS+=("$!")

# Hub, with two accounts.
ctl() { TC_STATE_DIR="$W/hub" "$BIN/tc-control" "$@"; }
start_hub() {
    TC_STATE_DIR="$W/hub" "$BIN/tc-control" serve --listen 0.0.0.0:443 --domain tc.internal --tls-name hub.test --ephemeral-timeout 6s \
        $([[ $HIDE_SSH == 1 ]] && echo --hide-ssh) $([[ $TAILNET != 100.64.0.0/10 ]] && echo --tailnet "$TAILNET") \
        >>"$W/hub.log" 2>&1 &
    HUBPID=$!
    PIDS+=("$HUBPID")
    wait_for 40 sh -c "[ \$(grep -c 'listening on' '$W/hub.log') -ge $1 ]" || fail "hub did not start"
}
start_hub 1
FP=$(ctl fingerprint | awk '/TLS fingerprint/ {print $3}')
PW="correct horse battery staple"
echo "$PW" | ctl accounts create richard --operator --password >/dev/null
ctl accounts create alice >/dev/null
KR=$(ctl authkey create --account richard --reusable)
pass "hub up, accounts richard (operator) and alice"

# ---- Probing finds a web server, not SSH (--hide-ssh) ----
probe() { python3 "$ROOT/tests/probe_tls.py" "$@"; }
if [[ $HIDE_SSH == 1 ]]; then
R=$(probe 127.0.0.1 443 h2,http/1.1 ssh); [[ $R == "HTTP/1.1 400"* ]] || fail "SSH probe of the hub got: $R"
R=$(probe 127.0.0.1 443 tc-ssh/1 ssh); [[ $R == tls-error ]] || fail "the hub still takes tc-ssh/1: $R"
R=$(probe 127.0.0.1 443 h2,http/1.1 ws); [[ $R == "HTTP/1.1 200"* ]] || fail "WebSocket probe without the proof got: $R"
pass "probing the hub: SSH gets HTTP 400, tc-ssh/1 refused, an upgrade without the proof gets the portal"
fi

# ---- Web portal on the same port ----
JAR="$W/cookies"
curl_() { curl -sk --max-time 5 "$@"; }
apic() { # METHOD PATH [JSON]
    if [[ $# -ge 3 ]]; then
        curl_ -b "$JAR" -c "$JAR" -X "$1" -H 'Content-Type: application/json' -d "$3" "https://127.0.0.1$2"
    else
        curl_ -b "$JAR" -c "$JAR" -X "$1" "https://127.0.0.1$2"
    fi
}
curl_ https://127.0.0.1/ | grep -q "<title>TailConnect</title>" || fail "portal page not served on :443"
[[ $(curl_ -o /dev/null -w '%{http_version}' https://127.0.0.1/) == 1.1 ]] || fail "portal not on HTTP/1.1"
[[ $(curl_ -o /dev/null -w '%{http_code}' -H 'Host: evil.example' https://127.0.0.1/) == 421 ]] || fail "unknown host name accepted"
apic POST /api/login '{"name":"richard","password":"wrong password!"}' | grep -q "wrong name or password" || fail "wrong password accepted"
apic POST /api/login "{\"name\":\"richard\",\"password\":\"$PW\"}" | grep -q '"ok":true' || fail "portal sign-in"
apic GET /api/me | grep -q '"operator":true' || fail "portal /me"
[[ $(curl_ -b "$JAR" -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' -H 'Origin: https://evil.example' \
    -d '{"expires_hours":1}' https://127.0.0.1/api/keys) == 403 ]] || fail "cross-site write accepted"
KA=$(apic POST /api/keys '{"account":"alice","expires_hours":1}' | sed -n 's/.*"key":"\([^"]*\)".*/\1/p')
[[ $KA == tckey-* ]] || fail "portal didn't create a key for alice"
R=$(curl_ -X POST -H 'Content-Type: application/json' -d "{\"name\":\"mallory\",\"password\":\"$PW\"}" https://127.0.0.1/api/signup)
[[ $R == *pending* ]] || fail "sign-up should wait for approval: $R"
ctl accounts list | grep -q "mallory.*pending" || fail "pending account not in the database"
pass "portal on :443 beside SSH: sign-in, key for alice, host/origin checks, sign-up pending approval"

# ---- Admin HTTP API with a bearer token ----
TOK=$(ctl admin-token 2>/dev/null)
bear() { curl_ -H "Authorization: Bearer $TOK" "$@"; }
bear https://127.0.0.1/api/v1/status | grep -q '"operator":true' || fail "API: status with the admin token"
RID=$(bear -H 'Content-Type: application/json' -d '{"account":"alice","from":"*","to":"*","ports":"icmp"}' https://127.0.0.1/api/v1/rules | sed -n 's/.*"id":\([0-9]*\).*/\1/p')
[[ -n $RID ]] || fail "API: creating a rule"
[[ $(bear -o /dev/null -w '%{http_code}' -X DELETE https://127.0.0.1/api/v1/rules/$RID) == 200 ]] || fail "API: DELETE with a bearer token"
[[ $(curl_ -o /dev/null -w '%{http_code}' -H 'Authorization: Bearer tc-admin-wrong' https://127.0.0.1/api/v1/machines) == 401 ]] || fail "API: wrong token accepted"
pass "admin HTTP API: bearer token from tc-control admin-token, /api/v1 status, rule created and deleted, wrong token refused"

NS_alpha=A NS_bravo=B NS_charlie=C NS_delta=D NS_internet=I
start_tcd() { # name direct_port
    local name=$1 port=$2 ns_var="NS_$1"
    # Traffic reports every 2 seconds instead of 30, so the test needn't wait.
    local tcd="$BIN/tcd"
    [[ $name == bravo && -n ${BRAVO_TCD:-} ]] && tcd=$BRAVO_TCD
    local cmd=(env TC_TRAFFIC_INTERVAL=2 "$tcd" --state-dir "$W/$name" --socket "$name.sock" --tun "tc-$name"
        --hostname "$name" --direct-port "$port" --no-dns --exit-dns 203.0.113.10)
    # alpha, the exit node, sends forwarded traffic out through vpn0.
    [[ $name == alpha ]] && cmd+=(--exit-interface vpn0)
    # Not through a shell function: $! must be the process itself (nsenter
    # execs into tcd), or cleanup would leave it running.
    local pre
    pre=$(ns_prefix "${!ns_var}")
    $pre "${cmd[@]}" >>"$W/$name.log" 2>&1 &
    PIDS+=("$!")
    wait_for 20 test -S "$name.sock" || fail "tcd $name did not start"
}
stop_tcd() {
    tc_ "$1" down >/dev/null || true
    pkill -f "tcd --state-dir $W/$1 " || true
    sleep 0.3
    rm -f "$1.sock"
}
tc_() { local name=$1; shift; "$BIN/tc" --socket "$name.sock" "$@"; }
ns_prefix() { # A|B|C -> command prefix entering that namespace
    case $1 in
        B) echo "nsenter -n -t $BPID" ;;
        C) echo "nsenter -n -t $CPID" ;;
        I) echo "nsenter -n -t $IPID" ;;
        D) echo "nsenter -n -t $DPID" ;;
        *) echo "" ;;
    esac
}
on() { # machine cmd...  (run in that machine's namespace)
    local ns_var="NS_$1" pre; shift
    pre=$(ns_prefix "${!ns_var}")
    $pre "$@"
}
status_has() { tc_ "$1" status | grep -q -- "$2"; }
wait_status() { # machine regex message
    wait_for 20 status_has "$1" "$2" || { tc_ "$1" status; fail "$3"; }
}
wait_status_not() {
    wait_for 20 sh -c "! '$BIN/tc' --socket '$1.sock' status | grep -q -- '$2'" || { tc_ "$1" status; fail "$3"; }
}
can_ping() { on "$1" ping -c 1 -W 1 "$2" >/dev/null 2>&1 || on "$1" ping -c 2 -W 1 "$2" >/dev/null 2>&1; }
cant_ping() { ! on "$1" ping -c 2 -W 1 "$2" >/dev/null 2>&1; }
# A TCP server on machine $1, address $2, port $3, answering "ok" to every connection.
serve_tcp() {
    local ns_var="NS_$1" pre
    pre=$(ns_prefix "${!ns_var}")
    $pre python3 -c "
import socket; s=socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(('$2', $3)); s.listen(8)
while True:
    c,_=s.accept(); c.sendall(b'ok'); c.close()
# $W" &
    PIDS+=("$!")
}
can_tcp() { # from-machine ip port
    on "$1" python3 -c "
import socket,sys; s=socket.create_connection(('$2', $3), timeout=3); sys.exit(0 if s.recv(2)==b'ok' else 1)" 2>/dev/null
}

# ---- Joining ----
start_tcd alpha 0
start_tcd bravo 0
start_tcd charlie 0
start_tcd delta 0
tc_ alpha up --server 127.0.0.1:443 --tls-fingerprint "$FP" --authkey "$KR" >/dev/null || fail "alpha up"
tc_ bravo up --server 10.99.0.1 --tls-fingerprint "$FP" --authkey "$KR" >/dev/null || fail "bravo up"
tc_ charlie up --server 10.98.0.1 --tls-fingerprint "$FP" --authkey "$KA" >/dev/null || fail "charlie up"
A=$(tc_ alpha ip); B=$(tc_ bravo ip); C=$(tc_ charlie ip)
pass "joined: alpha=$A bravo=$B (richard), charlie=$C (alice, with the portal's key)"
for m in "$A" "$B" "$C"; do [[ $m == "$NETPFX"* ]] || fail "address $m isn't in the tailnet $TAILNET"; done
on bravo ip -4 route | grep -q "^$TAILNET dev tc-bravo" || { on bravo ip -4 route; fail "bravo doesn't route $TAILNET into its tunnel"; }
pass "addresses and routes in the tailnet $TAILNET (MagicDNS at $DNSIP)"
VER=$(sed -n 's/^version = "\(.*\)"/\1/p' "$ROOT/Cargo.toml" | head -1)
grep -q "alpha.richard ($A) online from .*, tcd $VER" "$W/hub.log" || fail "the hub didn't log alpha's tcd $VER"
ctl nodes list | grep "alpha.richard" | grep -q " $VER " || { ctl nodes list; fail "nodes list doesn't show alpha's tcd $VER"; }
pass "the hub records each machine's tcd version ($VER)"
ONLINE=$(apic GET /api/machines | python3 -c "import json,sys; print(sorted(m['name']+'.'+m['account'] for m in json.load(sys.stdin) if m['online']))")
[[ $ONLINE == "['alpha.richard', 'bravo.richard', 'charlie.alice']" ]] || fail "portal's online machines: $ONLINE"

if tc_ delta up --server 10.97.0.1 --tls-fingerprint "$FP" --authkey "$KA" 2>"$W/err"; then fail "used single-use key accepted"; fi
grep -q "already been used" "$W/err" || fail "unexpected error: $(cat "$W/err")"
if tc_ delta up --server 10.97.0.1 --tls-fingerprint "$(printf '0%.0s' {1..64})" --authkey "$KR" 2>"$W/err"; then fail "wrong TLS pin accepted"; fi
stop_tcd delta
pass "used single-use key and wrong TLS fingerprint refused"

# ---- Hub path, E2E, DNS ----
wait_status alpha "bravo.richard.*hub" "alpha doesn't see bravo"
can_ping alpha "$B" || fail "ping alpha -> bravo over hub"
can_ping bravo "$A" || fail "ping bravo -> alpha over hub"
wait_status alpha "bravo.richard.*hub, e2e" "no e2e session alpha -> bravo"
wait_status bravo "alpha.richard.*hub, e2e" "no e2e session bravo -> alpha"
pass "ping both ways through the hub, end-to-end encrypted"

for q in bravo.richard.tc.internal bravo bravo.richard; do
    ANS=$(dig +short +time=2 +tries=2 @$DNSIP "$q" A)
    [[ "$ANS" == "$B" ]] || fail "MagicDNS $q -> '$ANS'"
done
pass "MagicDNS: bravo.richard.tc.internal, bravo.richard, bravo"

serve_tcp bravo "$B" 9000
sleep 0.5
can_tcp alpha "$B" 9000 || fail "TCP alpha -> bravo"
pass "TCP over the hub"

# ---- Traffic reports ----
python3 -c "
import socket; s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
for _ in range(200): s.sendto(b'x'*1000, ('$B', 9999))"
wait_for 20 status_has alpha "bravo.richard.*tx [0-9.]*[KM]iB" || { tc_ alpha status; fail "tc status shows no traffic counts"; }
traffic_ok() {
    apic GET /api/machines | python3 -c "
import json,sys; m=[m for m in json.load(sys.stdin) if m['name']=='alpha'][0]
t=m['traffic']; sys.exit(0 if t and t['tx'] >= 200000 else 1)"
}
wait_for 20 traffic_ok || fail "portal shows no traffic for alpha: $(apic GET /api/machines)"
AID=$(apic GET /api/machines | python3 -c "import json,sys; print([m['id'] for m in json.load(sys.stdin) if m['name']=='alpha'][0])")
apic GET "/api/machines/$AID/traffic" | python3 -c "
import json,sys; r=json.load(sys.stdin); p={x['peer']: x for x in r['peers']}
assert r['reported'] and p['bravo.richard']['tx'] >= 200000, r" || fail "traffic breakdown for alpha"
pass "traffic: counted by tcd, shown in tc status, reported to the portal with a per-peer breakdown"

# ---- Isolation ----
status_has alpha charlie && fail "alpha sees charlie (another account)"
[[ $(tc_ charlie status | grep -c "^$NETPFX") == 1 ]] || { tc_ charlie status; fail "charlie sees other accounts' machines"; }
cant_ping charlie "$A" || fail "charlie reached alpha without a share"
cant_ping alpha "$C" || fail "alpha reached charlie"
ANS=$(on charlie dig +short +time=2 +tries=1 @$DNSIP alpha.richard.tc.internal A)
[[ -z "$ANS" ]] || fail "charlie resolves alpha.richard before any share"
pass "accounts are isolated (maps, DNS, traffic)"

# ---- One-way share, limited ports ----
serve_tcp alpha "$A" 9000
serve_tcp alpha "$A" 9001
SID=$(ctl shares create alpha.richard alice icmp,tcp:9000 | grep -o 'share [0-9]*' | awk '{print $2}')
sleep 2
status_has charlie alpha && fail "pending share already in effect"
ctl shares accept "$SID" >/dev/null
wait_status charlie "alpha.richard.*shared with you" "share not visible to charlie"
wait_status alpha "charlie.alice.*has access to this machine on tcp:9000,icmp" "share not visible on alpha"
can_ping charlie "$A" || fail "charlie can't ping shared alpha"
can_tcp charlie "$A" 9000 || fail "charlie can't reach shared port 9000"
can_tcp charlie "$A" 9001 && fail "charlie reached unshared port 9001"
cant_ping alpha "$C" || fail "shared alpha opened a connection to charlie"
status_has bravo charlie && fail "bravo (not shared) sees charlie"
ANS=$(on charlie dig +short +time=2 +tries=2 @$DNSIP alpha.richard A)
[[ "$ANS" == "$A" ]] || fail "charlie resolves alpha.richard -> '$ANS'"
wait_status charlie "filter: [0-9]* packets dropped" "charlie's filter didn't count alpha's pings"
pass "share: charlie -> alpha on icmp,tcp:9000 only; alpha can't open connections back; bravo not exposed"

# ---- Per-account DNS domains ----
ctl accounts domain alice acme.internal >/dev/null
wait_status charlie "charlie.acme.internal" "charlie's name didn't move to acme.internal"
ANS=$(dig +short +time=2 +tries=2 @$DNSIP charlie.acme.internal A)
[[ "$ANS" == "$C" ]] || fail "alpha: charlie.acme.internal -> '$ANS'"
ANS=$(dig +short +time=2 +tries=1 @$DNSIP charlie.alice.tc.internal A)
[[ -z "$ANS" ]] || fail "the old name still resolves: '$ANS'"
ANS=$(on charlie dig +short +time=2 +tries=2 @$DNSIP charlie A)
[[ "$ANS" == "$C" ]] || fail "charlie: short name under its own domain -> '$ANS'"
ANS=$(on charlie dig +short +time=2 +tries=2 @$DNSIP alpha.richard.tc.internal A)
[[ "$ANS" == "$A" ]] || fail "charlie: other accounts keep their names -> '$ANS'"
[[ "$(tc_ alpha ip charlie.acme.internal)" == "$C" ]] || fail "tc ip charlie.acme.internal"
ctl accounts domain alice default >/dev/null
wait_status charlie "charlie.alice.tc.internal" "charlie's name didn't return to the default"
pass "per-account DNS domains: alice's machines become NAME.acme.internal for everyone, and back"

ctl shares ports "$SID" tcp:9001 >/dev/null
wait_status alpha "charlie.alice.*on tcp:9001" "share ports not updated"
can_tcp charlie "$A" 9001 || fail "new share port 9001 not reachable"
can_tcp charlie "$A" 9000 && fail "old share port 9000 still reachable"
pass "share ports changed live"

# ---- Suspension ----
ctl accounts suspend alice >/dev/null
wait_status charlie "notice: account alice is suspended" "charlie not told about suspension"
wait_status_not alpha charlie "alpha still sees suspended charlie"
cant_ping charlie "$A" || fail "suspended charlie reached alpha"
ctl accounts activate alice >/dev/null
wait_status charlie "alpha.richard.*shared with you" "share not restored after activation"
can_tcp charlie "$A" 9001 || fail "charlie can't reach alpha after activation"
pass "suspending alice cuts charlie off; activating restores it"

# ---- Access rules within richard ----
AID=$(apic GET /api/machines | python3 -c "import json,sys; print([m['id'] for m in json.load(sys.stdin) if m['name']=='alpha'][0])")
apic POST "/api/machines/$AID/tags" '{"tags":"staff"}' | grep -q staff || fail "tagging through the portal"
ctl nodes tag bravo.richard server >/dev/null
RID=$(ctl rules add --account richard tag:staff tag:server tcp:9000 | grep -o 'rule [0-9]*' | awk '{print $2}')
wait_status bravo "alpha.richard.*rules: can open tcp:9000 here" "rule not in bravo's map"
wait_status alpha "bravo.richard.*rules: can't open connections here" "rule not in alpha's map"
can_tcp alpha "$B" 9000 || fail "rule doesn't allow alpha -> bravo:9000"
cant_ping alpha "$B" || fail "rule should block ping alpha -> bravo"
cant_ping bravo "$A" || fail "rule should block bravo -> alpha"
ctl rules delete "$RID" >/dev/null
wait_status_not bravo "rules:" "deleting the last rule didn't restore everything"
can_ping bravo "$A" || fail "ping bravo -> alpha after deleting the rule"
pass "rules: tag:staff -> tag:server on tcp:9000 only; deleting the rule restores everything"

# ---- IPv6 inside the tunnel ----
A6=$(python3 -c "import ipaddress; print(ipaddress.IPv6Address(int(ipaddress.IPv6Address('fd74:6373:7368::')) + int(ipaddress.IPv4Address('$A'))))")
B6=$(python3 -c "import ipaddress; print(ipaddress.IPv6Address(int(ipaddress.IPv6Address('fd74:6373:7368::')) + int(ipaddress.IPv4Address('$B'))))")
on bravo ip -6 addr show dev tc-bravo | grep -q "$B6" || fail "bravo has no tunnel IPv6 address $B6"
wait_for 10 can_ping alpha "$B6" || fail "ping6 alpha -> bravo ($B6)"
can_ping bravo "$A6" || fail "ping6 bravo -> alpha ($A6)"
ANS=$(dig +short +time=2 +tries=2 @$DNSIP bravo AAAA)
[[ "$ANS" == "$B6" ]] || fail "MagicDNS AAAA bravo -> '$ANS'"
pass "IPv6 inside the tunnel: addresses derived from IPv4, ping6 both ways, MagicDNS AAAA"

# ---- Exit nodes ----
web() { # machine address: what the web server sees us as
    local ns_var="NS_$1" pre; pre=$(ns_prefix "${!ns_var}")
    $pre python3 -c "
import socket,sys; s=socket.create_connection(('$2', 8080), timeout=3); print(s.recv(100).decode())" 2>/dev/null || true
}
[[ -z "$(web bravo 203.0.113.10)" ]] || fail "bravo reaches the internet without an exit node"
ctl nodes exit-node alpha.richard on >/dev/null
wait_status alpha "exit node: this machine forwards" "alpha didn't become an exit node"
wait_status bravo "alpha.richard.*exit node" "bravo isn't offered alpha as exit node"
tc_ bravo up --exit-node alpha >/dev/null || fail "bravo up --exit-node alpha"
wait_status bravo "internet traffic and DNS go through alpha.richard" "bravo not using alpha"
SEEN=$(web bravo 203.0.113.10)
[[ "$SEEN" == 203.0.113.1 ]] || fail "IPv4 through the exit node: web sees '$SEEN'"
SEEN6=$(web bravo 2001:db8:1::10)
[[ "$SEEN6" == 2001:db8:1::1 ]] || fail "IPv6 through the exit node: web sees '$SEEN6'"
ANS=$(on bravo dig +short +time=2 +tries=2 @$DNSIP web.example A)
[[ "$ANS" == 203.0.113.10 ]] || fail "DNS through the exit node: web.example -> '$ANS'"
ANS=$(on bravo dig +short +time=2 +tries=2 @$DNSIP alpha A)
[[ "$ANS" == "$A" ]] || fail "MagicDNS names still answered locally while using an exit node"
on bravo ip rule | grep -q "lookup 7443" || fail "no policy routing rule on bravo"
pass "exit node: bravo's IPv4 and IPv6 internet traffic leaves through alpha (NAT), DNS resolved there"

if tc_ charlie up --exit-node alpha.richard 2>"$W/err"; then fail "charlie (alice) may use richard's exit node"; fi
grep -q "doesn't offer\|isn't in the network map" "$W/err" || fail "unexpected: $(cat "$W/err")"
pass "an exit node serves only its own account"

# A share can offer it to another account: only with the option on, and
# only if the share covers every port.
ctl shares exit "$SID" on >/dev/null
sleep 2
if tc_ charlie up --exit-node alpha.richard 2>"$W/err"; then fail "charlie offered alpha through a share limited to some ports"; fi
ctl shares ports "$SID" '*' >/dev/null
wait_status charlie "alpha.richard.*exit node" "charlie isn't offered alpha through the share"
tc_ charlie up --exit-node alpha.richard >/dev/null || fail "charlie up --exit-node alpha.richard"
wait_status charlie "internet traffic and DNS go through alpha.richard" "charlie not using alpha"
SEEN=$(web charlie 203.0.113.10)
[[ "$SEEN" == 203.0.113.1 ]] || fail "charlie's traffic through the shared exit node: web sees '$SEEN'"
ANS=$(on charlie dig +short +time=2 +tries=2 @$DNSIP web.example A)
[[ "$ANS" == 203.0.113.10 ]] || fail "DNS through the shared exit node: web.example -> '$ANS'"
# Not the exit node's own network: bravo's address on alpha's link, and an
# IPv6 address on alpha's "internet" link (alpha's own subnet).
serve_tcp bravo 10.99.0.2 9100
serve_tcp internet 2001:db8:1::10 9100
sleep 0.5
can_tcp bravo 10.99.0.2 9100 || fail "test server on bravo's 10.99.0.2 not up"
if can_tcp charlie 10.99.0.2 9100; then fail "charlie (another account) reached a private address through the shared exit node"; fi
if can_tcp charlie 2001:db8:1::10 9100; then fail "charlie reached the exit node's own IPv6 subnet through the shared exit node"; fi
tc_ charlie up --exit-node "" >/dev/null
ctl shares exit "$SID" off >/dev/null
ctl shares ports "$SID" tcp:9001 >/dev/null
wait_status_not charlie "alpha.richard.*exit node" "charlie still offered alpha after the share's exit option was turned off"
pass "a share can offer an exit node to another account (all ports and the option needed), for the internet only: not the exit node's private or IPv6 subnets"

ctl nodes exit-node alpha.richard off >/dev/null
wait_status bravo "goes direct" "bravo didn't fall back when alpha stopped being an exit node"
[[ -z "$(web bravo 203.0.113.10)" ]] || fail "bravo still reaches the internet after the role was turned off"
on bravo ip rule | grep -q "lookup 7443" && fail "policy routing left behind on bravo"
wait_status_not alpha "this machine forwards" "alpha still forwarding"
ctl nodes exit-node alpha.richard on >/dev/null
wait_status bravo "internet traffic and DNS go through alpha.richard" "bravo didn't return to alpha"
pass "turning the role off: bravo falls back to direct, and returns when it's back on"

# ---- Exit interface and kill switch ----
wait_status alpha "forwards internet traffic for its account, through vpn0" "alpha doesn't report its exit interface"
SEEN=$(web bravo 192.0.2.80)
[[ "$SEEN" == 198.51.100.2 ]] || fail "bravo's internet traffic should leave through vpn0: web saw '$SEEN'"
OWN=$(web alpha 192.0.2.80)
[[ "$OWN" == 203.0.113.1 ]] || fail "alpha's own traffic should keep its normal route: web saw '$OWN'"
ip link set vpn0 down
wait_status alpha "vpn0 is down: exit traffic is blocked" "kill switch not reported"
LEAK=$(web bravo 192.0.2.80)
[[ -z "$LEAK" ]] || fail "kill switch: bravo's traffic went out another way while vpn0 was down (web saw '$LEAK')"
ip link set vpn0 up
wait_status_not alpha "vpn0 is down" "alpha didn't notice vpn0 came back"
SEEN=$(web bravo 192.0.2.80)
[[ "$SEEN" == 198.51.100.2 ]] || fail "forwarding through vpn0 didn't resume: web saw '$SEEN'"
pass "exit interface: forwarded traffic leaves through vpn0, alpha's own traffic doesn't; kill switch blocks it while vpn0 is down"

# ---- Machine approval and ephemeral machines ----
ctl accounts approval alice on >/dev/null
KE=$(ctl authkey create --account alice --ephemeral)
start_tcd delta 0
tc_ delta up --server 10.97.0.1 --tls-fingerprint "$FP" --authkey "$KE" >/dev/null || fail "delta up"
wait_status delta "notice: this machine is waiting for approval" "delta not told it waits for approval"
status_has charlie "delta.alice" && fail "charlie sees delta before it's approved"
ctl nodes list | grep -q "delta.alice.*needs approval, ephemeral" || { ctl nodes list; fail "nodes list doesn't show delta waiting"; }
ctl nodes approve delta.alice >/dev/null
wait_status charlie "delta.alice" "approved delta not in charlie's map"
can_ping delta "$C" || fail "delta can't reach charlie once approved"
pass "machine approval: delta waits, cut off and invisible, until approved; then it joins"
stop_tcd delta
wait_for 40 sh -c "! TC_STATE_DIR='$W/hub' '$BIN/tc-control' nodes list | grep -q delta.alice" || fail "ephemeral delta not removed after going offline"
grep -q "removed ephemeral machine delta.alice" "$W/hub.log" || fail "hub didn't log the removal"
ctl accounts approval alice off >/dev/null
pass "ephemeral: delta removed by the hub once offline longer than --ephemeral-timeout"

# ---- Key expiry ----
ctl nodes expiry bravo.richard 5s >/dev/null
wait_status bravo "notice: this machine's key has expired" "bravo not told its key expired"
wait_status_not alpha "bravo.richard" "alpha still sees bravo with an expired key"
cant_ping alpha "$B" || fail "bravo reachable with an expired key"
tc_ bravo up --authkey "$KR" >/dev/null || fail "renewing bravo with tcs up --authkey"
wait_status alpha "bravo.richard" "renewed bravo not back in alpha's map"
can_ping alpha "$B" || fail "renewed bravo not reachable"
ctl nodes list | grep "bravo.richard" | grep -q "in 179d\|in 180d" || { ctl nodes list; fail "renewal didn't set a new expiry"; }
pass "key expiry: bravo cut off the moment its key expired, with a notice; tcs up --authkey renewed it"

# ---- Direct paths (filter still applies) ----
for n in alpha bravo charlie; do stop_tcd "$n"; done
start_tcd alpha 7443
start_tcd bravo 7443
start_tcd charlie 7443
for n in alpha bravo charlie; do tc_ "$n" up >/dev/null || fail "$n up (rejoin)"; done
[[ "$(tc_ alpha ip)" == "$A" ]] || fail "alpha changed address on rejoin"
wait_for 60 status_has alpha 'bravo.richard *direct' || { tc_ alpha status; fail "no direct path alpha->bravo"; }
wait_for 60 status_has charlie 'alpha.richard *direct' || { tc_ charlie status; fail "no direct path charlie->alpha"; }
can_ping alpha "$B" || fail "ping alpha -> bravo direct"
can_ping bravo "$A" || fail "ping bravo -> alpha direct"
can_tcp charlie "$A" 9001 || fail "charlie -> alpha:9001 over direct path"
can_tcp charlie "$A" 9000 && fail "charlie reached unshared alpha:9000 over direct path"
cant_ping alpha "$C" || fail "alpha opened a connection to charlie over direct path"
pass "direct SSH paths; share limits still enforced on them"
if [[ $HIDE_SSH == 1 ]]; then
R=$(probe 127.0.0.1 7443 h2,http/1.1 ssh); [[ $R == "HTTP/1.1 404"* ]] || fail "SSH probe of a direct port got: $R"
R=$(probe 127.0.0.1 7443 h2,http/1.1 ws); [[ $R == "HTTP/1.1 404"* ]] || fail "WebSocket probe of a direct port got: $R"
grep -q "direct port: plain SSH refused" "$W/alpha.log" || fail "alpha wasn't told to hide SSH"
pass "probing a direct port: 404 for SSH and for an upgrade without the proof"
fi
wait_status bravo "internet traffic and DNS go through alpha.richard" "bravo's exit node choice not kept across a restart"
[[ "$(web bravo 203.0.113.10)" == 203.0.113.1 ]] || fail "exit node over the direct path"
pass "exit node choice kept across restarts; works over the direct path too"

# ---- Moving the network to another range ----
# The hub restarts with another --tailnet: every machine moves (keeping its
# place), and routes, MagicDNS, direct paths and the exit node follow.
if [[ -z ${BRAVO_TCD:-} ]] && "$BIN/tc-control" serve --help | grep -q -- --tailnet; then
    OLDNET=$TAILNET
    if [[ $TAILNET == 100.64.0.0/10 ]]; then TAILNET=172.31.0.0/16; else TAILNET=100.64.0.0/10; fi
    read -r DNSIP NETPFX < <(python3 -c "
import ipaddress,sys; n=ipaddress.ip_network(sys.argv[1])
dns='100.100.100.100' if str(n)=='100.64.0.0/10' else str(n.broadcast_address-2)
print(dns, '.'.join(str(n.network_address).split('.')[:2])+'.')" "$TAILNET")
    kill "$HUBPID"
    wait "$HUBPID" 2>/dev/null || true
    start_hub 2
    grep -q "tailnet is now $TAILNET: moved" "$W/hub.log" || fail "hub didn't move the machines to $TAILNET"
    for n in alpha bravo charlie; do
        wait_for 60 sh -c "'$BIN/tc' --socket '$n.sock' ip | grep -q '^$NETPFX'" || { tc_ "$n" status; fail "$n didn't move to $TAILNET"; }
    done
    A2=$(tc_ alpha ip); B2=$(tc_ bravo ip); C2=$(tc_ charlie ip)
    # The test servers were bound to alpha's old address.
    serve_tcp alpha "$A2" 9000
    serve_tcp alpha "$A2" 9001
    [[ $(python3 -c "import ipaddress as i,sys; a,b,o,n=sys.argv[1:]; print(int(i.ip_address(a))-int(i.ip_network(o).network_address)==int(i.ip_address(b))-int(i.ip_network(n).network_address))" "$A" "$A2" "$OLDNET" "$TAILNET") == True ]] \
        || fail "alpha didn't keep its place: $A -> $A2"
    on bravo ip -4 route | grep -q "^$TAILNET dev tc-bravo" || { on bravo ip -4 route; fail "bravo doesn't route $TAILNET"; }
    on bravo ip -4 route | grep -q "^$OLDNET dev" && { on bravo ip -4 route; fail "bravo still routes $OLDNET"; }
    wait_for 60 status_has alpha 'bravo.richard *direct' || { tc_ alpha status; fail "no direct path alpha->bravo after moving"; }
    can_ping alpha "$B2" || fail "ping alpha -> bravo after moving"
    can_tcp charlie "$A2" 9001 || fail "charlie -> alpha:9001 after moving"
    can_tcp charlie "$A2" 9000 && fail "charlie reached unshared alpha:9000 after moving"
    ANS=$(on alpha dig +short +time=2 +tries=2 @$DNSIP bravo A)
    [[ "$ANS" == "$B2" ]] || fail "MagicDNS at $DNSIP after moving: bravo = '$ANS'"
    wait_status bravo "internet traffic and DNS go through alpha.richard" "bravo's exit node lost after moving"
    [[ "$(web bravo 203.0.113.10)" == 203.0.113.1 ]] || fail "exit node after moving"
    pass "network moved from $OLDNET to $TAILNET: $A -> $A2, $B -> $B2, $C -> $C2; routes, MagicDNS ($DNSIP), shares, direct paths and the exit node follow"
    A=$A2 B=$B2 C=$C2
fi

# ---- Removal ----
ctl nodes remove bravo.richard >/dev/null
wait_status_not alpha bravo "bravo still in alpha's map"
cant_ping alpha "$B" || fail "removed machine still reachable"
wait_status bravo needs-login "bravo not logged out"
pass "removed machine is cut off and needs login"

echo "ALL PASSED"
