#!/usr/bin/env bash
# The border rig: a border's host runs FRR bgpd, which announces to its
# upstream only the prefixes `bvpc export bgp` lets it; the upstream (FRR
# with the RPKI module) takes a route only when its validator (Routinator,
# serving RTR) says it is valid against the lab trust anchor.
#
#   rig.sh DIR
#
# The Go test TestBorder (engine/border_test.go) runs it inside a user
# namespace with private network, mount and process namespaces, and
# writes DIR/rig.env first: the built bvpc binary, the network's flags
# and owner home on a test chain, its derived prefix, and four gateway
# identity keys. Run it through test/border/run.sh. docs/border.md
# describes what it shows.
#
#   border (bdr) AS 65536 ── eBGP ── upstream (up) AS 64496
#   zebra, bgpd                      zebra, bgpd -M rpki, Routinator (RTR)
#
# Grants of the network:
#   A (the border)  kind 2, AS 65536, 2001:db8:100::/40   exported
#   B               kind 1, 2001:db8:200::/40             not: kind 1
#   C               kind 2, AS 65536, 2001:db8:300::/40   not: its RSC's EE certificate is revoked
#   D               kind 1, the network's derived prefix  not: kind 1, and fc00::/7
#
# Settings (environment):
#   ROUTINATOR, RPKI_CLIENT   the validators (default: on PATH)
#   FRR_LIB                   where zebra and bgpd are (default /usr/lib/frr)
set -euo pipefail

W=$1
# shellcheck disable=SC1091
. "$W/rig.env"
HERE=$(cd "$(dirname "$0")" && pwd)
RSC=$HERE/../rsc
ROUTINATOR=${ROUTINATOR:-routinator}
RPKI_CLIENT=${RPKI_CLIENT:-rpki-client}
FRR_LIB=${FRR_LIB:-/usr/lib/frr}
REFRESH=3 # seconds between the RTR server's validation runs
POLL=5    # seconds between the upstream's serial queries
UP=2001:db8:ffff:1::2
BD=2001:db8:ffff:1::1
P=2001:db8:100::/40
RES=$W/results.txt
: >"$RES"
fails=0

say() { printf '%s\n' "$*" | tee -a "$RES"; }
pass() { say "PASS  $*"; }
fail() { say "FAIL  $*"; fails=$((fails + 1)); }
note() { say "      $*"; }
check() {
	local text=$1
	shift
	if "$@" >/dev/null 2>&1; then pass "$text"; else fail "$text"; fi
}
refute() {
	local text=$1
	shift
	if "$@" >/dev/null 2>&1; then fail "$text"; else pass "$text"; fi
}
now() { date +%s.%N; }
since() { awk -v a="$1" -v b="$(now)" 'BEGIN { printf "%.1f", b - a }'; }
wait_for() {
	local end=$(($(date +%s) + $1))
	shift
	until "$@" >/dev/null 2>&1; do
		[ "$(date +%s)" -lt "$end" ] || return 1
		sleep 0.2
	done
}
never() {
	local end=$(($(date +%s) + $1))
	shift
	while [ "$(date +%s)" -lt "$end" ]; do
		if "$@" >/dev/null 2>&1; then return 1; fi
		sleep 0.5
	done
}
T=0
timed() {
	local t0
	t0=$(now)
	if wait_for "$@"; then T=$(since "$t0"); else T=never; return 1; fi
}

ns() { ip netns exec "$@"; }
vu() { vtysh -N up -d bgpd -c "$1"; }
vb() { vtysh -N bdr -d bgpd -c "$1"; }

# What the upstream holds of a prefix from the border.
received() { vu "show bgp ipv6 unicast neighbors $BD received-routes json" | jq -e --arg p "$1" '.receivedRoutes[$p] != null'; }
in_bgp() { vu "show bgp ipv6 unicast $1 json" | jq -e --arg b "$BD" '[.paths[]? | select(.peer.peerId == $b)] | length > 0'; }
state() { vu "show bgp ipv6 unicast $1 json" | jq -r --arg b "$BD" '[.paths[]? | select(.peer.peerId == $b) | .rpkiValidationState // "none"] | first // "no path"'; }
in_rib() { vtysh -N up -d zebra -c "show ipv6 route $1 json" | jq -e --arg p "$1" '[.[$p][]? | select(.protocol == "bgp" and .installed == true)] | length > 0'; }
in_kernel() { ns up ip -6 route show "$1" | grep -q "proto bgp"; }
installed() { in_bgp "$1" && in_rib "$1" && in_kernel "$1"; }
gone() { ! received "$1"; }
# What the upstream received from the border, every prefix.
announced() { vu "show bgp ipv6 unicast neighbors $BD received-routes json" | jq -c '[.receivedRoutes // {} | keys[]] | sort'; }
announces() { [ "$(announced)" = "$1" ]; }
# What the border advertises, and holds in its own table.
advertised() { vb "show bgp ipv6 unicast neighbors $UP advertised-routes json" | jq -c '[.advertisedRoutes // {} | keys[]] | sort'; }
in_border() { vb "show bgp ipv6 unicast $1 json" | jq -e '[.paths[]?] | length > 0'; }
vrps() { vu "show rpki prefix-table json" | jq -c '[.prefixes[]? | "\(.prefix | split("/")[0])/\(.prefixLenMin) AS\(.asn)"] | sort'; }
has_vrps() { [ "$(vrps)" = "$1" ]; }
connected() { vu "show rpki cache-connection json" | jq -e '[.connections[]? | select(.state == "connected")] | length > 0'; }
soft_in() { vu "clear bgp ipv6 unicast * soft in"; }

# --- The lab trust anchor and its validators.
export RSC_REPO=$W/rpki/repo
WRAP=$RSC/rsync-local
TALS=$W/rpki/tals
MK() { python3 -I "$RSC/mkrsc.py" "$@" >>"$W/rpki.log"; }
# Routinator reads ~/.routinator.conf when given no file; this one keeps
# it to what the command line says.
printf 'repository-dir = "%s"\n' "$W/rt-check" >"$W/routinator.conf"
rc_sync() { "$RPKI_CLIENT" -R -e "$WRAP" -t "$TALS/bvpc-lab.tal" -d "$W/rc-cache" "$W/rc-out" >>"$W/rc-sync.log" 2>&1; }
mkdir -p "$W/rpki" "$W/rc-cache" "$W/rc-out" "$W/rt-check"
MK repo "$W/rpki"
# The validators the border's export asks: both, every one must accept.
VALIDATORS=(-routinator "$ROUTINATOR" -routinator-tals "$TALS" -routinator-cache "$W/rt-check" -routinator-update
	-routinator-arg=--config="$W/routinator.conf" -routinator-arg=--disable-rrdp -routinator-arg=--rsync-command="$WRAP"
	-rpki-client "$RPKI_CLIENT" -rpki-client-tal "$TALS/bvpc-lab.tal" -rpki-client-cache "$W/rc-cache")

bvpc() {
	echo "+ bvpc $*" >>"$W/bvpc.log"
	"$BVPC" "$@" >>"$W/bvpc.log" 2>&1
}
# evidence NAME KEY PREFIX: a binding for KEY, AS 65536 and PREFIX, an RSC
# over it from the lab trust anchor, and the two framed as kind 2 evidence.
evidence() {
	bvpc evidence bind -member "$2" -as 65536 -prefix "$3" -not-after "$(($(date +%s) + 86400 * 20))" -out "$W/$1.cbor"
	MK rsc "$W/rpki" "$1" "$W/$1.cbor" --as 65536 --prefix "$3"
	bvpc evidence frame -binding "$W/$1.cbor" -rsc "$W/rpki/$1.sig" -out "$W/$1.ev"
}
# export_bgp: the border's export, written where its FRR reads it, then
# applied, and the outbound policy applied again.
export_bgp() {
	rc_sync
	echo "+ bvpc export bgp NET -as 65536 -out bdr/export.conf VALIDATORS" >>"$W/bvpc.log"
	# shellcheck disable=SC2086
	"$BVPC" export bgp $NET -as 65536 -out "$W/bdr/export.conf" "${VALIDATORS[@]}" 2>"$W/export.err" >>"$W/bvpc.log"
	cat "$W/export.err" >>"$W/bvpc.log"
	vtysh -N bdr -d bgpd -f "$W/bdr/export.conf" >>"$W/bdr/apply.log" 2>&1
	vb "clear bgp ipv6 unicast * soft out"
}
permits() { grep -q "^ipv6 prefix-list bvpc-export seq [0-9]* permit $1\$" "$W/bdr/export.conf"; }
permitted() { grep -c ' permit ' "$W/bdr/export.conf" || true; }

pids=()
cleanup() {
	for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done
	for f in /run/frr/*/*.pid; do [ -f "$f" ] && kill "$(cat "$f")" 2>/dev/null || true; done
}
trap cleanup EXIT

# --- Private places for FRR, as in the stock router rig.
mount -t tmpfs tmpfs /run
mkdir -p /run/netns /run/frr
for d in /etc/frr /var/lib/frr /var/tmp/frr; do mount -t tmpfs tmpfs "$d"; done
sed 's/^frrvty:.*/frrvty:x:0:root/' /etc/group >/run/group
mount --bind /run/group /etc/group
# rpki-client run by root drops to its own user, which a user namespace
# does not have: it is shown one that is root.
{ grep -v '^_rpki-client:' /etc/passwd; echo '_rpki-client:x:0:0::/nonexistent:/usr/sbin/nologin'; } >/run/passwd
mount --bind /run/passwd /etc/passwd
mkdir -p "$W/bin"
cp "$FRR_LIB/bgpd" "$FRR_LIB/zebra" "$W/bin/"

for n in bdr up; do
	ip netns add $n
	ns $n ip link set lo up
	mkdir -p "/run/frr/$n" "/etc/frr/$n" "$W/$n"
	: >"/etc/frr/$n/vtysh.conf"
done
ip link add eth0 netns bdr type veth peer name eth0 netns up
ns bdr ip link set eth0 up
ns up ip link set eth0 up
ns bdr ip addr add "$BD/64" dev eth0 nodad
ns up ip addr add "$UP/64" dev eth0 nodad
# Two hosts for data: M, a member host in the assigned space behind the
# border, and H, a host in the upstream's own space behind the upstream.
MH=2001:db8:100:1::2
HH=2001:db8:f00:1::2
for n in mh hh; do
	ip netns add $n
	ns $n ip link set lo up
done
ip link add eth1 netns bdr type veth peer name eth0 netns mh
ip link add eth1 netns up type veth peer name eth0 netns hh
for n in bdr up mh hh; do ns $n sysctl -qw net.ipv6.conf.all.forwarding=1; done
ns bdr ip link set eth1 up
ns mh ip link set eth0 up
ns up ip link set eth1 up
ns hh ip link set eth0 up
ns bdr ip addr add 2001:db8:100:1::1/64 dev eth1 nodad
ns mh ip addr add "$MH/64" dev eth0 nodad
ns mh ip -6 route add default via 2001:db8:100:1::1
ns up ip addr add 2001:db8:f00:1::1/64 dev eth1 nodad
ns hh ip addr add "$HH/64" dev eth0 nodad
ns hh ip -6 route add default via 2001:db8:f00:1::1
reach() { ns "$1" ping -6 -c 3 -i 0.2 -W 1 "$2"; }
# use PHASE: one USE sample of every resource on the path, kept under use/.
use() {
	local d=$W/use/$1 n
	mkdir -p "$d"
	mpstat -P ALL 1 1 >"$d/mpstat.txt" 2>&1 || true
	for n in bdr up mh hh; do
		ns $n ip -s -s link >"$d/link-$n.txt" 2>&1 || true
		ns $n nstat -az >"$d/nstat-$n.txt" 2>&1 || true
		ns $n tc -s qdisc >"$d/qdisc-$n.txt" 2>&1 || true
	done
	vu "show bgp summary" >"$d/bgp-up.txt" 2>&1 || true
}

# --- The records, by the real command.
hall='-group-hall bvpc_abcdefghij -group-origin abababababababababababababababababababababababababababababababababababab -group-id cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd'
evidence a "$KEY_A" "$P"
evidence c "$KEY_C" 2001:db8:300::/40
MK repo "$W/rpki" --revoke c
MK roa "$W/rpki" border --as 65536 --prefix "$P"
# shellcheck disable=SC2086
{
	bvpc network create -home "$OWNER" $NET $hall
	bvpc grant -home "$OWNER" $NET -member "$KEY_A" -prefix "$P" -as 65536 -evidence-kind 2 -evidence "$W/a.ev"
	bvpc grant -home "$OWNER" $NET -member "$KEY_B" -prefix 2001:db8:200::/40
	bvpc grant -home "$OWNER" $NET -member "$KEY_C" -prefix 2001:db8:300::/40 -as 65536 -evidence-kind 2 -evidence "$W/c.ev"
	bvpc grant -home "$OWNER" $NET -member "$KEY_D" -prefix "$DERIVED"
}

# --- The upstream's validator: Routinator serving RTR on loopback.
ns up "$ROUTINATOR" --config "$W/routinator.conf" --no-rir-tals --extra-tals-dir "$TALS" --repository-dir "$W/rt-server" \
	--disable-rrdp --rsync-command "$WRAP" server --rtr "[::1]:3323" --refresh $REFRESH --retry $POLL --expire 600 \
	>>"$W/up/routinator.log" 2>&1 &
pids+=($!)

# --- The border: zebra and bgpd. Its own table holds the derived prefix (the
# host's routes to members); what it may announce is the prefix list the
# export writes. Local space is refused both ways whatever the list says.
{
	echo "log file $W/bdr/bgpd.log"
	echo "ipv6 prefix-list LOCAL seq 5 permit fc00::/7 le 128"
	echo "route-map BVPC-OUT deny 5"
	echo " match ipv6 address prefix-list LOCAL"
	echo "route-map BVPC-OUT permit 10"
	echo " match ipv6 address prefix-list bvpc-export"
	echo "route-map UPSTREAM-IN deny 5"
	echo " match ipv6 address prefix-list LOCAL"
	echo "route-map UPSTREAM-IN permit 10"
	echo "router bgp 65536"
	echo " bgp router-id 192.0.2.1"
	echo " no bgp default ipv4-unicast"
	echo " no bgp network import-check"
	echo " neighbor $UP remote-as 64496"
	echo " neighbor $UP timers connect 1"
	echo " neighbor $UP advertisement-interval 0"
	echo " address-family ipv6 unicast"
	echo "  network $DERIVED"
	echo "  neighbor $UP activate"
	echo "  neighbor $UP route-map BVPC-OUT out"
	echo "  neighbor $UP route-map UPSTREAM-IN in"
	echo " exit-address-family"
} >"$W/bdr/bgpd.conf"
echo "log file $W/bdr/zebra.log" >"$W/bdr/zebra.conf"
ns bdr "$W/bin/zebra" -d -N bdr -u root -g root -f "$W/bdr/zebra.conf" 2>>"$W/bdr/start.log"
ns bdr "$W/bin/bgpd" -d -N bdr -u root -g root -f "$W/bdr/bgpd.conf" 2>>"$W/bdr/start.log"

# --- The upstream: origin validation, valid only (RFC 8481: nothing is
# refused unless the policy says so). It announces one prefix of its own.
{
	echo "log file $W/up/bgpd.log"
	echo "debug rpki"
	echo "rpki"
	echo " rpki polling_period $POLL"
	echo " rpki retry_interval $POLL"
	echo " rpki expire_interval 600"
	echo " rpki cache tcp ::1 3323 preference 1"
	echo "exit"
	echo "route-map VALID-ONLY deny 10"
	echo " match rpki invalid"
	echo "route-map VALID-ONLY deny 20"
	echo " match rpki notfound"
	echo "route-map VALID-ONLY permit 30"
	echo " match rpki valid"
	echo "route-map ANY permit 10"
	echo "router bgp 64496"
	echo " bgp router-id 192.0.2.2"
	echo " no bgp default ipv4-unicast"
	echo " no bgp network import-check"
	echo " neighbor $BD remote-as 65536"
	echo " neighbor $BD timers connect 1"
	echo " neighbor $BD advertisement-interval 0"
	echo " address-family ipv6 unicast"
	echo "  network 2001:db8:f00::/40"
	echo "  neighbor $BD activate"
	echo "  neighbor $BD soft-reconfiguration inbound"
	echo "  neighbor $BD route-map VALID-ONLY in"
	echo "  neighbor $BD route-map ANY out"
	echo " exit-address-family"
} >"$W/up/bgpd.conf"
echo "log file $W/up/zebra.log" >"$W/up/zebra.conf"
ns up "$W/bin/zebra" -d -N up -u root -g root -f "$W/up/zebra.conf" 2>>"$W/up/start.log"
ns up "$W/bin/bgpd" -d -N up -u root -g root -M rpki -f "$W/up/bgpd.conf" 2>>"$W/up/start.log"

say "versions: $(vu 'show version' | head -1); $("$ROUTINATOR" --version | head -1); $("$RPKI_CLIENT" -V 2>&1 | head -1)"

say "--- start"
check "the upstream reached its validator" wait_for 60 connected
check "the upstream holds the lab ROA: $P AS 65536" wait_for 60 has_vrps "[\"$P AS65536\"]"
check "the session is up: the border received the upstream's 2001:db8:f00::/40" wait_for 60 in_border 2001:db8:f00::/40
check "before any export the border announces nothing" never 3 received "$DERIVED"
refute "before any export the upstream received nothing" received "$P"

vu "show rpki prefix-table json" >"$W/up/vrps.json" 2>&1 || true
vb "show bgp ipv6 unicast json" >"$W/bdr/table-start.json" 2>&1 || true
vu "show bgp ipv6 unicast json" >"$W/up/table-start.json" 2>&1 || true

refute "before any export H cannot reach M" reach hh "$MH"

say "--- (a) the export"
t0=$(now)
export_bgp
EXPORT_T=$(since "$t0")
check "the export permits $P" permits "$P"
check "the export permits nothing else" test "$(permitted)" = 1
check "the export says B's grant is not exported: kind 1" grep -q "grant to $KEY_B .* evidence kind 1" "$W/export.err"
check "the export says C's grant is not exported: evidence refused, validator_down (revoked, Routinator first)" grep -q "grant to $KEY_C .* evidence refused (validator_down)" "$W/export.err"
check "the export says D's grant is not exported: kind 1" grep -q "grant to $KEY_D .* evidence kind 1" "$W/export.err"
if timed 30 installed "$P"; then
	pass "the upstream installed $P from the border ${T} s after the export was applied (export and checks took $EXPORT_T s)"
	A_T=$T
else
	fail "the upstream did not install $P"
fi
check "the upstream marked $P valid" test "$(state "$P")" = valid
check "the border announces exactly [$P]" announces "[\"$P\"]"
check "the border advertises exactly [$P]" test "$(advertised)" = "[\"$P\"]"

say "--- (a2) data: a host behind the upstream and a member host behind the border"
check "H reaches M" reach hh "$MH"
check "M reaches H" reach mh "$HH"
use before
ns mh iperf3 -s -D -1 -B "$MH" --logfile "$W/use/iperf-server.log"
sleep 0.5
mpstat -P ALL 1 10 >"$W/use/mpstat-during.txt" 2>&1 &
mp=$!
pidstat -u -p ALL 1 10 >"$W/use/pidstat-during.txt" 2>&1 &
ps_=$!
if ns hh iperf3 -c "$MH" -t 10 -J >"$W/use/iperf.json" 2>"$W/use/iperf.err"; then
	pass "H sent to M for 10 s over TCP: $(jq -r '"\(.end.sum_received.bits_per_second / 1e9 * 100 | floor / 100) Gb/s, \(.end.sum_sent.retransmits) retransmits"' "$W/use/iperf.json")"
	DATA="$(jq -r '"\(.end.sum_received.bits_per_second / 1e9 * 100 | floor / 100) Gb/s, \(.end.sum_sent.retransmits) retransmits, sender CPU \(.end.cpu_utilization_percent.host_total | floor) %, receiver CPU \(.end.cpu_utilization_percent.remote_total | floor) %"' "$W/use/iperf.json")"
else
	fail "H could not send to M over TCP"
fi
use during
wait $mp $ps_ 2>/dev/null || true
sleep 1
use after
check "no packet lost on any interface on the path" test "$(cat "$W"/use/after/link-*.txt | awk '/RX:|TX:/ {getline; if ($3 + $4 > 0) n++} END {print n + 0}')" = 0

say "--- (b) the derived prefix in the border's table"
check "the border's table holds the derived prefix $DERIVED" in_border "$DERIVED"
check "the upstream never received it (5 s watched)" never 5 received "$DERIVED"
# Even a prefix list that permits it does not: local space is refused first.
vtysh -N bdr -d bgpd -c "configure terminal" -c "ipv6 prefix-list bvpc-export seq 5 permit $DERIVED" >/dev/null
vb "clear bgp ipv6 unicast * soft out"
check "with the prefix list made to permit it, the upstream still never receives it (5 s watched)" never 5 received "$DERIVED"
vtysh -N bdr -d bgpd -c "configure terminal" -c "no ipv6 prefix-list bvpc-export seq 5 permit $DERIVED" >/dev/null

say "--- (c) the ROA is for another AS"
MK roa "$W/rpki" border --as 65537 --prefix "$P"
check "the upstream holds the ROA for AS 65537 only" wait_for 60 has_vrps "[\"$P AS65537\"]"
if timed 20 gone "$P"; then C_ALONE="yes, after ${T} s"; else C_ALONE=no; fi
note "does the upstream refuse the route with no help? $C_ALONE"
[ "$C_ALONE" != no ] || soft_in
check "the upstream holds the announcement" wait_for 10 received "$P"
check "the upstream refuses it: not in its BGP table" wait_for 10 eval "! in_bgp $P"
check "the upstream refuses it: not in its kernel table" wait_for 10 eval "! in_kernel $P"
check "the upstream logged it invalid" grep -Eq "Validating Prefix $P from asn 65536 +Result: INVALID" "$W/up/bgpd.log"

say "--- (d) no ROA"
MK roa "$W/rpki" border --remove
check "the upstream holds no ROA" wait_for 60 has_vrps "[]"
soft_in
sleep 1
refute "the upstream refuses it: not in its BGP table" in_bgp "$P"
check "the upstream logged it not found" grep -Eq "Validating Prefix $P from asn 65536 +Result: NOT FOUND" "$W/up/bgpd.log"
MK roa "$W/rpki" border --as 65536 --prefix "$P"
check "the ROA is back" wait_for 60 has_vrps "[\"$P AS65536\"]"
t0=$(now)
if wait_for 20 installed "$P"; then D_ALONE="yes, after $(since "$t0") s"; else D_ALONE=no; fi
note "does the upstream take the route again with no help? $D_ALONE"
[ "$D_ALONE" != no ] || soft_in
check "the ROA is back: the upstream installed $P, valid" wait_for 15 eval "installed $P && test \"\$(state $P)\" = valid"

say "--- (e) the border's binding is revoked"
MK repo "$W/rpki" --revoke a
t0=$(now)
export_bgp
if timed 30 gone "$P"; then
	pass "the route left the upstream ${T} s after the export was applied ($(since "$t0") s after the revocation was published)"
	E_T=$(since "$t0")
else
	fail "the route is still at the upstream after the revocation"
fi
check "the export permits nothing" test "$(permitted)" = 0
check "the export says A's evidence is refused: validator_down (revoked, Routinator first)" grep -q "grant to $KEY_A .* evidence refused (validator_down)" "$W/export.err"
check "the export removes the network statement" grep -q "^  no network $P\$" "$W/bdr/export.conf"
refute "the border's table no longer holds $P" in_border "$P"
refute "revoked: H can no longer reach M" reach hh "$MH"

say "--- (f) granted again with new evidence, then withdrawn"
evidence a2 "$KEY_A" "$P"
# shellcheck disable=SC2086
bvpc grant -home "$OWNER" $NET -member "$KEY_A" -prefix "$P" -as 65536 -evidence-kind 2 -evidence "$W/a2.ev"
export_bgp
check "granted again: the export permits $P" permits "$P"
check "granted again: the upstream installed $P, valid" wait_for 30 eval "installed $P && test \"\$(state $P)\" = valid"
# shellcheck disable=SC2086
bvpc grant withdraw -home "$OWNER" $NET -member "$KEY_A"
t0=$(now)
export_bgp
if timed 30 gone "$P"; then
	pass "withdrawn: the route left the upstream $(since "$t0") s after the export began (${T} s after it was applied)"
	F_T=$(since "$t0")
else
	fail "withdrawn: the route is still at the upstream"
fi
check "withdrawn: the export permits nothing" test "$(permitted)" = 0
check "withdrawn: the border announces nothing" announces "[]"

say "--- (g) the prefix list alone, without soft clear out"
# The export removes the network statement, which withdraws the route at
# once. Here only the prefix list is applied, as for a border whose
# network statements are its operator's: does the gate alone withdraw?
# shellcheck disable=SC2086
bvpc grant -home "$OWNER" $NET -member "$KEY_A" -prefix "$P" -as 65536 -evidence-kind 2 -evidence "$W/a2.ev"
export_bgp
check "granted again: the upstream installed $P" wait_for 30 installed "$P"
# shellcheck disable=SC2086
bvpc grant withdraw -home "$OWNER" $NET -member "$KEY_A"
rc_sync
# shellcheck disable=SC2086
"$BVPC" export bgp $NET -as 65536 -out "$W/bdr/export.conf" "${VALIDATORS[@]}" >>"$W/bvpc.log" 2>&1
grep -v 'network' "$W/bdr/export.conf" >"$W/bdr/gate.conf"
t0=$(now)
vtysh -N bdr -d bgpd -f "$W/bdr/gate.conf" >>"$W/bdr/apply.log" 2>&1
if timed 30 gone "$P"; then G_ALONE="yes, after ${T} s"; else G_ALONE="no (30 s watched)"; fi
note "the prefix list alone, no soft clear out: does the route leave? $G_ALONE"
vb "clear bgp ipv6 unicast * soft out"
check "the prefix list alone, after a soft clear out: the route left" wait_for 15 gone "$P"
check "the border still holds $P in its own table: only the gate withdrew it" in_border "$P"
vtysh -N bdr -d bgpd -f "$W/bdr/export.conf" >>"$W/bdr/apply.log" 2>&1

say "--- measured"
say "export (records from two hosts, both validators on three kind 2 grants) and apply: ${EXPORT_T} s; the upstream installed the route ${A_T:-not measured} s after"
say "the binding revoked: the route left the upstream ${E_T:-not measured} s after the revocation was published (export, apply, soft clear out)"
say "data, H to M through the border: ${DATA:-not measured}"
say "the grant withdrawn: the route left the upstream ${F_T:-not measured} s after the export began"
say "ROA for another AS: the upstream refused the held route with no help: $C_ALONE; ROA back: took it with no help: $D_ALONE"
say "the prefix list alone, no soft clear out: the route left: $G_ALONE"
say "$fails failed"
[ "$fails" -eq 0 ]
