#!/usr/bin/env bash
# The stock router rig: a site router (FRR bgpd and zebra with the RPKI
# module) that takes its gateways' BGP routes only when a validator cache
# (StayRTR), fed from `bvpc export assertions`, says they are valid.
#
#   rig.sh DIR
#
# The Go test TestRouters (engine/routers_test.go) runs it, inside a user
# namespace with private network and mount namespaces, and writes
# DIR/rig.env first: the built bvpc binary, two networks' flags and owner
# homes on a test chain, and five gateway identity keys. Run it through
# test/routers/run.sh. docs/stock-routers.md describes what it shows.
#
#   network 1 (VRF net1, cache c1)          network 2 (VRF net2, cache c2)
#   gwa AS 64512  2001:db8:a::/48           gwc AS 64520  2001:db8:a::/48
#   gwb AS 64513  2001:db8:b::/48           gwd AS 64521  2001:db8:b::/48
#   gwe (no AS number in its grant) 2001:db8:e::/48
#
# The router is AS 65000 in both tables. gwa also has a session into net2
# and gwc one into net1, to show that neither network's assertions
# validate a route in the other's table.
#
# Settings (environment):
#   STAYRTR         the StayRTR binary (default: stayrtr on PATH)
#   FRR_LIB         where zebra and bgpd are (default /usr/lib/frr)
#   RIG_EXPIRE=1    also wait out the expire interval (10 minutes more)
#   RIG_HOLD=1      keep everything up at the end until DIR/release exists
set -euo pipefail

W=$1
# shellcheck disable=SC1091
. "$W/rig.env"
STAYRTR=${STAYRTR:-stayrtr}
FRR_LIB=${FRR_LIB:-/usr/lib/frr}
REFRESH=5    # seconds between StayRTR's reads of its files
POLL=10      # seconds between the router's serial queries
RETRY=5      # seconds before the router tries a lost cache again
EXPIRE=600   # seconds the router keeps a lost cache's data (FRR's lowest)
RES=$W/results.txt
: >"$RES"
fails=0

say() { printf '%s\n' "$*" | tee -a "$RES"; }
pass() { say "PASS  $*"; }
fail() { say "FAIL  $*"; fails=$((fails + 1)); }
note() { say "      $*"; }
# check TEXT COMMAND...: the command must succeed.
check() {
	local text=$1
	shift
	if "$@" >/dev/null 2>&1; then pass "$text"; else fail "$text"; fi
}
# refute TEXT COMMAND...: the command must fail.
refute() {
	local text=$1
	shift
	if "$@" >/dev/null 2>&1; then fail "$text"; else pass "$text"; fi
}
now() { date +%s.%N; }
since() { awk -v a="$1" -v b="$(now)" 'BEGIN { printf "%.1f", b - a }'; }
# wait_for SECONDS COMMAND...: poll until the command succeeds.
wait_for() {
	local end=$(($(date +%s) + $1))
	shift
	until "$@" >/dev/null 2>&1; do
		[ "$(date +%s)" -lt "$end" ] || return 1
		sleep 0.2
	done
}
# never SECONDS COMMAND...: the command must keep failing for that long.
never() {
	local end=$(($(date +%s) + $1))
	shift
	while [ "$(date +%s)" -lt "$end" ]; do
		if "$@" >/dev/null 2>&1; then return 1; fi
		sleep 0.5
	done
}

ns() { ip netns exec "$@"; }
# vr COMMAND: one show command at the router's bgpd.
vr() { vtysh -N rtr -d bgpd -c "$1"; }
# gw NAME LINE...: configuration lines under a gateway's IPv6 address family.
gw() {
	local n=$1 as=$2 args=(-c 'configure terminal' -c "router bgp $2" -c 'address-family ipv6 unicast')
	shift 2
	for l in "$@"; do args+=(-c "$l"); done
	vtysh -N "$n" -d bgpd "${args[@]}"
}

# What the router holds. A table is a VRF name; a peer is a gateway's
# address on its link.
peer() { echo "2001:db8:ffff:$1::2"; }
# in_bgp TABLE PREFIX PEER: the BGP table holds a path for the prefix from the peer.
in_bgp() {
	vr "show bgp vrf $1 ipv6 unicast $2 json" | jq -e --arg p "$3" '[.paths[]? | select(.peer.peerId == $p)] | length > 0'
}
# state TABLE PREFIX PEER: the validation state of that path.
state() {
	vr "show bgp vrf $1 ipv6 unicast $2 json" | jq -r --arg p "$3" '[.paths[]? | select(.peer.peerId == $p) | .rpkiValidationState // "none"] | first // "no path"'
}
is_state() { [ "$(state "$1" "$2" "$3")" = "$4" ]; }
# received TABLE PREFIX PEER: the peer announced the prefix (kept by soft reconfiguration inbound).
received() {
	vr "show bgp vrf $1 ipv6 unicast neighbors $3 received-routes json" | jq -e --arg p "$2" '.receivedRoutes[$p] != null'
}
# in_rib TABLE PREFIX: zebra holds the prefix as a selected BGP route.
in_rib() {
	vtysh -N rtr -d zebra -c "show ipv6 route vrf $1 $2 json" | jq -e --arg p "$2" '[.[$p][]? | select(.protocol == "bgp" and .installed == true)] | length > 0'
}
# in_kernel TABLE PREFIX [PEER]: the kernel's table holds the prefix, by that next hop when one is named.
in_kernel() {
	ns rtr ip -6 route show vrf "$1" "$2" | grep -q "${3:+via $3 }"
}
installed() { in_bgp "$1" "$2" "$3" && in_rib "$1" "$2" && in_kernel "$1" "$2" "$3"; }
# hits MAP SEQUENCE: how often a clause of a route map matched.
hits() {
	vr "show route-map $1 json" | jq -r --argjson s "$2" '[.. | objects | select(.sequenceNumber? == $s) | .invoked] | first // 0'
}
# origins TABLE: the origin AS numbers of the assertions the router holds
# for a table, without the entry that never leaves.
origins() { vr "show rpki prefix-table vrf $1 json" | jq -c '[.prefixes[]?.asn | select(. != 0)] | sort'; }
has_origins() { [ "$(origins "$1")" = "$2" ]; }
# soft_in TABLE: the router applies its policy again to every route its
# gateways announce in a table.
soft_in() { vr "clear bgp vrf $1 ipv6 unicast * soft in"; }
connected() { vr "show rpki cache-connection vrf $1 json" | jq -e '[.connections[]? | select(.state == "connected")] | length > 0'; }

# bvpc commands. Each prints what it ran.
bvpc() {
	echo "+ bvpc $*" >>"$W/bvpc.log"
	"$BVPC" "$@" >>"$W/bvpc.log" 2>&1
}
# export_assertions N: the real export of network N, to the file its cache reads.
export_assertions() {
	local net="NET$1"
	echo "+ bvpc export assertions NET$1 -out net$1.slurm.json" >>"$W/bvpc.log"
	# shellcheck disable=SC2086
	"$BVPC" export assertions ${!net} -out "$W/net$1.slurm.json" 2>"$W/export$1.err" >>"$W/bvpc.log"
	cat "$W/export$1.err" >>"$W/bvpc.log"
}
asserted() { jq -e --arg p "$2" --argjson a "$3" '[.locallyAddedAssertions.prefixAssertions[] | select(.prefix == $p and .asn == $a)] | length > 0' "$W/net$1.slurm.json"; }
names() { jq -e --arg p "$2" '[.locallyAddedAssertions.prefixAssertions[] | select(.prefix == $p)] | length > 0' "$W/net$1.slurm.json"; }

pids=()
cleanup() {
	for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done
	for f in /run/frr/*/*.pid; do [ -f "$f" ] && kill "$(cat "$f")" 2>/dev/null || true; done
}
trap cleanup EXIT

# --- Private places for FRR. Nothing here reaches the host: the mounts are
# in this mount namespace only.
mount -t tmpfs tmpfs /run
mkdir -p /run/netns /run/frr
for d in /etc/frr /var/lib/frr /var/tmp/frr; do mount -t tmpfs tmpfs "$d"; done
# FRR wants its user in the vty group, and inside a user namespace only
# root's own group exists.
sed 's/^frrvty:.*/frrvty:x:0:root/' /etc/group >/run/group
mount --bind /run/group /etc/group
# A distribution may confine /usr/lib/frr/bgpd to its packaged paths
# (Ubuntu's AppArmor profile does). A copy of the same binary is not
# confined, and takes a path space (-N) and a configuration file elsewhere.
mkdir -p "$W/bin"
cp "$FRR_LIB/bgpd" "$FRR_LIB/zebra" "$W/bin/"

# --- The network.
for n in rtr gwa gwb gwe gwc gwd c1 c2; do
	ip netns add $n
	ns $n ip link set lo up
	mkdir -p "/run/frr/$n" "/etc/frr/$n" "$W/$n"
	: >"/etc/frr/$n/vtysh.conf"
done
ns rtr ip link add net1 type vrf table 101
ns rtr ip link add net2 type vrf table 102
ns rtr ip link set net1 up
ns rtr ip link set net2 up
# link ROUTER-INTERFACE TABLE NAMESPACE INTERFACE LINK
link() {
	ip link add "$1" netns rtr type veth peer name "$4" netns "$3"
	ns rtr ip link set "$1" master "$2"
	ns rtr ip link set "$1" up
	ns rtr ip addr add "2001:db8:ffff:$5::1/64" dev "$1" nodad
	ns "$3" ip link set "$4" up
	ns "$3" ip addr add "2001:db8:ffff:$5::2/64" dev "$4" nodad
}
link a0 net1 gwa eth0 a
link b0 net1 gwb eth0 b
link e0 net1 gwe eth0 e
link c0 net2 gwc eth0 c
link d0 net2 gwd eth0 d
link k1 net1 c1 eth0 1
link k2 net2 c2 eth0 2
link xc net1 gwc eth1 fc
link xa net2 gwa eth1 fa

# --- The records, by the real command: two networks with the same
# prefixes, each gateway in its own private AS, and one grant without an
# AS number.
hall='-group-hall bvpc_abcdefghij -group-origin abababababababababababababababababababababababababababababababababababab -group-id cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd'
# shellcheck disable=SC2086
{
	bvpc network create -home "$OWNER1" $NET1 $hall
	bvpc grant -home "$OWNER1" $NET1 -member "$KEY_A" -prefix 2001:db8:a::/48,64 -as 64512
	bvpc grant -home "$OWNER1" $NET1 -member "$KEY_B" -prefix 2001:db8:b::/48,64 -as 64513
	bvpc grant -home "$OWNER1" $NET1 -member "$KEY_E" -prefix 2001:db8:e::/48,64
	bvpc network create -home "$OWNER2" $NET2 $hall
	bvpc grant -home "$OWNER2" $NET2 -member "$KEY_C" -prefix 2001:db8:a::/48,64 -as 64520
	bvpc grant -home "$OWNER2" $NET2 -member "$KEY_D" -prefix 2001:db8:b::/48,64 -as 64521
}
export_assertions 1
export_assertions 2

# --- The caches: StayRTR with no upstream. Its validated set is an empty
# file, and the export is its RFC 8416 file.
# StayRTR answers "no data" for an empty set, and a router then keeps what it
# had (see (h)). So the validated set holds one entry that never leaves: a
# prefix nobody announces, for AS 0, which no route can match.
printf '{"metadata":{},"roas":[{"prefix":"2001:db8:ffff:ffff::/64","maxLength":64,"asn":0}]}\n' >"$W/anchor.json"
printf '{"metadata":{},"roas":[]}\n' >"$W/empty.json"
cache=()
# cache_start N VALIDATED-SET [FLAG...]
cache_start() {
	ip netns exec "c$1" "$STAYRTR" -bind "[2001:db8:ffff:$1::2]:8282" -cache "$W/$2" -checktime=false \
		-slurm "$W/net$1.slurm.json" -refresh $REFRESH -rtr.refresh $POLL -rtr.retry $RETRY -rtr.expire $EXPIRE \
		-metrics.addr '[::1]:9847' "${@:3}" >>"$W/c$1/stayrtr.log" 2>&1 &
	cache[$1]=$!
	pids+=($!)
}
cache_stop() {
	kill "${cache[$1]}"
	wait "${cache[$1]}" 2>/dev/null || true
}
cache_start 1 anchor.json
cache_start 2 anchor.json -notifications=false

# --- The gateways' BGP speakers: plain bgpd, no zebra.
gateway() { # NAME AS ROUTER-ID PREFIX LINK...
	local n=$1 as=$2 id=$3 prefix=$4
	shift 4
	{
		echo "log file $W/$n/bgpd.log"
		echo "router bgp $as"
		echo " bgp router-id $id"
		echo " no bgp default ipv4-unicast"
		echo " no bgp ebgp-requires-policy"
		echo " no bgp network import-check"
		for l in "$@"; do
			echo " neighbor 2001:db8:ffff:$l::1 remote-as 65000"
			echo " neighbor 2001:db8:ffff:$l::1 timers connect 1"
			echo " neighbor 2001:db8:ffff:$l::1 advertisement-interval 0"
		done
		echo " address-family ipv6 unicast"
		echo "  network $prefix"
		for l in "$@"; do echo "  neighbor 2001:db8:ffff:$l::1 activate"; done
		echo " exit-address-family"
	} >"$W/$n/bgpd.conf"
	ns "$n" "$W/bin/bgpd" -d -N "$n" -u root -g root --no_zebra -f "$W/$n/bgpd.conf" 2>>"$W/$n/start.log"
}
gateway gwa 64512 192.0.2.11 2001:db8:a::/48 a fa
gateway gwb 64513 192.0.2.12 2001:db8:b::/48 b
gateway gwe 64514 192.0.2.13 2001:db8:e::/48 e
gateway gwc 64520 192.0.2.21 2001:db8:a::/48 c fc
gateway gwd 64521 192.0.2.22 2001:db8:b::/48 d

# --- The site router. One table (VRF) a network, each with its own cache,
# and a policy that accepts valid routes only. The policy is written as
# three clauses so that the rig can read which one refused a route; the
# last clause alone is the whole policy.
table() { # N LINK:AS[:nosoft]...
	local n=$1
	shift
	echo "router bgp 65000 vrf net$n"
	echo " bgp router-id 192.0.2.1"
	echo " no bgp default ipv4-unicast"
	for l in "$@"; do
		IFS=: read -r link as _ <<<"$l"
		echo " neighbor 2001:db8:ffff:$link::2 remote-as $as"
		echo " neighbor 2001:db8:ffff:$link::2 timers connect 1"
	done
	echo " address-family ipv6 unicast"
	for l in "$@"; do
		IFS=: read -r link as soft <<<"$l"
		echo "  neighbor 2001:db8:ffff:$link::2 activate"
		[ -n "$soft" ] || echo "  neighbor 2001:db8:ffff:$link::2 soft-reconfiguration inbound"
		echo "  neighbor 2001:db8:ffff:$link::2 route-map VALID-ONLY-$n in"
	done
	echo " exit-address-family"
	echo "exit"
}
{
	echo "log file $W/rtr/bgpd.log"
	echo "debug rpki"
	for n in 1 2; do
		echo "vrf net$n"
		echo " rpki"
		echo "  rpki polling_period $POLL"
		echo "  rpki retry_interval $RETRY"
		echo "  rpki expire_interval $EXPIRE"
		echo "  rpki cache tcp 2001:db8:ffff:$n::2 8282 preference 1"
		echo " exit"
		echo "exit-vrf"
		echo "route-map VALID-ONLY-$n deny 10"
		echo " match rpki invalid"
		echo "route-map VALID-ONLY-$n deny 20"
		echo " match rpki notfound"
		echo "route-map VALID-ONLY-$n permit 30"
		echo " match rpki valid"
	done
	table 1 a:64512 b:64513 e:64514 fc:64520
	# Network 2's gateway d has no soft reconfiguration inbound: see (e).
	table 2 c:64520 d:64521:nosoft fa:64512
} >"$W/rtr/bgpd.conf"
echo "log file $W/rtr/zebra.log" >"$W/rtr/zebra.conf"
router_start() {
	ns rtr "$W/bin/bgpd" -d -N rtr -u root -g root -M rpki -f "$W/rtr/bgpd.conf" 2>>"$W/rtr/start.log"
}
ns rtr "$W/bin/zebra" -d -N rtr -u root -g root -f "$W/rtr/zebra.conf" 2>>"$W/rtr/start.log"
router_start

say "versions: $(vtysh -N rtr -d bgpd -c 'show version' | head -1); $("$STAYRTR" -version 2>&1 | head -1)"
A=$(peer a) B=$(peer b) E=$(peer e) C=$(peer c) D=$(peer d) XC=$(peer fc) XA=$(peer fa)

# --- helpers of the steps
T=0
# timed SECONDS COMMAND...: wait_for, and T is how long it took.
timed() {
	local t0
	t0=$(now)
	if wait_for "$@"; then T=$(since "$t0"); else T=never; return 1; fi
}
gone() { ! in_kernel "$@"; }
both() { installed net1 2001:db8:a::/48 "$A" && installed net1 2001:db8:b::/48 "$B"; }
neither() { gone net1 2001:db8:a::/48 && gone net1 2001:db8:b::/48; }
hits_above() { [ "$(hits "$1" "$2")" -gt "$3" ]; }
logged() { grep -Eq "$1" "$W/rtr/bgpd.log"; }
# refused TABLE PREFIX PEER TEXT: announced, and kept out of the BGP table and the kernel's table.
refused() {
	check "$4: the router received it" wait_for 15 received "$1" "$2" "$3"
	sleep 1
	refute "$4: not in the BGP table" in_bgp "$1" "$2" "$3"
	refute "$4: not in the kernel's table by that gateway" in_kernel "$1" "$2" "$3"
}
# resync N: the router drops what it holds from network N's cache and asks
# for everything again.
resync() {
	vr "rpki reset vrf net$1"
	wait_for 30 connected "net$1" || true
}
# alone SECONDS COMMAND...: does the router get there with no help? ALONE says.
alone() {
	if timed "$@"; then ALONE="yes, after ${T} s"; else ALONE=no; fi
}

say "--- start"
check "the router reached network 1's cache" wait_for 30 connected net1
check "the router reached network 2's cache" wait_for 30 connected net2
check "network 1's table holds its own assertions: origins 64512 and 64513" wait_for 15 has_origins net1 "[64512,64513]"
check "network 2's table holds its own assertions: origins 64520 and 64521" wait_for 15 has_origins net2 "[64520,64521]"

say "--- (a) each gateway announces its granted prefix"
check "the export names 2001:db8:a::/48 for AS 64512" asserted 1 2001:db8:a::/48 64512
check "the export names 2001:db8:b::/48 for AS 64513" asserted 1 2001:db8:b::/48 64513
for x in "net1 2001:db8:a::/48 $A gwa" "net1 2001:db8:b::/48 $B gwb" "net2 2001:db8:a::/48 $C gwc" "net2 2001:db8:b::/48 $D gwd"; do
	# shellcheck disable=SC2086
	set -- $x
	# A route that came before the router's first answer from its cache
	# was refused as not found: see (d).
	wait_for 10 installed "$1" "$2" "$3" || soft_in "$1"
	check "$4's $2 in $1: installed (BGP table, RIB, kernel)" wait_for 30 installed "$1" "$2" "$3"
	check "$4's $2 in $1: valid" is_state "$1" "$2" "$3" valid
done

say "--- (b) a gateway announces the other gateway's prefix"
h=$(hits VALID-ONLY-1 10)
gw gwa 64512 "network 2001:db8:b::/48" "network 2001:db8:b:1::/64"
refused net1 2001:db8:b::/48 "$A" "gwa's 2001:db8:b::/48"
refused net1 2001:db8:b:1::/64 "$A" "gwa's 2001:db8:b:1::/64"
check "the policy's invalid clause refused them" hits_above VALID-ONLY-1 10 $((h + 1))
check "the router marked 2001:db8:b::/48 from AS 64512 invalid" logged "Validating Prefix 2001:db8:b::/48 from asn 64512 +Result: INVALID"
check "2001:db8:b::/48 is still installed by gwb" installed net1 2001:db8:b::/48 "$B"
refute "2001:db8:b:1::/64: not in the kernel's table" in_kernel net1 2001:db8:b:1::/64
gw gwa 64512 "no network 2001:db8:b::/48" "no network 2001:db8:b:1::/64"

say "--- (c) a gateway announces a prefix no grant covers"
h=$(hits VALID-ONLY-1 20)
gw gwb 64513 "network 2001:db8:c::/48"
refused net1 2001:db8:c::/48 "$B" "gwb's 2001:db8:c::/48"
check "the policy's not found clause refused it" hits_above VALID-ONLY-1 20 "$h"
check "the router marked 2001:db8:c::/48 from AS 64513 not found" logged "Validating Prefix 2001:db8:c::/48 from asn 64513 +Result: NOT FOUND"
refute "2001:db8:c::/48: not in the kernel's table" in_kernel net1 2001:db8:c::/48
gw gwb 64513 "no network 2001:db8:c::/48"

say "--- (g) a grant without an AS number"
check "the export says the grant to gwe is not exported" grep -q "not exported: grant to $KEY_E" "$W/export1.err"
refute "the export does not name 2001:db8:e::/48" names 1 2001:db8:e::/48
refused net1 2001:db8:e::/48 "$E" "gwe's 2001:db8:e::/48"
check "the router marked 2001:db8:e::/48 from AS 64514 not found" logged "Validating Prefix 2001:db8:e::/48 from asn 64514 +Result: NOT FOUND"
refute "2001:db8:e::/48: not in the kernel's table" in_kernel net1 2001:db8:e::/48

say "--- (f) two networks at one site with the same prefixes"
check "network 1's table still holds only its own origins" has_origins net1 "[64512,64513]"
check "network 2's table still holds only its own origins" has_origins net2 "[64520,64521]"
refused net1 2001:db8:a::/48 "$XC" "network 2's gwc (AS 64520) announcing 2001:db8:a::/48 into network 1"
check "the same announcement is valid and installed in network 2" installed net2 2001:db8:a::/48 "$C"
refused net2 2001:db8:a::/48 "$XA" "network 1's gwa (AS 64512) announcing 2001:db8:a::/48 into network 2"
check "the same announcement is valid and installed in network 1" installed net1 2001:db8:a::/48 "$A"
# The control: one view for both networks. Network 1's cache is given both
# networks' assertions in one file, which no export writes.
cp "$W/net1.slurm.json" "$W/net1.slurm.keep"
jq --slurpfile b "$W/net2.slurm.json" '.locallyAddedAssertions.prefixAssertions += $b[0].locallyAddedAssertions.prefixAssertions' \
	"$W/net1.slurm.keep" >"$W/merged.tmp"
mv "$W/merged.tmp" "$W/net1.slurm.json"
check "control, one view for both networks: network 1's table holds network 2's origins too" wait_for 30 has_origins net1 "[64512,64513,64520,64521]"
soft_in net1
check "control: network 2's gwc is then valid in network 1's table" wait_for 15 is_state net1 2001:db8:a::/48 "$XC" valid
mv "$W/net1.slurm.keep" "$W/net1.slurm.json"
check "control ended: network 1's table holds only its own origins again" wait_for 30 has_origins net1 "[64512,64513]"
soft_in net1
check "control ended: network 1 dropped gwc's route" wait_for 15 never 1 in_bgp net1 2001:db8:a::/48 "$XC"

say "--- (e) a grant is withdrawn"
# Network 1: the cache notifies the router of a change (Serial Notify).
# shellcheck disable=SC2086
bvpc grant withdraw -home "$OWNER1" $NET1 -member "$KEY_B"
export_assertions 1
refute "the next export does not name 2001:db8:b::/48" names 1 2001:db8:b::/48
if timed 60 has_origins net1 "[64512]"; then
	pass "the assertion left the router's table ${T} s after the export was written (the cache reads its file every $REFRESH s and notifies the router)"
	E_PUSH=$T
else
	fail "the router still holds the assertion 60 s after the export"
fi
alone 20 gone net1 2001:db8:b::/48
E_ALONE=$ALONE
note "does the router drop gwb's route with no help? $ALONE"
soft_in net1
if timed 15 gone net1 2001:db8:b::/48; then
	pass "gwb's route left the kernel's table ${T} s after the router applied its policy again"
else
	fail "gwb's route is still installed after the router applied its policy again"
fi
refute "gwb's route: not in the BGP table" in_bgp net1 2001:db8:b::/48 "$B"
check "gwb still announces it" received net1 2001:db8:b::/48 "$B"
check "gwa's route stays installed" installed net1 2001:db8:a::/48 "$A"
# Granted again: the gateway does not announce again.
# shellcheck disable=SC2086
bvpc grant -home "$OWNER1" $NET1 -member "$KEY_B" -prefix 2001:db8:b::/48,64 -as 64513
export_assertions 1
check "granted again: the assertion is back in the router's table" wait_for 60 has_origins net1 "[64512,64513]"
alone 20 installed net1 2001:db8:b::/48 "$B"
E_BACK_ALONE=$ALONE
note "granted again: does the router install gwb's route with no help? $ALONE"
soft_in net1
check "granted again: gwb's route is installed once the router applies its policy again" wait_for 15 installed net1 2001:db8:b::/48 "$B"
# Network 2: its cache sends no notifications, so the router learns of the
# change at its next serial query. Both of its grants are withdrawn, and
# its gateway d has no soft reconfiguration inbound.
# shellcheck disable=SC2086
{
	bvpc grant withdraw -home "$OWNER2" $NET2 -member "$KEY_C"
	bvpc grant withdraw -home "$OWNER2" $NET2 -member "$KEY_D"
}
export_assertions 2
if timed 60 has_origins net2 "[]"; then
	pass "no notifications: the assertions left the router's table ${T} s after the export was written (the cache reads its file every $REFRESH s, the router asks every $POLL s)"
	E_PULL=$T
else
	fail "no notifications: the router still holds the assertions 60 s after the export"
fi
soft_in net2
check "gwc's route (soft reconfiguration inbound) left the kernel's table" wait_for 15 gone net2 2001:db8:a::/48
if wait_for 15 gone net2 2001:db8:b::/48; then
	pass "gwd's route (no soft reconfiguration inbound) left too: the router asked gwd to send its routes again"
	E_NOSOFT="left too"
else
	fail "gwd's route (no soft reconfiguration inbound) is still installed"
	E_NOSOFT=stays
fi
# shellcheck disable=SC2086
{
	bvpc grant -home "$OWNER2" $NET2 -member "$KEY_C" -prefix 2001:db8:a::/48,64 -as 64520
	bvpc grant -home "$OWNER2" $NET2 -member "$KEY_D" -prefix 2001:db8:b::/48,64 -as 64521
}
export_assertions 2
check "granted again: the assertions are back in the router's table" wait_for 60 has_origins net2 "[64520,64521]"
soft_in net2
check "granted again: gwc's route is installed" wait_for 15 installed net2 2001:db8:a::/48 "$C"
check "granted again: gwd's route is installed" wait_for 15 installed net2 2001:db8:b::/48 "$D"

say "--- (h) every grant of a network is withdrawn"
# First with a cache whose validated set is empty, so that the export alone
# is everything it serves.
cache_stop 1
cache_start 1 empty.json
# A cache that starts again is a new session, which the router does not
# take up by itself: see (d).
resync 1
check "a cache with nothing but the export: the router holds the assertions" wait_for 30 has_origins net1 "[64512,64513]"
# shellcheck disable=SC2086
{
	bvpc grant withdraw -home "$OWNER1" $NET1 -member "$KEY_A"
	bvpc grant withdraw -home "$OWNER1" $NET1 -member "$KEY_B"
}
export_assertions 1
check "the export holds no assertion" jq -e '.locallyAddedAssertions.prefixAssertions == []' "$W/net1.slurm.json"
if never 30 has_origins net1 "[]"; then
	H_EMPTY="keeps both assertions (30 s watched)"
else
	H_EMPTY="drops them"
fi
note "a cache with nothing but the export, now empty: the router $H_EMPTY"
if grep -q "No data available" "$W/rtr/start.log"; then
	note "the cache answered the router's query with the error No Data Available"
fi
# Then with the entry that never leaves, and both grants in force again
# first so that the cache sees them go.
cache_stop 1
# shellcheck disable=SC2086
{
	bvpc grant -home "$OWNER1" $NET1 -member "$KEY_A" -prefix 2001:db8:a::/48,64 -as 64512
	bvpc grant -home "$OWNER1" $NET1 -member "$KEY_B" -prefix 2001:db8:b::/48,64 -as 64513
}
export_assertions 1
cache_start 1 anchor.json
resync 1
check "a cache with one entry that never leaves: the router holds the assertions" wait_for 30 has_origins net1 "[64512,64513]"
# shellcheck disable=SC2086
{
	bvpc grant withdraw -home "$OWNER1" $NET1 -member "$KEY_A"
	bvpc grant withdraw -home "$OWNER1" $NET1 -member "$KEY_B"
}
export_assertions 1
check "the export holds no assertion" jq -e '.locallyAddedAssertions.prefixAssertions == []' "$W/net1.slurm.json"
if timed 60 has_origins net1 "[]"; then
	pass "a cache with one entry that never leaves: the assertions left the router's table ${T} s after the export was written"
else
	fail "a cache with one entry that never leaves: the router still holds the assertions"
fi
soft_in net1
check "both routes left the kernel's table" wait_for 15 neither
# shellcheck disable=SC2086
{
	bvpc grant -home "$OWNER1" $NET1 -member "$KEY_A" -prefix 2001:db8:a::/48,64 -as 64512
	bvpc grant -home "$OWNER1" $NET1 -member "$KEY_B" -prefix 2001:db8:b::/48,64 -as 64513
}
export_assertions 1
check "granted again: the assertions are back in the router's table" wait_for 60 has_origins net1 "[64512,64513]"
soft_in net1
check "granted again: both routes are installed" wait_for 15 both

say "--- (d) the cache is stopped"
cache_stop 1
t0=$(now)
if timed 60 never 1 connected net1; then
	note "the router shows its cache as lost ${T} s after it stopped"
else
	note "the router still shows its cache as connected 60 s after it stopped"
fi
note "assertions the router still holds for network 1: origins $(origins net1)"
gw gwb 64513 "network 2001:db8:c::/48"
gw gwa 64512 "network 2001:db8:b:1::/64" "network 2001:db8:a:1::/64"
refused net1 2001:db8:c::/48 "$B" "new, no grant covers it: gwb's 2001:db8:c::/48"
refused net1 2001:db8:b:1::/64 "$A" "new, the other gateway's: gwa's 2001:db8:b:1::/64"
check "new, inside the announcer's own grant: the router received gwa's 2001:db8:a:1::/64" wait_for 15 received net1 2001:db8:a:1::/64 "$A"
if wait_for 15 installed net1 2001:db8:a:1::/64 "$A"; then
	D_NEW="installed, $(state net1 2001:db8:a:1::/64 "$A") by the assertions the router still holds"
else
	D_NEW="not installed"
fi
note "new, inside the announcer's own grant: gwa's 2001:db8:a:1::/64 is $D_NEW"
if both; then D_HELD="still installed"; else D_HELD=gone; fi
note "routes held before the cache stopped are $D_HELD $(since "$t0") s after it stopped"
check "network 2 is not touched: gwc's route is installed" installed net2 2001:db8:a::/48 "$C"
D_EXPIRE="not measured (RIG_EXPIRE=1 measures it)"
D_RESTART="not measured (RIG_EXPIRE=1 measures it)"
if [ "${RIG_EXPIRE:-}" = 1 ]; then
	# Network 2's cache is started again at the same time, to see when
	# the router takes up a cache's new session by itself.
	cache_stop 2
	cache_start 2 anchor.json -notifications=false
	t2=$(now)
	if timed $((EXPIRE + 180)) has_origins net1 "[]"; then
		D_EXPIRE="$(since "$t0") s after the cache stopped (expire interval $EXPIRE s)"
		pass "the router dropped the lost cache's assertions $D_EXPIRE"
	else
		D_EXPIRE="never ($(since "$t0") s watched)"
		fail "the router still holds the lost cache's assertions $(since "$t0") s after the cache stopped"
	fi
	alone 20 neither
	D_EXPIRE_ALONE=$ALONE
	note "after the expire interval: do the held routes leave with no help? $ALONE"
	soft_in net1
	check "after the expire interval: the held routes left the kernel's table" wait_for 15 neither
	if timed 300 connected net2; then
		D_RESTART="$(since "$t2") s after the cache started again"
	else
		D_RESTART="never ($(since "$t2") s watched)"
		resync 2
	fi
	note "a cache started again: the router took up its new session by itself $D_RESTART"
	soft_in net2
	check "network 2's routes are installed" wait_for 15 installed net2 2001:db8:a::/48 "$C"
fi
gw gwb 64513 "no network 2001:db8:c::/48"
gw gwa 64512 "no network 2001:db8:b:1::/64" "no network 2001:db8:a:1::/64"
cache_start 1 anchor.json
alone 20 connected net1
D_BACK_ALONE=$ALONE
note "the cache is started again: does the router take up its new session with no help (it tries every $RETRY s)? $ALONE"
if grep -q "Session ID mismatch" "$W/rtr/start.log"; then
	note "the cache answered the router's query with the error Corrupt Data, session ID mismatch"
fi
resync 1
check "the cache is started again: the router holds its assertions once it is told to ask for everything" wait_for 30 has_origins net1 "[64512,64513]"
soft_in net1
check "the cache is back: gwa's and gwb's routes are installed" wait_for 30 both

say "--- (d) the router starts while its cache is stopped"
cache_stop 1
kill "$(cat /run/frr/rtr/bgpd.pid)"
sleep 2
router_start
check "the sessions are up: the router received gwa's 2001:db8:a::/48" wait_for 60 received net1 2001:db8:a::/48 "$A"
check "the sessions are up: the router received gwb's 2001:db8:b::/48" wait_for 60 received net1 2001:db8:b::/48 "$B"
wait_for 20 installed net2 2001:db8:a::/48 "$C" || soft_in net2
check "network 2, whose cache runs, installs its routes" wait_for 30 installed net2 2001:db8:a::/48 "$C"
check "the router holds no assertion for network 1" has_origins net1 "[]"
soft_in net1
if never 15 eval 'in_kernel net1 2001:db8:a::/48 || in_kernel net1 2001:db8:b::/48'; then
	pass "nothing of network 1 is installed (15 s watched): every route is not found, and the policy refuses not found"
else
	fail "a route of network 1 was installed with no cache"
fi
cache_start 1 anchor.json
if timed 60 has_origins net1 "[64512,64513]"; then
	pass "the cache is started: the router holds network 1's assertions after ${T} s (it tries every $RETRY s)"
else
	fail "the cache is started: the router holds no assertion of network 1 after 60 s"
fi
alone 20 both
D_START_ALONE=$ALONE
note "the cache is started: does the router install the routes it refused with no help? $ALONE"
soft_in net1
check "the cache is started: both routes are installed once the router applies its policy again" wait_for 15 both

say "--- measured"
say "a withdrawn grant's assertion leaves the router's table: ${E_PUSH:-not measured} s after the export with notifications, ${E_PULL:-not measured} s without"
say "the router acts on a changed assertion with no help: withdrawn, ${E_ALONE:-not measured}; granted again, ${E_BACK_ALONE:-not measured}; cache started after the router, ${D_START_ALONE:-not measured}"
say "a route from a gateway without soft reconfiguration inbound, when the policy is applied again: ${E_NOSOFT:-not measured}"
say "a cache with nothing but an export that became empty: the router ${H_EMPTY:-not measured}"
say "cache stopped: held routes ${D_HELD:-not measured}; a new route inside the announcer's grant is ${D_NEW:-not measured}"
say "cache stopped: the router dropped its assertions ${D_EXPIRE}${D_EXPIRE_ALONE:+; routes left with no help: $D_EXPIRE_ALONE}"
say "cache started again: the router takes up the new session with no help within 20 s: ${D_BACK_ALONE:-not measured}; by itself in the end: ${D_RESTART}"

if [ "${RIG_HOLD:-}" = 1 ]; then
	say "holding: touch $W/release to end"
	until [ -e "$W/release" ]; do sleep 1; done
fi
say "$fails failed"
[ "$fails" -eq 0 ]
