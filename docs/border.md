# The border: assigned space to an ordinary upstream

A border is a gateway whose host also speaks BGP to an Internet upstream,
for address space a registry assigned. bvpc does not speak BGP, and
neither does the gateway: the host's stock routing daemon (FRR here) does,
and `bvpc export bgp` writes what it may announce, as `bvpc export
assertions` writes the file a validator cache reads
([stock-routers.md](stock-routers.md)).

## What may be exported

A prefix is in the export only when all of these hold:

| # | Rule | Otherwise, named on standard error |
|---|---|---|
| 1 | a grant of the network in force gives it | |
| 2 | the grant is by evidence kind 2: a binding and its RPKI Signed Checklist ([evidence.md](evidence.md)). Kind 1 (the owner's word) and kind 3 (origin validation alone) are never exported: neither shows that the grant's key speaks for the AS number | `is by evidence kind N` |
| 3 | the grant's AS number, the binding's, is the border's (`-as`) | `binds AS N, not the border's` |
| 4 | the evidence checks, now, with every validator named (Routinator and rpki-client): the RSC is valid against the trust anchors, lists the binding, its resources hold the AS number and the prefixes, and its EE certificate is not revoked or expired | `evidence refused (REASON)` |
| 5 | the prefix lies outside `fc00::/7`, `fe80::/10` and `ff00::/8`. Every network's derived prefix is in `fd00::/8`, so derived space is never exported (RFC 4193 section 4.1) | `lies in fc00::/7, never exported` |

`-member KEY` (once for each) reads only those members' grants. Nothing
learned from BGP becomes a record.

## The file

```sh
bvpc export bgp $NET -as 65536 -out /etc/frr/bvpc-export.conf \
  -routinator routinator -routinator-tals tals -routinator-cache rt-cache -routinator-update \
  -rpki-client rpki-client -rpki-client-tal tals/lab.tal -rpki-client-cache rc-cache
vtysh -f /etc/frr/bvpc-export.conf
vtysh -c 'clear bgp ipv6 unicast * soft out'
```

The view of the records must be whole, from at least two hosts, as for
every export ([command.md](command.md)); the validator flags are those
of `bvpc evidence check`. The file is written whole or not at all, and
holds:

```text
ipv6 prefix-list bvpc-export seq 4294967295 deny any
no ipv6 prefix-list bvpc-export
ipv6 prefix-list bvpc-export seq 10 permit 2001:db8:100::/40
ipv6 prefix-list bvpc-export seq 4294967295 deny any
router bgp 65536
 address-family ipv6 unicast
  network 2001:db8:100::/40
 exit-address-family
exit
```

| Part | Why |
|---|---|
| the prefix list, rebuilt whole | the gate: the session's outbound route map permits only what it lists. It always exists and ends by denying everything, so an empty export announces nothing |
| `network` for each prefix | the announcement. A prefix an earlier file at `-out` announced and this one does not gets `no network`, which only cleans the border's own table |
| `router bgp AS` | applying the file to a daemon in another AS fails |
| `-list NAME` | another prefix list name |

The border's own configuration holds the rest, once:

```text
ipv6 prefix-list LOCAL seq 5 permit fc00::/7 le 128
route-map BVPC-OUT deny 5
 match ipv6 address prefix-list LOCAL
route-map BVPC-OUT permit 10
 match ipv6 address prefix-list bvpc-export
route-map UPSTREAM-IN deny 5
 match ipv6 address prefix-list LOCAL
route-map UPSTREAM-IN permit 10
router bgp 65536
 neighbor 2001:db8:ffff:1::2 remote-as 64496
 address-family ipv6 unicast
  neighbor 2001:db8:ffff:1::2 route-map BVPC-OUT out
  neighbor 2001:db8:ffff:1::2 route-map UPSTREAM-IN in
```

The prefix list is the gate, not the `network` lines. A file lost or
never applied can leave a stale `network` line in the border's table;
the next export rebuilds the list without it, so it is still denied
outbound. Only IPv6 prefixes are exported; a grant's IPv4 or
IPv4-mapped prefix is left out with its reason.

Local space is refused both ways before the gate is read, so a mistaken
export cannot leak a derived prefix. Run the export on a timer: a revoked
EE certificate, an expired binding or a withdrawn grant leaves at the
next run.

### How soon a revocation takes effect

A revoked EE certificate is not seen at once. The delay is the sum of
these steps, each at most:

| Step | Bound | Set by |
|---|---|---|
| The validators' caches hold the new CRL | the interval of the Routinator `update` and the rpki-client sync, plus the publication point's own delay | the timers that refresh the caches (or `-routinator-update`) |
| The export runs again | the interval of `bvpc export bgp` | its timer |
| A holder drops its accepted verdict | `TTL`: 10 minutes by default | `BVPC_EVIDENCE_TTL` (module), `evidence.Checker.TTL` (a gateway) |

`bvpc export bgp` is one run: it keeps no verdict from an earlier run,
so for the export the cache TTL adds nothing. It counts at a holder that
stays up (the module, a gateway), where a route under the revoked grant is
taken until its kept verdict runs out.

A validator that does not answer (`validator_down`) is not a revocation.
The grace that keeps a standing accept through such an outage lives in
the holder (bgateway `evidence.grace`, 60 seconds), not in bvpc.

Recommended timers:

| Timer | Setting |
|---|---|
| validator cache refresh | every 5 minutes |
| `bvpc export bgp` | every 5 minutes, just after the cache refresh |
| holder `TTL` | 5 minutes or less |

With these, a revocation leaves the border's export within about 10
minutes and every holder within about 10 minutes of the CRL being
published. Shorter timers make it sooner and ask the validators and the
publication points more often.

## The Internet border: a default route

The export above takes a network's assigned space out to the Internet.
The way back in, and out for every other destination, is the default
route. The owner marks a member's grant as an Internet border of the
network (`bvpc grant -internet`, grant key 11). A marked gateway, and no
other, may publish a route record holding `::/0` beside its own prefixes
(`bvpc route publish -prefix ::/0`). A network may mark more than one
border, for failover; route preference orders them. A holder refuses
`::/0` from an unmarked gateway and by peering, whatever a peering
record's lists hold (`no_authority`, `no_peering`). `0.0.0.0/0` is never
taken, as IPv4 is never exported, and no grant holds a default route.

The mark is not implied by anything else a grant or a peering record says.
The role border (key 4) and the export list of a peering record speak of
two networks that peer; the Internet has no topic and no peering record,
and the BGP export is a file the border's routing daemon reads, which no
member sees.

"Outside the network" is read against the space the owner declares in
the network record (`bvpc network create -space`, network record key 10),
not against the grants in force. A grant that expires, is withdrawn or
fails its evidence leaves its addresses inside the space: they have no
path, and they never go to the default route or come from the border. A
network that declares no space has no Internet border at all: members
install no default route and the border signs for no outside source.
When the network record declares a space, a holder takes a route by a
grant only for prefixes inside it (`no_authority`).

A gateway that follows these records sends to a marked border what is for
addresses outside the declared space, takes sources outside it from a
marked border alone, and, at the border, signs for such sources and takes
packets for such destinations. Addresses inside the space, and any
imported prefix, never go to the default route.

## The rig

`make border` (or `test/border/run.sh [DIR]`) runs the Go test
`TestBorder` (`engine`, only with `BVPC_BORDER=1`), which makes an owner
home, a network's ownership proof, a header source and two overlay hosts
on a test chain, then `test/border/rig.sh`. Everything runs in user,
network, mount and process namespaces and ends with the run. Keys of the
lab trust anchor, its ROAs and RSCs are made at run time
(`test/rsc/mkrsc.py`). It is not part of `make test`.

```text
member host M                                                       host H
2001:db8:100:1::2                                                   2001:db8:f00:1::2
     │                                                                   │
border (AS 65536)                         upstream (AS 64496)           │
zebra, bgpd                ── eBGP ──     zebra, bgpd -M rpki ───────────┘
export from bvpc export bgp               Routinator serving RTR on loopback,
derived prefix in its table               lab TAL only; policy: valid only;
                                          announces 2001:db8:f00::/40
```

M sits on a link of the border's host, in the assigned space; H on a
link of the upstream's, in the upstream's own space. Packets between them
follow only the routes BGP installed. M is reached by the border's
kernel, not through a gateway: the BEEF leg from a border to its members
is the gateway's own site test, not this rig's.

| Grant | Evidence | Expected |
|---|---|---|
| A, the border, `2001:db8:100::/40` | kind 2, AS 65536 | exported |
| B, `2001:db8:200::/40` | kind 1 | not exported |
| C, `2001:db8:300::/40` | kind 2, AS 65536, the RSC's EE certificate revoked | not exported: `rsc_invalid` (rpki-client's refusal; Routinator proves no reason; the words, "revoked", in the detail) |
| D, the network's derived prefix | kind 1 | not exported; the border also holds it in its BGP table |

The upstream's policy refuses invalid and not found routes (RFC 8481:
nothing is refused unless configured). Its validator holds a ROA from the
lab trust anchor for `2001:db8:100::/40`, AS 65536.

| Needs | Note |
|---|---|
| FRR with its RPKI module | `frr`, `frr-rpki-rtrlib`; the system service need not run, and the rig does not touch it |
| Routinator 0.16 or later, rpki-client 8.0 or later | on `PATH`, or `ROUTINATOR`, `RPKI_CLIENT` |
| python3 with `cryptography`, `rsync`, `jq`, `ip`, `unshare`, `ping`, `iperf3`, `nstat`, `tc`, sysstat (`mpstat`, `pidstat`) | |
| subordinate IDs (`/etc/subuid`) | rpki-client run as root drops privileges, which a user namespace allows only with more than one ID mapped; the test uses `unshare --map-auto` |

As in the stock router rig, FRR runs as a copy of its binaries with its
own directories, and sees a group file of the rig's own.

## What it showed

FRR 10.5.1, Routinator 0.16.2, rpki-client 9.7; one run, 46 checks, no
failure, 89 s in all.

| Step | Result |
|---|---|
| (a) the export | permits `2001:db8:100::/40` and nothing else; names B and D as kind 1 and C as refused, revoked (Routinator: "certificate has been revoked"). Export with both validators and apply: 0.3 s. The upstream installed the route 0.3 s later, valid |
| (a2) data | before the export H cannot reach M; after it H reaches M and M reaches H (ICMPv6 echo), and one TCP flow from H to M carried 36.8 Gb/s for 10 s with no packet dropped or in error on any interface of the path (see the USE table below) |
| (b) the derived prefix | in the border's BGP table, never received by the upstream (5 s watched); with the prefix list made to permit it, still never received: `LOCAL` refuses it first |
| (c) the ROA names AS 65537 | the upstream marks the route invalid and refuses it |
| (d) no ROA | not found, refused. The ROA back: installed, valid |
| (e) the border's EE certificate revoked | the next export permits nothing and removes the `network`; the route left the upstream 0.5 s after the revocation was published, and H could no longer reach M |
| (f) granted again with new evidence, then withdrawn | announced again, valid; withdrawn: the route left the upstream 0.5 s after the export began |
| (g) the prefix list alone, no soft clear | the route left after 5.1 s, FRR's route map delay; with `clear ... soft out` at once |

| Measured | |
|---|---|
| export and apply, then the upstream installs | 0.3 s, then 0.3 s |
| revocation published to route gone at the upstream | 0.5 s |
| one TCP flow, H to M, 10 s | 36.8 Gb/s, 1,067 retransmissions at the sender, no drop or error on the path |
| grant withdrawn, export to route gone | 0.5 s |
| the upstream acts on a changed ROA with no help | no: after a ROA change it re-applies its policy only on `clear bgp ... soft in` (or a refresh), as the stock router rig found for assertions |

USE of the data step, sampled before, during and after the flow (`use/`
in the run's directory: `mpstat`, `pidstat`, `ip -s -s link`, `nstat`,
`tc -s qdisc` in each namespace):

| Resource | Utilization | Saturation | Errors |
|---|---|---|---|
| CPU, the busiest core | 80% during (41% system, 37% softirq: forwarding a single flow lands on one core); host 89% idle during, 94% before, 95% after | the sender (`iperf3` in H) at 99% of its core: the bound of this run | none |
| veth pairs (border to upstream, border to M, upstream to H) | one flow | no queue (`noqueue`), 0 drops | 0 RX or TX errors or drops on every interface, before, during and after |
| IPv6 forwarding at the border and the upstream | | `Ip6InDiscards`, `Ip6OutDiscards` 0 | `Ip6InNoRoutes` 3 at the upstream: the probe refused before the export, unchanged during and after |
| TCP | | 1,067 retransmissions at H; 0 at M, the border, the upstream | 0 backlog or listen drops |

Nothing on the path was saturated but the sending core, and no packet was
lost on an interface; the retransmissions are the sender's own, at full
speed over veth. These are one host's figures for the routed path only,
no part of the gateway, and not a performance claim.

The times are the rig's own, on one host with the validators reading a
local repository; a real border adds its timer's period and its
validators' fetch.
