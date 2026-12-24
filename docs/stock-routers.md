# Stock routers

A site's own BGP router can refuse a prefix that comes from the wrong
gateway, with no bvpc code on it. The owner's grants become assertions, a
standard validator cache serves them, and the router applies origin
validation to the routes its gateways announce.

| Part | What it does |
|---|---|
| `bvpc export assertions` | writes the grants in force as an RFC 8416 file: one assertion (prefix, maximum length, AS number) for each prefix of each grant that carries an AS number |
| A validator cache | reads the file and serves it over the RPKI to router protocol (RFC 8210) |
| The site router | asks the cache, marks each BGP route valid, invalid or not found (RFC 6811), and by its policy accepts valid routes only |

Everything below was run with FRR 10.5.1 (with its RPKI module, rtrlib
0.8.0) as the router and StayRTR 0.6.4 as the cache. Routinator was not
tried. Two things in it are more than configuration, and a site needs
both: [the router must be told to apply its policy again](#the-router-does-not-act-on-a-changed-assertion-by-itself),
and [the cache must never serve an empty set](#an-empty-set).

## Running it

The examples are a site with one network, `net1`, and two gateways.

| Name | Value |
|---|---|
| The router | AS 65000, table (VRF) `net1` |
| Gateway a | AS 64512, at `2001:db8:ffff:a::2`, granted `2001:db8:a::/48` up to /64 |
| Gateway b | AS 64513, at `2001:db8:ffff:b::2`, granted `2001:db8:b::/48` up to /64 |
| The cache for `net1` | `2001:db8:ffff:1::2`, port 8282 |

### The grants

The site chooses a private AS number for each of its gateways (64512 to
65534, or 4200000000 to 4294967294), a different one for each, and the
owner enters it in the grant. A grant without an AS number is not
exported, and the router finds nothing for its prefix.

```sh
bvpc grant -home /srv/homes/owner $NET -member <gateway a's key> -prefix 2001:db8:a::/48,64 -as 64512
bvpc grant -home /srv/homes/owner $NET -member <gateway b's key> -prefix 2001:db8:b::/48,64 -as 64513
```

### The export

Anyone who can reach the network's overlay hosts runs the export. A timer
runs it as often as a withdrawn grant should take to reach the router.
The file is written whole or not at all, so the cache never reads half of
one.

```sh
bvpc export assertions $NET -out /var/lib/bvpc/net1.slurm.json
```

### The cache

One StayRTR instance serves one network. It has no upstream: its
validated set is a local file, and the export is its RFC 8416 file.

```sh
stayrtr -bind '[2001:db8:ffff:1::2]:8282' \
  -cache /etc/bvpc/anchor.json -checktime=false \
  -slurm /var/lib/bvpc/net1.slurm.json \
  -refresh 60 -rtr.refresh 300 -rtr.retry 60 -rtr.expire 3600
```

| Flag | Meaning |
|---|---|
| `-cache` | the validated set, here a local file. StayRTR wants one even when the export is all it serves |
| `-checktime=false` | without it StayRTR wants a build time in the file, no older than 24 hours, and a file made by hand has none |
| `-slurm` | the export. StayRTR adds its assertions to the set |
| `-refresh` | how often StayRTR reads both files again, in seconds. It compares their contents, and tells its routers at once when the set changed. `SIGHUP` makes it read them now |
| `-rtr.refresh`, `-rtr.retry`, `-rtr.expire` | the timers the cache hands to its routers: how often a router asks, how soon it tries a lost cache again, and how long it keeps a lost cache's data. FRR uses these, not the ones in its own configuration |

`anchor.json` holds one entry that never leaves, for a prefix nobody
announces and AS 0, which no route can match:

```json
{"metadata":{},"roas":[{"prefix":"2001:db8:ffff:ffff::/64","maxLength":64,"asn":0}]}
```

In a real site the prefix is one of the site's own that it never routes.
[An empty set](#an-empty-set) says why it is there.

### The router

```
vrf net1
 rpki
  rpki cache tcp 2001:db8:ffff:1::2 8282 preference 1
 exit
exit-vrf
!
route-map VALID-ONLY permit 10
 match rpki valid
!
router bgp 65000 vrf net1
 no bgp default ipv4-unicast
 neighbor 2001:db8:ffff:a::2 remote-as 64512
 neighbor 2001:db8:ffff:b::2 remote-as 64513
 address-family ipv6 unicast
  neighbor 2001:db8:ffff:a::2 activate
  neighbor 2001:db8:ffff:a::2 soft-reconfiguration inbound
  neighbor 2001:db8:ffff:a::2 route-map VALID-ONLY in
  neighbor 2001:db8:ffff:b::2 activate
  neighbor 2001:db8:ffff:b::2 soft-reconfiguration inbound
  neighbor 2001:db8:ffff:b::2 route-map VALID-ONLY in
 exit-address-family
exit
```

`bgpd` is started with `-M rpki` (the package `frr-rpki-rtrlib` on Debian
and Ubuntu, and `bgpd_options` in `/etc/frr/daemons`).

| Point | Rule |
|---|---|
| The policy | one clause that permits valid routes. A route map refuses what no clause permits, so invalid and not found are refused alike |
| The sessions | external BGP, each gateway in its own AS. The origin a router validates is the last AS of the path |
| One table a network | the `rpki` block sits inside `vrf net1`, and the router opens its connection to the cache inside that table. So the cache's address is one the network's own table reaches |
| Soft reconfiguration inbound | keeps what each gateway announced, the refused routes too, so the router can apply its policy again without asking the gateway |
| A refused route | is not in the BGP table, so `show bgp` does not show its state. `show bgp vrf net1 ipv6 unicast neighbors ADDRESS received-routes` shows that it came, and `debug rpki` logs how it was marked |

### Two commands a site must run

| When | Command on the router | Why |
|---|---|---|
| After every change of the assertions: on a timer, as often as the export | `vtysh -c 'clear bgp vrf net1 ipv6 unicast * soft in'` | [the router does not act on a changed assertion by itself](#the-router-does-not-act-on-a-changed-assertion-by-itself) |
| After the cache was started again | `vtysh -c 'rpki reset vrf net1'`, then the command above | [a cache that starts again](#a-cache-that-starts-again) |

The first command changes nothing when no assertion changed: the router
runs its policy over the routes it has and gets the same answer.

## What the rig showed

The rig is described under [The rig](#the-rig). Its cache reads its files
every 5 seconds and hands the router a refresh of 10 seconds, a retry of 5
and an expiry of 600, so that a run is short: about 4 minutes. Times are from one run unless a
range is given.

| Acceptance | Result | What was seen |
|---|---|---|
| Each gateway announces its granted prefix | pass | both routes valid, in the BGP table, in the RIB and in the kernel's table, in each of two networks |
| One announces the other's prefix | pass | marked invalid, received and refused: not in the BGP table and not installed. The other gateway's own route stays installed. A longer prefix inside the other's grant is refused the same way |
| One announces a prefix no grant covers | pass | marked not found, received and refused, not installed |
| The cache is stopped: nothing new is installed | pass for a router that starts without its cache; otherwise as below | see [When the cache is down](#when-the-cache-is-down) |
| A grant is withdrawn: the route goes within the cache's refresh | pass only with the first command above | the assertion left the router's table 3.4 to 4.0 s after the export was written when the cache notifies (at most the cache's 5 s), and 6.9 to 11.6 s when the router has to ask (at most the cache's 5 s plus the router's 10 s), over four runs. The route stayed installed (watched for 20 s) until the router applied its policy again, and left 0.2 s after that |
| Two networks at one site with the same prefixes | pass | each table holds only its own network's assertions. Network 2's gateway announcing `2001:db8:a::/48` into network 1's table is refused there and valid in its own, and the same the other way. As a control, network 1's cache was given both networks' assertions: the same route then became valid in network 1's table |
| A grant without an AS number | pass | the export names the grant on standard error and leaves it out, and its gateway's route is not found and not installed |

A grant given again after its withdrawal brought the route back the same
way: the assertion was in the router's table within the times above, and
the route was installed once the router applied its policy again, with no
new announcement from the gateway.

### When the cache is down

| Case | What was seen |
|---|---|
| The cache stops while the router holds its assertions | the router showed the cache as lost about a second later and kept the assertions. Routes already held stayed installed |
| A new route then, that no grant covers or that is another gateway's | refused, as before |
| A new route then, inside the announcer's own grant | installed: it is valid by the assertions the router still holds |
| The expire interval passes | the router dropped the assertions 600.2 s after the cache stopped, with an expire interval of 600 s. The routes stayed installed until the router applied its policy again |
| The router starts while its cache is stopped | it holds no assertion, every route is not found, and nothing of that network was installed. A second network on the same router, whose cache ran, was not touched |
| The cache starts after the router | the router held the assertions within its retry interval of 5 s, and installed the routes it had refused only once it applied its policy again |

So a withdrawn grant does not reach a router whose cache is down until
the expire interval has passed. The interval is the cache's
`-rtr.expire`, and RFC 8210 allows no less than 600 seconds.

### The router does not act on a changed assertion by itself

FRR 10.5.1 takes a changed assertion into its table and then leaves its
routes as they were: a route whose assertion left stays installed, and a
refused route whose assertion arrived stays refused. `show bgp` marks the
route with its new state while the route stays where it was. This was the
same with and without soft reconfiguration inbound, and in every case
tried: after a withdrawal, after a grant given again, after a cache
started later than the router, and after the expire interval.

| Point | What was seen |
|---|---|
| The cause | `bgp_table_subtree_lookup` (`bgpd/bgp_table.c`) starts at the top node of the BGP table and stops when that node is only a branching point, with no prefix of its own. A table with two prefixes that do not contain each other has such a node at its top. In a debugger the lookup was called for the changed prefix, returned nothing, and no route was processed |
| A route with no path in the table | by the source, is not looked at in any case: FRR looks again only at prefixes that have a path, and a refused route has none |
| What works | `clear bgp vrf NAME ipv6 unicast * soft in`. With soft reconfiguration inbound the router runs its policy over the routes it kept; without it the router asks the gateway to send its routes again. Both removed and restored routes, the first in 0.2 s |
| Where | seen in tables of a VRF. The code is the same for the default table, which was not run |

### An empty set

When the last grant with an AS number is withdrawn, the export holds no
assertion. A StayRTR whose whole set is then empty answers its router
with the error "No Data Available" instead of withdrawing the entries,
and the router keeps both assertions it had (watched for 30 seconds).
With one entry that never leaves in the validated set, the same
withdrawal left the router's table within the cache's refresh.

### A cache that starts again

StayRTR takes a new session number each time it starts. The router asks
the new cache for the changes since its old serial, the cache answers
with the error "Corrupt Data" (session ID mismatch), and the router asks
the same thing again at every retry, more than a hundred times in one run. All that time
it validates with the old cache's assertions. It took up the new session
by itself 616.7 s after the cache started, once the expire interval of
600 s had passed and it had dropped what it held.

`rpki reset vrf NAME` makes the router drop what it holds and ask for
everything at once. Run it when the cache is up: until the answer comes
the router holds nothing for that table. A cache that is told to read its
files again (`SIGHUP`) keeps its session, so a change of the export never
needs this.

## Where the tools differ from the design

The design is document F, section 6.8, and its questions Q15 and Q16.

| The design says | The tool does |
|---|---|
| A grant withdrawn: the router drops the route when its cache refreshes | the assertion leaves the router's table within the cache's refresh, and FRR 10.5.1 leaves the route installed until it is told to apply its policy again |
| Cache changes reach routes already held only with soft reconfiguration on | no change reaches a held route by itself, with or without it. Once the router is told, both work: with it from the kept routes, without it by asking the gateway again |
| A router that cannot reach its cache validates nothing | the router goes on validating with the assertions it last held, for the cache's expire interval: a new route they make valid is installed. Only a router that never reached its cache holds nothing, and then the policy refuses everything |
| The cache adds assertions to its validated set like any other entry | true while the set is not empty. An empty set is answered with an error and the router keeps what it had, so the validated set needs one entry that never leaves |
| The assertion leaves at the next export | true at the cache. At the router it also needs the two points above |
| StayRTR reads RFC 8416 files | it reads the export as its `-slurm` file, and also wants a validated set (`-cache`), which may be a local file |
| FRR configures caches per table (VRF) | true in 10.5.1 (`vrf NAME`, then `rpki`). The connection to the cache is made inside that table |
| The router's timers | FRR's `rpki polling_period`, `retry_interval` and `expire_interval` are replaced by the values the cache sends. A router set to 60, 30 and 900 used the cache's 7, 9 and 700, and `show rpki configuration` went on showing its own |
| Nothing on a cache that starts again | the router does not take up the new session by itself: see above |
| The cache is StayRTR or Routinator, chosen by the trial | StayRTR served the export as it is and is the one tried. Routinator was not tried |

## The rig

`test/routers/rig.sh` builds the site in network namespaces: a router
with two tables, five gateways, and two caches. It needs no root where
user namespaces are allowed, and leaves nothing on the host: every
namespace, mount and process ends with the run.

```sh
make routers                    # or test/routers/run.sh
make routers DIR=/var/tmp/run   # keeps results.txt, every configuration, log and export
RIG_EXPIRE=1 make routers       # also waits out the expire interval, about 10 minutes more
```

| Part | How |
|---|---|
| The records | the Go test `TestRouters` (`engine`, only with `BVPC_ROUTERS=1`) makes what a script cannot: owner homes with a sheet of record stamps, two networks' ownership proofs, a header source and four overlay hosts, on a test chain. The rig then runs the built `bvpc` binary for every network record, grant, withdrawal and export |
| The router | FRR `zebra` and `bgpd -M rpki`, one VRF and one cache for each network |
| The gateways | plain `bgpd` with no `zebra`, each in its own namespace and its own AS, standing in for a gateway host's routing daemon |
| The caches | StayRTR, one for each network, in its own namespace on a link inside that network's VRF |
| The checks | read from `vtysh` (`show bgp ... json`, `received-routes`, `show ipv6 route ... json`, `show rpki prefix-table`, the route map's counters), from `ip -6 route show vrf`, and from the router's `debug rpki` log |

| Needs | Note |
|---|---|
| FRR with its RPKI module | `frr` and `frr-rpki-rtrlib`. The system service need not run, and the rig does not touch it |
| StayRTR | `go install github.com/bgp/stayrtr/cmd/stayrtr@latest`, on `PATH` or named by `STAYRTR` |
| `jq`, `ip`, `unshare`, the `vrf` kernel module | |

Two things the rig does that a site does not need. Ubuntu confines
`/usr/lib/frr/bgpd` with AppArmor to its packaged paths, so the rig runs
a copy of the same binary to give each instance its own directories. And
FRR wants its user in the `frrvty` group, which a user namespace does not
have, so the rig shows the daemons a group file of its own.

The rig is not part of CI: it needs namespaces, FRR and StayRTR.
`go test ./...` skips it.
