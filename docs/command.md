# The command

`bvpc` creates a network, grants and withdraws members, publishes and
withdraws routes, peers two networks, publishes a transit station's
record, shows and verifies what overlay hosts
hold, and exports a static file and an assertion file. `bvpc-engine` is the
overlay host that carries the records.

Nothing here is frozen. Every identifier may change until a record is
first published under it.

```sh
make build      # bin/bvpc and bin/bvpc-engine
```

## Commands

| Command | Who runs it | What it does |
|---|---|---|
| `home init` | anyone | creates a home with a new identity |
| `home show` | anyone | prints a home's identity key, its sheets and its record stamp lock |
| `sheet mint` | the home's holder | mints a sheet of record stamps from the home's coin and waits for its proof |
| `sheet add` | the home's holder | keeps a sheet another tool mined |
| `network create` | the owner | signs and submits the network record |
| `grant` | the owner | signs and submits a member grant |
| `grant withdraw` | the owner | withdraws a member's grant |
| `route publish` | a gateway's operator | signs and submits the gateway's route record |
| `route withdraw` | a gateway's operator | withdraws the gateway's route record |
| `peer` | the owner | signs and submits a peering record |
| `peer withdraw` | the owner | withdraws a peering record |
| `transit publish` | a transit station's operator | signs and submits the station's transit record under its own topic |
| `transit withdraw` | a transit station's operator | withdraws the station's transit record |
| `submit` | anyone | sends a carrier in a file to hosts again, as it is |
| `show` | anyone | asks hosts and prints the records in force, waiting routes and what differs between hosts |
| `verify` | anyone | checks carriers in files, or a host's answers, against headers |
| `export static` | the owner | writes a static file for gateways that read one |
| `export assertions` | anyone | writes an RFC 8416 file for a validator cache; grants by evidence kind 2 or 3 are left out |
| `export bgp` | a border's operator | writes the FRR prefix list and network statements of what a border may announce to its upstream: grants by evidence kind 2 that check, for the border's AS number, never local space |
| `evidence bind` | the owner | writes a binding for an RPKI Signed Checklist to list |
| `evidence frame` | the owner | joins a binding and its RSC into a grant's kind 2 evidence |
| `evidence check` | anyone | checks evidence against a grant's key, AS number and prefixes with the local validators |

Each command prints its flags with `-h`. The exit code is 0, 1 for a
failure and 2 for a command line the command does not read.

## Naming a network

Every command but `home` and `sheet` takes the same flags to name a network
and the hosts to ask:

| Flag | Meaning |
|---|---|
| `-topic` | the network's data topic, a provable topic of the owner (`tm_pt_...`) |
| `-topic-proof` | the data topic's ownership proof, a file |
| `-headers` | the header source: a headers file as `bgw-site` reads it (`HEIGHT ROOT` or `HEIGHT HEADER` lines), or a header service's URL |
| `-host` | an overlay host's base URL. Give it once for each host: at least two, from independent operators where there are any |

The command asks only the hosts it is given. It checks every carrier a host
answers with `vrec.CheckCarrier`, against its own headers and the owner the
proof names, so `-host` needs `-topic-proof` and `-headers`. For each name
it takes the highest sequence any host gives.

## Homes, keys and stamps

A home is a private directory (mode 0700, outside any repository) with an
identity and its coin. It is the same home `bgw-site` and `bgw-pub` open:
`identity.json` and `wallet.json` are the wallet's files, and the command
opens them with bgateway's wallet profile. So a gateway's operator runs
`route publish` with the gateway's own home, and the route record is signed
by the gateway's own key.

The command adds two files to a home:

| File | Holds |
|---|---|
| `bvpc.json` | the home's sheets of record stamps, how many stamps of each are used, and the last sequence signed under each name |
| `bvpc.lock` | a lock held while a command runs on the home |

Every record is carried on one stamp of the signer's own sheet
(`vrec.Mint`). A stamp is written down as used before it is handed out, so
no stamp carries two records. A command that fails after that point wastes
one stamp.

| Point | Rule |
|---|---|
| A record stamp | one output of a mined sheet, locked to the home's identity under the record stamp derivation (key id `stamp`, tag `gw` `0x05`). `home show` prints the lock |
| `sheet mint` | pays a sheet from the home's coin, sends it for mining and waits for its proof. It takes the lock bgateway's tools hold on the home, so it does not run while a gateway runs on that home |
| A sheet sent and not mined yet | kept as pending. Run `sheet mint` again to wait for it; nothing new is minted until then |
| `sheet add` | keeps a sheet another tool mined, given as BEEF with its Merkle path. The proof is held to `-headers` |
| Signing a record | reads the identity only, and no coin. It runs beside a running gateway |
| Private keys | never printed and never logged |

```sh
bvpc home init -home /srv/homes/owner
bvpc sheet mint -home /srv/homes/owner -asset http://node.example:8090 \
  -settle rpc:http://node.example:9292 -rpc-auth /srv/homes/owner/rpc-auth -stamps 64
```

A new home holds no coin, and this command does not fund one. Fund it the
way a gateway home is funded (bgateway's `bgw-pub chain fund`).

## Records

The examples use these names:

```sh
NET="-topic tm_pt_<sheet txid>_1 -topic-proof net.proof -headers https://headers.example \
  -host https://overlay-a.example -host https://overlay-b.example"
TRANSIT="-topic tm_pt_<transit sheet txid>_1 -topic-proof transit.proof -headers https://headers.example \
  -host https://overlay-a.example -host https://overlay-b.example"
```

### The network record

```sh
bvpc network create -home /srv/homes/owner $NET \
  -group-hall bvpc_example_hall -group-origin <72 hex> -group-id <32 hex> \
  -size-limit 1280 -period 1h
```

| Flag | Default |
|---|---|
| `-control-topic` | the next topic of the data topic's sheet |
| `-group-hall`, `-group-origin`, `-group-id` | required: the borg group |
| `-size-limit` | 1280 |
| `-period` | 1h. A second to 24 hours |
| `-clear-topic` | off: topic traffic is sealed |
| `-derivation` | 0, no derived prefix |
| `-space` | none. A prefix of the network's address space, once for each (`-space 2001:db8::/32`). A network that declares none has no Internet border; `grant -internet` notes it. A live grant's prefix outside a new space is noted: its routes will be refused |

### A member grant

```sh
bvpc grant -home /srv/homes/owner $NET -member <key> -prefix 2001:db8:a::/48,64 -as 64512 -site a
bvpc grant withdraw -home /srv/homes/owner $NET -member <key>
```

| Flag | Meaning |
|---|---|
| `-member` | the member's identity key, 66 hex characters |
| `-prefix` | `PREFIX` or `PREFIX,MAX`: a prefix the member may use and the longest prefix a route may name inside it. Without `MAX` it is the prefix's own length. No shorter than /16 for IPv6 or /8 for IPv4. Give it once for each prefix |
| `-role` | `member`, or `border` for a gateway that also carries between two peered networks |
| `-as` | the member's AS number, for stock routers. Only a private one is taken (64512 to 65534, 4200000000 to 4294967294). The site chooses it, and gateways of one site need different ones |
| `-site` | the site the member's gateway belongs to, 1 to 32 bytes. It is the one site the member's routes may name. Without it the grant names no site, and the member's routes name none |
| `-evidence-kind` | 1 (the default), the owner's word; 2, a binding and its RPKI Signed Checklist, given in `-evidence`; 3, origin validation of `-as` and the prefixes. With 2 or 3, `-as` is required and is the AS number the evidence binds, public or private ([evidence.md](evidence.md)) |
| `-internet` | mark the member's gateway as an Internet border of the network: a gateway whose route record may hold the default route, `-prefix ::/0` in `bvpc route publish`. A network may mark more than one, for failover; with `-host` the command notes the other live marked grants. Members send to a border what is for addresses outside the network ([border.md](border.md#the-internet-border-a-default-route)) |
| `-evidence` | with kind 2 only: the evidence bytes `bvpc evidence frame` writes, a file of bytes or hex. The command reads them and holds them to the grant (key, AS number, prefixes, digest listed, resources, dates) before it signs; the validators' verdict is each holder's to ask |

The grant carries the site, so the owner decides which gateways serve one
site. A grant issued again without `-site` names no site from then on, and
a route that still names one waits until it is published again.

### Evidence for a grant

```sh
bvpc evidence bind  -member <key> -as 64500 -prefix 2001:db8:100::/40 -not-after 2027-06-30T00:00:00Z -out binding.cbor
bvpc evidence frame -binding binding.cbor -rsc binding.sig -out evidence.bin
bvpc evidence check -evidence evidence.bin -member <key> -as 64500 -prefix 2001:db8:100::/48,64 \
  -routinator routinator -routinator-tals tals -routinator-cache rt-cache \
  -rpki-client rpki-client -rpki-client-tal tals/lab.tal -rpki-client-cache rc-cache
```

`bind` writes the binding and prints its SHA-256; the holder of the AS
number and prefixes signs an RSC that lists that digest with no file name.
`frame` joins the binding and the RSC into a grant's kind 2 evidence.
`check` makes the check a holder makes, against the validators named, and
prints `accept` or `refuse REASON` (exit 1). None of the three needs a
network or a home. `-kind 3` checks origin validation against Routinator's
payloads instead. Every flag and reason: [evidence.md](evidence.md).

| Flag | Meaning |
|---|---|
| `-routinator`, `-routinator-tals`, `-routinator-cache` | the Routinator binary, a directory of TALs (its bundled RIR TALs are left out), its cache |
| `-routinator-arg` | one more global option for Routinator; give it once for each |
| `-routinator-update` | let Routinator update its cache during the check (default: `-n`) |
| `-rpki-client`, `-rpki-client-tal`, `-rpki-client-cache` | the rpki-client binary, a TAL file (once for each), its cache from an earlier sync |
| `-rpki-client-arg` | one more option for rpki-client; give it once for each |
| `-timeout` | how long one validator may take (30 seconds) |

A validator not named is not asked; with none named, kind 2 is refused
(`no_validator`). Name both: every one named must accept, and with only
one the command warns.

### A route record

```sh
bvpc route publish -home /srv/homes/gateway-a $NET -prefix 2001:db8:a:1::/64 \
  -locator '[2001:db8:ffff::a]:8750' -site a
bvpc route withdraw -home /srv/homes/gateway-a $NET
```

| Flag | Meaning |
|---|---|
| `-prefix` | a prefix the gateway reaches. Give it once for each. `::/0` is the default route: only a gateway whose grant was issued with `-internet` may publish it. `0.0.0.0/0` is refused |
| `-locator` | `ADDRESS:PORT` or `ADDRESS:PORT,PRIORITY,WEIGHT`: an outer address the gateway is reached at. Without them the priority is 1 and the weight 1. `ADDRESS:PORT,PRIORITY,WEIGHT,VIA` is a via locator: a transit station's address and its key, 66 hex characters, through which the gateway is reached. A via key that is the gateway's own is refused before a stamp is used |
| `-via-topic`, `-via-topic-proof` | with a via locator and `-host`: the station's transit topic and its ownership proof. The hosts are asked for the station's transit record, and the command warns, without refusing, when none is in force. Without them it warns that the record is not checked |
| `-site` | the site the gateway serves, which is the site its grant names. Without it the command takes the site of the grant the hosts hold |
| `-preference` | orders gateways for one prefix, highest first. 100 when not given |
| `-tag`, `-origin-as` | tags, and the AS the prefixes originate in |
| `-peer` | publish a peer network's prefixes, as a border gateway. The value is the peer's TopicID or its data topic |
| `-peer-topic-proof` | with `-peer` and `-host`, required: the peer's data topic's ownership proof, a file |
| `-peer-host` | with `-peer`: an overlay host that carries the peer's network. Give it once for each. Without it the command asks the hosts of `-host` |

A gateway holds one route record by its grant, and one for each peer.

| What the hosts hold | What happens |
|---|---|
| The gateway's grant, and the route lies inside it | the route is taken |
| The gateway's grant, and the route lies outside it | the command refuses before it uses a stamp |
| The gateway's grant, and the route names a site the grant does not | the command refuses before it uses a stamp |
| No grant to the gateway on any host named | the command refuses. Nothing is signed and no stamp is used, with `-renew` too |
| The gateway's grant on some hosts and not on others | a host without the grant answers "not yet" and stores nothing for the route. The command says that the grant is not on that host yet and sends the route again after 1, 2, 4 and 8 seconds. If the grant is still not there the command fails, names the host and keeps the carrier for `submit` |
| A grant that is held and not live: withdrawn or expired | a host keeps the route as waiting, and uses it once a live grant covers it |

A route for a peer needs two peering records: this network's about the
peer, and the peer's about this network. The second travels on the
peer's control topic, so the command asks hosts for it (the `peering`
question) and checks the answer against `-peer-topic-proof` and its own
headers.

| The peer's record | What happens |
|---|---|
| In force, and the route lies inside its export list | the route is signed |
| In force, and the route lies outside its export list, or it exports nothing | the command refuses before it uses a stamp |
| Not on any host asked, expired or withdrawn | the route is signed and waits at the hosts until the peer's record is in force. The command says so |
| No host answers, or the proof does not prove the peer's topic | the command fails and nothing is signed |

### A peering record

```sh
bvpc peer -home /srv/homes/owner $NET -peer <the other network's TopicID> \
  -import 2001:db8:b::/48,64 -export 2001:db8:a::/48,64 -border <key>
bvpc peer withdraw -home /srv/homes/owner $NET -peer <the other network's TopicID>
```

| Flag | Meaning |
|---|---|
| `-peer` | the other network: its TopicID or its data topic |
| `-import` | `PREFIX` or `PREFIX,MAX`: a prefix of the peer this network accepts. It bounds who in the peer may send here. Give it once for each |
| `-export` | `PREFIX` or `PREFIX,MAX`: a prefix of this network the peer may reach. Give it once for each |
| `-border` | the identity key of a gateway that may carry between the two. Give it once for each |

The export list is closed by default. With no `-export` the record opens
nothing, the peer reaches no prefix of this network, and the command says
so. It also names an exported prefix that lies inside no grant in force:
nothing answers there until a member is granted it.

Two networks whose prefixes clash do not peer. The command reads this
network's records in force from the hosts and holds the rule both ways:

| Command | Refuses |
|---|---|
| `peer` | an import list with a prefix that overlaps a granted one, or one of the export list |
| `grant` | a prefix that overlaps one this network imports by a peering record |

It cannot see the other network's grants: that owner's own command makes
the same checks on its side.

### A transit record

A transit station publishes its record under its operator's topic, a
provable topic the station's home owns: `-topic` and `-topic-proof` name
that topic, not a network's.

```sh
bvpc transit publish -home /srv/homes/transit-t $TRANSIT \
  -locator '[2001:db8:fffe::1]:8750' -relation customer -relation peer \
  -endpoint https://transit.example/channel
bvpc transit withdraw -home /srv/homes/transit-t $TRANSIT
```

| Flag | Meaning |
|---|---|
| `-locator` | `ADDRESS:PORT` or `ADDRESS:PORT,PRIORITY,WEIGHT`: an address the station is reached at. Give it once for each. A via key is refused |
| `-relation` | `customer` or `peer`. Give it once for each. `customer` when not given |
| `-endpoint` | the station's channel endpoint, at most 255 bytes |
| `-door` | the station's door terms, hex |
| `-as` | the station's AS number. It goes with `-evidence` |
| `-evidence-kind` | 2, a registry attestation, or 3, a route origin authorization |
| `-evidence` | the evidence, a file of bytes or hex, 1 to 4096 bytes |

Only the topic's owner signs under it: with `-host`, a home that is not
the owner is refused before a stamp is used (`wrong_signer`). The record
lives 24 hours unless `-lifetime` says otherwise.

### Lifetimes, sequences and reissue

| Point | Rule |
|---|---|
| Lifetime | 24 hours for a network record, a grant, a peering record and a transit record; 1 hour for a route record. `-lifetime` sets another |
| Sequence | one above the highest the home holds and the hosts hold for the record's name. `-sequence` sets another, at most 2^62: a higher one leaves no room for the records that follow, and the command says so |
| Reissue | the same command again. It signs the same record under the next sequence, with a new expiry |
| `-renew` | issues only when the record in force has passed half its life, and does nothing before. A timer runs the same command with `-renew` as often as it likes |
| `-renew` on a withdrawn name | issues nothing and fails with exit code 1: a timer never undoes a withdrawal. To issue a withdrawn name again, run the command without `-renew` |
| Withdrawal | the record the hosts hold, signed again under the next sequence with an expiry that has already passed. A holder keeps the sequence and nothing stays in force under the name |
| `-out` | also writes the record's carrier to a file. With no `-host`, the record is only written |

### A host that did not take a record

A record is signed once and sent to every host named. When some hosts take
it and others do not, the command fails, names each host that did not, and
prints the `submit` command that sends the same carrier to them again. The
carrier is in the `-out` file, or else in the home as
`unsent-<kind>-<sequence>-<stamp>.carrier`.

```sh
bvpc submit -topic tm_pt_<sheet txid>_1 -in grant.carrier -host https://overlay-b.example
```

`submit` signs nothing, uses no stamp and opens no home. The host makes
its own checks; `verify -in` makes them first for whoever wants that.

Before a stamp is used, the command holds the record to the checks a
holder makes: a grant from a home that is not the owner's, a sequence
below the one held and a different record under a sequence held are
refused with the holder's reason.

## show

```sh
bvpc show $NET
```

It prints the network's id, owner and carry name; the records in force,
with each grant's site and each peering record's import and export lists;
routes waiting for their authority; withdrawn and expired names; each
host's count of records and refusals, with a host whose answer stopped
early marked as incomplete; conflicts, which are two different records two
hosts answer under one name and one sequence; and, for each host, every
name it lacks or holds at a lower sequence than another host.

## verify

```sh
bvpc verify $NET                         # every host's answers
bvpc verify -topic ... -topic-proof net.proof -headers headers.txt -in a.carrier -in b.carrier
```

`verify` runs `vrec.CheckCarrier`, the check a host and a gateway make. It
takes files in the order given, as a holder would receive them, and keeps
what a holder keeps. Each carrier is printed as `good` or as `refused`
with its reason, and the exit code is 1 when any is refused.

Each host is asked alone, then the hosts are held against each other. The
exit code is 1 for any of these:

| Line | Case |
|---|---|
| `refused` | a host does not answer, its answer stops early, or it answers a record the check refuses |
| `conflict` | two hosts answer different records under one name and one sequence |
| `behind` | a host lacks a name another host holds, or holds it at a lower sequence. A host with no record of the network is behind on every name |

| Reason | Case |
|---|---|
| `stamp_...`, `unavailable` | the stamp does not pass on its sheet, or the headers do not hold the sheet's block |
| `form`, `unknown_kind`, `invalid_field` | the envelope or the record does not parse |
| `signer_mismatch`, `bad_signature` | the signer is not the stamp's identity; the signature is not the signer's |
| `other_network` | another network's record |
| `wrong_signer`, `not_owner` | the signer may not sign this kind; the owner is not proven |
| `lower_sequence`, `different_record` | a rollback; a second record under a sequence held |
| `no_authority`, `no_peering` | a route outside its gateway's grant; a route by peering the peering records do not bear out |
| `not_exported` | a route by peering for a prefix the peer's record does not export |
| `wrong_site` | a route that names a site its gateway's grant does not |

A refusal that time or another record may lift is marked `not yet`: a
route with no grant to its gateway held is one. A route whose grant is held
and no longer live is good and marked as waiting.

`verify` checks one network's records. It holds no record of a peer
network, so a route by peering is good and marked as waiting.

## export static

```sh
bvpc export static -home /srv/homes/owner $NET -out network.grants
```

It writes bgateway's static file (envelope kind 1 around a table) from the
grants in force and the routes a gateway may use. The owner runs it: a
gateway takes a static file only when the network's owner signed it, so
the command signs the table with the owner's home and refuses any other
home. The route records inside were each signed by their gateway and
checked from the hosts; in the file they stand under the owner's
signature.

| Point | Rule |
|---|---|
| Grants and routes | byte for byte the records' own bodies |
| Left out, and named on standard error | a route by peering, and a route of a gateway whose grant has the role border: a static file's reader refuses both |
| Sequence | one above the last this home signed for the network; `-sequence` sets another, at most 2^62. It is stored only once the file is in place |
| Lifetime | 24 hours; `-lifetime` sets another |
| The file | written whole or not at all: a failed export leaves the file that was there |

## A whole view for an export

A file made from part of the records, or from older ones, brings back what
the owner withdrew. So both exports refuse, with exit code 1 and the
cause, unless the view is whole:

| Case | Refused |
|---|---|
| Fewer than two `-host` | yes, as a command line the command does not read (exit code 2) |
| A host that does not answer, or whose answer stops early | yes |
| Two hosts that answer different records under one name and one sequence | yes |
| `export static`: the home signed a higher sequence for a grant than the hosts hold | yes, with `-partial` too. Send the newer record to the hosts first (`submit`) |

`-partial` exports anyway from one host, a host with an error or a
conflict, and prints a warning on standard error for each cause.

`bgw-site grants verify` passes the file. `make bgw-verify
BGATEWAY=<a bgateway checkout>` builds that binary and runs it on an
exported file.

## export assertions

```sh
bvpc export assertions $NET -out network.slurm.json
```

It writes an RFC 8416 file: one prefix assertion (`asn`, `prefix`,
`maxPrefixLength`, `comment`) for each prefix of each grant in force that
carries an AS number, with empty filter lists and an empty BGPsec list.
An assertion must carry an AS number, so a grant without one is left out
and named on standard error. A withdrawn or expired grant leaves at the
next export.

Use one file, and one cache endpoint, for each network: an assertion
validates any route that matches it, in whatever table the route sits.

[stock-routers.md](stock-routers.md) describes the cache and the router
that read this file.

## export bgp

```sh
bvpc export bgp $NET -as 65536 -out bvpc-export.conf VALIDATORS
```

It writes the file a border's FRR applies (`vtysh -f`): a prefix list of
the prefixes of each grant in force by evidence kind 2 whose AS number is
`-as` and whose evidence every validator named accepts, outside
`fc00::/7`, `fe80::/10` and `ff00::/8`, and a `network` statement for
each. A grant left out is named on standard error with its reason.
`-member KEY` reads only that member's grant; `-list` names the prefix
list (`bvpc-export`). The validator flags are those of `evidence check`,
and at least one is required. [border.md](border.md) describes the rules,
the file, the border's own configuration and the rig.

## bvpc-engine

`engine/cmd/bvpc-engine` is the Go overlay host with the engine's standard
modules and the bvpc module compiled in. Its command line and settings are
overlay-engine's; `OVERLAY_MODULES` names `bvpc` to mount the module.
[module.md](module.md) lists the module's settings.

```sh
OVERLAY_MODULES=bvpc OVERLAY_TOPICS=tm_bvpc_<56 hex> \
BVPC_NETWORKS=tm_pt_<sheet txid>_1=/etc/bvpc/net.proof BVPC_STATE_DIR=/var/lib/bvpc bvpc-engine
```

## Tests

| Test | What it shows |
|---|---|
| `internal/vcli` | each record as built and each refusal; the peering clash; the site a route takes from its grant; the export list; the period's bound; withdrawal; the assertion file's exact members; the static table's bytes against the independent vector; `verify` refusing each bad case by its reason; `sheet mint` on a local chain. Against made-up hosts that judge nothing: an export refusing a view that is not whole, `-partial`, the clash rule both ways, `-renew`, `verify` on hosts that are behind, incomplete, in conflict or serving a forged record, no stamp used for a route no host would keep, `submit` and the resend message |
| `vlook` (`live_test.go`) | a view gives out no grant past its expiry and no route that waits |
| `vrec` (`table_test.go`) | the table writer against the Python generator's table, and against bgateway's own static file vector, byte for byte |
| `engine` (`TestPeering`) | two networks on two overlay hosts and the command alone: a route for a peer waits before the peer's record, is refused while the peer exports nothing or another prefix, and is signed once the peer's record, read through the lookup, opens it |
| `engine` (`TestCommand`) | two overlay hosts and the command alone: create a network, grant two gateways, publish two routes, show, verify, export, withdraw, show again. `TestRouteBeforeGrant`: a host without the grant defers a route, and takes it once `submit` brings the grant |
| `engine` (`TestRouters`, only with `BVPC_ROUTERS=1`) | the stock router rig of [stock-routers.md](stock-routers.md): FRR and StayRTR in network namespaces, fed from `export assertions` |
| `engine` (`TestBorder`, only with `BVPC_BORDER=1`) | the border rig of [border.md](border.md): FRR announcing what `export bgp` lets it to an upstream that validates origin with Routinator against the lab trust anchor |
