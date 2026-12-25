# The overlay module

An overlay host that mounts this module carries a network's control topic
and answers for its records. This page covers the carrier a record travels
in, the one check every holder makes, what the host keeps, the six lookup
questions, the client, the settings, and the metrics.

Nothing here is frozen. Every identifier may change until a record is
first published under it.

| Package | What it is |
|---|---|
| `vrec` | the carrier profile, the carry name, and `CheckCarrier`: the whole check of one record as it travels |
| `vmod` | the module: a topic manager for each control topic, the index, the lookup service `ls_bvpc`, the terms route |
| `vlook` | the lookup's questions and a client that asks several hosts |
| `engine` | a Go module of its own that registers `vmod` in the Go overlay engine, with the integration test |

## The carrier

A record travels as the payload of a carrier: a transaction that can never
be mined, that spends one stamp of its signer, and whose one output holds
the signed envelope. The stamp proof is Atomic BEEF with the carrier, the
stamp's sheet and the sheet's Merkle path.

| Identifier | Value (provisional) |
|---|---|
| Protocol | `[1, "ip gateway"]` |
| Key id of the carrier's record output | `record` |
| Key id of a record stamp | `stamp`, made out to no door |
| Stamp tag | `gw` `0x05` |
| Bound of a stamp proof | 131,328 bytes (`vrec.MaxProof`) |
| Carry name of a control topic | `tm_bvpc_` and the first 56 hex characters of the network's TopicID (`vrec.CarryName`), 64 bytes |
| Lookup service | `ls_bvpc` |

The identity a carrier names is its envelope's signer, so a carrier passes
only on a stamp of the signer's own. `vrec.Mint` makes a stamp proof from
a signed envelope and a sheet.

## One check

`vrec.CheckCarrier` is the check an overlay host makes before it admits a
record and the check a client makes of every carrier a host answers. It
runs in this order and stops at the first failure.

| Step | Check | Refused as |
|---|---|---|
| 1 | the stamp proof parses within bounds and passes on its sheet, by bcommon `postage` under the holder's own policy | `stamp_decode`, `stamp_mineable`, `stamp_unlocking`, `stamp_sig`, `stamp_unbound`, `stamp_value`, `stamp_replay`, `stamp_fork`, `stamp_bump`, `stamp_stale`, `stamp_retracted`; `unavailable` when the header source cannot answer |
| 2 | the envelope parses and its kind is known | `form`, `unknown_kind` |
| 3 | the envelope's signer is the identity the record output and the stamp derive from | `signer_mismatch` |
| 4 | the signature is the signer's | `bad_signature` |
| 5 | the record parses and names this network | `invalid_field`, `other_network` |
| 6 | the signer may sign this kind; a transit record's signer is the station it names | `wrong_signer` |
| 7 | the owner is the identity the data topic's ownership proof names (`vrec.ProveOwner`, bcommon `postage` `ProveTopic`) | `not_owner` |
| 8 | the sequence is not below the one held, and the record is the same if the sequence is | `lower_sequence`, `different_record` |
| 9 | a route by a grant lies inside its gateway's live grant | `no_authority` |
| 9 | and that grant, when by evidence kind 2 or 3, is accepted by the holder's evidence checker, the validators `BVPC_EVIDENCE_*` names ([evidence.md](evidence.md#holders-an-overlay-host-and-a-gateway)). With none named, such a route is refused, never taken | `evidence_rsc` |
| 10 | a route by peering has both peering records and a border grant, and lies inside this network's import list | `no_peering` |
| 11 | a route by peering lies inside the peer's export list. A peer that exports nothing fails it | `not_exported` |
| 12 | a route names the site its gateway's grant names, or neither names one | `wrong_site` |

Steps 2 to 6 and 8 are `vrec.Check`, and steps 9 to 12 are
`vrec.Authorized`. Every refusal is a `*vrec.Refusal` with its reason.
`NotYet` marks a refusal that time or another record may lift:
`unavailable`, `stamp_bump`, `stamp_stale`, `not_owner` when headers have
not reached the proof, and `no_authority` or `no_peering` when the grant
or the peering record is not held.

A carrier whose envelope does not parse names no identity, so the stamp
cannot be checked. It is refused by the envelope's reason, `form` or
`unknown_kind`.

A route record is admitted only by what the owner signed. The holder
looks for the gateway's grant in this network and, for a route by
peering, this network's peering record for that peer as well.

| The grant (and the peering record) | The route |
|---|---|
| held, live, and covering the route | admitted, in force |
| held, expired or withdrawn | admitted, shown as waiting (`vrec.Pending`), decided again at each answer |
| held, live, and not covering the route | refused for good (`no_authority`, `no_peering`, `not_exported`, `wrong_site`) |
| not held | not kept, whatever the route's sequence or expiry. Refused as not yet (`no_authority`, `no_peering`; HTTP 503), so the sender sends the same carrier again once its grant is on the host |

The last row is decided first, before the stamp or any header is looked
at: a route of a key the owner never named costs the holder one decode and
one lookup. A route that has expired is a withdrawal and needs only its
grant held. The record already held for a name, sent again after the host
dropped its carrier, passes the same check as a new route.

So the names a host keeps for a network are bounded by what the owner
signed: a key the owner never granted leaves nothing on the host.

## What the host keeps

| Rule | How |
|---|---|
| One record a name | the index keeps, for each name, the record with the highest sequence it took, with its sequence and hash |
| A lower sequence, or a different record under the held sequence | refused |
| The same record on another carrier | changes nothing and uses no stamp, unless the host no longer holds the record's carrier: then the new carrier is stored |
| The same carrier again | admitted again and changes nothing (`kind="held"`, `decision="same"`) |
| A carrier of another network | refused by the index as well as by the check (`other_network`) |
| A replaced or refused record | its carrier is deleted from the host's storage |
| A withdrawal (a higher sequence that has already expired) | the name keeps its sequence; the record is in no answer but the answer to changes |
| An expired record | leaves every answer; its name keeps its sequence |
| A sweep, at start and every hour | a record that expired, or was taken as a withdrawal, more than 24 hours ago (`vmod.KeepExpired`) is dropped and its carrier deleted from storage. The name stays as a floor: its sequence and hash, and no record |
| A stamp | used once at a host. While a carrier is checked its stamp is reserved in memory for that carrier, and a submission gives up only a reservation it made itself. The reservation ends when the carrier is stored, when the index refuses it, or after one minute (`vmod.ReserveFor`) if the host never stores it; a carrier stored after another took its stamp is left out. It is written as used only after the host has stored the carrier, and storing the same carrier twice changes nothing. So a crash between the two leaves a carrier that can be sent again, never a good carrier refused as `stamp_replay` |
| A restart | the index is rebuilt from the journal; a carrier the host's storage holds and the journal lacks is indexed again |

The state directory holds two files:

| File | Holds |
|---|---|
| `bvpc-v1.jsonl` | the journal: a first line with the host identifier, then one line a change (the mark, the carrier's txid, the envelope), synced line by line. It is written again with one line a name (the record in force, or the floor) at start and when it holds more than two lines a name and 1,024 (`vmod.CompactSlack`) |
| `bvpc-stamps.log` | the record of stamps used (bcommon `postage` log), only ever appended to |

What still grows: one floor for every name the host ever kept, which is at
most what the owner signed, and one line for every stamp used. Records,
carriers and journal lines of replaced and expired records do not.

A last journal line cut short by a crash is cut off at start. Any other
line that does not parse stops the start.

The owner of a network is proven from headers at mount, from the
ownership proof the host's settings name, within 5 seconds, and kept for
the life of the process. A proof that fails is logged, and proven again
when the next record arrives. Admissions to one network run one at a time;
networks do not wait for each other.

## Transit topics

A transit operator's topic is carried as a network is: an entry of
`BVPC_NETWORKS` with the topic's ownership proof. Its owner is the transit
station, which signs its transit record there. The host keeps it under
the topic and the station, as the network's owner's records are kept, and
answers it to the `transit` question.

## The lookup

`ls_bvpc` answers six questions. A question is a JSON object.

| `q` | Answer | Members |
|---|---|---|
| `network` | the network record in force | `network` |
| `records` | every record in force | `network`, `after`, `host`, `cursor`, `limit` |
| `gateway` | the grant and the route records in force for one gateway key | `network`, `gateway`, `after`, `host`, `cursor`, `limit` |
| `changes` | the records marked after a mark, withdrawals included | `network`, `after`, `host`, `cursor`, `limit` |
| `peering` | the one peering record the network's owner signed about the network `peer`, or its withdrawal | `network`, `peer`, `limit` |
| `transit` | the one transit record of the station `station` under the transit topic `network`, or its withdrawal | `network`, `station`, `limit` |

`network` and `peer` are TopicIDs as 64 lowercase hex characters and
`gateway` and `station` keys as 66. A sender asks `transit` for the
station a via locator names. In `peering`, `network` is the network whose owner
signed the record and `peer` the network the record is about, and the two
differ. A gateway asks it of the hosts that carry its peer's network: a
route by peering needs the peer's record, which travels on the peer's
control topic. An unknown member, an unknown question and a network the host does
not carry are refused.

An answer is an output list. Each output is a carrier with its sheet, as
Atomic BEEF, and a context:

| Context member | Meaning |
|---|---|
| `mark` | the host's count of changes when it took this record |
| `host` | the identifier of the state the mark was counted in |
| `waiting` | a route record whose grant or peering record the host holds and is not live. A hint: the asker decides for itself |
| `withdrawn` | a record that withdrew its name (`changes`, `peering` and `transit` only) |
| `more` | on the last output: the answer was cut at a bound |
| `next` | on the last output: the cursor to ask again with |
| `top` | on the last output: the host's mark when the read began |

Outputs come in four classes, each in mark order: the network record,
grants, peering records and transit records; then routes in force; then waiting routes;
then withdrawals. So an asker holds a route's authority before the route.
A question reads only its own network's lists, and `limit` applies before
anything is sorted.

One answer holds at most `limit` records (256 when not given, 1,024 at
most) and at most 4 MiB of BEEF, and at least one record. To page, ask
again with `cursor` set to the last `next` and `host` to its identifier.
`after` holds through every page. A host that is sent another identifier
than its own answers from the beginning, so a host that lost its state is
read again in full. A route that starts or stops waiting between two pages
may be answered twice or left out of that read.

A read answers nothing marked after its `top`, on any page. So a record
that arrives or changes while a read is paged is left out of it, and
`changes` with `after` set to `top` gives it. The client reads on from
`top`, not from the highest mark it was answered.

Every question is free. The terms route is mounted with every class free,
so a host can price a class later on the same interface.

## The client

`vlook.Client` asks only the hosts its caller names.

| Call | What it does |
|---|---|
| `Ask` | one host, one question, one answer, unchecked but bounded |
| `Pages` | one host, one question, each page handed over as it arrives |
| `All` | one host, one question, every page in one list |
| `Collect` | every host named, all the records of one network, checked |
| `PeerRecord` | every host named, the one peering record a peer network's owner signed about the caller's network, checked |
| `TransitRecord` | every host named, the one transit record of a station under a transit topic, checked under the topic's owner |

The client reads no answer past `vlook.MaxBody` (about 17.5 MiB, the
widest form of a 4 MiB answer) and refuses an answer with more records
than the limit, a proof over `vrec.MaxProof`, or more than 4 MiB of
proofs. It asks one host at most 64 pages a question (`Client.MaxPages`).
A host that fails after its first page, breaks a bound or goes past the
page bound gives an incomplete answer (`vlook.ErrIncomplete`): what was
checked before that is kept, and `Collect` reports the host as incomplete
(`HostReport.Incomplete`) and goes on with the other hosts. An incomplete
host's last mark is not to be used for a later read.

`Collect` proves the owner from the caller's ownership proof, asks each
host for the changes from the beginning, and runs `vrec.CheckCarrier` on
every carrier of a page as the page arrives, against the caller's own
headers. A route that arrives before its grant is checked again when
every host has answered. For each name it keeps the
highest sequence any host gave. A withdrawal one host holds withdraws the
name even when another host still serves the older record. A host that
does not answer is reported and skipped; no host answering is an error.
Routes are judged against the grants and peering records of the finished
view (`View.Routes` gives the ones a gateway may use). The caller's own
sequences (`Request.Held`) refuse a record that was rolled back.

`PeerRecord` proves the peer network's owner from that network's own
ownership proof, asks each host the `peering` question, and runs
`vrec.CheckCarrier` on what it is given under the peer's network and
owner. It keeps the highest sequence any host gave and hands the record
back as it stands: in force, expired or withdrawn. A host that answers
any other record gives nothing. The caller files a live record in
`vrec.State.Peerings`, or passes it to `Collect` in `Request.Peerings`.

Two different records under one name and one sequence can only come from
their signer, which signed both, and a host keeps the first it took. So
two hosts may answer differently. The client keeps the one it saw first
and reports the other in `View.Conflicts`, with the host that gave it.

The client keeps no record of stamps used. It checks that each carrier
spends a real stamp of its signer, not that the stamp was used once. So a
signer can put one stamp under different carriers at different hosts, and
a client accepts each. A stamp bounds what one host stores, and every
host enforces that; it does not bound what a client is given across
hosts. The page and byte bounds do.

`TransitRecord` does what `PeerRecord` does for the `transit` question:
it proves the transit topic's owner from its ownership proof, asks each
host, checks what it is given, keeps the highest sequence and hands the
record back in force, expired or withdrawn. `View.Transits` gives the
transit records in force of a topic read with `Collect`.

## Settings

| Setting | Meaning |
|---|---|
| `BVPC_NETWORKS` | required: a comma-separated list of `<data topic name>=<absolute path of its ownership proof>` |
| `BVPC_STATE_DIR` | required: an absolute directory on local disk, kept for the host's life |
| `BVPC_HEADERS_URL` | the header source; the host's `OVERLAY_CHAIN_TRACKER_URL` when that is a native source |
| `BVPC_MIN_STAMP_SAT` | the least face value of a record's stamp, 1 when not set |
| `BVPC_LISTEN` | `host:port` of the terms route; none when not set |
| `BVPC_PAYEE_KEY` | the terms route's key, 64 hex characters, for authenticated sessions |
| `BVPC_EVIDENCE_*` | the RPKI validators that check a grant by evidence kind 2 ([evidence.md](evidence.md#holders-an-overlay-host-and-a-gateway)); none: every route under such a grant is refused, and the start logs a warning, as it does for one |

`OVERLAY_TOPICS` names each network's carry name. A `tm_bvpc_` topic there
that no configured network is carried under stops the start.

## Metrics

| Metric | Labels | Counts |
|---|---|---|
| `bvpc_refused_total` | `reason` | carriers refused, one series a reason, each preset at zero |
| `bvpc_admitted_total` | `kind`, `decision` | carriers that passed: `take`, `same`, `withdraw`; `kind` is `grant`, `route`, `network`, `peering` or `transit`, and `kind="held"` is a carrier the host already holds |
| `bvpc_dropped_total` | `why` | carriers that left storage: `replaced`, `refused`, `evicted`, `expired` |
| `bvpc_journal_lines_total` | | journal lines written |
| `bvpc_networks`, `bvpc_names`, `bvpc_stored`, `bvpc_records` | | networks carried, names kept (floors included), records stored, records in force |

## Tests

```sh
make test       # both Go modules
make test-race
```

`engine/engine_test.go` runs the module in the whole overlay host
(overlay-engine `pkg/hosttest`): submit, look up, restart, look up again,
each bad record under its own counter, a route sent before its grant,
and two hosts asked by one client.
