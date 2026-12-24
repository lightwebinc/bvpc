# The overlay module

An overlay host that mounts this module carries a network's control topic
and answers for its records. This page covers the carrier a record travels
in, the one check every holder makes, what the host keeps, the four lookup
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
| Protocol | `[1, "bgateway"]` |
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
| 6 | the signer may sign this kind | `wrong_signer` |
| 7 | the owner is the identity the data topic's ownership proof names (`vrec.ProveOwner`, bcommon `postage` `ProveTopic`) | `not_owner` |
| 8 | the sequence is not below the one held, and the record is the same if the sequence is | `lower_sequence`, `different_record` |
| 9 | a route by a grant lies inside its gateway's live grant | `no_authority` |
| 10 | a route by peering has both peering records and a border grant | `no_peering` |

Steps 2 to 6 and 8 are `vrec.Check`, and steps 9 and 10 are
`vrec.Authorized`. Every refusal is a `*vrec.Refusal` with its reason.
`NotYet` marks a refusal that time or another record may lift:
`unavailable`, `stamp_bump`, `stamp_stale`, `not_owner` when headers have
not reached the proof, `no_authority` and `no_peering`.

A carrier whose envelope does not parse names no identity, so the stamp
cannot be checked. It is refused by the envelope's reason, `form` or
`unknown_kind`.

A route record whose grant, or whose peering records, are not held and
live is taken and marked waiting (`vrec.Pending`). A route whose
authority is held and does not cover it is refused.

## What the host keeps

| Rule | How |
|---|---|
| One record a name | the index keeps, for each name, the record with the highest sequence it took, with its sequence and hash |
| A lower sequence, or a different record under the held sequence | refused |
| The same record on another carrier | changes nothing and uses no stamp |
| A replaced record | its carrier is deleted from the host's storage when the storage can delete |
| A withdrawal (a higher sequence that has already expired) | the name keeps its sequence; the record is in no answer but the answer to changes |
| An expired record | leaves every answer; its name keeps its sequence |
| A stamp | used once at a host. It is recorded as used only when the whole check has passed, so a carrier refused for now can be sent again |
| A restart | the index is rebuilt from the journal; a carrier the host's storage holds and the journal lacks is indexed again |

The state directory holds two files, both only ever appended to:

| File | Holds |
|---|---|
| `bvpc-v1.jsonl` | the journal: a first line with the host identifier, then one line a change (the mark, the carrier's txid, the envelope), synced line by line |
| `bvpc-stamps.log` | the record of stamps used (bcommon `postage` log) |

A last journal line cut short by a crash is cut off at start. Any other
line that does not parse stops the start.

The owner of a network is proven from headers when the first record
arrives, from the ownership proof the host's settings name, and kept for
the life of the process.

## The lookup

`ls_bvpc` answers four questions. A question is a JSON object.

| `q` | Answer | Members |
|---|---|---|
| `network` | the network record in force | `network` |
| `records` | every record in force | `network`, `after`, `host`, `limit` |
| `gateway` | the grant and the route records in force for one gateway key | `network`, `gateway`, `after`, `host`, `limit` |
| `changes` | the records marked after a mark, withdrawals included | `network`, `after`, `host`, `limit` |

`network` is a TopicID as 64 lowercase hex characters and `gateway` a key
as 66. An unknown member, an unknown question and a network the host does
not carry are refused.

An answer is an output list. Each output is a carrier with its sheet, as
Atomic BEEF, and a context:

| Context member | Meaning |
|---|---|
| `mark` | the host's count of changes when it took this record |
| `host` | the identifier of the state the mark was counted in |
| `waiting` | a route record whose authority the host does not hold. A hint: the asker decides for itself |
| `withdrawn` | a record that withdrew its name (`changes` only) |
| `more` | on the last output: the answer was cut at a bound |

Outputs come in mark order. One answer holds at most `limit` records
(256 when not given, 1,024 at most) and at most 4 MiB of BEEF, and at
least one record. To page, ask again with `after` set to the last mark and
`host` to its identifier. A host that is sent another identifier than its
own answers from the beginning, so a host that lost its state is read
again in full.

Every question is free. The terms route is mounted with every class free,
so a host can price a class later on the same interface.

## The client

`vlook.Client` asks only the hosts its caller names.

| Call | What it does |
|---|---|
| `Ask` | one host, one question, one answer, unchecked |
| `All` | one host, one question, every page |
| `Collect` | every host named, all the records of one network, checked |

`Collect` proves the owner from the caller's ownership proof, asks each
host for the changes from the beginning, and runs `vrec.CheckCarrier` on
every carrier against the caller's own headers. For each name it keeps the
highest sequence any host gave. A withdrawal one host holds withdraws the
name even when another host still serves the older record. A host that
does not answer is reported and skipped; no host answering is an error.
Routes are judged against the grants and peering records of the finished
view (`View.Routes` gives the ones a gateway may use). The caller's own
sequences (`Request.Held`) refuse a record that was rolled back.

## Settings

| Setting | Meaning |
|---|---|
| `BVPC_NETWORKS` | required: a comma-separated list of `<data topic name>=<absolute path of its ownership proof>` |
| `BVPC_STATE_DIR` | required: an absolute directory on local disk, kept for the host's life |
| `BVPC_HEADERS_URL` | the header source; the host's `OVERLAY_CHAIN_TRACKER_URL` when that is a native source |
| `BVPC_MIN_STAMP_SAT` | the least face value of a record's stamp, 1 when not set |
| `BVPC_LISTEN` | `host:port` of the terms route; none when not set |
| `BVPC_PAYEE_KEY` | the terms route's key, 64 hex characters, for authenticated sessions |

`OVERLAY_TOPICS` names each network's carry name. A `tm_bvpc_` topic there
that no configured network is carried under stops the start.

## Metrics

| Metric | Labels | Counts |
|---|---|---|
| `bvpc_refused_total` | `reason` | carriers refused, one series a reason, each preset at zero |
| `bvpc_admitted_total` | `kind`, `decision` | carriers that passed: `take`, `same`, `withdraw` |
| `bvpc_dropped_total` | `why` | carriers that left storage: `replaced`, `refused`, `evicted` |
| `bvpc_journal_lines_total` | | journal lines written |
| `bvpc_networks`, `bvpc_names`, `bvpc_records` | | networks carried, names kept, records in force |

## Tests

```sh
make test       # both Go modules
make test-race
```

`engine/engine_test.go` runs the module in the whole overlay host
(overlay-engine `pkg/hosttest`): submit, look up, restart, look up again,
each bad record under its own counter, a waiting route, and two hosts
asked by one client.
