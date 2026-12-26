# The records

Package `vrec` holds the four signed records of a virtual network, the
transit record of a station that carries between networks, and the
envelope each one travels in. This page gives every field with its number
and its ranges, the rules for naming and replacing a record, the checks a
holder makes, the sizes, and the vectors.

Nothing here is frozen. Every identifier may change until a record is
first published under it.

## The records

| Record | Envelope kind | Magic | Signed by | Says |
|---|---|---|---|---|
| Member grant | 2 | `gwg` `0x01` | the network's owner | a member key may use given prefixes, and which site its gateway belongs to |
| Route record | 3 | `gwo` `0x01` | the gateway it names | where that gateway's prefixes live |
| Network record | 4 | `gwn` `0x01` | the network's owner | what every gateway of the network agrees on |
| Peering record | 5 | `gwp` `0x01` | the network's owner | which prefixes the network accepts from another, which of its own it opens to it, and through which gateways |
| Transit record | 6 | `gws` `0x01` | the transit station it names | where a station that carries other networks' batches is reached, the relations it offers, its terms |

The envelope, the grant and the route record are the ones of bgateway's
static file. A grant or a route record written by this package has the
same bytes it has inside that file's table. Envelope kind 1 is the static
file's table, which this package does not read; its magic is `gwt`
`0x01`, so the transit record takes `gws`.

## Encoding

Every record is a deterministic CBOR map with unsigned integer keys
(RFC 8949 section 4.2.1), read with bcommon `cbor` and `record`.

| Rule | Effect |
|---|---|
| One encoding | Anything that is not the exact deterministic encoding of what it decodes to is refused: indefinite lengths, tags, floats, longer-than-needed heads, keys out of order, duplicate keys, trailing bytes |
| Bounds first | The size of the whole record is checked before anything is decoded, and every list and byte string is held to its bound before anything is made from it |
| Unknown keys | In a record and in the maps inside it, a key above the last one listed and below 64 is kept, ignored, and written back. A key of 64 or above refuses the record |
| Kept values | Only the keys of a record's own maps are held to that rule. The value kept under an unknown key is opaque: whatever it holds, keys of 64 and above included, it is written back as read |
| The envelope | Takes its five keys and no other |
| Lists | In ascending order of their elements' encodings, with no element twice, so one set has one encoding. The writer sorts; the reader refuses any other order |
| Numbered fields | Kind, role, family and transport are one byte each: 0 and 255 reserved and refused, 1 to 127 assigned, 128 to 191 first come first served, 192 to 254 private or experimental. A role, evidence kind or transport in range that a reader does not know is kept, and the entry it marks grants or reaches nothing |

A body is at most 65,536 bytes, and an envelope at most 65,792.

## Envelope

| Key | Field | Form |
|---|---|---|
| 0 | magic | `gwf` `0x01` |
| 1 | kind | 2 a grant, 3 a route record, 4 a network record, 5 a peering record, 6 a transit record |
| 2 | body | bytes, 1 to 65,536: the record |
| 3 | signer | 33-byte compressed key, valid |
| 4 | signature | DER, 8 to 72 bytes, low S |

The signature is over SHA-256 of the envelope magic, the kind as two bytes
big-endian, and the body. The key is the signer's child key for protocol
`[1, "ip gateway"]`, key id `grants`, counterparty anyone (BRC-42, BRC-43),
so anyone computes it from the signer's identity key.

## Member grant

| Key | Field | Form |
|---|---|---|
| 0 | magic | `gwg` `0x01` |
| 1 | network | 32 bytes, the data topic's TopicID |
| 2 | member | 33-byte key, valid |
| 3 | prefixes | list of 1 to 64 prefixes, each with a maximum length; never a default route (`::/0`, `0.0.0.0/0`), and never shorter than /16 for IPv6 or /8 for IPv4. A writer refuses to sign such a grant and a reader refuses it as `ErrField`. A grant cannot cover an allocation wider than these: give its parts, each /16 or /8 or longer |
| 4 | role | 1 gateway, 2 border gateway: a gateway that may also carry between two peered networks |
| 5 | evidence kind | 1 the owner's grant; 2 a binding and its RPKI Signed Checklist; 3 origin validation ([evidence.md](evidence.md)) |
| 6 | evidence | bytes, 0 to 4096; empty for kind 1; for kind 2 the framed binding and RSC; not read for kind 3 |
| 7 | AS number | optional, 32 bits; for kinds 2 and 3 the AS number the evidence binds |
| 8 | expiry | Unix seconds, 1 or more |
| 9 | sequence | 1 or more |
| 10 | site | optional, 1 to 32 bytes: the site the member's gateway belongs to |
| 11 | Internet border | optional, 1 only: the member's gateway is an Internet border of the network, a gateway whose route record may hold the default route `::/0`. A network may mark more than one, for failover. Left out when not set |

A grant gives prefix authority when its role is 1 or 2 and its evidence
kind is 1, or 2 or 3 and the holder's checker accepts its evidence
(`State.Evidence`, package `evidence`, [evidence.md](evidence.md)). A
holder with no checker refuses a grant by kind 2 or 3; none ever takes
one unchecked.

## Binding

The digital object an RSC lists for evidence kind 2, signed by no one;
[evidence.md](evidence.md) has the evidence it travels in and its check.

| Key | Field | Form |
|---|---|---|
| 0 | magic | `gwb` `0x01` |
| 1 | version | 1 |
| 2 | gateway key | 33-byte key, valid |
| 3 | AS number | 1 to 4294967295 |
| 4 | prefixes | list of 1 to 64 prefixes, no maximum length |
| 5 | not-after | Unix seconds, 1 or more |

No other key is read: a binding with one is refused, in the binding or in
a prefix. The version is the binding's seam.

The grant carries the site. A route record names its site in its own key
6, and that value is used only when it is the site of the gateway's
grant:

| The grant | The route record | Result |
|---|---|---|
| names a site | names the same site | passes |
| names a site | names another site, or none | refused (`ErrSite`) |
| names no site | names no site | passes |
| names no site | names a site | refused (`ErrSite`) |

So the owner decides which gateways serve one site, and a member whose
prefixes overlap another's cannot name itself into the other's site. A
grant with no key 10 is a whole grant: its member's routes name no site.
A reader that does not know key 10 keeps it and writes it back, and does
not hold routes to it.

## Route record

| Key | Field | Form |
|---|---|---|
| 0 | magic | `gwo` `0x01` |
| 1 | network | 32 bytes |
| 2 | gateway | 33-byte key, valid |
| 3 | prefixes | list of 1 to 64 prefixes, with no maximum length |
| 4 | locators | list of 1 to 16 |
| 5 | origin AS | optional, 32 bits |
| 6 | site | optional, 1 to 32 bytes: gateways with the same value serve one site. It must be the site of the gateway's grant (key 10 there) |
| 7 | preference | 32 bits, higher wins; 100 when the writer has no reason to choose |
| 8 | tags | list of 0 to 32, each 1 to 32 bytes |
| 9 | authority | list of 1 to 8, each a map: 1 evidence kind, 2 evidence bytes (0 to 4096) |
| 10 | terms | optional map: 1 door terms (bytes, 0 to 1024), 2 channel endpoint (text, at most 255 bytes) |
| 11 | expiry | Unix seconds, 1 or more |
| 12 | sequence | 1 or more |

The layout allows up to 8 authorities, as the static file reads it. A
route record that travels alone in an envelope shows exactly one:

| Authority kind | Evidence bytes | Meaning |
|---|---|---|
| 1 | none | the gateway's own prefixes, by the owner's grant; beside them, the default route `::/0` when the grant marks the gateway as an Internet border (key 11). `0.0.0.0/0` is never taken: IPv4 is never exported |
| 4 | 32 bytes: the peer network's TopicID | a peer's prefixes, by the two peering records. Only a border gateway publishes it |
| any other | | refused in a record that travels alone |

So a gateway has one route record of its own, and one for each peer its
network's owner has named in a peering record. A route record by peering
whose peer this network holds no peering record for is refused, so a
gateway cannot make names for peers of its own choosing.

A border gateway publishes its own prefixes and a peer's in separate
records. It needs both a grant with the role border and the peering
records: the grant makes it a member of the network, and the peering
records give it the peer's prefixes.

## Network record

| Key | Field | Form |
|---|---|---|
| 0 | magic | `gwn` `0x01` |
| 1 | network | 32 bytes, the data topic's TopicID |
| 2 | control topic | text, 72 to 81 bytes: the provable topic's name, `tm_pt_`, 64 lowercase hex characters, `_`, and a counter in decimal with no leading zero, at most 4294967295 |
| 3 | group | a map with no magic: 1 hall (text, 12 to 42 bytes, lowercase letters and underscores), 2 origin (36 bytes: a transaction id and an output index), 3 group id (16 bytes) |
| 4 | inner size limit | 1280 to 9000 |
| 5 | period | seconds, 1 to 86400 (24 hours): how often keys are offered and sending keys step |
| 6 | clear topic | 0 never, 1 allowed |
| 7 | prefix derivation | 0 none, or a version, at most 255 |
| 8 | expiry | Unix seconds, 1 or more |
| 9 | sequence | 1 or more |
| 10 | space | optional: the network's address space, a set of prefixes with no maximum length, never a default route. Absent declares none |

The space is what the network calls its own, whether or not a grant holds
it now. A gateway treats an address inside it as the network's: with no
live grant or route it has no path, and it is never sent to the default
route or taken from the Internet border. A network that declares no
space has no Internet border. When a network record in force declares a
space, `Authorized` takes a route by a grant only for prefixes inside it.

The group is named by the three values borg names a group by. This
package holds the hall to its length and its alphabet only; the rest of
its form is borg's rule, which this package does not build on. Whether the control topic is of the same sheet as the
data topic is checked where the topic proofs are, not here.

## Peering record

| Key | Field | Form |
|---|---|---|
| 0 | magic | `gwp` `0x01` |
| 1 | network | 32 bytes: the network whose owner signs |
| 2 | peer | 32 bytes: the other network's TopicID, not the same as key 1 |
| 3 | import | list of 1 to 64 prefixes of the peer that this network accepts, each with a maximum length |
| 4 | borders | list of 1 to 16 gateway keys, each 33 bytes and valid |
| 5 | expiry | Unix seconds, 1 or more |
| 6 | sequence | 1 or more |
| 7 | export | optional list of 1 to 64 prefixes of this network that the peer may reach, each with a maximum length |

The two lists bound a border in both directions. Take network A, which
signs this record about its peer B:

| List | Holds | Bounds |
|---|---|---|
| import (key 3) | B's prefixes that A accepts | who in B may send into A, and which of B's prefixes a border gateway may publish in A |
| export (key 7) | A's own prefixes that A opens to B | where in A a sender in B may reach |

A destination across a border must be inside the far network's export
list toward this network. The export list is closed by default: a record
with no key 7 opens nothing, and its peer reaches no prefix of the
network. An export list that is given holds at least one prefix. A key 7
with an empty list is refused, so a record that opens nothing has one
encoding.

## Transit record

A transit station forwards batches of other networks between its
neighbors. It holds no network's tables, so its record names no network:
key 1 is the transit operator's own topic, the topic the record travels
on, one topic per operator. The station signs it, and the station is that
topic's owner.

| Key | Field | Form |
|---|---|---|
| 0 | magic | `gws` `0x01` |
| 1 | topic | 32 bytes, the transit topic's TopicID |
| 2 | station | 33-byte key, valid |
| 3 | locators | list of 1 to 16, as a route record's, with no via key |
| 4 | relations | list of 1 to 8 numbered values: 1 customer (carries a neighbor's traffic onward, for pay), 2 peer (carries between the two parties' own customers) |
| 5 | terms | a map: 1 door terms (bytes, 0 to 1024), 2 channel endpoint (text, at most 255 bytes) |
| 6 | AS number | optional, 32 bits |
| 7 | evidence kind | with key 6 only, and then required: 2 a registry attestation or 3 a route origin authorization. 1 and 4 are refused; another value in range is kept and binds nothing |
| 8 | evidence | with key 6 only, and then required: 1 to 4096 bytes |
| 9 | expiry | Unix seconds, 1 or more |
| 10 | sequence | 1 or more |

This package holds the evidence to its kind and length; it does not read
the evidence itself.

## The via locator

A route record names the transit stations its gateway may be reached
through. A via locator is a locator of the route record with key 7: the
station's key. Its address, port, priority and weight are the station's,
weighed against the gateway's direct locators as any other. The
destination chooses its providers, as a customer does.

| Rule | Refused as |
|---|---|
| Key 7 is a valid 33-byte key | bcommon `record` `ErrRange`, `ErrField` |
| A via key is not the route's own gateway | `ErrField` |
| A transit record's locators carry no via key | `ErrField` |

A reader that does not know key 7 keeps it and writes it back, as any
key below 64, so a route record with a via locator has the same bytes in
bgateway's static file. Such a reader uses the locator as a direct one:
it would send to the station's address as if it were the gateway's. A
gateway must handle via locators, or refuse records that carry them,
before it reads records with them.

`Check` cannot tell a transit topic from a network topic: both are a
topic with a proven owner. So a network's owner may post a transit record
naming itself on its own network topic. That record can do little: the
`transit` question asks for one exact pair of topic and station, so a
sender finds it only if it asks that topic for that station, and every
view sorts records by kind (`View.Transits` holds transit records only;
grants, routes and peerings never come from one). It cannot pass for
another station, which must sign its own record on a topic it owns.

A sender sets a hop limit on a batch it sends through transit;
`vrec.DefaultHopLimit` is 4. The hop carrier that carries it is not a
record of this package.

## Crossing a border

A border gateway holds the two records of a pair, each checked under its
own network and owner. For one packet it asks `Crosses(from, to, source,
destination, now)`, where `from` is the record of the network the packet
leaves and `to` the record of the network it enters:

| Order | Check | Refused as |
|---|---|---|
| 1 | both records are given, and each names the other's network as its peer | `ErrPeering` |
| 2 | neither record has expired | `ErrPeering` |
| 3 | the source is inside the import list of `to` (`Peering.AcceptsAddr`) | `ErrPeering` |
| 4 | the destination is inside the export list of `to` (`Peering.ExportsAddr`) | `ErrExport` |

For the other direction the gateway swaps the two records. An address is
inside a list when one of the list's prefixes contains it; the maximum
length bounds route records, not single addresses. An IPv4 address
written as IPv6 is read as IPv4.

## Prefix and locator

Prefix (a map with no magic):

| Key | Field | Form |
|---|---|---|
| 1 | family | 1 IPv4, 2 IPv6 |
| 2 | address | only the bytes the length needs; no bit set past the length; an IPv4-mapped address under family 2 is refused |
| 3 | length | 0 to 32, or 0 to 128 |
| 4 | maximum length | in a grant, an import list and an export list: from the length up to the family's width. Refused in a route record |

Locator (a map with no magic):

| Key | Field | Form |
|---|---|---|
| 1 | family | 1 IPv4, 2 IPv6 |
| 2 | address | 4 or 16 bytes; an IPv4 address written as IPv6 is refused |
| 3 | port | 1 to 65535 |
| 4 | priority | 0 to 255, lower is tried first |
| 5 | weight | 0 to 255 |
| 6 | transport | 1 the link, over TCP |
| 7 | via | optional, 33 bytes: a transit station's key, in a route record only (see the via locator) |

## Names and replacement

One record is in force for a name (`NameOf`).

| Record | Its name |
|---|---|
| Network record | the network |
| Member grant | the network and the member |
| Route record | the network, the gateway, the authority kind (1 or 4) and, for authority kind 4, the peer |
| Peering record | the network and the peer |
| Transit record | the topic and the station |

A holder keeps, for each name, the highest sequence it took and the
SHA-256 of that record's body (`Held`, `Hash`). `Supersedes` decides what
an incoming record does:

| Incoming | Decision |
|---|---|
| a sequence below the one held | refused (`ErrSequence`) |
| the sequence held, another body | refused (`ErrDifferent`) |
| the sequence held, the same body | `Same`: nothing changes |
| a higher sequence, or nothing held, and not expired | `Take`: the record is in force |
| a higher sequence, or nothing held, and already expired | `Withdraw`: the holder keeps the sequence and the hash, and nothing is in force under the name |

A record expires at its expiry, with no slack: it is used up to that
second and not at it. To withdraw a record its signer publishes one of a
higher sequence whose expiry has passed.

## Checks, in order

`Check` takes an envelope and what the holder knows (`State`), and stops
at the first failure. It reads no carrier, stamp or topic proof: the
caller passes the identity the carrier's stamp key derives from (`Stamp`)
and the owner the data topic's proof names (`Owner`).

| Order | Check | Refused as |
|---|---|---|
| 0 | the holder's clock is set: not zero, and after 1970 | `ErrNoClock` |
| 1 | the envelope parses, with no key but its five, and its kind is 2 to 6 | bcommon `record` errors, `ErrCritical`, `ErrField`, `ErrKind` |
| 2 | the signer is `Stamp` | `ErrStamp` |
| 3 | the signature is the signer's | `ErrSignature` |
| 4 | the record parses; a grant of evidence kind 1 carries no evidence bytes; a route record shows one authority, kind 1 or 4, in the form above | bcommon `record` errors, `ErrCritical`, `ErrField` |
| 5 | the record names `State.Network`; for a transit record, `State.Network` is the transit topic | `ErrNetwork` |
| 6 | the signer may sign this kind: `Owner` for a network record, a grant and a peering record; the gateway it names for a route record; for a transit record, `Owner`, which is the station it names | `ErrNoOwner` when no valid owner is given, `ErrSigner` |
| 7 | for a route record by peering: the holder has this network's peering record for that peer, expired or not | `ErrPeering` |
| 8 | the sequence is not below the one held for the name, and the body is the same if the sequence is | `ErrSequence`, `ErrDifferent` |

A record that passes comes back with its name, what to hold for it, and
the decision. `Sign` makes checks 1, 3 and 4 on what it wrote, so it hands
back nothing a reader would refuse on form or signature.

`Authorized` then says whether a route record may be used. A holder keeps
a route record that passes `Check` and uses it only once `Authorized`
passes too, which may be later. It needs the clock as `Check` does, and
it refuses a route record of another network (`ErrNetwork`) and one that
has expired (`ErrAuthority`).

| Authority kind | Passes when | Refused as |
|---|---|---|
| 1 | the grant held for this gateway has not expired, is by evidence kind 1, 2 or 3 with role 1 or 2, and every prefix lies inside one of its prefixes, no longer than that prefix's maximum length. A grant never holds a default route (the decoder refuses one), so `::/0` passes only by the Internet mark: when that grant marks the gateway as an Internet border (key 11). `0.0.0.0/0` never passes | `ErrAuthority` |
| 1 | then, for a grant by kind 2 or 3: `State.Evidence` is set and accepts the grant's evidence ([evidence.md](evidence.md)) | `ErrEvidence` |
| 4 | the grant held for this gateway has not expired and is by evidence kind 1 with role 2; the holder has this network's peering record for the peer and the peer's record for this network, neither expired, both naming this gateway as a border; and every prefix lies inside the import list of this network's record, no longer than its maximum length | `ErrPeering` |
| 4 | no prefix is a default route, whatever the import and export lists hold: only an Internet-marked grant carries one | `ErrPeering` |
| 4 | then: every prefix lies inside the export list of the peer's record, no longer than its maximum length. A peer's record with no export list fails this for every prefix | `ErrExport` |
| 1 | when `State.Space` is set (the space of the network record in force): every prefix other than `::/0` lies inside it | `ErrAuthority` |
| 1 and 4 | last: the route's site is the site of that grant, or neither names one | `ErrSite` |

The holder's grants and peering records are in `State.Grants` and
`State.Peerings`, each a map from a name to the one record in force under
it. A holder files a record there when `Check` says `Take` and removes it
when `Check` says `Withdraw`. `Authorized` looks records up by name and
reads no other, so a record that was replaced authorizes nothing, expired
or not, and all of a route record's prefixes come from one grant. A
record filed under a name that is not its own is not read. A peer's
record must already have passed `Check` under the peer's own network and
owner.

## Sizes

Bytes, for the vectors in `vrec/testdata` (`make sizes`):

| Record | Body | Signed envelope |
|---|---|---|
| Member grant: two prefixes, an AS number, a site | 133 | 255 |
| Member grant to a border gateway: an IPv4 and an IPv6 prefix, no AS number, one kept key | 133 | 254 |
| Route record: one prefix, two locators, two tags, a site, terms | 236 | 357 |
| Route record by peering: one prefix, one locator | 180 | 302 |
| Network record | 213 | 334 |
| Peering record: one imported prefix, one exported prefix, one border gateway | 160 | 281 |
| Peering record with no export list: one imported prefix, one border gateway | 141 | 263 |
| Route record: one prefix, a direct locator and a via locator, a site | 219 | 341 |
| Transit record: two locators, two relations, terms, an AS number with 12 bytes of evidence | 201 | 323 |
| Transit record: one locator, one relation, empty terms, one kept key | 136 | 257 |

The envelope adds 121 or 122 bytes with a 70 or 71 byte signature, and one
more when the body is over 255 bytes.

| Record | Smallest body | Largest body without kept keys |
|---|---|---|
| Member grant | 100 | 5,957 |
| Route record | 121 | 37,986, every locator a via locator |
| Network record | 206 | 265 |
| Peering record | 129 | 4,085 |
| Transit record | 110 | 6,035 |

## Vectors

`tools/vectors/gen.py` writes one of each record, and each in its signed
envelope, to `vrec/testdata`. Between them the vectors hold a grant with
and without an AS number, with and without a site, IPv6 and IPv4
prefixes, a route record by a grant and one by peering, the two peering
records of a pair, a peering record with no export list, a route record
with a via locator, two transit records (with and without an AS number),
a grant marked as an Internet border (key 11) and a route record that
holds the default route `::/0` beside its own prefix, a network record
that declares its space (key 10), and a kept key of
24, the first whose head takes two bytes (no defined key is above 12).

It also writes records a reader refuses, as `refuse-*`:

| Vector | Refused | As |
|---|---|---|
| `refuse-network-period` | a period of 86,401 seconds | bcommon `record` `ErrRange`, by the decoder |
| `refuse-grant-default` | a grant of `::/0`: a default route is no prefix to grant | `ErrField`, by the decoder |
| `refuse-grant-short6` | a grant of `2000::/15`: shorter than the IPv6 minimum of /16 | `ErrField`, by the decoder |
| `refuse-grant-short4` | a grant of `10.0.0.0/7`: shorter than the IPv4 minimum of /8 | `ErrField`, by the decoder |
| `refuse-network-space-default` | a network record whose space holds `::/0` | `ErrField`, by the decoder |
| `refuse-peering-export-empty` | an export list that is given and empty | bcommon `record` `ErrList`, by the decoder |
| `refuse-route-site` | a route in site `b` under the grant in `grant`, which names site `a` | `ErrSite`, by `Authorized` |
| `refuse-route-site-none` | a route that names a site under the grant in `grant-border`, which names none | `ErrSite`, by `Authorized` |
| `refuse-route-export` | a route by peering for a /64, inside this network's import list and longer than the /56 the peer's record in `peering-far` exports | `ErrExport`, by `Authorized` |
| `refuse-route-closed` | a route by peering against the peer's record in `peering-closed`, which exports nothing | `ErrExport`, by `Authorized` |
| `refuse-route-via-self` | a route whose via locator names its own gateway | `ErrField`, by the decoder |
| `refuse-transit-via` | a transit record whose locator has a via key | `ErrField`, by the decoder |
| `refuse-transit-as-alone` | an AS number with no evidence kind or evidence | bcommon `record` `ErrMissing`, by the decoder |
| `refuse-transit-evidence-grant` | an AS number by evidence kind 1, a grant | `ErrField`, by the decoder |
| `refuse-transit-no-relation` | a relation list that is given and empty | bcommon `record` `ErrList`, by the decoder |
| `refuse-transit-signer` | the transit record signed by the owner key of the route vectors, not the station it names | `ErrSigner`, by `Check` |

Bindings travel in no envelope; each is one file, `NAME.hex`:

| Vector | What | As |
|---|---|---|
| `binding` | the first gateway's key, AS 64500, `192.0.2.0/24` and `2001:db8:100::/40` | read and written back |
| `binding-one` | AS 65551 and `2001:db8::/32` | read and written back |
| `refuse-binding-version` | version 2 | bcommon `record` `ErrRange` |
| `refuse-binding-as-zero` | AS number 0 | bcommon `record` `ErrRange` |
| `refuse-binding-key` | a key 6 | `ErrField` |
| `refuse-binding-maxlen` | a prefix with a maximum length | `ErrField` |
| `refuse-binding-magic` | a grant's magic | bcommon `record` `ErrMagic` |
| `refuse-binding-order` | the prefixes out of order | bcommon `record` `ErrList` |

The four `refuse-route-site*`, `refuse-route-export` and
`refuse-route-closed` vectors are well formed and signed: `Check` takes
them, and `Authorized` refuses them against the grants and peering records
of the other vectors.

The generator shares no code with the package or with
the libraries the package builds on: the CBOR, the curve, the
deterministic signature (RFC 6979) and the key derivation (BRC-42) are
written by hand with the Python 3 standard library. The package's tests
hold its encoder and its signer to those files byte for byte, and read
bgateway's static file vector to show that each of its grants and route
records has the same bytes as a single record. That static file was
written before a grant carried a site: its grants name none and its routes
name one, so under the rule above each of its routes is refused by
`ErrSite` and by nothing else, and the test holds it to exactly that.

```sh
make vectors-check
```

Every key in the vectors is made up for the tests, and every address is
from a documentation or local range.

## API

| Name | What it does |
|---|---|
| `Grant`, `Route`, `Network`, `Peering`, `Transit` | the records; each has `Kind` and `Encode` |
| `DecodeGrant`, `DecodeRoute`, `DecodeNetwork`, `DecodePeering`, `DecodeTransit`, `Decode` | read a body |
| `Locator.Via`, `Locator.HasVia`, `Transit.Offers`, `DefaultHopLimit` | the via locator, a station's relations, the sender's default hop limit |
| `Sign` | write a signed envelope with a BRC-100 wallet |
| `Parse`, `Envelope.Verify`, `Envelope.Record` | read an envelope's form, check its signature, read its body |
| `NameOf`, `Hash`, `Held`, `Supersedes`, `Expired`, `Live` | naming and replacement |
| `Check`, `Authorized`, `State`, `Checked` | the checks; `State.Grants` and `State.Peerings` are maps keyed by `NameOf` |
| `Grant.Covers`, `Peering.Accepts`, `Peering.Exports`, `Peering.Names` | prefix and border tests on route prefixes |
| `Peering.AcceptsAddr`, `Peering.ExportsAddr`, `Crosses` | the tests a border gateway makes of one packet's source and destination |
