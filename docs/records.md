# The records

Package `vrec` holds the four signed records of a virtual network and the
envelope each one travels in. This page gives every field with its number
and its ranges, the rules for naming and replacing a record, the checks a
holder makes, the sizes, and the vectors.

Nothing here is frozen. Every identifier may change until a record is
first published under it.

## The four records

| Record | Envelope kind | Magic | Signed by | Says |
|---|---|---|---|---|
| Member grant | 2 | `gwg` `0x01` | the network's owner | a member key may use given prefixes |
| Route record | 3 | `gwo` `0x01` | the gateway it names | where that gateway's prefixes live |
| Network record | 4 | `gwn` `0x01` | the network's owner | what every gateway of the network agrees on |
| Peering record | 5 | `gwp` `0x01` | the network's owner | which prefixes the network accepts from another, and through which gateways |

The envelope, the grant and the route record are the ones of bgateway's
static file. A grant or a route record written by this package has the
same bytes it has inside that file's table. Envelope kind 1 is the static
file's table, which this package does not read.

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
| 1 | kind | 2 a grant, 3 a route record, 4 a network record, 5 a peering record |
| 2 | body | bytes, 1 to 65,536: the record |
| 3 | signer | 33-byte compressed key, valid |
| 4 | signature | DER, 8 to 72 bytes, low S |

The signature is over SHA-256 of the envelope magic, the kind as two bytes
big-endian, and the body. The key is the signer's child key for protocol
`[1, "bgateway"]`, key id `grants`, counterparty anyone (BRC-42, BRC-43),
so anyone computes it from the signer's identity key.

## Member grant

| Key | Field | Form |
|---|---|---|
| 0 | magic | `gwg` `0x01` |
| 1 | network | 32 bytes, the data topic's TopicID |
| 2 | member | 33-byte key, valid |
| 3 | prefixes | list of 1 to 64 prefixes, each with a maximum length |
| 4 | role | 1 gateway, 2 border gateway: a gateway that may also carry between two peered networks |
| 5 | evidence kind | 1 the owner's grant; 2 a registry attestation and 3 a route origin authorization are named and give nothing |
| 6 | evidence | bytes, 0 to 4096; empty for kind 1 |
| 7 | AS number | optional, 32 bits |
| 8 | expiry | Unix seconds, 1 or more |
| 9 | sequence | 1 or more |

A grant gives prefix authority when its role is 1 or 2 and its evidence
kind is 1.

## Route record

| Key | Field | Form |
|---|---|---|
| 0 | magic | `gwo` `0x01` |
| 1 | network | 32 bytes |
| 2 | gateway | 33-byte key, valid |
| 3 | prefixes | list of 1 to 64 prefixes, with no maximum length |
| 4 | locators | list of 1 to 16 |
| 5 | origin AS | optional, 32 bits |
| 6 | site | optional, 1 to 32 bytes: gateways with the same value serve one site |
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
| 1 | none | the gateway's own prefixes, by the owner's grant |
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
| 5 | period | seconds, 1 to 4294967295: how often keys are offered and sending keys step |
| 6 | clear topic | 0 never, 1 allowed |
| 7 | prefix derivation | 0 none, or a version, at most 255 |
| 8 | expiry | Unix seconds, 1 or more |
| 9 | sequence | 1 or more |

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

## Prefix and locator

Prefix (a map with no magic):

| Key | Field | Form |
|---|---|---|
| 1 | family | 1 IPv4, 2 IPv6 |
| 2 | address | only the bytes the length needs; no bit set past the length; an IPv4-mapped address under family 2 is refused |
| 3 | length | 0 to 32, or 0 to 128 |
| 4 | maximum length | in a grant and in an import list: from the length up to the family's width. Refused in a route record |

Locator (a map with no magic):

| Key | Field | Form |
|---|---|---|
| 1 | family | 1 IPv4, 2 IPv6 |
| 2 | address | 4 or 16 bytes; an IPv4 address written as IPv6 is refused |
| 3 | port | 1 to 65535 |
| 4 | priority | 0 to 255, lower is tried first |
| 5 | weight | 0 to 255 |
| 6 | transport | 1 the link, over TCP |

## Names and replacement

One record is in force for a name (`NameOf`).

| Record | Its name |
|---|---|
| Network record | the network |
| Member grant | the network and the member |
| Route record | the network, the gateway, the authority kind (1 or 4) and, for authority kind 4, the peer |
| Peering record | the network and the peer |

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
| 1 | the envelope parses, with no key but its five, and its kind is 2 to 5 | bcommon `record` errors, `ErrCritical`, `ErrField`, `ErrKind` |
| 2 | the signer is `Stamp` | `ErrStamp` |
| 3 | the signature is the signer's | `ErrSignature` |
| 4 | the record parses; a grant of evidence kind 1 carries no evidence bytes; a route record shows one authority, kind 1 or 4, in the form above | bcommon `record` errors, `ErrCritical`, `ErrField` |
| 5 | the record names `State.Network` | `ErrNetwork` |
| 6 | the signer may sign this kind: `Owner` for a network record, a grant and a peering record; the gateway it names for a route record | `ErrNoOwner` when no valid owner is given, `ErrSigner` |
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
| 1 | the grant held for this gateway has not expired, is by evidence kind 1 with role 1 or 2, and every prefix lies inside one of its prefixes, no longer than that prefix's maximum length | `ErrAuthority` |
| 4 | the grant held for this gateway has not expired and is by evidence kind 1 with role 2; the holder has this network's peering record for the peer and the peer's record for this network, neither expired, both naming this gateway as a border; and every prefix lies inside the import list of this network's record, no longer than its maximum length | `ErrPeering` |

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
| Member grant: two prefixes, an AS number | 130 | 251 |
| Member grant to a border gateway: an IPv4 and an IPv6 prefix, no AS number, one kept key | 133 | 254 |
| Route record: one prefix, two locators, two tags, a site, terms | 236 | 357 |
| Route record by peering: one prefix, one locator | 180 | 302 |
| Network record | 213 | 334 |
| Peering record: one prefix, one border gateway | 141 | 262 |

The envelope adds 121 or 122 bytes with a 70 or 71 byte signature, and one
more when the body is over 255 bytes.

| Record | Smallest body | Largest body without kept keys |
|---|---|---|
| Member grant | 99 | 5,921 |
| Route record | 121 | 37,410 |
| Network record | 206 | 265 |
| Peering record | 129 | 2,372 |

## Vectors

`tools/vectors/gen.py` writes one of each record, and each in its signed
envelope, to `vrec/testdata`. Between them the vectors hold a grant with
and without an AS number, IPv6 and IPv4 prefixes, a route record by a
grant and one by peering, and a kept key of 24, the first whose head takes
two bytes (no defined key is above 12). It shares no code with the package or with
the libraries the package builds on: the CBOR, the curve, the
deterministic signature (RFC 6979) and the key derivation (BRC-42) are
written by hand with the Python 3 standard library. The package's tests
hold its encoder and its signer to those files byte for byte, and read
bgateway's static file vector to show that each of its grants and route
records has the same bytes as a single record.

```sh
make vectors-check
```

Every key in the vectors is made up for the tests, and every address is
from a documentation or local range.

## API

| Name | What it does |
|---|---|
| `Grant`, `Route`, `Network`, `Peering` | the records; each has `Kind` and `Encode` |
| `DecodeGrant`, `DecodeRoute`, `DecodeNetwork`, `DecodePeering`, `Decode` | read a body |
| `Sign` | write a signed envelope with a BRC-100 wallet |
| `Parse`, `Envelope.Verify`, `Envelope.Record` | read an envelope's form, check its signature, read its body |
| `NameOf`, `Hash`, `Held`, `Supersedes`, `Expired`, `Live` | naming and replacement |
| `Check`, `Authorized`, `State`, `Checked` | the checks; `State.Grants` and `State.Peerings` are maps keyed by `NameOf` |
| `Grant.Covers`, `Peering.Accepts`, `Peering.Names` | prefix and border tests |
