# Test data

| File | What it is | Written by |
|---|---|---|
| `grant.body.hex`, `grant-border.body.hex`, `route.body.hex`, `route-peering.body.hex`, `network.body.hex`, `peering.body.hex` | one record of each kind, unsigned | `tools/vectors/gen.py` |
| `grant.hex`, `grant-border.hex`, `route.hex`, `route-peering.hex`, `network.hex`, `peering.hex` | the same records in signed envelopes (kinds 2, 2, 3, 3, 4, 5) | `tools/vectors/gen.py` |
| `peering-far.body.hex`, `peering-far.hex` | the peer network's peering record of the pair, signed by the peer's owner | `tools/vectors/gen.py` |
| `peering-closed.body.hex`, `peering-closed.hex` | the peer's record under the next sequence with no export list: it opens nothing | `tools/vectors/gen.py` |
| `network-space.body.hex`, `network-space.hex` | the network record under the next sequence, declaring the network's space (key 10) | `tools/vectors/gen.py` |
| `refuse-network-period`, `refuse-peering-export-empty`, `refuse-network-space-default` (`.body.hex`, `.hex`) | records a decoder refuses: a period of 86,401 seconds, an export list that is given and empty, a space that holds `::/0` | `tools/vectors/gen.py` |
| `refuse-route-site`, `refuse-route-site-none`, `refuse-route-export`, `refuse-route-closed` (`.body.hex`, `.hex`) | route records that are well formed and signed, and that the authority check refuses against the other vectors: a site the grant does not name, a site under a grant that names none, a prefix past the peer's export list, a peer that exports nothing | `tools/vectors/gen.py` |
| `route-via.body.hex`, `route-via.hex` | the gateway's route record reached directly and through the transit station (a via locator) | `tools/vectors/gen.py` |
| `transit.body.hex`, `transit.hex`, `transit-plain.body.hex`, `transit-plain.hex` | the transit station's record (kind 6) with an AS number and both relations, and under the next sequence with neither and a kept key | `tools/vectors/gen.py` |
| `refuse-route-via-self`, `refuse-transit-via`, `refuse-transit-as-alone`, `refuse-transit-evidence-grant`, `refuse-transit-no-relation` (`.body.hex`, `.hex`) | records a decoder refuses: a route through its own gateway, a transit locator with a via key, an AS number with no evidence, an AS number by evidence kind 1, an empty relation list | `tools/vectors/gen.py` |
| `refuse-transit-signer.body.hex`, `refuse-transit-signer.hex` | the transit record signed by another key than the station it names: `Check` refuses it | `tools/vectors/gen.py` |
| `binding.hex`, `binding-one.hex` | two evidence kind 2 bindings (no envelope) | `tools/vectors/gen.py` |
| `refuse-binding-version`, `refuse-binding-as-zero`, `refuse-binding-key`, `refuse-binding-maxlen`, `refuse-binding-magic`, `refuse-binding-order` (`.hex`) | bindings the decoder refuses: version 2, AS number 0, an undefined key, a prefix with a maximum length, a grant's magic, prefixes out of order | `tools/vectors/gen.py` |
| `table.body.hex`, `table.hex` | a static file's table of the two grants and the route record by a grant, and the same table in a signed envelope (kind 1) | `tools/vectors/gen.py` |
| `static-v1.hex` | a signed static file with three grants and three route records | bgateway, `internal/grants/testdata/static-v1.hex` after the `[1, "ip gateway"]` rename (bgateway #87), copied unchanged; its grants carry sites |

`tools/vectors/gen.py` shares no code with the package: it writes the CBOR,
the curve arithmetic, the deterministic signature (RFC 6979) and the signing
key's derivation (BRC-42) by hand, with the Python 3 standard library only.
The package's tests compare what it encodes and signs with these files byte
for byte. To write them again, or to check them:

```sh
make vectors
make vectors-check
```

`static-v1.hex` was written before a grant carried a site (key 10): its
grants name no site and its route records name one. The bytes still read
and write back unchanged; the authority check now refuses its routes for
their site, and the tests hold it to that.

Every key is made up for the tests (32 equal bytes: `0x11` the owner, `0x12`
the peer network's owner, `0x21` and `0x22` two gateways, `0x31` the transit station). Sheet ids, origins and group ids are hashes of
fixed strings. Addresses are from documentation and local ranges
(`2001:db8::/32`, `fd00::/8`). Nothing here comes from a real chain.

`fuzz/`, when present, holds inputs the fuzz targets found.
