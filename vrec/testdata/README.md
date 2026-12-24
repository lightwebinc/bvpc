# Test data

| File | What it is | Written by |
|---|---|---|
| `grant.body.hex`, `grant-border.body.hex`, `route.body.hex`, `route-peering.body.hex`, `network.body.hex`, `peering.body.hex` | one record of each kind, unsigned | `tools/vectors/gen.py` |
| `grant.hex`, `grant-border.hex`, `route.hex`, `route-peering.hex`, `network.hex`, `peering.hex` | the same records in signed envelopes (kinds 2, 2, 3, 3, 4, 5) | `tools/vectors/gen.py` |
| `table.body.hex`, `table.hex` | a static file's table of the two grants and the route record by a grant, and the same table in a signed envelope (kind 1) | `tools/vectors/gen.py` |
| `static-v1.hex` | a signed static file with three grants and three route records | bgateway, `internal/grants/testdata/static-v1.hex` at commit `41bbbd3`, copied unchanged |

`tools/vectors/gen.py` shares no code with the package: it writes the CBOR,
the curve arithmetic, the deterministic signature (RFC 6979) and the signing
key's derivation (BRC-42) by hand, with the Python 3 standard library only.
The package's tests compare what it encodes and signs with these files byte
for byte. To write them again, or to check them:

```sh
make vectors
make vectors-check
```

Every key is made up for the tests (32 equal bytes: `0x11` the owner, `0x21`
and `0x22` two gateways). Sheet ids, origins and group ids are hashes of
fixed strings. Addresses are from documentation and local ranges
(`2001:db8::/32`, `fd00::/8`). Nothing here comes from a real chain.

`fuzz/`, when present, holds inputs the fuzz targets found.
