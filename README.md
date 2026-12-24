# bvpc

> [!WARNING]
> **Private, experimental software.** Nothing here is published, and no
> format is frozen: every identifier may change before a record is first
> published under it.

bvpc turns a virtual network from one signed file into signed records. The
owner of a network and its gateways each sign small records, any overlay
host may serve them, and a gateway checks each one for itself before it
uses it.

## What is here

| Part | What it does | Where |
|---|---|---|
| Records | The network record, the member grant, the route record and the peering record; the envelope that signs one; naming and replacement; the checks a holder makes | `vrec` |
| Vectors | A second writer of every record and signature, in plain Python, that shares no code with the package | `tools/vectors`, `vrec/testdata` |

The grant and the route record are byte for byte the ones inside
bgateway's static file.

## Use

```sh
make test          # vet and tests
make test-race
make fuzz          # each fuzz target for 30 seconds
make vectors-check # the vectors are the ones the Python generator writes
make sizes         # record sizes
```

Go 1.27.2 or later. Every Go command runs with `GOWORK=off`; the Makefile
sets it.

## Documentation

- [docs/records.md](docs/records.md): every record, field by field, the
  checks in order, sizes and vectors.

## License

Apache License 2.0: see [LICENSE](LICENSE) and [NOTICE](NOTICE).
