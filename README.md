# bvpc

> [!WARNING]
> **Experimental software.** No format here is frozen: every identifier
> may change before a record is first published under it.

bvpc turns a virtual network from one signed file into signed records. The
owner of a network and its gateways each sign small records, any overlay
host may serve them, and a gateway checks each one for itself before it
uses it.

## What is here

| Part | What it does | Where |
|---|---|---|
| Records | The network record, the member grant, the route record, the peering record and the transit record; the via locator; the envelope that signs one; naming and replacement; the checks a holder makes | `vrec` |
| Carrier check | The carrier a record travels in, and the whole check of one, the same at a host and at a gateway | `vrec` |
| Overlay module | A topic manager for each control topic, the index of one record a name, and the lookup service `ls_bvpc` | `vmod` |
| Lookup client | The six questions, and a client that asks several hosts and keeps the highest sequence of each name | `vlook` |
| Engine mount | Registers the module in the Go overlay engine, and the `bvpc-engine` host that carries it; a Go module of its own | `engine` |
| Evidence | Evidence kinds 2 and 3 of a grant: the binding and its RPKI Signed Checklist, checked through local validators (Routinator, rpki-client) with a verdict cache; origin validation | `evidence` |
| Command | `bvpc`: create a network, grant, publish routes, peer, publish a transit record, show, verify, export a static file and an assertion file | `cmd/bvpc`, `internal/vcli` |
| Vectors | A second writer of every record and signature, in plain Python, that shares no code with the package | `tools/vectors`, `vrec/testdata` |

The grant and the route record are byte for byte the ones inside
bgateway's static file.

## Use

```sh
make build         # bin/bvpc and bin/bvpc-engine
make test          # vet and tests
make test-race
make fuzz          # each fuzz target for 30 seconds
make vectors-check # the vectors are the ones the Python generator writes
make sizes         # record sizes
make routers       # the stock router rig (needs FRR and StayRTR; not in CI)
make rsc           # the RSC trial and the evidence live test (needs Routinator, rpki-client)
```

Go 1.27.2 or later. Every Go command runs with `GOWORK=off`; the Makefile
sets it.

## Documentation

- [docs/records.md](docs/records.md): every record, field by field, the
  checks in order, sizes and vectors.
- [docs/module.md](docs/module.md): the overlay module, the check of a
  carrier, the lookup's questions, the client, settings and metrics.

- [docs/command.md](docs/command.md): the command, its homes and stamps,
  every subcommand, the exports and the `bvpc-engine` overlay host.
- [docs/stock-routers.md](docs/stock-routers.md): a validator cache and a
  stock BGP router fed from the assertion export, the policy, and what the
  rig measured.
- [docs/border.md](docs/border.md): a border announcing assigned space to
  an ordinary upstream from the BGP export, and what the rig measured.
- [docs/rsc.md](docs/rsc.md): a lab trust anchor and an RPKI Signed
  Checklist over a binding, checked by two validators.
- [docs/evidence.md](docs/evidence.md): grant evidence kinds 2 and 3, the
  binding, the check, the validators and the verdict cache.

## License

Apache License 2.0: see [LICENSE](LICENSE) and [NOTICE](NOTICE).
Contributing: [CONTRIBUTING.md](CONTRIBUTING.md). Vulnerabilities:
[SECURITY.md](SECURITY.md).
