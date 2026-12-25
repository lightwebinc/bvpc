# bvpc

[![CI](https://github.com/lightwebinc/bvpc/actions/workflows/ci.yml/badge.svg)](https://github.com/lightwebinc/bvpc/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/lightwebinc/bvpc.svg)](https://pkg.go.dev/github.com/lightwebinc/bvpc)
[![Go version](https://img.shields.io/github/go-mod/go-version/lightwebinc/bvpc)](go.mod)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)

**The control plane of a virtual network, as signed records.** The owner of a
network says who its members are and which prefixes each may use. Each
gateway says where its prefixes live. Any overlay host may carry those
records, and every reader checks each one for itself before it uses it.

> [!WARNING]
> **Experimental software.** bvpc is part of [bstack](https://github.com/lightwebinc/bstack),
> the applications and patterns built on [BSV Layered Multicast](https://github.com/lightwebinc/bsv-multicast).
> It is published to be built on and improved. No format here is frozen:
> every identifier may change before a record is first published under it.

## Why bvpc

| What you get | How bvpc does it |
| --- | --- |
| Routes only the owner allowed | A gateway's route record is used only inside the grant the owner signed for that gateway's key: its prefixes, its longest prefix length, its site |
| Hosts that need no trust | A host stores and answers records. A reader checks every answer against block headers of its own and the owner the topic's proof names, so a host cannot forge or alter a record |
| No single host | A reader asks several hosts, keeps the highest sequence of each name, and is told where the hosts differ |
| Withdrawal that holds | A withdrawn name keeps its sequence at every holder, so an older record cannot come back |
| Bounded cost at a host | Every record spends one stamp of its signer, and a host keeps nothing for a key the owner never granted |
| Peering between networks | Two owners each sign what they accept from the other and what they open to it. A border gateway carries only what both records allow |
| Ordinary routers, unchanged | Grants export as an RFC 8416 file for a validator cache, and as an FRR prefix list for a border that announces assigned space to an Internet upstream |
| Registry-backed address space | A grant can carry an RPKI Signed Checklist that binds the gateway's key to an AS number and prefixes, checked with Routinator and rpki-client |

## How it works

```mermaid
flowchart LR
  O["Owner<br/>bvpc"] -->|"network record,<br/>grants, peering records"| HA
  G["Gateway operator<br/>bvpc"] -->|"route record"| HA
  O --> HB
  G --> HB
  subgraph hosts["Overlay hosts, independent operators"]
    HA["bvpc-engine<br/>host A"]
    HB["bvpc-engine<br/>host B"]
  end
  HA -->|"ls_bvpc"| R["Reader<br/>vlook client"]
  HB -->|"ls_bvpc"| R
  R -->|"checked view"| GW["Gateways"]
  R -->|"export static"| SF["Static file"]
  R -->|"export assertions"| VC["Validator cache,<br/>then site routers"]
  R -->|"export bgp"| BR["Border router,<br/>then an upstream"]
```

1. The owner signs a network record, then one grant for each member: a key,
   its prefixes and its site. Each gateway signs its own route record.
2. Each record travels in a carrier that spends one stamp of its signer. A
   host makes the whole check before it stores the record, and keeps one
   record for each name: the highest sequence it took.
3. A reader asks the hosts it chooses, makes the same check on every answer,
   and holds each route to its gateway's grant. What passes is the view a
   gateway forwards by, or the file an ordinary router reads.

The parts, the paths and what each party is trusted for, with diagrams:
[docs/architecture.md](docs/architecture.md).

## What is built

| Piece | What | Where |
| --- | --- | --- |
| Records | the network record, member grant, route record, peering record and transit record; the envelope that signs one; naming and replacement; the checks a holder makes | `vrec/`, [docs/records.md](docs/records.md) |
| Carrier check | the carrier a record travels in, and the one check of it, the same at a host and at a reader | `vrec/`, [docs/module.md](docs/module.md) |
| Overlay module | a topic manager for each control topic, an index of one record a name, and the lookup service `ls_bvpc` | `vmod/`, [docs/module.md](docs/module.md) |
| Lookup client | the six questions, and a client that asks several hosts and keeps the highest sequence of each name | `vlook/`, [docs/module.md](docs/module.md) |
| `bvpc-engine` | the Go overlay host with the module compiled in; a Go module of its own | `engine/` |
| Evidence | grant evidence kinds 2 and 3: the binding and its RPKI Signed Checklist, checked through local validators with a verdict cache; origin validation | `evidence/`, [docs/evidence.md](docs/evidence.md) |
| `bvpc` | the command: create a network, grant, publish routes, peer, publish a transit record, show, verify, export | `cmd/bvpc/`, [docs/command.md](docs/command.md) |
| Vectors | a second writer of every record and signature, in plain Python, that shares no code with the package | `tools/vectors/`, `vrec/testdata/` |

The grant and the route record are byte for byte the ones inside
bgateway's static file.

## Try it

[docs/quickstart.md](docs/quickstart.md): build the two binaries, watch a
network of two gateways come up on two overlay hosts by the command alone,
then make a home and a binding by hand. A few minutes, and only Go.

## Build

```console
$ make build          # bin/bvpc and bin/bvpc-engine
$ make test           # both Go modules
$ make vectors-check  # the vectors are the ones the Python generator writes
```

Go 1.27.4 or later. Every Go command runs with `GOWORK=off`; the Makefile
sets it.

## What it runs with

| Part | What |
| --- | --- |
| Overlay hosts | at least two, from independent operators where there are any. `bvpc-engine` is [overlay-engine](https://github.com/lightwebinc/overlay-engine) with the module mounted |
| A header source | a headers file or a header service. Every stamp and every topic proof is held to block headers the reader names |
| A provable topic | the network's data topic and its ownership proof, which names the owner ([bcommon](https://github.com/lightwebinc/bcommon) `postage`) |
| Coin | each signer's home mints sheets of record stamps. One record spends one stamp |
| Gateways | the data plane is not here. A gateway reads the checked view, or the static file, and forwards by it |
| RPKI validators | Routinator and rpki-client, only for grants by evidence kind 2 |
| Stock routers | FRR, and a cache such as StayRTR, only for the exports |

## Documentation

| If you want to | Read |
| --- | --- |
| Try it on one machine | [docs/quickstart.md](docs/quickstart.md) |
| See the parts and how a record travels | [docs/architecture.md](docs/architecture.md) |
| Run the command: homes, stamps, every subcommand, the exports | [docs/command.md](docs/command.md) |
| Run an overlay host: the check, what a host keeps, the lookup, settings, metrics | [docs/module.md](docs/module.md) |
| Read every record field by field, with sizes and vectors | [docs/records.md](docs/records.md) |
| Back a grant with a registry's word | [docs/evidence.md](docs/evidence.md), [docs/rsc.md](docs/rsc.md) |
| Have a site's own BGP router refuse a wrong origin | [docs/stock-routers.md](docs/stock-routers.md) |
| Announce assigned space to an Internet upstream, or mark an Internet border | [docs/border.md](docs/border.md) |

## Test

```console
$ make test-race
$ make lint
$ make fuzz     # each fuzz target for 30 seconds
$ make sizes    # record sizes, as docs/records.md quotes them
```

The rigs run real routers and validators in network namespaces. They are
not part of `make test`:

| Rig | Needs | Shows |
| --- | --- | --- |
| `make routers` | FRR, StayRTR | a site router refusing a prefix from the wrong gateway ([docs/stock-routers.md](docs/stock-routers.md)) |
| `make border` | FRR, Routinator, rpki-client | a border announcing only what `export bgp` lets it ([docs/border.md](docs/border.md)) |
| `make rsc` | Routinator, rpki-client | a lab trust anchor and a checklist over a binding, checked by both validators ([docs/rsc.md](docs/rsc.md)) |

## Security

Report a vulnerability privately: [SECURITY.md](SECURITY.md). Contributing:
[CONTRIBUTING.md](CONTRIBUTING.md).

## License

Apache 2.0; see [LICENSE](LICENSE) and [NOTICE](NOTICE).
