# Quickstart

Build bvpc, watch a network of two gateways come up on two overlay hosts,
and make a home and a binding by hand. Everything runs on one machine, with
no coin and no overlay network.

| Needs | |
| --- | --- |
| Go | 1.27.4 or later |
| make, git | to build |
| Python 3 | only for step 5 |
| Time | a few minutes, most of it the first build |

A record needs a stamp, and a stamp needs a mined sheet. So a network made
wholly by hand needs a chain, a funded home and overlay hosts
([a real network](#a-real-network) lists them). Steps 1 to 5 need none of
that: step 2 runs the real command against real overlay hosts on a test
chain the test makes for itself.

## 1. Build

```console
$ git clone https://github.com/lightwebinc/bvpc
$ cd bvpc
$ make build
$ bin/bvpc -h
```

`make build` writes `bin/bvpc`, the command, and `bin/bvpc-engine`, the
overlay host. `bin/bvpc -h` prints every subcommand.

## 2. A network on two hosts

```console
$ cd engine
$ GOWORK=off go test -count=1 -run '^TestCommand$' -v .
--- PASS: TestCommand
$ cd ..
```

A line that says `BVPC_BGW_SITE is not set` is expected: it names an
optional check with another tool, which the test skips.

```mermaid
flowchart LR
  subgraph test["TestCommand"]
    O["owner home"]
    A["gateway a home"]
    B["gateway b home"]
    C["test chain<br/>headers, sheets,<br/>ownership proof"]
  end
  O -->|"network create,<br/>grant, peer"| H1["overlay host 1"]
  O --> H2["overlay host 2"]
  A -->|"route publish"| H1
  A --> H2
  B -->|"route publish"| H1
  B --> H2
  H1 -->|"show, verify, export"| V["the same command,<br/>as a reader"]
  H2 --> V
```

The test starts two whole overlay hosts with the bvpc module mounted, makes
three homes, and then does everything through the command, as an operator
would:

| Step | Command | What the test holds it to |
| --- | --- | --- |
| 1 | `home init`, `sheet add` | three homes, each with a sheet of 16 record stamps |
| 2 | `network create` | both hosts take the network record |
| 3 | `grant` to gateway a (`2001:db8:a::/48`, site `a`) and gateway b (`2001:db8:b::/48`, site `b`) | a grant signed by a gateway's home is refused |
| 4 | `route publish` from each gateway | a route outside the gateway's grant is refused before a stamp is used |
| 5 | `route publish -renew` | nothing is issued before half the route's life |
| 6 | `show`, `verify` | five records in force on each host, each checked, no difference between the hosts |
| 7 | `peer` | an import list that overlaps a granted prefix is refused |
| 8 | `export static`, `export assertions` | a static file from a gateway's home is refused; the grant without an AS number is left out of the assertions |
| 9 | a newer route sent to one host alone, then `show` | the view is the newer record, and the host that is behind is named |
| 10 | `route withdraw`, `grant withdraw` | the route leaves the records in force; a route published after its grant is withdrawn is taken and waits |
| 11 | `verify`, `submit` | `verify` fails while a host is behind, and `submit` sends that host the carrier it lacks |

The test is [engine/cli_test.go](../engine/cli_test.go). Each call in it is
a command line you can run yourself against real hosts.

## 3. A home

A home is a private directory with an identity. Every record is signed
from one.

```console
$ WORK=$(mktemp -d)
$ bin/bvpc home init -home $WORK/owner
home /tmp/tmp.../owner: identity 03...
$ bin/bvpc home show -home $WORK/owner
home /tmp/tmp.../owner: identity 03..., 0 record stamps left
record stamp lock: 21...
```

The identity is the key a grant names for a member, and the key a route
record is signed with. The home holds no stamps yet: `sheet mint` pays a
sheet from the home's coin, and this home has none
([command.md](command.md#homes-keys-and-stamps)).

## 4. A binding

A binding says that a gateway key may use an AS number and prefixes until a
time. The holder of those resources signs a checklist over it, and the two
become a grant's evidence ([evidence.md](evidence.md)). Writing one needs
no network and no home:

```console
$ KEY=$(bin/bvpc home show -home $WORK/owner | grep -o 'identity [0-9a-f]*' | cut -d' ' -f2)
$ bin/bvpc evidence bind -member $KEY -as 64500 -prefix 2001:db8:100::/40 \
    -not-after 2027-06-30T00:00:00Z -out $WORK/binding.cbor
/tmp/tmp.../binding.cbor 70 bytes sha256 ...
```

The SHA-256 is what the checklist lists. `make rsc` runs the rest against a
lab trust anchor and two validators ([rsc.md](rsc.md)).

## 5. The vectors

```console
$ make vectors-check
$ make sizes
```

`vectors-check` runs a second writer of every record and signature, in
plain Python that shares no code with the package, and holds the files in
`vrec/testdata` to it byte for byte. `sizes` prints the size of each
record.

## A real network

| You need | For |
| --- | --- |
| Two overlay hosts or more, from independent operators where there are any | to carry the records. [command.md](command.md#bvpc-engine) starts one |
| A header source | a headers file or a header service; every check is held to it |
| A provable topic and its ownership proof | to name the network and prove its owner |
| A funded home for the owner and for each gateway | to mint sheets of record stamps |

Then, with each home made (`home init`) and funded, in order:

```console
$ NET="-topic tm_pt_<sheet txid>_1 -topic-proof net.proof -headers https://headers.example \
    -host https://overlay-a.example -host https://overlay-b.example"

$ bvpc sheet mint -home /srv/homes/owner -asset http://node.example:8090 \
    -settle rpc:http://node.example:9292 -rpc-auth /srv/homes/owner/rpc-auth -stamps 64

$ bvpc network create -home /srv/homes/owner $NET \
    -group-hall bvpc_example_hall -group-origin <72 hex> -group-id <32 hex>

$ bvpc grant -home /srv/homes/owner $NET -member <gateway a's key> \
    -prefix 2001:db8:a::/48,64 -site a

$ bvpc route publish -home /srv/homes/gateway-a $NET -prefix 2001:db8:a:1::/64 \
    -locator '[2001:db8:ffff::a]:8750' -site a

$ bvpc show $NET
$ bvpc verify $NET
```

| Next | Read |
| --- | --- |
| Every flag, lifetimes, renewal on a timer, withdrawal | [command.md](command.md) |
| An overlay host's settings and metrics | [module.md](module.md) |
| How the parts fit | [architecture.md](architecture.md) |
| Peering with another network | [command.md](command.md#a-peering-record) |
| A site router that refuses a wrong origin | [stock-routers.md](stock-routers.md) |
| An Internet border | [border.md](border.md) |
