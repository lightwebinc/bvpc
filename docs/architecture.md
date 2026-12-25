# Architecture

bvpc is the control plane of a virtual network: who the members are, which
prefixes each may use, and where each gateway is reached. It holds that as
signed records, carried by overlay hosts and checked by every reader. This
page describes the parts as they are built, how a record is published and
read, what makes a route usable, and what each party is trusted for.

The data plane is not here. A gateway that carries packets reads these
records and forwards by them.

Nothing here is frozen. Every identifier may change until a record is
first published under it.

## The parts

| Part | Runs where | Role |
| --- | --- | --- |
| Owner | anywhere, with the owner's home | signs the network record, each member's grant, and peering records |
| Gateway operator | beside a gateway, with the gateway's own home | signs that gateway's route record |
| Transit station | a station's operator, under a topic of its own | signs the station's transit record |
| Overlay host | any operator | `bvpc-engine`: checks each record, keeps one a name, answers `ls_bvpc` |
| Reader | a gateway, an exporter, anyone | asks several hosts and checks every answer for itself |
| Header source | named by each holder | the block headers every stamp and topic proof is held to |
| Stock routers | a site, a border | read the exports; no bvpc code runs on them |

A home is a private directory with an identity and its coin. A signer's
home mints sheets of record stamps, and one record spends one stamp.

## The packages

```mermaid
flowchart TD
  CMD["cmd/bvpc<br/>internal/vcli<br/>the command"] --> VLOOK
  CMD --> EVID
  CMD --> VREC
  ENG["engine<br/>bvpc-engine<br/>(its own Go module)"] --> VMOD
  VMOD["vmod<br/>topic managers, index,<br/>lookup service ls_bvpc"] --> VREC
  VMOD --> EVID
  VMOD --> VLOOK
  VLOOK["vlook<br/>questions, client<br/>of several hosts"] --> VREC
  EVID["evidence<br/>RSC and origin validation<br/>through local validators"] --> VREC
  VREC["vrec<br/>records, envelope, carrier,<br/>Check, Authorized, CheckCarrier"] --> BC["bcommon<br/>cbor, record, postage, carrier"]
  ENG --> OE["overlay-engine"]
```

| Package | Holds | Reference |
| --- | --- | --- |
| `vrec` | every record's encoding, the signed envelope, names and replacement, and the checks. It opens no socket and keeps no state: a caller passes what it holds | [records.md](records.md) |
| `vmod` | the overlay module: admission, the index and its journal, the lookup service | [module.md](module.md) |
| `vlook` | the lookup's questions and the client | [module.md](module.md#the-client) |
| `evidence` | the checker for grants a registry vouches for | [evidence.md](evidence.md) |
| `internal/vcli`, `cmd/bvpc` | the command | [command.md](command.md) |
| `engine` | the mount in the Go overlay engine and the `bvpc-engine` binary | [command.md](command.md#bvpc-engine) |

One check is shared. `vrec.CheckCarrier` is what a host runs before it
admits a record and what a reader runs on every answer, so the two cannot
drift apart.

## The records

```mermaid
flowchart LR
  OW(["Owner"]) -->|signs| NR["Network record<br/>group, period, size limit,<br/>address space"]
  OW -->|signs| GR["Member grant<br/>key, prefixes, site,<br/>role, evidence"]
  OW -->|signs| PR["Peering record<br/>import, export, borders"]
  GW(["Gateway"]) -->|signs| RR["Route record<br/>prefixes, locators,<br/>site, preference"]
  ST(["Transit station"]) -->|signs| TR["Transit record<br/>locators, relations, terms"]
  GR -.->|"authorizes<br/>(inside its prefixes, same site)"| RR
  PR -.->|"authorizes a border's<br/>route for a peer"| RR
  NR -.->|"bounds routes by a grant<br/>to the declared space"| RR
  RR -.->|"via locator<br/>names a station"| TR
```

| Record | Signed by | One in force for each |
| --- | --- | --- |
| Network record | the owner | network |
| Member grant | the owner | network and member |
| Route record | the gateway it names | network, gateway and authority (its grant, or one peer) |
| Peering record | the owner | network and peer |
| Transit record | the station it names | transit topic and station |

Each record is a deterministic CBOR map inside a signed envelope. One set
of values has one encoding, and a reader refuses any other.
[records.md](records.md) gives every field.

### The life of a name

```mermaid
stateDiagram-v2
  [*] --> InForce: first record taken
  [*] --> Withdrawn: first record, already expired
  InForce --> InForce: higher sequence
  InForce --> Expired: expiry passes
  InForce --> Withdrawn: higher sequence, already expired
  Expired --> InForce: higher sequence
  Expired --> Withdrawn: higher sequence, already expired
  Withdrawn --> InForce: higher sequence, issued again
  Expired --> Floor: 24 hours later, at a host
  Withdrawn --> Floor: 24 hours later, at a host
  Floor --> InForce: higher sequence
```

| Rule | Effect |
| --- | --- |
| A lower sequence than the one held | refused: no rollback |
| The held sequence with another body | refused: one sequence, one record |
| A withdrawal | the signer's own record again, under the next sequence, already expired. Holders keep the sequence, and nothing is in force |
| A floor | what a host keeps of a name whose record left: its sequence and hash. So an old record never comes back |

## A publish

```mermaid
sequenceDiagram
  autonumber
  participant S as Signer (bvpc, its home)
  participant A as Overlay host A
  participant B as Overlay host B
  S->>A: all the records of this network
  A-->>S: pages of carriers
  S->>B: all the records of this network
  B-->>S: pages of carriers
  S->>S: check each answer, take the next sequence, build the record
  S->>S: sign the envelope, hold it to a holder's checks
  Note over S: refused here, nothing is sent and no stamp is used
  S->>S: mark one stamp used, build the carrier
  S->>A: submit carrier
  A->>A: CheckCarrier, store, journal, write the stamp as used
  A-->>S: taken
  S->>B: submit the same carrier
  B->>B: CheckCarrier, store, journal, write the stamp as used
  B-->>S: taken
```

A carrier is a transaction that can never be mined. It spends one stamp of
its signer, and its one output holds the signed envelope. With it travel
the stamp's sheet and the sheet's Merkle path, so a holder checks the
stamp against headers alone.

What fails, and what the command does:

| Failure | Result |
| --- | --- |
| A holder would refuse the record: wrong signer, a route outside its grant, a clash of prefixes | the command refuses first. Nothing is sent and no stamp is used |
| Some hosts take the record and others do not | the command fails, names each host, and keeps the carrier. `bvpc submit` sends the same carrier again |
| A route reaches a host before its grant | the host answers "not yet" and stores nothing. The command sends again after 1, 2, 4 and 8 seconds |

## The check

```mermaid
flowchart TD
  C["A carrier arrives"] --> R{"A route whose grant, or<br/>peering record, is not held?"}
  R -->|yes| NY["Not yet: nothing kept"]
  R -->|no| S{"Stamp passes on its sheet,<br/>under the holder's headers?"}
  S -->|no| X["Refused, with its reason"]
  S -->|yes| E{"Envelope parses, signer is<br/>the stamp's identity,<br/>signature holds?"}
  E -->|no| X
  E -->|yes| N{"Names this network,<br/>signer may sign this kind,<br/>owner is the one the proof names?"}
  N -->|no| X
  N -->|yes| Q{"Sequence not below the one held,<br/>same record if equal?"}
  Q -->|no| X
  Q -->|yes| K{"A route record?"}
  K -->|no| T["Taken"]
  K -->|yes| AU{"Inside a live grant,<br/>evidence accepted, same site;<br/>by peering: both records,<br/>import and export lists"}
  AU -->|passes| T
  AU -->|"authority held, not live"| W["Kept as waiting"]
  AU -->|"outside its authority"| X
```

Every refusal carries a reason, and a host counts each under its own
label. [module.md](module.md#one-check) gives the steps in order with
their reasons.

### What makes a route usable

A route record is the gateway's own claim. It is used only when the owner
signed for it:

| Route | Needs |
| --- | --- |
| A gateway's own prefixes | a live grant to that gateway's key, every prefix inside one of the grant's and no longer than its maximum length, and the same site |
| By a grant, under a network that declares its space | also every prefix inside that space |
| The default route `::/0` | a grant the owner marked as an Internet border |
| A peer network's prefixes | a grant by the owner's word with the role border, this network's peering record and the peer's, both naming the gateway, and every prefix inside this network's import list and the peer's export list, and the same site |
| Under a grant by evidence kind 2 | also a checker at the holder whose validators accept the evidence. With none configured the route is refused, never taken |

So the names a host keeps are bounded by what the owner signed, and a
member whose prefixes overlap another's cannot name itself into the
other's site.

## A read

```mermaid
sequenceDiagram
  autonumber
  participant R as Reader (vlook.Client)
  participant A as Each overlay host
  participant H as Header source
  R->>H: headers for the topic proof
  R->>R: prove the owner from the ownership proof
  loop each host named, in turn
    R->>A: changes, from the beginning
    A-->>R: pages of carriers, each with its sheet
  end
  R->>R: CheckCarrier on every carrier, as each page arrives
  R->>R: for each name, keep the highest sequence any host gave
  R->>R: judge routes against the grants and peering records of the finished view
  Note over R: the view: records in force, waiting routes, withdrawals, conflicts, a report for each host
```

What a reader can rely on:

- No record is in the view that the reader did not check itself, against
  its own headers and the owner its own proof names.
- A withdrawal one host holds withdraws the name, even when another host
  still serves the older record.
- A host that fails part way gives an incomplete answer. What was checked
  is kept and the host is reported.
- Two hosts that answer different records under one name and one sequence
  are reported as a conflict. Only the signer could have made both.

An export refuses a view that is not whole: fewer than two hosts, a host
that did not answer, or a conflict. A file made from part of the records
would bring back what the owner withdrew.

## Two networks that peer

```mermaid
flowchart LR
  subgraph NA["Network A"]
    MA["Members of A"] --- BG
  end
  subgraph NB["Network B"]
    BG2["Border gateway"] --- MB["Members of B"]
  end
  BG["Border gateway"] <-->|"each direction held to<br/>the entered network's lists"| BG2
  PA["A's peering record about B<br/>import: B's prefixes A accepts<br/>export: A's prefixes B may reach"] -.-> BG
  PB["B's peering record about A<br/>import: A's prefixes B accepts<br/>export: B's prefixes A may reach"] -.-> BG2
```

Each owner signs one record about the other, on its own control topic. For
one packet a border gateway asks `vrec.Crosses`: the source must be inside
the import list of the network the packet enters, and the destination
inside that network's export list. The export list is closed by default: a
record without one opens nothing.

A transit station carries batches between networks it is no member of. It
signs a transit record under its own topic, and a route record names it in
a via locator. The destination chooses its providers.

## Evidence from a registry

A grant says by its evidence kind why the member may use its prefixes.
Kind 1 is the owner's word. Kind 2 adds a registry's:

```mermaid
sequenceDiagram
  autonumber
  participant O as Owner
  participant RH as Holder of the AS number and prefixes
  participant X as Any holder of records
  participant V as Routinator and rpki-client
  O->>O: bvpc evidence bind: gateway key, AS number, prefixes, not-after
  O->>RH: the binding's SHA-256
  RH->>RH: sign an RPKI Signed Checklist that lists it
  RH-->>O: the checklist
  O->>O: bvpc evidence frame, then grant with evidence kind 2
  X->>X: binding matches the grant, checklist lists it, resources cover it, dates hold
  X->>V: validate the checklist against the trust anchors
  V-->>X: accept or refuse
```

Every validator named must accept. The resource holder withdraws its word
by revoking the checklist's certificate: the checklist no longer validates,
and holders refuse the grant's routes. [evidence.md](evidence.md) gives the bytes, the check and the
validators.

## The exports

```mermaid
flowchart LR
  V["A whole view<br/>from two hosts or more"] --> ES["bvpc export static<br/>signed by the owner"]
  V --> EA["bvpc export assertions<br/>RFC 8416"]
  V --> EB["bvpc export bgp<br/>grants by evidence kind 2 that check"]
  ES --> GS["Gateways that read<br/>a static file"]
  EA --> SC["Validator cache<br/>(StayRTR)"] -->|"RPKI to router"| SR["Site router (FRR)<br/>valid origins only"]
  EB --> BF["Border's FRR<br/>prefix list and network statements"] -->|"eBGP"| UP["Internet upstream"]
```

| Export | Reads | Writes | For |
| --- | --- | --- | --- |
| `export static` | grants in force and the routes a gateway may use, but no route by peering and none of a border-role gateway | one file signed by the owner | gateways that read a file instead of asking hosts |
| `export assertions` | grants in force by evidence kind 1 that carry an AS number | an RFC 8416 file | a site's own router refusing a prefix from the wrong gateway ([stock-routers.md](stock-routers.md)) |
| `export bgp` | grants by evidence kind 2, for the border's AS number, whose evidence checks now | an FRR prefix list and its `network` statements | a border announcing assigned space to an upstream ([border.md](border.md)) |

bvpc speaks no BGP. The host's own routing daemon does, and the export is
the gate on what it may announce. Local and derived space is never
exported.

## What each party is trusted for

| Party | Trusted for | Not trusted for |
| --- | --- | --- |
| The owner | who is a member, which prefixes and site each holds, whom the network peers with | |
| A gateway | where its own prefixes are reached | any prefix or site outside its grant |
| An overlay host | to store and answer | the truth of an answer: a reader checks each one. A host can withhold, which is why a reader asks more than one |
| A header source | the chain's headers, as each holder chose it | |
| A registry, through its validators | that the signer of a checklist holds the AS number and prefixes. That holder, not the registry, names the gateway key | anything a validator did not accept |
| A stamp | to bound what one host stores for one signer | to bound what a reader is given across hosts; page and byte bounds do that |

## What a host keeps

| Kept | Bound |
| --- | --- |
| One record a name, the highest sequence taken | by what the owner signed |
| A journal of changes | rewritten to one line a name when it grows past its slack |
| A floor for every name it ever kept | the name's sequence and hash, no record |
| A log of stamps used | one line a stamp, only ever appended to |

A restart rebuilds the index from the journal.
[module.md](module.md#what-the-host-keeps) has the rules, the settings
and the metrics.

## What is not here

| Not here | Where it is |
| --- | --- |
| The data plane: tunnels, keys, forwarding | a gateway that reads these records |
| A BGP speaker | the site's or the border's own routing daemon |
| Minting a provable topic and funding a home | bcommon `postage`, and the wallet tools a home is opened with |
| A policy for evidence kind 3 | not built: every holder refuses kind 3 today |
