# Grant evidence: kinds 2 and 3

A member grant says by its evidence kind why the member may use its
prefixes. Kind 1 is the owner's word and needs nothing more. Kinds 2 and 3
say that a registry vouches for the member: kind 2 by an RPKI Signed
Checklist (RSC, RFC 9323) over a binding, kind 3 by origin validation
(RFC 6811). The package `evidence` is the one place bvpc checks them.

A grant by kind 2 or 3 gives authority only to a holder that has a
checker configured (`vrec.State.Evidence`). With none, `Authorized`
refuses its routes by `ErrEvidence` (reason `evidence_rsc`); it never takes
them. A checker accepts nothing its validators did not accept.

## Kind 2: the binding and its RSC

| Step | Who | What |
|---|---|---|
| 1 | the network's owner | writes the binding: this gateway key may use this AS number and these prefixes until a time (`bvpc evidence bind`) |
| 2 | the holder of the AS number and prefixes | signs an RSC whose resources are that AS number and those prefixes, with one checklist entry: the binding's SHA-256, no file name |
| 3 | the owner | frames the two (`bvpc evidence frame`) and issues the grant with them as its evidence, kind 2, the binding's AS number (`bvpc grant -evidence-kind 2 -evidence FILE`) |
| 4 | every holder | checks the evidence against the grant and asks its local validators (below) |

Withdrawal: the resource holder revokes the RSC's end-entity (EE)
certificate (one per RSC, RFC 6487 section 3), and the RSC no longer
validates. The evidence also ends at the earlier of the binding's
not-after and the EE certificate's.

### The binding

One deterministic CBOR map (RFC 8949 section 4.2.1), at most 2,048 bytes,
with exactly these keys and no other:

| Key | Field | Form |
|---|---|---|
| 0 | magic | `gwb` `0x01` |
| 1 | version | 1 |
| 2 | gateway key | 33-byte key, valid |
| 3 | AS number | 1 to 4294967295 |
| 4 | prefixes | list of 1 to 64, each a route record's prefix (`{1: family, 2: the prefix's bytes, 3: its length}`), with no maximum length and no other key, in ascending order of their encodings, none twice |
| 5 | not-after | Unix seconds, 1 or more |

The binding is signed by no one; the RSC that lists its SHA-256 is the
signature. A binding with one IPv6 prefix is 70 bytes.

### The evidence bytes

```
length of the binding   2 bytes, big-endian, 1 to 2048
the binding
length of the RSC       2 bytes, big-endian, 1 to 4096
the RSC                 DER
```

Nothing follows the RSC, and the whole is at most 4,096 bytes (a grant's
evidence bound). With an RSA 2048 EE certificate, one AS number, one prefix
and one entry, the evidence is 1,625 bytes.

### The check

In this order, each a refusal by the reason given; the first that fails
stands:

| # | Check | Reason |
|---|---|---|
| 1 | the framing, the binding and the RSC parse: a CMS SignedData of eContentType `id-ct-signedChecklist`, one certificate, no CRL, SHA-256 | `form` |
| 2 | the binding's key is the grant's member | `key_differs` |
| 3 | the grant gives an AS number, the binding's | `as_differs` |
| 4 | each prefix of the grant lies inside one of the binding's | `prefix_not_bound` |
| 5 | the RSC lists the binding's SHA-256 exactly once without a file name (RFC 9323 section 6, filename-unaware) | `digest_not_listed` |
| 6 | the binding's AS number is inside the RSC's AS resources | `as_outside` |
| 7 | each prefix of the binding lies inside one range of the RSC's address resources (adjacent ranges are not joined) | `prefix_outside` |
| 8 | now is not before the EE certificate's notBefore | `not_yet_valid` |
| 9 | now is before the binding's not-after and the EE certificate's notAfter | `expired` |
| 10 | a validator is configured | `no_validator` |
| 11 | every validator, in order, accepts the RSC with the binding as its document | `revoked`, `expired`, `digest_not_listed`, `rsc_invalid`; `validator_down` when it did not answer |

Checks 1 to 9 read the RSC without checking a signature: they say only
what the RSC claims. Check 11 is the proof: a validator checks the RSC
as an RPKI signed object (RFC 9323 section 5, RFC 6488) against its own
trust anchors, the resources of the RSC against the EE certificate's, and
the path to a trust anchor, revocation included.

### The validators

Both run on the host, beside the gateway, against the same trust anchors.
Routinator is asked first; rpki-client is the second, independent check.
A production checker configures both: every configured validator must
accept, so two independent implementations must agree before a grant
gives authority. One validator is for tests and the lab only;
`bvpc evidence check` warns when it is given one.

| Validator | Command | Accepted only when |
|---|---|---|
| Routinator 0.16 or later | `routinator --no-rir-tals --extra-tals-dir TALS --repository-dir CACHE [ARGS] rsc -n --document BINDING RSC` | exit status 0 and the line `Validation of these documents succeeded` |
| rpki-client 8.0 or later | `rpki-client -j -t TAL -d CACHE [ARGS] -f RSC` | one JSON object, `"type": "rsc"`, `"validation": "OK"`, and the binding's SHA-256 listed once in an entry with no file name |

rpki-client exits 0 whether or not the object validates, so only its JSON
is read; it takes no document, so the digest is compared here. Routinator
has no RSC endpoint in its server, so it is run once per check; `-n`
keeps it from updating its cache during a check. Something else keeps
both caches current: a Routinator `update` and an rpki-client sync with the
same TALs, on a timer. A revocation is seen once both caches hold the new
CRL and the kept verdict (below) has run out.

A validator that is missing, exits in a way not listed above, writes more
than 4 MiB, does not answer within the timeout (30 seconds by default), or
writes output this package does not read, is `validator_down`. That is a
refusal, never an acceptance, and it is marked temporary: a route refused
for it is refused for now (`NotYet`), so it is sent again.

### The verdict cache

The validators' verdict is kept by the SHA-256 of the evidence bytes.
Checks 1 to 9 run every time, so a kept verdict never covers another
grant, key, AS number or prefix.

| Verdict | Kept until the earliest of |
|---|---|
| accepted | now plus `TTL` (10 minutes by default); the EE certificate's notAfter; the binding's not-after |
| refused by a validator | now plus `RefusedTTL` (1 minute by default); the same two expiries |
| `validator_down` | not kept |

At most `MaxEntries` verdicts (4,096 by default) are kept. When full,
expired ones are dropped first, then refusals, then the oldest, so a flood
of evidence that does not check cannot push out accepted verdicts.
Concurrent checks of the same evidence run the validators once; the
others wait for that verdict (or for their own context). `Forget` drops
every verdict.

`VerifyGrant` runs under `Checker.Context` (none: a background context),
bounded overall by `Timeout` for each validator plus one;
`VerifyGrantContext` takes the caller's context. A context that ends is
`validator_down`.

## Kind 3: origin validation

Kind 3 carries no evidence bytes. The grant's AS number and every one of
its prefixes are checked against the validated ROA payloads of the local
validator (`routinator vrps -n --complete -f json`): for each prefix, a
payload of the same AS number covers it, with a maximum length at least
the prefix's maximum length in the grant, so that every route the grant
allows is Valid under RFC 6811. The payloads are kept for `TTL`.

It is weaker than kind 2: it shows the AS number may originate the
prefixes, not that this key speaks for the AS. A checker takes it only
where the network's policy lists it (`Checker.AcceptOrigin`); otherwise
`kind_not_accepted`.

| Reason | When |
|---|---|
| `kind_not_accepted` | the policy does not list kind 3 |
| `as_differs` | the grant gives no AS number |
| `no_vrp_source` | no source of payloads is configured |
| `validator_down` | the source did not answer |
| `origin_invalid` | a prefix, up to its maximum length, is not Valid for the AS number |

## Use

```go
c := &evidence.Checker{Validators: []evidence.Validator{
	&evidence.Routinator{Path: "/usr/local/bin/routinator", TALDir: "/etc/rpki/tals", RepositoryDir: "/var/cache/routinator"},
	&evidence.RPKIClient{Path: "/usr/sbin/rpki-client", TALs: []string{"/etc/rpki/lab.tal"}, CacheDir: "/var/cache/rpki-client"},
}}
st := &vrec.State{ /* ... */ Evidence: c}
err := vrec.Authorized(route, st)
```

From the command line, the same check of evidence against what a grant
says:

```sh
bvpc evidence check -evidence ev.bin -member <key> -as 64500 -prefix 2001:db8:100::/48,64 \
  -routinator routinator -routinator-tals tals -routinator-cache rt-cache \
  -rpki-client rpki-client -rpki-client-tal tals/lab.tal -rpki-client-cache rc-cache
```

It prints `accept`, or `refuse REASON` and exits 1.

The export of assertions for stock routers (`bvpc export assertions`)
leaves out grants by kind 2 or 3: their AS number is the registry's, and
the RPKI already says what it may originate.

## Tests

| Test | What it shows |
|---|---|
| `evidence` package tests | every refusal above against fake validators, the RSC reading, the cache rules, each real validator's output read as above (scripts stand in for the tools) |
| `TestLive` (`make rsc`) | with a lab trust anchor made at run time (`test/rsc/mkrsc.py`) and both real validators: a good grant accepted; digest not listed, key differs, AS outside, AS overclaimed, prefix outside, expired, revoked, each validator down or slow, all refused. Skipped where Routinator, rpki-client, rsync or Python `cryptography` are missing |
| `vrec` vectors | the binding byte for byte against `tools/vectors/gen.py`, and six bindings the decoder refuses |
| fuzz | `FuzzDecodeBinding`, `FuzzParseKind2`, `FuzzParseRSC` |

What `TestLive` saw, Routinator 0.16.2 and rpki-client 9.7:

| Case | Routinator | rpki-client | Checker |
|---|---|---|---|
| good | accept | accept | accept |
| binding not listed | `digest_not_listed` | `digest_not_listed` | `digest_not_listed` |
| RSC lists an AS number its EE certificate does not hold | `rsc_invalid` | `rsc_invalid` | `as_outside` (check 6, before the validators) |
| EE certificate expired | `expired` | `expired` | `expired` |
| EE certificate revoked | `revoked` | `revoked` | `revoked` |
| a validator missing, without its cache, or slow | | | `validator_down` |
