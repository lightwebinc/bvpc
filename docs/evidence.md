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
| 11 | every validator, in order, accepts the RSC with the binding as its document | `expired`, `not_yet_valid`, `digest_not_listed`, `rsc_invalid`; `validator_down` when it did not answer ([how a refusal is named](#how-a-validators-refusal-is-named)) |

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

### How a validator's refusal is named

The reason never comes from a validator's words, so a change of wording in
a new release cannot change it. Neither tool reports why it refused in a
machine-readable form: Routinator gives only its exit status, rpki-client
`"validation": "Failed"` with an `error` in words. A refusal is named from
facts this package reads itself:

| Fact | Reason |
|---|---|
| now is before the RSC's EE notBefore | `not_yet_valid` |
| now is at or past the EE notAfter | `expired` |
| the RSC does not list the binding's SHA-256 once without a file name | `digest_not_listed` |
| anything else, a revoked EE certificate included | `rsc_invalid` from rpki-client; `validator_down` from Routinator |

The tool's own words stay in the refusal's detail, for the reader.
There is no `revoked` reason: neither validator reports a revocation in a
machine-readable form, so a revoked EE certificate is `rsc_invalid`.

A definite revocation or overclaim refusal needs rpki-client in the
validator list. With Routinator alone, a revoked EE certificate (or an RSC
whose resources its certificate does not hold, when check 6 does not catch
it) gives only `validator_down`: never an acceptance, and a holder drops
the route after its own grace, but never a final refusal.

| Output | Read as |
|---|---|
| Routinator exits 0 with the success line | accept |
| Routinator exits 0 without it | `validator_down` |
| Routinator exits with another status | `expired`, `not_yet_valid` or `digest_not_listed` when the facts above prove one; otherwise `validator_down`, since Routinator exits 1 for an outage (no cache) as for a refusal |
| rpki-client exits other than 0, or its output is not one JSON object of type `rsc` | `validator_down` |
| rpki-client `validation` other than `OK` | a refusal, named as above |

Every output not listed is a refusal, never an acceptance.

The checker asks every validator. The first definite refusal stands, and
it wins over another validator's `validator_down`: with rpki-client
configured, a revoked EE certificate is a final refusal. `validator_down`
is returned only when no validator gives a definite answer.

Known limit: rpki-client run on a stale or partial cache can report
`"validation": "Failed"` with exit status 0 and its JSON. That reads as a
definite `rsc_invalid`, and it is kept for `RefusedTTL` (1 minute), so a
good grant is refused until the cache is synced and the minute passes.
Keep the rpki-client cache synced on a timer.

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
| accepted | now plus `TTL` (5 minutes by default, `BVPC_EVIDENCE_TTL` in the module); the EE certificate's notAfter; the binding's not-after |
| refused by a validator | now plus `RefusedTTL` (1 minute by default); the same two expiries |
| `validator_down` | not kept |

An accepted verdict covers a revocation for up to `TTL`: a holder sees a
revoked EE certificate at most `TTL` after its validators' caches hold the
new CRL. The default `TTL` equals the recommended cache refresh (5
minutes, [border.md](border.md#how-soon-a-revocation-takes-effect)); a
shorter one asks the validators more often against the same cache and
gains nothing until the refresh is shorter too.

At most `MaxEntries` verdicts (4,096 by default) are kept. When full,
expired ones are dropped first, then refusals, then the oldest, so a flood
of evidence that does not check cannot push out accepted verdicts.
Concurrent checks of the same evidence run the validators once; the
others wait for that verdict (or for their own context). `Forget` drops
every verdict.

A caller that keeps verdicts of its own, such as a gateway, calls
`CheckGrant(ctx, grant, now, maxAge)`. A kept verdict made `maxAge` or
more before `now` is not used for it: the validators are asked again, and
the new verdict is kept for every caller. `CheckGrant` also returns when
the verdict was made. The caller keeps it until that time plus `maxAge`,
so it never holds a verdict older than `maxAge`, whatever other callers
of the same `Checker` asked before it. With `maxAge` zero any kept
verdict is used, as with `Check`.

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

### Holders: an overlay host and a gateway

Every holder of records asks the same package, configured by
`evidence.Settings`: the module from the environment
(`evidence.SettingsFromEnv(getenv, "BVPC_")`), a gateway (bgateway
`bgw-site`) from the `evidence` block of its configuration file. The vlook
client takes a checker in `Client.Evidence`.

| Variable (module) | JSON key (gateway) | Meaning |
|---|---|---|
| `BVPC_EVIDENCE_ROUTINATOR` | `routinator` | the routinator binary, an absolute path; empty: not asked |
| `BVPC_EVIDENCE_ROUTINATOR_TALS` | `routinator_tals` | its TAL directory, required with it; the bundled RIR TALs are left out |
| `BVPC_EVIDENCE_ROUTINATOR_CACHE` | `routinator_cache` | its repository cache |
| `BVPC_EVIDENCE_ROUTINATOR_ARGS` | `routinator_args` | more global options (comma-separated in the environment) |
| `BVPC_EVIDENCE_RPKI_CLIENT` | `rpki_client` | the rpki-client binary, an absolute path; empty: not asked |
| `BVPC_EVIDENCE_RPKI_CLIENT_TALS` | `rpki_client_tals` | its TAL files, at least one with it (comma-separated in the environment) |
| `BVPC_EVIDENCE_RPKI_CLIENT_CACHE` | `rpki_client_cache` | its cache, filled by a sync with the same TALs |
| `BVPC_EVIDENCE_RPKI_CLIENT_ARGS` | `rpki_client_args` | more options |
| `BVPC_EVIDENCE_WORK_DIR` | `work_dir` | where one check's files are written; empty: the system's |
| `BVPC_EVIDENCE_TIMEOUT` | `timeout` | one validator's bound, 30 s when not set |
| `BVPC_EVIDENCE_TTL` | | how long an accepted verdict is kept, 5 minutes when not set (the recommended validator cache refresh). It also bounds how long the validated ROA payloads for kind 3 are kept. Lower it to see a revocation sooner ([border.md](border.md#how-soon-a-revocation-takes-effect)) |

A relative path, a validator without its TALs, or options for a
validator not named stop the start. The holder fails closed:

| Validators named | Grants by kind 2 | At start |
|---|---|---|
| none | every route under one refused (`evidence_rsc`, `no_validator`) | warning: `no validator configured` |
| one | checked by that one | warning: one validator, a production checker asks both |
| both | checked by both; every one must accept | none |

Kind 3 is refused by every holder (`kind_not_accepted`): no holder reads
a network's policy for it yet. Nothing at a holder keeps the caches
current: a Routinator `update` and an rpki-client sync on a timer do, as
above.

**The lab path.** `test/rsc/holder.sh DIR [MEMBER AS PREFIX...]` makes a
lab trust anchor in `DIR`, syncs both validators to it, and writes
`holder.env` (the variables above) and `evidence.json` (the gateway's
block); with a member key it also writes `evidence.bin`, kind 2 evidence
for that key. Run it again with no member to sync again after a change
(for example `mkrsc.py repo DIR/out --revoke member`). Package
`evidence/evtest` makes unsigned kind 2 evidence for tests with a fake
validator.

The export of assertions for stock routers (`bvpc export assertions`)
leaves out grants by kind 2 or 3: their AS number is the registry's, and
the RPKI already says what it may originate.

## Tests

| Test | What it shows |
|---|---|
| `evidence` package tests | every refusal above against fake validators, the RSC reading, the cache rules (with `CheckGrant`'s `maxAge` and verdict time), each real validator's output read as above (scripts stand in for the tools); `TestCapturedOutputs` replays the outputs both tools wrote in `TestLive` and a Routinator run with no cache (`evidence/testdata/validators`), as written and with every line of their words replaced, and the reasons do not change |
| `TestLive` (`make rsc`) | with a lab trust anchor made at run time (`test/rsc/mkrsc.py`) and both real validators: a good grant accepted; digest not listed, key differs, AS outside, AS overclaimed, prefix outside, expired, revoked, each validator down or slow, all refused. Skipped where Routinator, rpki-client, rsync or Python `cryptography` are missing |
| `vrec` vectors | the binding byte for byte against `tools/vectors/gen.py`, and six bindings the decoder refuses |
| vmod `TestEvidenceKind2`, vlook `TestCollectEvidenceKind2` | a route under a grant by kind 2 taken when the validators accept; refused with no checker, no validator, a validator that refuses or is down, or evidence for another key |
| vmod `TestLiveEvidence` | the module configured by `holder.env` alone takes a route under kind 2 lab evidence, and refuses it once the EE certificate is revoked and the caches synced. Skipped without the tools |
| fuzz | `FuzzDecodeBinding`, `FuzzParseKind2`, `FuzzParseRSC` |

What `TestLive` saw, Routinator 0.16.2 and rpki-client 9.7:

| Case | Routinator | rpki-client | Checker |
|---|---|---|---|
| good | accept | accept | accept |
| binding not listed | `digest_not_listed` | `digest_not_listed` | `digest_not_listed` |
| RSC lists an AS number its EE certificate does not hold | `rsc_invalid` | `rsc_invalid` | `as_outside` (check 6, before the validators) |
| EE certificate expired | `expired` | `expired` | `expired` |
| EE certificate revoked | `validator_down` | `rsc_invalid` | `rsc_invalid` (a definite refusal wins over `validator_down`) |
| a validator missing, without its cache, or slow | | | `validator_down` |
