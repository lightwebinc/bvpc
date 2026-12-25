# A lab trust anchor and RPKI Signed Checklists

Evidence kind 2 binds a gateway key to an AS number and prefixes: the
binding is a small CBOR object ([evidence.md](evidence.md)), and an RPKI Signed Checklist (RSC, RFC
9323) lists its SHA-256 without a file name. This page records the lab
trust anchor that signs such RSCs, how two independent validators check
them, and what each one needs. The trial is `make rsc`
([test/rsc](../test/rsc/README.md)).

Lab only. The trust anchor holds documentation resources; its TAL is for
lab validators and is never loaded by a validator that serves routers.

## Does a validator check an RSC against a lab trust anchor?

Yes, both do, with the lab TAL alone.

| Validator | How it takes the lab TAL | What it needs besides the TAL | How it checks the binding |
|---|---|---|---|
| Routinator 0.16.2 | `--no-rir-tals --extra-tals-dir DIR` | a full validation run (`rsc` "performs a validation run in order to find the necessary certificates"), so the trust anchor's publication point must be fetchable and hold a valid manifest and CRL | `routinator rsc --document FILE RSC`: the document's digest must match a checklist entry |
| rpki-client 9.7 | `-t FILE` | a prior sync into the cache (`-d DIR`) with the same TAL; `-f` then builds the chain from the cache | it does not: `-f` validates the RSC and prints its checklist; the caller compares the digest |

Two things a caller must handle:

- `rpki-client -f` exits 0 whether or not the object validates. Read the
  `validation` field of its `-j` output (`"OK"` or `"Failed, ..."`).
- Routinator accepts an entry without a file name when given a document
  path: in 0.16.2 a checklist entry matches when its hash matches and it
  either has no file name or the document's file name. So a binding
  listed without a name checks under `--document` whatever the file is
  called.

A TAL and a trust anchor certificate alone are not enough for either
tool: rpki-client reports `no valid manifest available` and treats the
trust anchor as non-functional until its publication point holds a valid
manifest (RFC 9286) and CRL. The lab therefore publishes both, and both
validators fetch them through rsync (the trial maps the rsync URI to a
local directory; a lab host would serve it with an rsync daemon or RRDP).

Routinator 0.16.2 checks RSCs only through the `rsc` command; we found no
RSC endpoint in its HTTP server. The command validates the repository
each time (`-n` uses the cache without updating it), so a checker beside
the gateway calls it and caches the verdict.

## The lab objects

| Object | Profile |
|---|---|
| Trust anchor | self-signed, RSA 2048, SHA-256; resources `2001:db8::/32` (RFC 3849) and AS 64496-64511, 65536-65551 (RFC 5398), both critical; SIA `caRepository` and `rpkiManifest` under `rsync://rpki.example/repo/ta/` |
| TAL | RFC 8630 section 2.2: the TA URI `rsync://rpki.example/repo/ta.cer`, a blank line, the base64 SubjectPublicKeyInfo |
| CRL, manifest | one each in the trust anchor's publication point; the manifest lists the CRL and is signed by its own EE certificate (resources inherited) |
| RSC EE certificate | issued by the trust anchor, explicit resources (no inherit), no SIA, a new key pair each |
| RSC | CMS SignedData, eContentType `1.2.840.113549.1.9.16.1.48`, `asID` and `ipAddrBlocks` as the binding's, SHA-256, one checklist entry: the binding's digest, no file name |

`mkrsc.py roa` also publishes a ROA (RFC 9582: eContentType
`1.2.840.113549.1.9.16.1.24`, its own EE certificate with explicit
address resources, no AS resources, SIA `signedObject`) in the trust
anchor's publication point and lists it in the manifest; Routinator 0.16.2
and rpki-client 9.7 both take it as a validated ROA payload. The border
rig ([border.md](border.md)) serves it to an upstream router over RTR.

`test/rsc/mkrsc.py` writes all of them with Python `cryptography` and a
small DER writer; no patched OpenSSL is needed. The APNIC `rpki-rsc-demo`
proof of concept checks the same objects as an optional third verifier
(its `verify-rsc --path-unnamed`).

## What the trial shows

| Case | Expected | Routinator | rpki-client |
|---|---|---|---|
| the binding and its RSC | accept | accept | accept |
| one byte of the binding changed | refuse | refuse: no checklist entry matches | RSC valid, digest not listed: refuse |
| EE certificate holds `3fff::/24` (RFC 9637 documentation space, outside the trust anchor) | refuse | refuse: overclaiming | refuse: not a subset of the parent's resources |
| RSC lists AS 64501, its EE certificate holds AS 64500 | refuse | refuse: overclaimed AS | refuse: ResourceBlock uncovered |
| EE certificate revoked on the CRL | refuse | refuse: revoked | refuse: revoked |

An RSC with an RSA 2048 EE certificate, one AS, one prefix and one entry is
1551 bytes; the sample binding is 70 bytes.

The binding's format, the evidence it travels in, and the package that
checks it with both validators: [evidence.md](evidence.md).

## What RFC 9323 says that this relies on

| Point | Where |
|---|---|
| An RSC follows the RFC 6488 signed object template, except that the EE certificate's SIA extension MUST be omitted | section 2 |
| RSCs MUST NOT be distributed through the global RPKI repository system; the transport is left open | section 2 |
| The CA MUST sign only one RSC with each EE certificate and generate a new key pair for each RSC ("one-time-use", RFC 6487 section 3) | section 2.1 |
| eContentType `id-ct-signedChecklist`, `1.2.840.113549.1.9.16.1.48`, in both the eContentType and the ContentType signed attribute | section 3 |
| `fileName` is optional, so nameless objects are addressed by digest alone | section 4.4.1 |
| AS identifiers and IP addresses in the RSC MUST be a subset of the EE certificate's, which MUST NOT contain "inherit" | section 5, steps 2 and 3 |
| With no file name given, verification is "filename-unaware": exactly one matching entry without a file name | section 6 |
| RSC data is self-asserted: a relying party MUST NOT assume anything about the signer beyond its control of the issuing CA; RPKI certificates are not bound to real-world identities | section 8 |
| CRL entries and serial gaps can hint that unpublished RSC EE certificates exist; the lab CA uses sequential serials, a real CA would use random ones | section 8 |

RFC 6487 section 3: because each signed object has its own EE
certificate, revoking the certificate revokes the object. That is how a
binding is withdrawn.
