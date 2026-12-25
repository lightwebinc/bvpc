# RSC lab trial

`make rsc` runs `run.sh`, then the `evidence` package's live test
(`TestLive`, [docs/evidence.md](../../docs/evidence.md)), which makes its
own trust anchor with `mkrsc.py` and proves each refusal through both
validators.

`run.sh` makes a lab trust anchor, an RPKI Signed Checklist (RSC, RFC 9323)
over a sample binding, and checks five cases with two independent
validators. Background and findings: [docs/rsc.md](../../docs/rsc.md).

```
make rsc            # or: test/rsc/run.sh
```

Everything happens in a new directory under `$TMPDIR`; the keys are made
there at run time and removed on exit (`RSC_KEEP=1` keeps the directory).
No object is fetched over the network: both validators run with
`rsync-local`, which maps `rsync://rpki.example/repo/` to the local
directory.

## Files

| File | What it is |
|---|---|
| `run.sh` | the trial |
| `holder.sh` | the lab path of a holder: a kept trust anchor, both caches synced, `holder.env` and `evidence.json` naming the validators, and kind 2 evidence for a member key ([docs/evidence.md](../../docs/evidence.md#holders-an-overlay-host-and-a-gateway)) |
| `mkrsc.py` | makes the trust anchor, its CRL and manifest, the TAL, a binding in the package's format (`--key`, `--not-after`), RSCs (`--ee-from`, `--ee-days` set the EE certificate's validity), and ROAs (RFC 9582) in the trust anchor's publication point (`roa OUT NAME --as N --prefix P[-MAX]`, `--remove`; the manifest is made again). Revocations are kept in `state.json` |
| `rsync-local` | rsync stand-in for both validators |
| `apnic/apnic-rsc`, `apnic/rsync` | run the APNIC proof of concept's `verify-rsc` as an optional third check |

## Tools, as tried

| Tool | Version | How it was installed |
|---|---|---|
| Routinator | 0.16.2 | `cargo install --locked routinator --root DIR` (Rust 1.93) |
| rpki-client | 9.7 (portable) | the Ubuntu package; or a source build |
| Python | 3.14, `cryptography` 46.0.5 | distro packages |
| rsync | 3.5.2 | distro package |
| APNIC rpki-rsc-demo (optional) | commit `96f06d1` | source checkout of `github.com/APNIC-net/rpki-rsc-demo`, its Perl modules from distro packages (and `File::Slurp`), OpenSSL 3.3.1 built from source with the demo's `cms.diff` and `enable-rfc3779` |

Point the script at the tools with `PATH`, or `ROUTINATOR=` and
`RPKI_CLIENT=`. For the third check set `APNIC_RSC_DIR` (the checkout) and
`APNIC_OPENSSL_PREFIX` (the patched OpenSSL's install prefix).

## The commands each validator runs

Routinator, with the lab TAL alone (`--no-rir-tals`) and its own cache:

```
routinator --no-rir-tals --extra-tals-dir OUT/tals --repository-dir CACHE \
  --disable-rrdp --rsync-command test/rsc/rsync-local \
  rsc --document binding.cbor good.sig
```

rpki-client, a sync with the lab TAL alone, then file mode:

```
rpki-client -R -e test/rsc/rsync-local -t OUT/tals/bvpc-lab.tal -d CACHE OUTDIR
rpki-client -j -t OUT/tals/bvpc-lab.tal -d CACHE -f good.sig
```

`rpki-client -f` validates the RSC and prints its checklist; it takes no
document and exits 0 whether or not the object validates. The script reads
the JSON: `"validation": "OK"`, and the binding's SHA-256 listed in an
entry without a file name.

APNIC (optional):

```
apnic/apnic-rsc verify-rsc --ca-cert-path ta.pem --path-unnamed binding.cbor --in good.sig
```

## Expected output

```
good                   want accept routinator accept rpki-client accept apnic accept ok
changed-binding        want refuse routinator refuse rpki-client refuse apnic refuse ok
outside-ee-resources   want refuse routinator refuse rpki-client refuse apnic refuse ok
outside-rsc-resources  want refuse routinator refuse rpki-client refuse apnic refuse ok
revoked-ee             want refuse routinator refuse rpki-client refuse apnic refuse ok

PASS
```

Without the APNIC variables the `apnic` column reads `skip`.

The reasons each validator gives, as seen in the trial:

| Case | Routinator | rpki-client | APNIC |
|---|---|---|---|
| changed-binding | `Failed to match document to valid entry in the check list` | RSC validates; the digest is not in the checklist | `Unable to find digest ... in RSC` |
| outside-ee-resources | `certificate is overclaiming IPv6 resources` | `RFC 3779 resource not subset of parent's resources` | `RFC 3779 resource not subset of parent's resources` |
| outside-rsc-resources | `overclaimed AS resources: AS64501` | `RSC ResourceBlock uncovered: AS 64501` | `RSC ASN resources not within certificate's resources` |
| revoked-ee | `certificate has been revoked` | `certificate revoked` | `certificate revoked` |

## Sizes

| Object | Bytes |
|---|---|
| Binding (sample) | 70 |
| RSC, RSA 2048 EE, one unnamed entry, one AS and one prefix | 1551 |
