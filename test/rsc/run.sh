#!/bin/sh
# RSC lab trial: a lab trust anchor, an RSC over a binding, checked by two
# independent validators (Routinator `rsc`, rpki-client `-f`). Everything
# runs in a fresh temporary directory; keys are made there and removed on
# exit (set RSC_KEEP=1 to keep the directory). Nothing touches the network.
#
# Needs: python3 with cryptography, rsync, routinator (>= 0.16),
# rpki-client (>= 8.0). Override with ROUTINATOR=... RPKI_CLIENT=...
# With APNIC_RSC_DIR and APNIC_OPENSSL_PREFIX set, the APNIC rpki-rsc-demo
# verify-rsc runs as a third check (see README.md).
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
ROUTINATOR=${ROUTINATOR:-routinator}
RPKI_CLIENT=${RPKI_CLIENT:-rpki-client}
MK="python3 $HERE/mkrsc.py"

W=$(mktemp -d "${TMPDIR:-/tmp}/rsc-lab.XXXXXX")
[ "${RSC_KEEP:-0}" = 1 ] || trap 'rm -r -- "$W"' EXIT
export RSC_REPO="$W/out/repo"
TAL="$W/out/tals/bvpc-lab.tal"
FAIL=0

routinator_check() { # rsc document
  if "$ROUTINATOR" --no-rir-tals --extra-tals-dir "$W/out/tals" \
      --repository-dir "$W/rt-cache" --disable-rrdp \
      --rsync-command "$HERE/rsync-local" \
      rsc --document "$2" "$1" > "$W/rt.log" 2>&1 &&
     grep -q '^Validation of these documents succeeded' "$W/rt.log"; then
    echo accept
  else
    echo refuse
  fi
}

rpki_client_sync() {
  "$RPKI_CLIENT" -R -e "$HERE/rsync-local" -t "$TAL" -d "$W/rc-cache" \
    "$W/rc-out" > "$W/rc-sync.log" 2>&1
}

# rpki-client -f validates the RSC itself; it takes no document. The
# document's SHA-256 is then looked for in the RSC's checklist, unnamed.
rpki_client_check() { # rsc document
  "$RPKI_CLIENT" -j -t "$TAL" -d "$W/rc-cache" -f "$1" > "$W/rc.json" 2>"$W/rc.err" || true
  python3 - "$W/rc.json" "$2" <<'EOF'
import base64, hashlib, json, sys
try:
    j = json.load(open(sys.argv[1]))
except ValueError:
    print("refuse"); sys.exit()
d = base64.b64encode(hashlib.sha256(open(sys.argv[2], "rb").read()).digest()).decode()
ok = j.get("validation") == "OK" and any(
    e.get("hash_digest") == d and "filename" not in e
    for e in j.get("filenamesandhashes", []))
print("accept" if ok else "refuse")
EOF
}

apnic_check() { # rsc document
  if [ -z "${APNIC_RSC_DIR:-}" ]; then echo skip; return; fi
  if "$HERE/apnic/apnic-rsc" verify-rsc --ca-cert-path "$W/ta.pem" \
      --path-unnamed "$2" --in "$1" > "$W/apnic.log" 2>&1 &&
     grep -q '^Verification succeeded' "$W/apnic.log"; then
    echo accept
  else
    echo refuse
  fi
}

expect() { # name want rsc document
  r=$(routinator_check "$3" "$4")
  c=$(rpki_client_check "$3" "$4")
  a=$(apnic_check "$3" "$4")
  s=ok
  [ "$r" = "$2" ] && [ "$c" = "$2" ] || { s=FAIL; FAIL=1; }
  [ "$a" = skip ] || [ "$a" = "$2" ] || { s=FAIL; FAIL=1; }
  printf '%-22s want %-6s routinator %-6s rpki-client %-6s apnic %-6s %s\n' \
    "$1" "$2" "$r" "$c" "$a" "$s"
}

mkdir -p "$W/out" "$W/rc-cache" "$W/rc-out" "$W/rt-cache"
$MK repo "$W/out" > /dev/null
python3 -c 'import sys; from cryptography import x509; from cryptography.hazmat.primitives.serialization import Encoding; sys.stdout.buffer.write(x509.load_der_x509_certificate(open(sys.argv[1], "rb").read()).public_bytes(Encoding.PEM))' "$RSC_REPO/ta.cer" > "$W/ta.pem"
B="$W/out/binding.cbor"
$MK binding "$B" --as 64500 --prefix 2001:db8:100::/40
$MK rsc "$W/out" good "$B" --as 64500 --prefix 2001:db8:100::/40
# EE certificate claims space the trust anchor does not hold (RFC 9637
# documentation space 3fff::/20, outside 2001:db8::/32).
$MK rsc "$W/out" outside-ee "$B" --as 64500 --prefix 3fff::/24
# EE holds AS 64500 only; the RSC lists AS 64501 (RFC 9323 section 5, step 2).
$MK rsc "$W/out" outside-rsc "$B" --as 64501 --ee-as 64500 --prefix 2001:db8:100::/40
rpki_client_sync

echo
expect good accept "$W/out/good.sig" "$B"
cp "$B" "$W/changed.cbor"
printf '\001' | dd of="$W/changed.cbor" bs=1 seek=40 conv=notrunc 2>/dev/null
expect changed-binding refuse "$W/out/good.sig" "$W/changed.cbor"
expect outside-ee-resources refuse "$W/out/outside-ee.sig" "$B"
expect outside-rsc-resources refuse "$W/out/outside-rsc.sig" "$B"

# Revoke the good RSC's EE certificate: new CRL and manifest, then re-sync.
$MK repo "$W/out" --revoke good > /dev/null
rpki_client_sync
expect revoked-ee refuse "$W/out/good.sig" "$B"

echo
[ "$FAIL" = 0 ] && echo "PASS" || { echo "FAIL"; exit 1; }
