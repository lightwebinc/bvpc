#!/bin/sh
# Lab evidence for a holder of records: a lab trust anchor, both
# validators' caches synced to it, and the settings an overlay host
# (BVPC_EVIDENCE_*) and a gateway (bgw-site "evidence") name them by.
# With a member key, also kind 2 evidence for that key, ready for
# `bvpc grant -evidence-kind 2 -evidence`.
#
#   test/rsc/holder.sh DIR [MEMBER_HEX AS PREFIX...]
#
# DIR is made and kept: it holds the trust anchor's keys (lab only, made
# here), the caches, holder.env, evidence.json and, with a member,
# evidence.bin. Run it again with a new member to add evidence under the
# same anchor. Needs what run.sh needs (README.md).
set -eu

usage() { echo "usage: $0 DIR [MEMBER_HEX AS PREFIX...]" >&2; exit 2; }
[ $# -ge 1 ] || usage
# A member needs its AS number and at least one prefix.
[ $# -eq 1 ] || [ $# -ge 4 ] || usage
need() { # the path of a tool, or an error naming it
  command -v "$1" 2>/dev/null || { echo "$0: $1 not found: see test/rsc/README.md (or set ROUTINATOR, RPKI_CLIENT)" >&2; exit 1; }
}
HERE=$(cd "$(dirname "$0")" && pwd)
ROUTINATOR=$(need "${ROUTINATOR:-routinator}")
RPKI_CLIENT=$(need "${RPKI_CLIENT:-rpki-client}")
need rsync > /dev/null
need python3 > /dev/null
MK() { python3 -I "$HERE/mkrsc.py" "$@"; }
D=$(mkdir -p "$1" && cd "$1" && pwd)
shift
export RSC_REPO="$D/out/repo"
TAL="$D/out/tals/bvpc-lab.tal"
mkdir -p "$D/rt-cache" "$D/rc-cache" "$D/rc-out" "$D/work"
[ -f "$TAL" ] || MK repo "$D/out" > /dev/null

if [ $# -ge 3 ]; then
  MEMBER=$1 AS=$2
  shift 2
  for p in "$@"; do set -- "$@" --prefix "$p"; shift; done
  MK binding "$D/out/binding.cbor" --key "$MEMBER" --as "$AS" "$@" > /dev/null
  MK rsc "$D/out" member "$D/out/binding.cbor" --as "$AS" "$@" > /dev/null
  python3 -I - "$D/out/binding.cbor" "$D/out/member.sig" "$D/evidence.bin" <<'EOF'
import struct, sys
b, r = open(sys.argv[1], "rb").read(), open(sys.argv[2], "rb").read()
open(sys.argv[3], "wb").write(struct.pack(">H", len(b)) + b + struct.pack(">H", len(r)) + r)
EOF
fi

# Bring both caches up to the lab repository (a timer does this on a host).
"$ROUTINATOR" --no-rir-tals --extra-tals-dir "$D/out/tals" --repository-dir "$D/rt-cache" \
  --disable-rrdp --rsync-command "$HERE/rsync-local" update > "$D/rt-update.log" 2>&1
"$RPKI_CLIENT" -R -e "$HERE/rsync-local" -t "$TAL" -d "$D/rc-cache" "$D/rc-out" > "$D/rc-sync.log" 2>&1

cat > "$D/holder.env" <<EOF
BVPC_EVIDENCE_ROUTINATOR=$ROUTINATOR
BVPC_EVIDENCE_ROUTINATOR_TALS=$D/out/tals
BVPC_EVIDENCE_ROUTINATOR_CACHE=$D/rt-cache
BVPC_EVIDENCE_RPKI_CLIENT=$RPKI_CLIENT
BVPC_EVIDENCE_RPKI_CLIENT_TALS=$TAL
BVPC_EVIDENCE_RPKI_CLIENT_CACHE=$D/rc-cache
BVPC_EVIDENCE_WORK_DIR=$D/work
EOF
# The JSON is written by Python, so any path is escaped.
python3 -I - "$D/evidence.json" "$ROUTINATOR" "$D/out/tals" "$D/rt-cache" "$RPKI_CLIENT" "$TAL" "$D/rc-cache" "$D/work" <<'EOF'
import json, sys
o, rt, tals, rtc, rc, tal, rcc, work = sys.argv[1:]
json.dump({"evidence": {"routinator": rt, "routinator_tals": tals, "routinator_cache": rtc, "rpki_client": rc,
                        "rpki_client_tals": [tal], "rpki_client_cache": rcc, "work_dir": work}}, open(o, "w"), indent=1)
EOF
echo "$D/holder.env"
echo "$D/evidence.json"
[ ! -f "$D/evidence.bin" ] || echo "$D/evidence.bin"
