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

[ $# -ge 1 ] || { echo "usage: $0 DIR [MEMBER_HEX AS PREFIX...]" >&2; exit 2; }
HERE=$(cd "$(dirname "$0")" && pwd)
ROUTINATOR=$(command -v "${ROUTINATOR:-routinator}")
RPKI_CLIENT=$(command -v "${RPKI_CLIENT:-rpki-client}")
MK="python3 -I $HERE/mkrsc.py"
D=$(mkdir -p "$1" && cd "$1" && pwd)
shift
export RSC_REPO="$D/out/repo"
TAL="$D/out/tals/bvpc-lab.tal"
mkdir -p "$D/rt-cache" "$D/rc-cache" "$D/rc-out" "$D/work"
[ -f "$TAL" ] || $MK repo "$D/out" > /dev/null

if [ $# -ge 3 ]; then
  MEMBER=$1 AS=$2
  shift 2
  P=""
  for p in "$@"; do P="$P --prefix $p"; done
  # shellcheck disable=SC2086 # one flag a prefix
  $MK binding "$D/out/binding.cbor" --key "$MEMBER" --as "$AS" $P > /dev/null
  # shellcheck disable=SC2086
  $MK rsc "$D/out" member "$D/out/binding.cbor" --as "$AS" $P > /dev/null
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
cat > "$D/evidence.json" <<EOF
{"evidence": {"routinator": "$ROUTINATOR", "routinator_tals": "$D/out/tals", "routinator_cache": "$D/rt-cache",
  "rpki_client": "$RPKI_CLIENT", "rpki_client_tals": ["$TAL"], "rpki_client_cache": "$D/rc-cache", "work_dir": "$D/work"}}
EOF
echo "$D/holder.env"
echo "$D/evidence.json"
[ ! -f "$D/evidence.bin" ] || echo "$D/evidence.bin"
