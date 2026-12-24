#!/bin/sh
# Runs bgateway's own `bgw-site grants verify` on a static file that
# `bvpc export static` writes, and on the same file with one byte changed.
#
#   tools/bgw-verify.sh <bgateway checkout>
#
# It builds bgw-site from the checkout, then runs the command's end-to-end
# test (engine, TestCommand) with BVPC_BGW_SITE set, which makes that test
# hand its exported file to the binary and print what the binary says.
set -eu
[ $# -eq 1 ] || { echo "usage: $0 <bgateway checkout>" >&2; exit 2; }
here=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d "${TMPDIR:-/var/tmp}/bgw-verify.XXXXXX")
trap 'rm -f "$tmp/bgw-site" "$tmp/out"; rmdir "$tmp"' EXIT
export GOWORK=off
(cd "$1" && go build -buildvcs=false -o "$tmp/bgw-site" ./cmd/bgw-site)
cd "$here/engine"
status=0
BVPC_BGW_SITE="$tmp/bgw-site" go test -count=1 -run '^TestCommand$' -v . >"$tmp/out" 2>&1 || status=$?
if [ "$status" -ne 0 ]; then cat "$tmp/out"; exit "$status"; fi
grep -E 'bgw-site grants verify|^(---|ok|PASS)' "$tmp/out"
