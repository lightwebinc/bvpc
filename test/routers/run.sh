#!/bin/sh
# Runs the stock router rig (rig.sh) through its Go test, which makes the
# test chain's homes, proofs and overlay hosts the rig needs.
#
#   test/routers/run.sh [DIR]
#
# DIR, when given, is an empty directory that keeps the run: results.txt,
# every daemon's configuration and log, and the exported files. Without it
# the run is kept nowhere. RIG_EXPIRE=1 also waits out the router's expire
# interval, ten minutes more. docs/stock-routers.md says what is needed.
set -eu
here=$(cd "$(dirname "$0")/../.." && pwd)
export GOWORK=off
if [ $# -ge 1 ]; then
	mkdir -p "$1"
	BVPC_ROUTERS_DIR=$(cd "$1" && pwd)
	export BVPC_ROUTERS_DIR
fi
cd "$here/engine"
BVPC_ROUTERS=1 exec go test -count=1 -timeout 45m -run '^TestRouters$' -v .
