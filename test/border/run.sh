#!/bin/sh
# Runs the border rig (rig.sh) through its Go test, which makes the test
# chain's homes, proof and overlay hosts the rig needs.
#
#   test/border/run.sh [DIR]
#
# DIR, when given, is an empty directory that keeps the run: results.txt,
# every daemon's configuration and log, the lab RPKI objects and the
# exported files. docs/border.md says what is needed.
set -eu
here=$(cd "$(dirname "$0")/../.." && pwd)
export GOWORK=off
if [ $# -ge 1 ]; then
	mkdir -p "$1"
	BVPC_BORDER_DIR=$(cd "$1" && pwd)
	export BVPC_BORDER_DIR
fi
cd "$here/engine"
BVPC_BORDER=1 exec go test -count=1 -timeout 45m -run '^TestBorder$' -v .
