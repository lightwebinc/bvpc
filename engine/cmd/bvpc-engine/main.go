// Command bvpc-engine is the Go overlay host (overlay-engine pkg/host) with
// the engine's standard modules and the bvpc module compiled in. It is the
// whole command line of overlay-engine under this name; OVERLAY_MODULES
// chooses which modules a host mounts, and naming bvpc there carries
// tm_bvpc_ topics and ls_bvpc (docs/module.md lists the settings).
//
//	bvpc-engine                 run the host
//	bvpc-engine store <cmd>     inspect, back up or maintain a store
//	bvpc-engine version
package main

import (
	"os"

	"github.com/lightwebinc/overlay-engine/pkg/host"

	// The engine's standard modules.
	_ "github.com/lightwebinc/overlay-engine/modules/anytx"
	_ "github.com/lightwebinc/overlay-engine/modules/bbox"
	_ "github.com/lightwebinc/overlay-engine/modules/bdns"
	_ "github.com/lightwebinc/overlay-engine/modules/blogs"
	_ "github.com/lightwebinc/overlay-engine/modules/borg"
	_ "github.com/lightwebinc/overlay-engine/modules/bsecret"
	_ "github.com/lightwebinc/overlay-engine/modules/bstore"
	_ "github.com/lightwebinc/overlay-engine/modules/bweb"
	_ "github.com/lightwebinc/overlay-engine/modules/finger"

	// The bvpc module.
	_ "github.com/lightwebinc/bvpc/engine"
)

// Version is stamped at build time (-X main.Version=...).
var Version = "dev"

func main() {
	os.Exit(host.Main(host.Options{Name: "bvpc-engine", Version: Version}))
}
