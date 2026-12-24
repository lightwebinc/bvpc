// bvpc is the command for the records of a virtual network: create a
// network, grant and withdraw members, publish and withdraw routes, peer
// two networks, show and verify what overlay hosts hold, and export a
// static file and an assertion file. docs/command.md describes it.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/lightwebinc/bvpc/internal/vcli"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := vcli.Run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}
