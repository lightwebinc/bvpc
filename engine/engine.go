// Package engine mounts the bvpc module (github.com/lightwebinc/bvpc/vmod)
// in the Go overlay engine: a binary that imports this package for its
// init, and names bvpc in OVERLAY_MODULES, carries tm_bvpc_ topics and
// ls_bvpc. It is a Go module of its own, so that nothing else in bvpc
// depends on an engine.
package engine

import (
	"context"

	"github.com/lightwebinc/overlay-engine/pkg/module"

	"github.com/lightwebinc/bvpc/vmod"
)

// Name is the module name in OVERLAY_MODULES.
const Name = vmod.Name

func init() { module.Register(Name, New) }

// New builds the module from the host's settings and starts its terms
// route.
func New(h module.Host) (module.Module, error) {
	m, err := vmod.New(h.Contract(), h.Env())
	if err != nil {
		return module.Module{}, err
	}
	h.Go(func(ctx context.Context) {
		if err := m.Start(ctx); err != nil && h.Log != nil {
			h.Log.Error("bvpc terms route stopped", "err", err)
		}
	})
	return m.Module, nil
}
