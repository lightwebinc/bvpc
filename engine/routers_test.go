package engine_test

import (
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/lightwebinc/overlay-engine/pkg/hosttest"

	"github.com/lightwebinc/bvpc/engine"
	"github.com/lightwebinc/bvpc/internal/vtest"
	"github.com/lightwebinc/bvpc/vrec"
)

// The stock router test: a site router (FRR with origin validation) that
// takes its gateways' BGP routes only when a validator cache, fed from
// `bvpc export assertions`, says they are valid. docs/stock-routers.md
// describes it and test/routers/rig.sh is the rig.
//
// It runs only when BVPC_ROUTERS=1, and inside a user namespace
// (unshare -Urnm) unless it is root already, so it needs no privilege and
// leaves nothing on the host. It needs FRR with its RPKI module, StayRTR,
// jq, ip and unshare.
//
// This test makes what a script cannot: homes with a sheet of record
// stamps, two networks' ownership proofs, a header source and four overlay
// hosts, all on a test chain. The rig then runs the built bvpc binary for
// every record and every export.

const (
	envRoutersInner = "BVPC_ROUTERS_INNER"
	envRoutersBin   = "BVPC_ROUTERS_BIN"
	envRoutersDir   = "BVPC_ROUTERS_DIR"
)

func TestRouters(t *testing.T) {
	if os.Getenv(envRoutersInner) == "1" {
		routersInner(t)
		return
	}
	if os.Getenv("BVPC_ROUTERS") != "1" {
		t.Skip("set BVPC_ROUTERS=1 to run the stock router test (Linux, FRR with its RPKI module, StayRTR, jq, ip and unshare; no root needed where user namespaces are allowed)")
	}
	dir := os.Getenv(envRoutersDir)
	if dir == "" {
		dir = t.TempDir()
	}
	bin := filepath.Join(dir, "bvpc")
	build := exec.Command("go", "build", "-o", bin, "./cmd/bvpc")
	build.Dir = ".."
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	// A process namespace too: every daemon the rig starts ends with it.
	how := "-Urnmpf"
	if os.Geteuid() == 0 {
		how = "-nmpf"
	}
	cmd := exec.Command("unshare", how, "--kill-child", "--mount-proc", "--propagation", "private", os.Args[0], "-test.run", "^TestRouters$", "-test.v", "-test.timeout", "40m") //nolint:gosec // the test's own binary
	cmd.Env = append(os.Environ(), envRoutersInner+"=1", envRoutersBin+"="+bin, envRoutersDir+"="+dir)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("the test inside the namespace: %v", err)
	}
}

// routerHome is a home the built command made. An owner's home gets a
// sheet of record stamps; a gateway's home only lends its identity key to a
// grant.
func routerHome(t *testing.T, bin, dir string, height uint32, roots map[uint32]chainhash.Hash) *cliHome {
	t.Helper()
	run(t, bin, "home", "init", "-home", dir)
	out := run(t, bin, "home", "show", "-home", dir)
	id, lock := identityLine.FindStringSubmatch(out), lockLine.FindStringSubmatch(out)
	if id == nil || lock == nil {
		t.Fatalf("home show said: %s", out)
	}
	h := &cliHome{dir: dir, id: id[1]}
	if height == 0 {
		return h
	}
	lb, _ := hex.DecodeString(lock[1])
	ls := script.Script(lb)
	sheet := vtest.Sheet(&ls, 16, height)
	beef, err := sheet.AtomicBEEF(false)
	if err != nil {
		t.Fatal(err)
	}
	roots[height] = *sheet.TxID()
	h.sheet = []byte(hex.EncodeToString(beef))
	return h
}

// run runs a program and wants it to succeed.
func run(t *testing.T, name string, args ...string) string {
	t.Helper()
	out, err := exec.Command(name, args...).CombinedOutput() //nolint:gosec // the test's own programs
	if err != nil {
		t.Fatalf("%s %s: %v\n%s", name, strings.Join(args, " "), err, out)
	}
	return string(out)
}

func routersInner(t *testing.T) {
	bin, dir := os.Getenv(envRoutersBin), os.Getenv(envRoutersDir)
	run(t, "ip", "link", "set", "lo", "up")
	roots := map[uint32]chainhash.Hash{}
	owners := []*cliHome{
		routerHome(t, bin, filepath.Join(dir, "owner1"), 201, roots),
		routerHome(t, bin, filepath.Join(dir, "owner2"), 202, roots),
	}
	nets := []*vtest.Net{vtest.NewNet(t, owners[0].party(t), 1, 100), vtest.NewNet(t, owners[1].party(t), 1, 101)}
	for _, n := range nets {
		roots[n.Height] = *n.Sheet.TxID()
	}
	hdrs := hosttest.NewHeaders(t, 300, roots)
	var env strings.Builder
	fmt.Fprintf(&env, "BVPC=%s\n", bin)
	for i, n := range nets {
		in := owners[i].dir + ".sheet"
		if err := os.WriteFile(in, owners[i].sheet, 0o600); err != nil {
			t.Fatal(err)
		}
		run(t, bin, "sheet", "add", "-home", owners[i].dir, "-in", in, "-headers", hdrs.URL())
		proof := filepath.Join(dir, fmt.Sprintf("net%d.proof", i+1))
		if err := os.WriteFile(proof, n.Proof, 0o600); err != nil {
			t.Fatal(err)
		}
		args := fmt.Sprintf("-topic %s -topic-proof %s -headers %s", n.Topic, proof, hdrs.URL())
		for range 2 {
			h := hosttest.New(t, hosttest.Options{Modules: []string{engine.Name}, Headers: hdrs, Settings: map[string]string{
				"OVERLAY_TOPICS": vrec.CarryName(n.ID), "BVPC_NETWORKS": n.Topic + "=" + proof, "BVPC_STATE_DIR": t.TempDir()}})
			args += " -host " + h.URL()
		}
		fmt.Fprintf(&env, "NET%d='%s'\nOWNER%d=%s\n", i+1, args, i+1, owners[i].dir)
	}
	// The gateways: network 1 has a, b and e, network 2 has c and d.
	for _, g := range []string{"A", "B", "E", "C", "D"} {
		h := routerHome(t, bin, filepath.Join(dir, "gw-"+strings.ToLower(g)), 0, roots)
		fmt.Fprintf(&env, "KEY_%s=%s\n", g, h.id)
	}
	if err := os.WriteFile(filepath.Join(dir, "rig.env"), []byte(env.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	rig := exec.Command("../test/routers/rig.sh", dir)
	rig.Stdout, rig.Stderr = os.Stdout, os.Stderr
	if err := rig.Run(); err != nil {
		t.Fatalf("the rig: %v", err)
	}
}
