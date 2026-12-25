package engine_test

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/lightwebinc/bcommon/bca"
	"github.com/lightwebinc/overlay-engine/pkg/hosttest"

	"github.com/lightwebinc/bvpc/engine"
	"github.com/lightwebinc/bvpc/internal/vtest"
	"github.com/lightwebinc/bvpc/vrec"
)

// The border test: a border's host runs FRR, which announces to an
// upstream only what `bvpc export bgp` lets it, and the upstream accepts
// a route only when its own RPKI validator says it is valid against the
// lab trust anchor. docs/border.md describes it; test/border/rig.sh is
// the rig.
//
// It runs only when BVPC_BORDER=1, inside a user namespace as the stock
// router test does. It needs FRR with its RPKI module, Routinator,
// rpki-client, python3 with cryptography, rsync, jq, ip and unshare.

const (
	envBorderInner = "BVPC_BORDER_INNER"
	envBorderBin   = "BVPC_BORDER_BIN"
	envBorderDir   = "BVPC_BORDER_DIR"
)

func TestBorder(t *testing.T) {
	if os.Getenv(envBorderInner) == "1" {
		borderInner(t)
		return
	}
	if os.Getenv("BVPC_BORDER") != "1" {
		t.Skip("set BVPC_BORDER=1 to run the border test (Linux, FRR with its RPKI module, Routinator, rpki-client, python3 with cryptography, rsync, jq, ip and unshare)")
	}
	dir := os.Getenv(envBorderDir)
	if dir == "" {
		dir = t.TempDir()
	}
	bin := filepath.Join(dir, "bvpc")
	build := exec.Command("go", "build", "-o", bin, "./cmd/bvpc")
	build.Dir = ".."
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	// rpki-client, run as root, drops privileges (setgroups, setresuid),
	// which a user namespace allows only with more than one ID mapped:
	// --map-auto maps the user's subordinate IDs (/etc/subuid).
	how := []string{"-Ur", "--map-auto", "-nmpf"}
	if os.Geteuid() == 0 {
		how = []string{"-nmpf"}
	}
	cmd := exec.Command("unshare", append(how, "--kill-child", "--mount-proc", "--propagation", "private", os.Args[0], "-test.run", "^TestBorder$", "-test.v", "-test.timeout", "40m")...) //nolint:gosec // the test's own binary
	cmd.Env = append(os.Environ(), envBorderInner+"=1", envBorderBin+"="+bin, envBorderDir+"="+dir)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("the test inside the namespace: %v", err)
	}
}

func borderInner(t *testing.T) {
	bin, dir := os.Getenv(envBorderBin), os.Getenv(envBorderDir)
	run(t, "ip", "link", "set", "lo", "up")
	roots := map[uint32]chainhash.Hash{}
	owner := routerHome(t, bin, filepath.Join(dir, "owner"), 201, roots)
	n := vtest.NewNet(t, owner.party(t), 1, 100)
	roots[n.Height] = *n.Sheet.TxID()
	hdrs := hosttest.NewHeaders(t, 300, roots)
	in := owner.dir + ".sheet"
	if err := os.WriteFile(in, owner.sheet, 0o600); err != nil {
		t.Fatal(err)
	}
	run(t, bin, "sheet", "add", "-home", owner.dir, "-in", in, "-headers", hdrs.URL())
	proof := filepath.Join(dir, "net.proof")
	if err := os.WriteFile(proof, n.Proof, 0o600); err != nil {
		t.Fatal(err)
	}
	args := fmt.Sprintf("-topic %s -topic-proof %s -headers %s", n.Topic, proof, hdrs.URL())
	for range 2 {
		h := hosttest.New(t, hosttest.Options{Modules: []string{engine.Name}, Headers: hdrs, Settings: map[string]string{
			"OVERLAY_TOPICS": vrec.CarryName(n.ID), "BVPC_NETWORKS": n.Topic + "=" + proof, "BVPC_STATE_DIR": t.TempDir()}})
		args += " -host " + h.URL()
	}
	derived, err := bca.PrefixV1.Network(n.ID)
	if err != nil {
		t.Fatal(err)
	}
	var env strings.Builder
	fmt.Fprintf(&env, "BVPC=%s\nNET='%s'\nOWNER=%s\nDERIVED=%s\n", bin, args, owner.dir, derived)
	// A is the border; B, C and D are other members.
	for _, g := range []string{"A", "B", "C", "D"} {
		h := routerHome(t, bin, filepath.Join(dir, "gw-"+strings.ToLower(g)), 0, roots)
		fmt.Fprintf(&env, "KEY_%s=%s\n", g, h.id)
	}
	if err := os.WriteFile(filepath.Join(dir, "rig.env"), []byte(env.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	rig := exec.Command("../test/border/rig.sh", dir)
	rig.Stdout, rig.Stderr = os.Stdout, os.Stderr
	if err := rig.Run(); err != nil {
		t.Fatalf("the rig: %v", err)
	}
}
