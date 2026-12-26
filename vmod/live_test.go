package vmod

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lightwebinc/bvpc/evidence"
	"github.com/lightwebinc/bvpc/internal/vtest"
	"github.com/lightwebinc/bvpc/vrec"
)

// TestLiveEvidence is the lab path of an overlay host: test/rsc/holder.sh
// makes a lab trust anchor, syncs Routinator and rpki-client to it and
// writes BVPC_EVIDENCE_*; the module, configured by those alone, takes a
// route under a grant by kind 2 whose RSC both validators accept, and
// refuses one whose binding the RSC does not list. It runs only where the
// tools are installed (make rsc).
func TestLiveEvidence(t *testing.T) {
	for _, tool := range []string{"routinator", "rpki-client", "rsync", "python3"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s not found: the live test needs the RSC lab tools (test/rsc/README.md)", tool)
		}
	}
	r := newRig(t)
	dir := t.TempDir()
	cmd := exec.Command("../test/rsc/holder.sh", dir, hex.EncodeToString(r.gw.ID[:]), "64500", "2001:db8:a::/48") //nolint:gosec // test tool
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Skipf("holder.sh: %v\n%s", err, out)
	}
	env := map[string]string{}
	f, err := os.ReadFile(filepath.Join(dir, "holder.env"))
	if err != nil {
		t.Fatal(err)
	}
	for sc := bufio.NewScanner(bytes.NewReader(f)); sc.Scan(); {
		if k, v, ok := strings.Cut(sc.Text(), "="); ok {
			env[k] = v
		}
	}
	if r.cfg.Evidence, err = evidence.SettingsFromEnv(func(k string) string { return env[k] }, "BVPC_"); err != nil {
		t.Fatal(err)
	}
	if r.cfg.Evidence.Warning() != "" {
		t.Fatalf("two validators warn: %s", r.cfg.Evidence.Warning())
	}
	r.now = time.Now() // the lab's certificates are valid from now
	r.mount(r.tracker)
	ev, err := os.ReadFile(filepath.Join(dir, "evidence.bin"))
	if err != nil {
		t.Fatal(err)
	}
	g := r.grant(1, vtest.Later)
	g.Evidence, g.EvidenceData, g.AS, g.HasAS = vrec.EvidenceAttestation, ev, 64500, true
	r.must(r.owner.Carry(t, g))
	r.must(r.gw.Carry(t, r.route("2001:db8:a:1::/64", 1, vtest.Later)))

	// The member's EE certificate revoked and the caches synced: a host
	// with no kept verdict refuses the same route. The new manifest and
	// CRL must be dated a second later than those synced, or a validator
	// keeps the ones it holds.
	time.Sleep(1100 * time.Millisecond)
	for _, c := range [][]string{{"python3", "-I", "../test/rsc/mkrsc.py", "repo", filepath.Join(dir, "out"), "--revoke", "member"},
		{"../test/rsc/holder.sh", dir}} {
		cmd := exec.Command(c[0], c[1:]...) //nolint:gosec // test tool
		cmd.Env = append(os.Environ(), "RSC_REPO="+filepath.Join(dir, "out", "repo"))
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v: %v\n%s", c, err, out)
		}
	}
	r2 := newRig(t)
	r2.cfg.Evidence, r2.now = r.cfg.Evidence, r.now
	r2.mount(r2.tracker)
	r2.must(r2.owner.Carry(t, g))
	// Routinator, asked first, proves no reason for a revocation (exit 1),
	// so the refusal is validator_down: refused for now, sent again.
	r2.refused("revoked", r2.gw.Carry(t, r2.route("2001:db8:a:1::/64", 1, vtest.Later)), vrec.ReasonEvidence, true)
}
