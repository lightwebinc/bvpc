package vcli

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lightwebinc/bvpc/internal/vtest"
	"github.com/lightwebinc/bvpc/vrec"
)

func TestBuildGrantEvidence(t *testing.T) {
	net := [32]byte{1}
	base := grantArgs{Member: key(0x21), Prefixes: prefixes(t, true, "2001:db8:100::/48,64"), AS: 64500}
	a := base
	a.EvidenceKind, a.Evidence = vrec.EvidenceAttestation, []byte{1, 2}
	g, err := buildGrant(net, a, 1, 2_000_000_000)
	if err != nil || g.Evidence != vrec.EvidenceAttestation || !g.HasAS || g.AS != 64500 || len(g.EvidenceData) != 2 {
		t.Fatalf("kind 2: %+v %v", g, err)
	}
	a.EvidenceKind, a.Evidence = vrec.EvidenceOrigin, nil
	if g, err = buildGrant(net, a, 1, 2_000_000_000); err != nil || g.Evidence != vrec.EvidenceOrigin || g.AS != 64500 {
		t.Fatalf("kind 3: %+v %v", g, err)
	}
	a.Internet = true
	if g, err = buildGrant(net, a, 1, 2_000_000_000); err != nil || !g.Internet {
		t.Fatalf("Internet border: %+v %v", g, err)
	}
	plain := base
	plain.AS = 0
	if g, err = buildGrant(net, plain, 1, 2_000_000_000); err != nil || g.Internet {
		t.Fatalf("no Internet mark asked: %+v %v", g, err)
	}
	if ps := prefixes(t, false, "::/0"); len(ps) != 1 || !vrec.IsDefault(ps[0].Prefix) {
		t.Fatalf("a default route prefix: %v", ps)
	}
	for name, bad := range map[string]grantArgs{
		"kind 2 without bytes":  {Member: base.Member, Prefixes: base.Prefixes, AS: 64500, EvidenceKind: 2},
		"kind 2 without AS":     {Member: base.Member, Prefixes: base.Prefixes, EvidenceKind: 2, Evidence: []byte{1}},
		"kind 3 with bytes":     {Member: base.Member, Prefixes: base.Prefixes, AS: 64500, EvidenceKind: 3, Evidence: []byte{1}},
		"kind 1 with bytes":     {Member: base.Member, Prefixes: base.Prefixes, EvidenceKind: 1, Evidence: []byte{1}},
		"kind 4":                {Member: base.Member, Prefixes: base.Prefixes, AS: 64500, EvidenceKind: 4},
		"kind 1 with public AS": {Member: base.Member, Prefixes: base.Prefixes, AS: 64500, EvidenceKind: 1},
	} {
		if _, err := buildGrant(net, bad, 1, 2_000_000_000); err == nil {
			t.Errorf("%s: built", name)
		}
	}
}

func TestAssertionsSkipEvidence(t *testing.T) {
	net := [32]byte{1}
	g := vtest.Grant(net, key(0x21), "2001:db8:a::/48", 64, 3, vtest.Later)
	g.AS, g.HasAS, g.Evidence, g.EvidenceData = 64500, true, vrec.EvidenceAttestation, []byte{1}
	_, skipped, err := assertions(net, []*vrec.Grant{g})
	if err != nil || len(skipped) != 1 || !strings.Contains(skipped[0], "evidence kind 2") {
		t.Fatalf("%v %v", skipped, err)
	}
}

func TestEvidenceCommands(t *testing.T) {
	dir := t.TempDir()
	k := key(0x21)
	member := hex.EncodeToString(k[:])
	bf := filepath.Join(dir, "b.cbor")
	out, _ := run(t, 0, "evidence", "bind", "-member", member, "-as", "64500", "-prefix", "2001:db8:100::/40", "-not-after", "1900000000", "-out", bf)
	if !strings.Contains(out, "81 bytes") && !strings.Contains(out, "bytes sha256") {
		t.Fatalf("bind: %s", out)
	}
	b, err := os.ReadFile(bf)
	if err != nil {
		t.Fatal(err)
	}
	if d, err := vrec.DecodeBinding(b); err != nil || d.Key != k || d.AS != 64500 || d.NotAfter != 1900000000 {
		t.Fatalf("%+v %v", d, err)
	}
	// Not replaced; a maximum length is no part of a binding.
	run(t, 1, "evidence", "bind", "-member", member, "-as", "64500", "-prefix", "2001:db8:100::/40", "-not-after", "1900000000", "-out", bf)
	run(t, 2, "evidence", "bind", "-member", member, "-as", "64500", "-prefix", "2001:db8:100::/40,48", "-not-after", "1900000000", "-out", filepath.Join(dir, "x"))
	run(t, 2, "evidence", "bind", "-member", member, "-as", "0", "-prefix", "2001:db8:100::/40", "-not-after", "1900000000", "-out", filepath.Join(dir, "x"))

	junk := filepath.Join(dir, "junk.sig")
	if err := os.WriteFile(junk, []byte{0x30, 0x00}, 0o600); err != nil {
		t.Fatal(err)
	}
	run(t, 2, "evidence", "frame", "-binding", bf, "-rsc", junk, "-out", filepath.Join(dir, "ev"))

	// Evidence that does not parse, and a check with no validator: both
	// refused, exit 1.
	if err := os.WriteFile(filepath.Join(dir, "ev"), append([]byte{0, byte(len(b))}, append(b, 0, 2, 0x30, 0)...), 0o600); err != nil {
		t.Fatal(err)
	}
	out, _ = run(t, 1, "evidence", "check", "-evidence", filepath.Join(dir, "ev"), "-member", member, "-as", "64500", "-prefix", "2001:db8:100::/48,64")
	if !strings.Contains(out, "refuse form") {
		t.Fatalf("check: %s", out)
	}
	out, _ = run(t, 1, "evidence", "check", "-kind", "3", "-member", member, "-as", "64500", "-prefix", "2001:db8:100::/48,64")
	if !strings.Contains(out, "refuse no_vrp_source") {
		t.Fatalf("check kind 3: %s", out)
	}
	run(t, 2, "evidence", "check", "-kind", "3", "-evidence", bf, "-member", member, "-as", "64500", "-prefix", "2001:db8:100::/48")
}

func TestEvidenceCheckWarnsOneValidator(t *testing.T) {
	dir := t.TempDir()
	k := key(0x21)
	ev := filepath.Join(dir, "ev")
	if err := os.WriteFile(ev, []byte{0, 1, 0xa0, 0, 2, 0x30, 0}, 0o600); err != nil {
		t.Fatal(err)
	}
	_, errOut := run(t, 1, "evidence", "check", "-evidence", ev, "-member", hex.EncodeToString(k[:]), "-as", "64500",
		"-prefix", "2001:db8:100::/48", "-routinator", filepath.Join(dir, "routinator"))
	if !strings.Contains(errOut, "one validator configured") {
		t.Fatalf("no warning: %s", errOut)
	}
}
