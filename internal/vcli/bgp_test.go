package vcli

import (
	"errors"
	"strings"
	"testing"

	"github.com/lightwebinc/bvpc/internal/vtest"
	"github.com/lightwebinc/bvpc/vrec"
)

func kind2(g *vrec.Grant, as uint32) *vrec.Grant {
	g.AS, g.HasAS, g.Evidence, g.EvidenceData = as, true, vrec.EvidenceAttestation, []byte{1}
	return g
}

func TestPlanBGP(t *testing.T) {
	net := [32]byte{1}
	border := kind2(vtest.Grant(net, key(0x21), "2001:db8:100::/40", 0, 1, vtest.Later), 65536)
	kind1 := vtest.Grant(net, key(0x22), "2001:db8:200::/40", 0, 1, vtest.Later)
	refused := kind2(vtest.Grant(net, key(0x23), "2001:db8:300::/40", 0, 1, vtest.Later), 65536)
	otherAS := kind2(vtest.Grant(net, key(0x24), "2001:db8:400::/40", 0, 1, vtest.Later), 65537)
	derived := kind2(vtest.Grant(net, key(0x25), "fd12:3456:789a::/48", 0, 1, vtest.Later), 65536)
	v4 := kind2(vtest.Grant(net, key(0x27), "192.0.2.0/24", 0, 1, vtest.Later), 65536)
	mapped := kind2(vtest.Grant(net, key(0x28), "::ffff:192.0.2.0/120", 0, 1, vtest.Later), 65536)
	ll := kind2(vtest.Grant(net, key(0x29), "fe80::/64", 0, 1, vtest.Later), 65536)
	mc := kind2(vtest.Grant(net, key(0x2a), "ff0e::/16", 0, 1, vtest.Later), 65536)
	kind3 := vtest.Grant(net, key(0x26), "2001:db8:600::/40", 0, 1, vtest.Later)
	kind3.AS, kind3.HasAS, kind3.Evidence = 65536, true, vrec.EvidenceOrigin
	verify := func(g *vrec.Grant) error {
		if g == refused {
			return errors.New("revoked")
		}
		return nil
	}
	p := planBGP(verify, []*vrec.Grant{kind1, refused, border, otherAS, derived, kind3, v4, mapped, ll, mc}, 65536, nil)
	if len(p.Prefixes) != 1 || p.Prefixes[0].String() != "2001:db8:100::/40" {
		t.Fatalf("exported %v", p.Prefixes)
	}
	left := strings.Join(p.Left, "\n")
	for _, want := range []string{"evidence kind 1", "evidence kind 3", "evidence refused", "binds AS 65537", "lies in fc00::/7", "lies in fe80::/10", "lies in ff00::/8", "192.0.2.0/24 is not IPv6", "::ffff:192.0.2.0/120 is not IPv6"} {
		if !strings.Contains(left, want) {
			t.Errorf("left out does not say %q:\n%s", want, left)
		}
	}
	// Only the members named are read.
	p = planBGP(verify, []*vrec.Grant{border, kind1}, 65536, map[[33]byte]bool{key(0x22): true})
	if len(p.Prefixes) != 0 || len(p.Left) != 1 {
		t.Fatalf("members: %+v", p)
	}
}

func TestFRRExport(t *testing.T) {
	net := [32]byte{1}
	border := kind2(vtest.Grant(net, key(0x21), "2001:db8:100::/40", 0, 1, vtest.Later), 65536)
	ok := func(*vrec.Grant) error { return nil }
	first := frrExport(net, 65536, "bvpc-export", planBGP(ok, []*vrec.Grant{border}, 65536, nil), nil)
	s := string(first)
	for _, want := range []string{
		"no ipv6 prefix-list bvpc-export\n",
		"ipv6 prefix-list bvpc-export seq 10 permit 2001:db8:100::/40\n",
		"ipv6 prefix-list bvpc-export seq 4294967295 deny any\nrouter bgp 65536\n",
		"  network 2001:db8:100::/40\n",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("first export lacks %q:\n%s", want, s)
		}
	}
	// The grant is withdrawn: the list holds nothing but the last deny, and
	// the network the first export announced is removed.
	empty := string(frrExport(net, 65536, "bvpc-export", planBGP(ok, nil, 65536, nil), first))
	if strings.Contains(empty, "permit") || !strings.Contains(empty, "  no network 2001:db8:100::/40\n") || strings.Contains(empty, "\n  network ") {
		t.Fatalf("empty export:\n%s", empty)
	}
	// A prefix still announced gets no "no network".
	other := kind2(vtest.Grant(net, key(0x22), "2001:db8:200::/40", 0, 1, vtest.Later), 65536)
	both := frrExport(net, 65536, "bvpc-export", planBGP(ok, []*vrec.Grant{border, other}, 65536, nil), nil)
	kept := string(frrExport(net, 65536, "bvpc-export", planBGP(ok, []*vrec.Grant{border}, 65536, nil), both))
	if strings.Contains(kept, "no network 2001:db8:100::/40") || !strings.Contains(kept, "  no network 2001:db8:200::/40\n") {
		t.Fatalf("kept:\n%s", kept)
	}
	// Removed once only.
	if again := string(frrExport(net, 65536, "bvpc-export", planBGP(ok, nil, 65536, nil), []byte(empty))); strings.Contains(again, "no network") {
		t.Fatalf("again:\n%s", again)
	}
}

func TestExportBGPFlags(t *testing.T) {
	out := t.TempDir() + "/x.conf"
	net := []string{"-topic", "x", "-host", "http://a", "-host", "http://b"}
	if _, e := run(t, 2, append([]string{"export", "bgp", "-as", "65536", "-out", out}, net...)...); !strings.Contains(e, "name the validators") {
		t.Errorf("no validators: %s", e)
	}
	if _, e := run(t, 2, append([]string{"export", "bgp", "-as", "0", "-out", out, "-routinator", "routinator"}, net...)...); !strings.Contains(e, "-as is 1 to") {
		t.Errorf("-as 0: %s", e)
	}
}
