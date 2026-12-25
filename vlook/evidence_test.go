package vlook_test

import (
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/lightwebinc/bvpc/evidence"
	"github.com/lightwebinc/bvpc/evidence/evtest"
	"github.com/lightwebinc/bvpc/internal/vtest"
	"github.com/lightwebinc/bvpc/vlook"
	"github.com/lightwebinc/bvpc/vrec"
)

// TestCollectEvidenceKind2: a client takes a route under a grant by
// evidence kind 2 only when its own checker accepts the evidence; with no
// checker, or none that accepts, the route is kept waiting and is not one
// of the view's routes, whatever the host says.
func TestCollectEvidenceKind2(t *testing.T) {
	w := newWorld(t)
	g := w.grant(1, vtest.Later)
	ev, err := evtest.Kind2(w.gw.ID, 64500, []vrec.Prefix{{Prefix: netip.MustParsePrefix("2001:db8:a::/48")}},
		vtest.Now.Add(-time.Hour), vtest.Now.Add(24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	g.Evidence, g.EvidenceData, g.AS, g.HasAS = vrec.EvidenceAttestation, ev, 64500, true
	url := serve(t, one(w.owner.Carry(t, vtest.NetworkRecord(w.net, 1, vtest.Later)), w.owner.Carry(t, g), w.gw.Carry(t, w.route(1))))

	v := w.collect(t, url)
	if len(v.Routes()) != 0 || !waiting(v) {
		t.Fatalf("with no checker: %d routes", len(v.Routes()))
	}
	w.c.Evidence = &evidence.Checker{}
	if v = w.collect(t, url); len(v.Routes()) != 0 || !waiting(v) {
		t.Fatalf("with no validator: %d routes", len(v.Routes()))
	}
	w.c.Evidence = &evidence.Checker{Validators: []evidence.Validator{&evidence.Fake{Err: errors.New("down")}}}
	if v = w.collect(t, url); len(v.Routes()) != 0 || !waiting(v) {
		t.Fatalf("with a validator down: %d routes", len(v.Routes()))
	}
	w.c.Evidence = &evidence.Checker{Validators: []evidence.Validator{&evidence.Fake{}}}
	v = w.collect(t, url)
	if rs := v.Routes(); len(rs) != 1 || len(v.Hosts[0].Refused) != 0 {
		t.Fatalf("with a validator that accepts: %d routes, refused %+v", len(rs), v.Hosts[0].Refused)
	}
	if waiting(v) {
		t.Fatal("a route is waiting")
	}
}

func waiting(v *vlook.View) bool {
	for _, k := range v.Names {
		if k.Waiting {
			return true
		}
	}
	return false
}

// TestCollectSpace: a route by a grant outside the space the network
// record declares is kept waiting; inside it, it is one of the view's
// routes.
func TestCollectSpace(t *testing.T) {
	for _, c := range []struct {
		space string
		in    bool
	}{{"2001:db8::/32", true}, {"2001:db8:b::/48", false}} {
		w := newWorld(t)
		n := vtest.NetworkRecord(w.net, 1, vtest.Later)
		n.Space = []vrec.Prefix{{Prefix: netip.MustParsePrefix(c.space)}}
		url := serve(t, one(w.owner.Carry(t, n), w.owner.Carry(t, w.grant(1, vtest.Later)), w.gw.Carry(t, w.route(1))))
		v := w.collect(t, url)
		if (len(v.Routes()) == 1) != c.in || waiting(v) == c.in {
			t.Fatalf("space %s: %d routes, waiting %v", c.space, len(v.Routes()), waiting(v))
		}
	}
}
