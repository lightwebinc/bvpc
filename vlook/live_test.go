package vlook_test

import (
	"testing"
	"time"

	"github.com/lightwebinc/bvpc/internal/vtest"
	"github.com/lightwebinc/bvpc/vlook"
	"github.com/lightwebinc/bvpc/vrec"
)

// TestViewInForce: a view gives out only what is in force at its time. A
// grant past its expiry is no grant, whatever the view was told when it
// took the record, and a route that waits is no route.
func TestViewInForce(t *testing.T) {
	var net [32]byte
	var gw [33]byte
	gw[0], gw[1] = 2, 7
	at := time.Unix(1_800_000_000, 0)
	kept := func(r vrec.Record, waiting bool) (vrec.Name, *vlook.Kept) {
		name, err := vrec.NameOf(r)
		if err != nil {
			t.Fatal(err)
		}
		return name, &vlook.Kept{Carried: &vrec.Carried{Checked: &vrec.Checked{Record: r, Name: name}, Waiting: waiting}}
	}
	view := func(now time.Time, waiting bool) *vlook.View {
		v := &vlook.View{Network: net, At: now, Names: map[vrec.Name]*vlook.Kept{}}
		for _, r := range []vrec.Record{
			vtest.Grant(net, gw, "2001:db8:a::/48", 64, 1, uint64(at.Unix())),
			vtest.Route(net, gw, "2001:db8:a:1::/64", 1, uint64(at.Add(time.Hour).Unix())),
		} {
			n, k := kept(r, waiting && r.Kind() == vrec.KindRoute)
			v.Names[n] = k
		}
		return v
	}
	if v := view(at.Add(-time.Minute), false); len(v.Grants()) != 1 || len(v.Routes()) != 1 {
		t.Fatalf("before the expiry: %d grants, %d routes", len(v.Grants()), len(v.Routes()))
	}
	if v := view(at.Add(time.Minute), false); len(v.Grants()) != 0 {
		t.Fatal("a view gave out a grant past its expiry")
	}
	if v := view(at.Add(-time.Minute), true); len(v.Routes()) != 0 {
		t.Fatal("a view gave out a route that waits")
	}
}
