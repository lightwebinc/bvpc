package vmod

import (
	"context"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/lightwebinc/bvpc/internal/vtest"
	"github.com/lightwebinc/bvpc/vlook"
	"github.com/lightwebinc/bvpc/vrec"
)

// serve is a rig's lookup over HTTP.
func (r *rig) serve() string {
	srv := httptest.NewServer(r.m.Front)
	r.t.Cleanup(srv.Close)
	return srv.URL
}

// TestClientSeveralHosts: a client that asks two hosts takes the highest
// sequence either gives for each name, whichever it asks first. A host
// that withholds the newest records, or a withdrawal, or does not answer,
// does not hold the client back; no host at all is an error.
func TestClientSeveralHosts(t *testing.T) {
	owner, gw := vtest.NewParty(t, 0x11, 101), vtest.NewParty(t, 0x21, 102)
	net := vtest.NewNet(t, owner, 1, 100)
	old, fresh := newRigOf(t, owner, gw, net), newRigOf(t, owner, gw, net)
	both := func(proof []byte) { t.Helper(); old.must(proof); fresh.must(proof) }
	both(owner.Carry(t, vtest.NetworkRecord(net, 1, vtest.Later)))
	both(owner.Carry(t, old.grant(1, vtest.Later)))
	both(gw.Carry(t, old.route("2001:db8:a:1::/64", 1, vtest.Later)))
	// Only one host is given what came next.
	fresh.must(owner.Carry(t, vtest.Grant(net.ID, gw.ID, "2001:db8::/32", 64, 2, vtest.Later)))
	fresh.must(gw.Carry(t, old.route("2001:db8:b:1::/64", 2, vtest.Later)))

	c := &vlook.Client{Headers: old.tracker, MinValue: 1, Now: func() time.Time { return vtest.Now }}
	a, b := old.serve(), fresh.serve()
	dead := httptest.NewServer(nil)
	dead.Close()
	ctx := context.Background()
	req := vlook.Request{Network: net.ID, OwnerProof: net.Proof}
	for name, hosts := range map[string][]string{"old first": {a, b}, "fresh first": {b, a}, "one dead": {dead.URL, b}} {
		req.Hosts = hosts
		v, err := c.Collect(ctx, req)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if v.Owner != owner.ID || v.NetworkRecord() == nil {
			t.Fatalf("%s: the view has no network record or the wrong owner", name)
		}
		g, rt := v.Grants(), v.Routes()
		if len(g) != 1 || g[0].Sequence != 2 || len(rt) != 1 || rt[0].Sequence != 2 {
			t.Fatalf("%s: the view holds %d grants and %d routes, want sequence 2 of each: %+v", name, len(g), len(rt), v.Hosts)
		}
		switch name {
		case "fresh first":
			if v.Hosts[1].Refused[vrec.ReasonSequence] != 2 {
				t.Fatalf("the host behind is reported as %+v, want two lower sequences", v.Hosts[1])
			}
		case "one dead":
			if v.Hosts[0].Err == nil || v.Hosts[1].Err != nil || v.Hosts[1].Records != 3 || v.Hosts[1].Host == "" || v.Hosts[1].Mark == 0 {
				t.Fatalf("the reports are %+v", v.Hosts)
			}
		}
	}

	// A rolled-back record: below what the asker already holds.
	gn := vrec.Name{Network: net.ID, Kind: vrec.KindGrant, Subject: gw.ID}
	req.Hosts = []string{a, b}
	req.Held = func(n vrec.Name) *vrec.Held {
		if n == gn {
			return &vrec.Held{Sequence: 9}
		}
		return nil
	}
	v, err := c.Collect(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	if len(v.Grants()) != 0 || len(v.Routes()) != 0 || v.Hosts[1].Refused[vrec.ReasonSequence] != 1 {
		t.Fatalf("a grant below the asker's own sequence was taken: %+v", v.Hosts)
	}
	if k := v.Names[vrec.Name{Network: net.ID, Kind: vrec.KindRoute, Subject: gw.ID, Authority: vrec.EvidenceGrant}]; k == nil || !k.Waiting {
		t.Fatal("a route with no grant in the view does not wait")
	}
	req.Held = nil

	// The gateway withdraws its route at one host; the other still serves
	// the old one.
	fresh.must(gw.Carry(t, old.route("2001:db8:b:1::/64", 3, vtest.Past)))
	if v, err = c.Collect(ctx, req); err != nil {
		t.Fatal(err)
	}
	rn := vrec.Name{Network: net.ID, Kind: vrec.KindRoute, Subject: gw.ID, Authority: vrec.EvidenceGrant}
	if len(v.Routes()) != 0 || v.Held(rn) == nil || v.Held(rn).Sequence != 3 || !v.Names[rn].Withdrawn {
		t.Fatalf("a withdrawal one host holds did not withdraw the route: %+v", v.Hosts)
	}

	// Changes after a host's mark: nothing new, then one record.
	q := vlook.Question{Q: vlook.QChanges, Network: old.question("").Network, After: v.Hosts[1].Mark, Host: v.Hosts[1].Host}
	if items, _, err := c.All(ctx, b, q); err != nil || len(items) != 0 {
		t.Fatalf("changes after the last mark: %d, %v", len(items), err)
	}
	fresh.must(owner.Carry(t, vtest.NetworkRecord(net, 2, vtest.Later)))
	items, last, err := c.All(ctx, b, q)
	if err != nil || len(items) != 1 || last.Mark <= q.After {
		t.Fatalf("changes after the mark: %d records, mark %d, %v", len(items), last.Mark, err)
	}

	// The wrong ownership proof, and no host.
	other := vtest.NewNet(t, owner, 2, 106)
	old.tracker.Roots[106] = vtest.Tracker(other).Roots[106]
	if _, err := c.Collect(ctx, vlook.Request{Network: net.ID, OwnerProof: other.Proof, Hosts: req.Hosts}); vrec.Reason(err) != vrec.ReasonOwner {
		t.Fatalf("another topic's proof: %v", err)
	}
	if _, err := c.Collect(ctx, vlook.Request{Network: net.ID, OwnerProof: net.Proof, Hosts: []string{dead.URL}}); err == nil {
		t.Fatal("a view was made with no host answering")
	}
	if _, err := c.Collect(ctx, vlook.Request{Network: net.ID, OwnerProof: net.Proof}); err == nil {
		t.Fatal("a view was made with no host named")
	}
}

// TestClientPages: a client pages through a host's bounded answers.
func TestClientPages(t *testing.T) {
	r := newRig(t)
	for i := range 5 {
		gw := vtest.NewParty(t, byte(0x40+i), uint32(110+i))
		r.must(r.owner.Carry(t, vtest.Grant(r.net.ID, gw.ID, "2001:db8:a::/48", 64, 1, vtest.Later)))
	}
	c := &vlook.Client{}
	q := r.question(vlook.QRecords)
	q.Limit = 2
	items, last, err := c.All(context.Background(), r.serve(), q)
	if err != nil || len(items) != 5 || last.Mark != 5 {
		t.Fatalf("%d records, mark %d, %v", len(items), last.Mark, err)
	}
	c.MaxPages = 2
	if _, _, err := c.All(context.Background(), r.serve(), q); err == nil {
		t.Fatal("a host that answers past the page bound was followed")
	}
	// The read ends at the host's mark when it began, not at the highest
	// mark answered: a record the host dropped moved the mark on.
	tx, _ := transaction.NewTransactionFromBEEF(items[4].Proof)
	if err := r.m.LS.OutputEvicted(context.Background(), &transaction.Outpoint{Txid: *tx.TxID()}); err != nil {
		t.Fatal(err)
	}
	c.MaxPages = 0
	items, last, err = c.All(context.Background(), r.serve(), q)
	if err != nil || len(items) != 4 || last.Mark != 6 {
		t.Fatalf("after a drop: %d records, mark %d, %v", len(items), last.Mark, err)
	}
}
