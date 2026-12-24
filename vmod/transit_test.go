package vmod

import (
	"context"
	"encoding/hex"
	"errors"
	"net/netip"
	"testing"

	"github.com/bsv-blockchain/go-sdk/overlay/lookup"

	"github.com/lightwebinc/bvpc/internal/vtest"
	"github.com/lightwebinc/bvpc/vlook"
	"github.com/lightwebinc/bvpc/vrec"
)

// TestTransitQuestion: a host that carries a transit operator's topic keeps
// the station's transit record, answers it to the transit question by the
// station's key, and refuses one the station did not sign.
func TestTransitQuestion(t *testing.T) {
	station := vtest.NewParty(t, 0x31, 121)
	other := vtest.NewParty(t, 0x32, 122)
	r := newRigOf(t, station, other, vtest.NewNet(t, station, 1, 120))
	topic := r.net.ID
	r.must(station.Carry(t, vtest.Transit(topic, station.ID, 1, vtest.Later)))
	if r.host.Count("bvpc_admitted_total", "kind=transit decision=take") != 1 {
		t.Fatal("the transit record is not counted as one")
	}
	q := r.question(vlook.QTransit)
	q.Station = hex.EncodeToString(station.ID[:])
	got := r.ask(q)
	if len(got) != 1 || got[0].ctx.Withdrawn {
		t.Fatalf("the transit question answers %+v", got)
	}
	tr, ok := got[0].rec.(*vrec.Transit)
	if !ok || tr.Station != station.ID || tr.Topic != topic || !tr.Offers(vrec.RelationCustomer) {
		t.Fatalf("the transit question answers %+v", got[0].rec)
	}
	none := q
	none.Station = hex.EncodeToString(other.ID[:])
	if got := r.ask(none); len(got) != 0 {
		t.Fatalf("a station with no record is answered %d", len(got))
	}
	if got := r.ask(r.question(vlook.QRecords)); len(got) != 1 {
		t.Fatalf("the records question answers %d", len(got))
	}
	// Signed by a key that is not the topic's owner: refused for good.
	r.refused("a transit record of another station", other.Carry(t, vtest.Transit(topic, other.ID, 1, vtest.Later)), vrec.ReasonSigner, false)
	// Signed by the owner and naming another station: refused too.
	r.refused("a transit record naming another station", station.Carry(t, vtest.Transit(topic, other.ID, 1, vtest.Later)), vrec.ReasonSigner, false)
	// Another topic: refused.
	r.refused("another topic", station.Carry(t, vtest.Transit([32]byte{9}, station.ID, 1, vtest.Later)), vrec.ReasonNetwork, false)
	net := hex.EncodeToString(topic[:])
	st := hex.EncodeToString(station.ID[:])
	for _, bad := range []string{
		`{"q":"transit","network":"` + net + `"}`,
		`{"q":"transit","network":"` + net + `","station":"` + st[:64] + `"}`,
		`{"q":"transit","network":"` + net + `","station":"` + st + `","after":1}`,
		`{"q":"transit","network":"` + net + `","station":"` + st + `","gateway":"` + st + `"}`,
		`{"q":"records","network":"` + net + `","station":"` + st + `"}`,
	} {
		if _, err := r.m.LS.Lookup(context.Background(), &lookup.LookupQuestion{Service: vrec.LookupService, Query: []byte(bad)}); !errors.Is(err, vlook.ErrQuestion) {
			t.Errorf("%s: %v, want a refused question", bad, err)
		}
	}
	// Withdrawn: the question answers the withdrawal.
	r.must(station.Carry(t, vtest.Transit(topic, station.ID, 2, vtest.Past)))
	if got := r.ask(q); len(got) != 1 || !got[0].ctx.Withdrawn || vrec.SequenceOf(got[0].rec) != 2 {
		t.Fatalf("after the withdrawal the transit question answers %+v", got)
	}
	if got := r.ask(r.question(vlook.QRecords)); len(got) != 0 {
		t.Fatalf("a withdrawn transit record is answered as in force: %d", len(got))
	}
	// Kept across a restart.
	r.mount(r.tracker)
	if got := r.ask(q); len(got) != 1 || !got[0].ctx.Withdrawn {
		t.Fatalf("after a restart: %+v", got)
	}
}

// TestTransitQuestionKind: a grant and a route record of the station's
// own key under the topic are not answered to the transit question.
func TestTransitQuestionKind(t *testing.T) {
	station := vtest.NewParty(t, 0x31, 131)
	r := newRigOf(t, station, station, vtest.NewNet(t, station, 1, 130))
	r.must(station.Carry(t, vtest.Grant(r.net.ID, station.ID, "2001:db8:a::/48", 64, 1, vtest.Later)))
	r.must(station.Carry(t, vtest.Route(r.net.ID, station.ID, "2001:db8:a:1::/64", 1, vtest.Later)))
	if got := r.ask(r.question(vlook.QRecords)); len(got) != 2 {
		t.Fatalf("records: %d", len(got))
	}
	q := r.question(vlook.QTransit)
	q.Station = hex.EncodeToString(station.ID[:])
	if got := r.ask(q); len(got) != 0 {
		t.Fatalf("the transit question answers %d records of other kinds", len(got))
	}
}

// TestRouteVia: a route record with a via locator is admitted under its
// grant and answered with the via key it was sent with.
func TestRouteVia(t *testing.T) {
	r := newRig(t)
	station := vtest.NewParty(t, 0x31, 123)
	r.must(r.owner.Carry(t, r.grant(1, vtest.Later)))
	rt := r.route("2001:db8:a:1::/64", 1, vtest.Later)
	rt.Locators = append(rt.Locators, vrec.Locator{Addr: netip.MustParseAddrPort("[2001:db8:fffe::1]:8750"), Priority: 2, Weight: 1,
		Transport: vrec.TransportLink, Via: station.ID})
	r.must(r.gw.Carry(t, rt))
	q := r.question(vlook.QGateway)
	q.Gateway = hex.EncodeToString(r.gw.ID[:])
	vias := 0
	for _, a := range r.ask(q) {
		if got, ok := a.rec.(*vrec.Route); ok {
			for _, l := range got.Locators {
				if l.HasVia() && l.Via == station.ID {
					vias++
				}
			}
		}
	}
	if vias != 1 {
		t.Fatalf("%d via locators answered", vias)
	}
	// A via locator through the gateway itself is refused at signing.
	self := r.route("2001:db8:a:1::/64", 2, vtest.Later)
	self.Locators[0].Via = r.gw.ID
	if _, err := vrec.Sign(context.Background(), r.gw.W, vtest.Orig, self); !errors.Is(err, vrec.ErrField) {
		t.Fatalf("a route through itself: %v", err)
	}
}
