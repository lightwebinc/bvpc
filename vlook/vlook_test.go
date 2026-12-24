package vlook_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/lightwebinc/bcommon/goldentest"
	"github.com/lightwebinc/bcommon/hostset"

	"github.com/lightwebinc/bvpc/internal/vtest"
	"github.com/lightwebinc/bvpc/vlook"
	"github.com/lightwebinc/bvpc/vrec"
)

// page is one answer a made-up host gives.
type page struct {
	proofs [][]byte
	// next, when set, says there is more under that cursor.
	next string
}

// host serves pages by cursor: "" is the first. loop serves the first
// page for every cursor, each time with a new one.
type host struct {
	pages map[string]page
	loop  bool
	asked int
}

func (h *host) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Query vlook.Question `json:"query"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	h.asked++
	p := h.pages[req.Query.Cursor]
	if h.loop {
		p = h.pages[""]
		p.next = fmt.Sprintf("0.%d", h.asked)
	}
	type out struct {
		Beef    []byte `json:"beef"`
		Context []byte `json:"context"`
	}
	outs := []out{}
	for i, proof := range p.proofs {
		c := vlook.Context{Mark: uint64(h.asked*1000 + i + 1), Host: "feedfacefeedface"}
		if i == len(p.proofs)-1 && p.next != "" {
			c.More, c.Next = true, p.next
		}
		b, _ := json.Marshal(c)
		outs = append(outs, out{proof, b})
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"type": "output-list", "outputs": outs})
}

func serve(t *testing.T, h *host) string {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv.URL
}

func one(proofs ...[]byte) *host { return &host{pages: map[string]page{"": {proofs: proofs}}} }

type world struct {
	owner, gw *vtest.Party
	net       *vtest.Net
	tracker   *goldentest.Tracker
	c         *vlook.Client
	req       vlook.Request
}

// newWorld is a network, its owner, a gateway, and a client whose header
// source knows only the blocks of their sheets.
func newWorld(t *testing.T) *world {
	t.Helper()
	w := &world{owner: vtest.NewParty(t, 0x11, 101), gw: vtest.NewParty(t, 0x21, 102)}
	w.net = vtest.NewNet(t, w.owner, 1, 100)
	w.tracker = vtest.Tracker(w.owner, w.gw, w.net)
	w.c = &vlook.Client{Headers: w.tracker, MinValue: 1, Now: func() time.Time { return vtest.Now }}
	w.req = vlook.Request{Network: w.net.ID, OwnerProof: w.net.Proof}
	return w
}

func (w *world) grant(seq, expiry uint64) *vrec.Grant {
	return vtest.Grant(w.net.ID, w.gw.ID, "2001:db8:a::/48", 64, seq, expiry)
}

func (w *world) route(seq uint64) *vrec.Route {
	return vtest.Route(w.net.ID, w.gw.ID, "2001:db8:a:1::/64", seq, vtest.Later)
}

func (w *world) collect(t *testing.T, hosts ...string) *vlook.View {
	t.Helper()
	req := w.req
	req.Hosts = hosts
	v, err := w.c.Collect(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// TestCollectChecksEveryCarrier: the client believes no host. A carrier
// on a sheet its own headers do not hold, a record on another signer's
// stamp, a stamp under the client's floor and a forged signature are each
// refused, whatever the host says of them.
func TestCollectChecksEveryCarrier(t *testing.T) {
	w := newWorld(t)
	unknown := vtest.NewParty(t, 0x11, 201) // the owner's key, on a sheet no header proves
	stranger := vtest.NewParty(t, 0x31, 103)
	w.tracker.Roots[103] = vtest.Tracker(stranger).Roots[103]
	forged := w.gw.Envelope(t, w.route(9))
	forged[len(forged)-1] ^= 1
	h := one(
		w.owner.Carry(t, vtest.NetworkRecord(w.net, 1, vtest.Later)),
		w.owner.Carry(t, w.grant(1, vtest.Later)),
		w.gw.Carry(t, w.route(1)),
		unknown.Carry(t, w.grant(5, vtest.Later)),
		stranger.CarryEnvelope(t, w.owner.Envelope(t, w.grant(6, vtest.Later))),
		w.gw.CarryEnvelope(t, forged),
		stranger.Carry(t, w.grant(7, vtest.Later)),
		[]byte("not a proof"),
	)
	url := serve(t, h)
	v := w.collect(t, url)
	rep := v.Hosts[0]
	for reason, n := range map[string]int{"stamp_bump": 1, vrec.ReasonStamp: 1, vrec.ReasonSignature: 1, vrec.ReasonSigner: 1, "stamp_decode": 1} {
		if rep.Refused[reason] != n {
			t.Errorf("%d carriers refused by %s, want %d: %+v", rep.Refused[reason], reason, n, rep.Refused)
		}
	}
	g := v.Grants()
	if rep.Records != 8 || len(g) != 1 || g[0].Sequence != 1 || len(v.Routes()) != 1 || v.NetworkRecord() == nil || len(v.Names) != 3 {
		t.Fatalf("the view holds %d names, %d grants: %+v", len(v.Names), len(g), rep)
	}
	if rep.Mark == 0 || rep.Host != "feedfacefeedface" || rep.Incomplete || rep.Err != nil {
		t.Fatalf("the report is %+v", rep)
	}
	// A stamp under the client's own floor: nothing passes, and the two
	// routes stop at the grant that is then not held.
	w.c.MinValue = 2
	v = w.collect(t, url)
	if len(v.Names) != 0 || v.Hosts[0].Refused["stamp_value"] != 4 || v.Hosts[0].Refused[vrec.ReasonAuthority] != 2 {
		t.Fatalf("with a floor of 2 sat the view holds %d names: %+v", len(v.Names), v.Hosts[0].Refused)
	}
	// Headers that do not hold the ownership proof's block: no view.
	w.c.MinValue = 1
	delete(w.tracker.Roots, w.net.Height)
	req := w.req
	req.Hosts = []string{url}
	if _, err := w.c.Collect(context.Background(), req); vrec.Reason(err) != vrec.ReasonOwner {
		t.Fatalf("an owner the headers do not prove: %v", err)
	}
}

// TestLyingHostThatPads: a host that answers past a bound gives nothing
// from that answer on, and does not hold back a view another host fills.
// What it gave before is kept, and its report says it is incomplete.
func TestLyingHostThatPads(t *testing.T) {
	w := newWorld(t)
	network := w.owner.Carry(t, vtest.NetworkRecord(w.net, 1, vtest.Later))
	grant := w.owner.Carry(t, w.grant(1, vtest.Later))
	honest := serve(t, one(grant))
	junk := func(n, size int) [][]byte {
		out := make([][]byte, n)
		for i := range out {
			out[i] = bytes.Repeat([]byte{byte(i)}, size)
		}
		return out
	}
	q := vlook.Question{Q: vlook.QChanges, Network: fmt.Sprintf("%x", w.net.ID), Limit: vlook.MaxLimit}
	for name, pad := range map[string][][]byte{
		"more bytes than an answer holds": junk(vlook.MaxAnswerBytes/vrec.MaxProof+2, vrec.MaxProof),
		"a proof over its bound":          junk(1, vrec.MaxProof+1),
		"more records than asked for":     junk(vlook.MaxLimit+1, 8),
	} {
		liar := serve(t, one(pad...))
		if _, err := w.c.Ask(context.Background(), liar, q); err == nil {
			t.Errorf("%s: the answer was taken", name)
		}
		v := w.collect(t, liar, honest)
		if v.Hosts[0].Err == nil || v.Hosts[0].Incomplete || v.Hosts[0].Records != 0 || len(v.Grants()) != 1 {
			t.Errorf("%s: the reports are %+v", name, v.Hosts)
		}
		// After a good first page: incomplete, and the first page counts.
		late := serve(t, &host{pages: map[string]page{"": {proofs: [][]byte{network}, next: "0.1"}, "0.1": {proofs: pad}}})
		v = w.collect(t, late)
		if !v.Hosts[0].Incomplete || !errors.Is(v.Hosts[0].Err, vlook.ErrIncomplete) || v.Hosts[0].Records != 1 || v.NetworkRecord() == nil {
			t.Errorf("%s after a good page: the report is %+v", name, v.Hosts[0])
		}
		items, _, err := w.c.All(context.Background(), late, q)
		if !errors.Is(err, vlook.ErrIncomplete) || len(items) != 1 {
			t.Errorf("%s: All gave %d records and %v", name, len(items), err)
		}
	}
	// A body past the client's cap is not read to its end.
	small := &vlook.Client{Headers: w.tracker, MinValue: 1, Hosts: &hostset.Client{MaxBody: 1 << 20}}
	big := serve(t, one(junk(40, vrec.MaxProof)...))
	if _, err := small.Ask(context.Background(), big, q); err == nil {
		t.Error("a body over the cap was taken")
	}
	if c := (&vlook.Client{}); c.Hosts != nil {
		t.Fatal("a new client has hosts")
	} else if _, _ = c.Ask(context.Background(), honest, q); c.Hosts == nil || c.Hosts.MaxBody != vlook.MaxBody {
		t.Fatal("the client reads bodies with no cap of its own")
	}
	// A host that never ends: the page bound, and what was checked is
	// kept.
	w.c.MaxPages = 3
	endless := &host{pages: map[string]page{"": {proofs: [][]byte{network}}}, loop: true}
	v := w.collect(t, serve(t, endless), honest)
	if endless.asked != 3 || !v.Hosts[0].Incomplete || v.NetworkRecord() == nil || len(v.Grants()) != 1 {
		t.Fatalf("a host that never ends was asked %d times: %+v", endless.asked, v.Hosts[0])
	}
	// A host that says there is more and repeats its cursor.
	if _, _, err := w.c.All(context.Background(), serve(t, &host{pages: map[string]page{"": {proofs: [][]byte{network}, next: "0.1"}, "0.1": {proofs: [][]byte{grant}, next: "0.1"}}}), q); !errors.Is(err, vlook.ErrIncomplete) {
		t.Fatalf("a host that repeats its cursor: %v", err)
	}
	// No host with anything: an error.
	req := w.req
	req.Hosts = []string{serve(t, one(junk(1, vrec.MaxProof+1)...))}
	if _, err := w.c.Collect(context.Background(), req); err == nil {
		t.Fatal("a view was made from a host that only padded")
	}
}

// TestConflictAndOrder: two different records under one name and one
// sequence, which only their signer can make, are reported, and the view
// keeps the one it saw first. A route one host gives before another host
// gives its grant is still taken.
func TestConflictAndOrder(t *testing.T) {
	w := newWorld(t)
	a := serve(t, one(w.gw.Carry(t, w.route(1)), w.owner.Carry(t, w.grant(2, vtest.Later))))
	b := serve(t, one(w.owner.Carry(t, w.grant(2, vtest.Later+1))))
	v := w.collect(t, a, b)
	name := vrec.Name{Network: w.net.ID, Kind: vrec.KindGrant, Subject: w.gw.ID}
	if len(v.Conflicts) != 1 || v.Conflicts[0].Name != name || v.Conflicts[0].Sequence != 2 || v.Conflicts[0].Host != b ||
		v.Conflicts[0].Kept != v.Held(name).Hash || v.Conflicts[0].Other == v.Conflicts[0].Kept || v.Hosts[1].Refused[vrec.ReasonDifferent] != 1 {
		t.Fatalf("the conflict is reported as %+v", v.Conflicts)
	}
	if g := v.Grants(); len(g) != 1 || g[0].Expiry != vtest.Later {
		t.Fatal("the view did not keep the record it saw first")
	}
	// The route is alone at one host, its grant at the other.
	v = w.collect(t, serve(t, one(w.gw.Carry(t, w.route(2)))), serve(t, one(w.owner.Carry(t, w.grant(3, vtest.Later)))))
	if len(v.Routes()) != 1 || len(v.Hosts[0].Refused) != 0 {
		t.Fatalf("a route whose grant another host gave: %+v", v.Hosts)
	}
	// A route with no grant anywhere is in no view.
	v = w.collect(t, serve(t, one(w.gw.Carry(t, w.route(3)))))
	if len(v.Names) != 0 || v.Hosts[0].Refused[vrec.ReasonAuthority] != 1 {
		t.Fatalf("a route with no grant: %+v", v.Hosts)
	}
}

// TestQuestion: the questions a host reads and the ones it refuses.
func TestQuestion(t *testing.T) {
	net := fmt.Sprintf("%064x", 7)
	for q, ok := range map[string]bool{
		`{"q":"network","network":"` + net + `"}`:                                                     true,
		`{"q":"changes","network":"` + net + `","after":4,"host":"ab","cursor":"1.9","limit":1024}`:   true,
		`{"q":"gateway","network":"` + net + `","gateway":"02` + net + `"}`:                           true,
		`{"q":"changes","network":"` + net + `","limit":1025}`:                                        false,
		`{"q":"changes","network":"` + net + `","limit":-1}`:                                          false,
		`{"q":"network","network":"` + net + `","cursor":"0.1"}`:                                      false,
		`{"q":"records","network":"` + net + `","gateway":"02` + net + `"}`:                           false,
		`{"q":"records","network":"` + net + `","cursor":"` + net + `"}`:                              false,
		`{"q":"records","network":"` + net[:62] + `"}`:                                                false,
		`{"q":"peering","network":"` + net + `","peer":"` + fmt.Sprintf("%064x", 8) + `"}`:            true,
		`{"q":"peering","network":"` + net + `"}`:                                                     false,
		`{"q":"peering","network":"` + net + `","peer":"` + net + `"}`:                                false,
		`{"q":"peering","network":"` + net + `","peer":"` + net[:62] + `"}`:                           false,
		`{"q":"peering","network":"` + net + `","peer":"` + fmt.Sprintf("%064x", 8) + `","after":1}`:  false,
		`{"q":"changes","network":"` + net + `","peer":"` + fmt.Sprintf("%064x", 8) + `"}`:            false,
		`{"q":"transit","network":"` + net + `","station":"02` + net + `"}`:                           true,
		`{"q":"transit","network":"` + net + `"}`:                                                     false,
		`{"q":"transit","network":"` + net + `","station":"` + net + `"}`:                             false,
		`{"q":"transit","network":"` + net + `","station":"02` + net + `","cursor":"0.1"}`:            false,
		`{"q":"transit","network":"` + net + `","station":"02` + net + `","gateway":"02` + net + `"}`: false,
		`{"q":"gateway","network":"` + net + `","gateway":"02` + net + `","station":"02` + net + `"}`: false,
	} {
		if _, err := vlook.ParseQuestion([]byte(q)); (err == nil) != ok {
			t.Errorf("%s: %v", q, err)
		}
	}
}

// TestPeerRecord: the peer network's peering record about this network,
// asked of several hosts and believed from none. The highest sequence
// wins, a withdrawal is kept as one, and a host that answers another
// record, a forged one, or one signed by a key that is not the peer's
// owner gives nothing.
func TestPeerRecord(t *testing.T) {
	w := newWorld(t)
	farOwner := vtest.NewParty(t, 0x12, 104)
	far := vtest.NewNet(t, farOwner, 1, 105)
	for h, root := range vtest.Tracker(farOwner, far).Roots {
		w.tracker.Roots[h] = root
	}
	rec := func(seq, expiry uint64) *vrec.Peering {
		return vtest.Peering(far.ID, w.net.ID, "2001:db8:a::/48", "2001:db8:b::/48", w.gw.ID, seq, expiry)
	}
	ask := func(hosts ...string) (*vlook.Kept, []vlook.HostReport, error) {
		return w.c.PeerRecord(context.Background(), vlook.PeerRequest{Network: far.ID, OwnerProof: far.Proof, About: w.net.ID, Hosts: hosts})
	}
	old := serve(t, one(farOwner.Carry(t, rec(1, vtest.Later))))
	newer := serve(t, one(farOwner.Carry(t, rec(2, vtest.Later))))
	got, reps, err := ask(old, newer)
	if err != nil || got == nil || got.Withdrawn || got.Held.Sequence != 2 || len(reps) != 2 {
		t.Fatalf("two hosts: %+v %v", got, err)
	}
	if p := got.Record.(*vrec.Peering); !p.Exports(netip.MustParsePrefix("2001:db8:b:1::/64")) || p.Network != far.ID || p.Peer != w.net.ID {
		t.Fatalf("the record: %+v", p)
	}
	if got, reps, err := ask(newer, old); err != nil || got.Held.Sequence != 2 || reps[1].Refused[vrec.ReasonSequence] != 1 {
		t.Fatalf("the older host second: %+v %+v %v", got, reps, err)
	}
	// What a host may not pass off as the record.
	third := vtest.Peering(far.ID, [32]byte{9}, "2001:db8:a::/48", "2001:db8:b::/48", w.gw.ID, 9, vtest.Later)
	forged := farOwner.Envelope(t, rec(9, vtest.Later))
	forged[len(forged)-1] ^= 1
	for name, c := range map[string]struct {
		proof  []byte
		reason string
	}{
		"a record about a third network":           {farOwner.Carry(t, third), "other_record"},
		"this network's own record":                {w.owner.Carry(t, vtest.Peering(w.net.ID, far.ID, "2001:db8:b::/48", "", w.gw.ID, 9, vtest.Later)), "other_record"},
		"a grant":                                  {farOwner.Carry(t, vtest.Grant(far.ID, w.gw.ID, "2001:db8:b::/48", 64, 9, vtest.Later)), vrec.ReasonKind},
		"signed by this network's owner":           {w.owner.Carry(t, rec(9, vtest.Later)), vrec.ReasonSigner},
		"signed by the gateway":                    {w.gw.Carry(t, rec(9, vtest.Later)), vrec.ReasonSigner},
		"a forged signature":                       {farOwner.CarryEnvelope(t, forged), vrec.ReasonSignature},
		"the owner's record on a stamp of another": {w.gw.CarryEnvelope(t, farOwner.Envelope(t, rec(9, vtest.Later))), vrec.ReasonStamp},
	} {
		got, reps, err := ask(serve(t, one(c.proof)))
		if err != nil || got != nil || reps[0].Refused[c.reason] != 1 {
			t.Errorf("%s: got %+v, reports %+v, %v", name, got, reps, err)
		}
	}
	// A withdrawal, and hosts that hold nothing or do not answer.
	gone, _, err := ask(old, serve(t, one(farOwner.Carry(t, rec(3, vtest.Past)))))
	if err != nil || gone == nil || !gone.Withdrawn || gone.Held.Sequence != 3 {
		t.Fatalf("a withdrawal: %+v %v", gone, err)
	}
	if got, _, err := ask(serve(t, one())); err != nil || got != nil {
		t.Fatalf("a host with no record: %+v %v", got, err)
	}
	down := httptest.NewServer(http.NotFoundHandler())
	down.Close()
	if got, reps, err := ask(down.URL, old); err != nil || got == nil || reps[0].Err == nil {
		t.Fatalf("one host down: %+v %v", got, err)
	}
	if _, _, err := ask(down.URL); err == nil {
		t.Fatal("no host answered and no error")
	}
	// The owner is proven first: this network's proof is not the peer's.
	if _, _, err := w.c.PeerRecord(context.Background(), vlook.PeerRequest{Network: far.ID, OwnerProof: w.net.Proof, About: w.net.ID, Hosts: []string{old}}); vrec.Reason(err) != vrec.ReasonOwner {
		t.Fatalf("another network's proof: %v", err)
	}
	// The asker's floor: a record below the sequence it holds is refused.
	held := &vrec.Held{Sequence: 5}
	got, reps, err = w.c.PeerRecord(context.Background(), vlook.PeerRequest{Network: far.ID, OwnerProof: far.Proof, About: w.net.ID, Hosts: []string{newer},
		Held: func(vrec.Name) *vrec.Held { return held }})
	if err != nil || got != nil || reps[0].Refused[vrec.ReasonSequence] != 1 {
		t.Fatalf("below the asker's floor: %+v %+v %v", got, reps, err)
	}
}

// TestTransitRecord: a station's transit record, asked of several hosts
// under the transit topic and believed from none. The highest sequence
// wins; a host that answers another station's record, another kind, or
// a record not signed by the topic's owner gives nothing.
func TestTransitRecord(t *testing.T) {
	w := newWorld(t)
	station := vtest.NewParty(t, 0x31, 106)
	topic := vtest.NewNet(t, station, 1, 107)
	for h, root := range vtest.Tracker(station, topic).Roots {
		w.tracker.Roots[h] = root
	}
	ask := func(hosts ...string) (*vlook.Kept, []vlook.HostReport, error) {
		return w.c.TransitRecord(context.Background(), vlook.TransitRequest{Topic: topic.ID, OwnerProof: topic.Proof, Station: station.ID, Hosts: hosts})
	}
	old := serve(t, one(station.Carry(t, vtest.Transit(topic.ID, station.ID, 1, vtest.Later))))
	newer := serve(t, one(station.Carry(t, vtest.Transit(topic.ID, station.ID, 2, vtest.Later))))
	got, reps, err := ask(old, newer)
	if err != nil || got == nil || got.Withdrawn || got.Held.Sequence != 2 || len(reps) != 2 {
		t.Fatalf("two hosts: %+v %v", got, err)
	}
	if tr := got.Record.(*vrec.Transit); tr.Station != station.ID || tr.Topic != topic.ID {
		t.Fatalf("the record: %+v", tr)
	}
	// Collect reads a transit topic as it reads a network.
	v, err := w.c.Collect(context.Background(), vlook.Request{Network: topic.ID, OwnerProof: topic.Proof, Hosts: []string{newer}})
	if err != nil || len(v.Transits()) != 1 || v.Transits()[0].Sequence != 2 {
		t.Fatalf("collect: %v", err)
	}
	for name, c := range map[string]struct {
		proof  []byte
		reason string
	}{
		"another station's record": {w.gw.Carry(t, vtest.Transit(topic.ID, w.gw.ID, 9, vtest.Later)), "other_record"},
		"a grant":                  {station.Carry(t, vtest.Grant(topic.ID, w.gw.ID, "2001:db8:b::/48", 64, 9, vtest.Later)), vrec.ReasonKind},
		"another topic":            {station.Carry(t, vtest.Transit(w.net.ID, station.ID, 9, vtest.Later)), "other_record"},
	} {
		got, reps, err := ask(serve(t, one(c.proof)))
		if err != nil || got != nil || reps[0].Refused[c.reason] != 1 {
			t.Errorf("%s: got %+v, reports %+v, %v", name, got, reps, err)
		}
	}
	// The topic's owner is not the station the record names.
	other := vtest.NewParty(t, 0x32, 108)
	otherTopic := vtest.NewNet(t, other, 1, 109)
	for h, root := range vtest.Tracker(other, otherTopic).Roots {
		w.tracker.Roots[h] = root
	}
	got, reps, err = w.c.TransitRecord(context.Background(), vlook.TransitRequest{Topic: otherTopic.ID, OwnerProof: otherTopic.Proof, Station: station.ID,
		Hosts: []string{serve(t, one(station.Carry(t, vtest.Transit(otherTopic.ID, station.ID, 1, vtest.Later))))}})
	if err != nil || got != nil || reps[0].Refused[vrec.ReasonSigner] != 1 {
		t.Fatalf("a station that does not own the topic: %+v %+v %v", got, reps, err)
	}
	gone, _, err := ask(old, serve(t, one(station.Carry(t, vtest.Transit(topic.ID, station.ID, 3, vtest.Past)))))
	if err != nil || gone == nil || !gone.Withdrawn {
		t.Fatalf("a withdrawal: %+v %v", gone, err)
	}
	if _, _, err := w.c.TransitRecord(context.Background(), vlook.TransitRequest{Topic: topic.ID, OwnerProof: w.net.Proof, Station: station.ID, Hosts: []string{old}}); vrec.Reason(err) != vrec.ReasonOwner {
		t.Fatalf("another topic's proof: %v", err)
	}
}
