package vrec

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/lightwebinc/bcommon/cbor"
	"github.com/lightwebinc/bcommon/record"
)

// TestTransitRefusals: each refusal of a transit record's reader under its
// own error.
func TestTransitRefusals(t *testing.T) {
	body := readHex(t, "transit.body.hex")
	loc := func(edit func(cbor.Map) cbor.Map) func(cbor.Map) cbor.Map {
		return func(m cbor.Map) cbor.Map { return first(t, m, 3, edit) }
	}
	terms := func(edit func(cbor.Map) cbor.Map) func(cbor.Map) cbor.Map {
		return func(m cbor.Map) cbor.Map { return set(m, 5, edit(get(t, m, 5).(cbor.Map))) }
	}
	rel := func(vs ...cbor.Value) func(cbor.Map) cbor.Map {
		return func(m cbor.Map) cbor.Map { return set(m, 4, vs) }
	}
	locN := func(i int) cbor.Value {
		return cbor.Map{{Key: uint64(1), Val: uint64(1)}, {Key: uint64(2), Val: []byte{192, 0, 2, byte(i)}}, {Key: uint64(3), Val: uint64(8750)},
			{Key: uint64(4), Val: uint64(0)}, {Key: uint64(5), Val: uint64(0)}, {Key: uint64(6), Val: uint64(1)}}
	}
	cases := append(common(MagicTransit, 9, 10), keyRefusals(2)...)
	cases = append(cases,
		refusal{"no locators", func(m cbor.Map) cbor.Map { return del(m, 3) }, record.ErrMissing},
		refusal{"0 locators", func(m cbor.Map) cbor.Map { return set(m, 3, []cbor.Value{}) }, record.ErrList},
		refusal{"17 locators", func(m cbor.Map) cbor.Map { return set(m, 3, many(17, locN)) }, record.ErrList},
		refusal{"locator with a via key", loc(func(m cbor.Map) cbor.Map { return set(m, 7, gwB[:]) }), ErrField},
		refusal{"locator port 0", loc(func(m cbor.Map) cbor.Map { return set(m, 3, uint64(0)) }), record.ErrRange},
		refusal{"locator key 64", loc(func(m cbor.Map) cbor.Map { return set(m, 64, uint64(1)) }), ErrCritical},
		refusal{"no relations", func(m cbor.Map) cbor.Map { return del(m, 4) }, record.ErrMissing},
		refusal{"0 relations", rel(), record.ErrList},
		refusal{"9 relations", rel(many(9, func(i int) cbor.Value { return uint64(i + 1) })...), record.ErrList},
		refusal{"relations descending", rel(uint64(2), uint64(1)), record.ErrList},
		refusal{"relation twice", rel(uint64(1), uint64(1)), record.ErrList},
		refusal{"relation 0", rel(uint64(0)), ErrField},
		refusal{"relation 255", rel(uint64(255)), ErrField},
		refusal{"relation as bytes", rel([]byte{1}), ErrField},
		refusal{"no terms", func(m cbor.Map) cbor.Map { return del(m, 5) }, record.ErrMissing},
		refusal{"terms not a map", func(m cbor.Map) cbor.Map { return set(m, 5, uint64(1)) }, record.ErrType},
		refusal{"terms no endpoint", terms(func(m cbor.Map) cbor.Map { return del(m, 2) }), record.ErrMissing},
		refusal{"terms door of 1025 bytes", terms(func(m cbor.Map) cbor.Map { return set(m, 1, make([]byte, MaxTerms+1)) }), record.ErrRange},
		refusal{"terms endpoint of 256 bytes", terms(func(m cbor.Map) cbor.Map { return set(m, 2, strings.Repeat("x", 256)) }), ErrField},
		refusal{"AS of 33 bits", func(m cbor.Map) cbor.Map { return set(m, 6, uint64(1<<32)) }, record.ErrRange},
		refusal{"AS with no evidence kind", func(m cbor.Map) cbor.Map { return del(m, 7) }, record.ErrMissing},
		refusal{"AS with no evidence", func(m cbor.Map) cbor.Map { return del(m, 8) }, record.ErrMissing},
		refusal{"evidence with no AS", func(m cbor.Map) cbor.Map { return del(m, 6) }, ErrField},
		refusal{"evidence kind 0", func(m cbor.Map) cbor.Map { return set(m, 7, uint64(0)) }, record.ErrRange},
		refusal{"evidence kind 255", func(m cbor.Map) cbor.Map { return set(m, 7, uint64(255)) }, record.ErrRange},
		refusal{"evidence kind 1, a grant", func(m cbor.Map) cbor.Map { return set(m, 7, uint64(EvidenceGrant)) }, ErrField},
		refusal{"evidence kind 4, peering", func(m cbor.Map) cbor.Map { return set(m, 7, uint64(EvidencePeering)) }, ErrField},
		refusal{"empty evidence", func(m cbor.Map) cbor.Map { return set(m, 8, []byte{}) }, record.ErrRange},
		refusal{"evidence of 4097 bytes", func(m cbor.Map) cbor.Map { return set(m, 8, make([]byte, MaxEvidence+1)) }, record.ErrRange},
	)
	runRefusals(t, body, func(b []byte) error { _, err := DecodeTransit(b); return err }, cases)

	// Evidence of a kind this reader does not know is kept: it binds
	// nothing here.
	tr, err := DecodeTransit(enc(t, set(asMap(t, body), 7, uint64(200))))
	if err != nil || tr.Evidence != 200 || !tr.Offers(RelationCustomer) || !tr.Offers(RelationPeer) || tr.Offers(3) {
		t.Fatalf("evidence kind 200: %v %+v", err, tr)
	}
	// A relation this reader does not know is kept.
	if tr, err = DecodeTransit(enc(t, set(asMap(t, body), 4, []cbor.Value{uint64(1), uint64(200)}))); err != nil || !tr.Offers(200) {
		t.Fatalf("relation 200: %v", err)
	}
}

// TestTransitWriter: the writer refuses what the reader refuses.
func TestTransitWriter(t *testing.T) {
	cases := []struct {
		name string
		edit func(*Transit)
	}{
		{"no locator", func(r *Transit) { r.Locators = nil }},
		{"a via locator", func(r *Transit) { r.Locators[0].Via = gwB }},
		{"no relation", func(r *Transit) { r.Relations = nil }},
		{"relation 0", func(r *Transit) { r.Relations = []uint8{0} }},
		{"relation 255", func(r *Transit) { r.Relations = []uint8{255} }},
		{"relation twice", func(r *Transit) { r.Relations = []uint8{1, 1} }},
		{"9 relations", func(r *Transit) { r.Relations = []uint8{1, 2, 3, 4, 5, 6, 7, 8, 9} }},
		{"bad station", func(r *Transit) { r.Station = [33]byte{2} }},
		{"terms too long", func(r *Transit) { r.Terms.Door = make([]byte, MaxTerms+1) }},
		{"AS not marked", func(r *Transit) { r.HasAS = false }},
		{"evidence without AS", func(r *Transit) { r.HasAS, r.AS = false, 0 }},
		{"AS without evidence", func(r *Transit) { r.Evidence, r.EvidenceData = 0, nil }},
		{"AS with empty evidence", func(r *Transit) { r.EvidenceData = nil }},
		{"AS by a grant", func(r *Transit) { r.Evidence = EvidenceGrant }},
		{"AS by peering", func(r *Transit) { r.Evidence = EvidencePeering }},
		{"evidence too long", func(r *Transit) { r.EvidenceData = make([]byte, MaxEvidence+1) }},
		{"no expiry", func(r *Transit) { r.Expiry = 0 }},
		{"no sequence", func(r *Transit) { r.Sequence = 0 }},
		{"kept key shadows a field", func(r *Transit) { r.Extra = cbor.Map{{Key: uint64(10), Val: uint64(1)}} }},
	}
	for _, c := range cases {
		r := vecTransit()
		c.edit(r)
		if _, err := r.Encode(); !errors.Is(err, ErrField) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

// TestRouteVia: a route record with a via locator round trips, and a via
// key that is not a valid key, or is the route's own gateway, is refused by
// the reader and the writer.
func TestRouteVia(t *testing.T) {
	body := readHex(t, "route-via.body.hex")
	r, err := DecodeRoute(body)
	if err != nil {
		t.Fatal(err)
	}
	vias := 0
	for _, l := range r.Locators {
		if l.HasVia() {
			vias++
			if l.Via != station {
				t.Fatalf("via %x", l.Via)
			}
		}
	}
	if vias != 1 || len(r.Locators) != 2 {
		t.Fatalf("%d via locators of %d", vias, len(r.Locators))
	}
	back, err := r.Encode()
	if err != nil || !bytes.Equal(back, body) {
		t.Fatalf("round trip: %v", err)
	}
	// The via locator sorts last: its address is above the direct one's.
	via := func(edit func(cbor.Map) cbor.Map) func(cbor.Map) cbor.Map {
		return func(m cbor.Map) cbor.Map {
			l := get(t, m, 4).([]cbor.Value)
			return set(m, 4, []cbor.Value{l[0], edit(l[1].(cbor.Map))})
		}
	}
	bad := append([]byte{2}, bytes.Repeat([]byte{0xff}, 32)...)
	runRefusals(t, body, func(b []byte) error { _, err := DecodeRoute(b); return err }, []refusal{
		{"via of 32 bytes", via(func(m cbor.Map) cbor.Map { return set(m, 7, make([]byte, 32)) }), record.ErrRange},
		{"via as text", via(func(m cbor.Map) cbor.Map { return set(m, 7, "x") }), record.ErrType},
		{"via off the curve", via(func(m cbor.Map) cbor.Map { return set(m, 7, bad) }), ErrField},
		{"via zero", via(func(m cbor.Map) cbor.Map { return set(m, 7, make([]byte, 33)) }), ErrField},
		{"via the gateway itself", via(func(m cbor.Map) cbor.Map { return set(m, 7, gwA[:]) }), ErrField},
	})
	for _, c := range []struct {
		name string
		via  [33]byte
	}{{"off the curve", [33]byte(bad)}, {"the gateway itself", gwA}} {
		w := vecRouteVia()
		w.Locators[1].Via = c.via
		if _, err := w.Encode(); !errors.Is(err, ErrField) {
			t.Errorf("writer, via %s: %v", c.name, err)
		}
	}
	// A key above 7 in a locator is kept and written back.
	m := asMap(t, body)
	m = via(func(m cbor.Map) cbor.Map { return set(m, 8, []byte("later")) })(m)
	kept, err := DecodeRoute(enc(t, m))
	if err != nil || len(kept.Locators[1].Extra) != 1 || kept.Locators[1].Via != station {
		t.Fatalf("a kept key beside via: %v", err)
	}
	if again, err := kept.Encode(); err != nil || !bytes.Equal(again, enc(t, m)) {
		t.Fatalf("a kept key beside via is not written back: %v", err)
	}
}

// TestTransitCheck: a transit record is checked under its topic and the
// topic's proven owner, and signed by the station it names.
func TestTransitCheck(t *testing.T) {
	env := readHex(t, "transit.hex")
	st := func(owner [33]byte) *State {
		return &State{Network: topicT, Owner: owner, Stamp: station, Now: now}
	}
	c, err := Check(env, st(station))
	if err != nil || c.Decision != Take || c.Name.Kind != KindTransit || c.Name.Subject != station {
		t.Fatalf("%v %+v", err, c)
	}
	if _, ok := c.Record.(*Transit); !ok {
		t.Fatalf("%T", c.Record)
	}
	if _, err := Check(env, st([33]byte{})); !errors.Is(err, ErrNoOwner) {
		t.Fatalf("no owner: %v", err)
	}
	// The topic's owner is another key than the station.
	if _, err := Check(env, st(owner)); !errors.Is(err, ErrSigner) {
		t.Fatalf("another owner: %v", err)
	}
	s := st(station)
	s.Network = netX
	if _, err := Check(env, s); !errors.Is(err, ErrNetwork) {
		t.Fatalf("another topic: %v", err)
	}
	// A transit record is no route: it needs no grant and is not Authorized.
	s = st(station)
	s.Held = func(n Name) *Held {
		if n.Kind == KindTransit {
			return &Held{Sequence: 2}
		}
		return nil
	}
	if _, err := Check(env, s); !errors.Is(err, ErrSequence) {
		t.Fatalf("a lower sequence: %v", err)
	}
}

// TestTransitVectors holds the reader to the generator's vectors of what
// it refuses.
func TestTransitVectors(t *testing.T) {
	form := []struct {
		name string
		kind uint8
		want error
	}{
		{"refuse-route-via-self", KindRoute, ErrField},
		{"refuse-transit-via", KindTransit, ErrField},
		{"refuse-transit-as-alone", KindTransit, record.ErrMissing},
		{"refuse-transit-evidence-grant", KindTransit, ErrField},
		{"refuse-transit-no-relation", KindTransit, record.ErrList},
	}
	for _, c := range form {
		if _, err := Decode(c.kind, readHex(t, c.name+".body.hex")); !errors.Is(err, c.want) {
			t.Errorf("%s: decoded: %v", c.name, err)
		}
		s := &State{Network: topicT, Owner: station, Now: now}
		if c.kind == KindRoute {
			s = stateFor(gwA)
		} else {
			s.Stamp = station
		}
		if _, err := Check(readHex(t, c.name+".hex"), s); !errors.Is(err, c.want) {
			t.Errorf("%s: checked: %v", c.name, err)
		}
	}
	// Signed by the operator's owner key, not the station it names.
	env := readHex(t, "refuse-transit-signer.hex")
	_, err := Check(env, &State{Network: topicT, Owner: owner, Stamp: owner, Now: now})
	if !errors.Is(err, ErrSigner) || refuseRecord(err, env).Reason != ReasonSigner {
		t.Fatalf("refuse-transit-signer: %v", err)
	}
}

func FuzzDecodeTransit(f *testing.F) {
	fuzzRecord(f, KindTransit, "transit.body.hex", "transit-plain.body.hex", "refuse-transit-via.body.hex", "refuse-transit-as-alone.body.hex")
}
