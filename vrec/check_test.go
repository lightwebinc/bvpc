package vrec

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/lightwebinc/bcommon/cbor"
	"github.com/lightwebinc/bcommon/record"
)

func signed(t testing.TB, seed byte, r Record) []byte {
	t.Helper()
	w, _ := walletOf(t, seed)
	b, err := Sign(context.Background(), w, orig, r)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// rawEnvelope signs any body under any kind, as a writer outside this
// package could.
func rawEnvelope(t testing.TB, seed byte, kind uint8, body []byte) []byte {
	t.Helper()
	w, id := walletOf(t, seed)
	d := Derivation()
	res, err := w.CreateSignature(context.Background(), wallet.CreateSignatureArgs{
		EncryptionArgs: wallet.EncryptionArgs{ProtocolID: d.Protocol, KeyID: d.KeyID, Counterparty: d.Party()},
		Data:           message(kind, body)}, orig)
	if err != nil {
		t.Fatal(err)
	}
	return enc(t, cbor.Map{{Key: uint64(0), Val: []byte(MagicEnvelope)}, {Key: uint64(1), Val: uint64(kind)}, {Key: uint64(2), Val: body},
		{Key: uint64(3), Val: id[:]}, {Key: uint64(4), Val: res.Signature.Serialize()}})
}

// unchecked signs a record without the checks Sign makes on its form.
func unchecked(t testing.TB, seed byte, r Record) []byte {
	t.Helper()
	body, err := r.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return rawEnvelope(t, seed, r.Kind(), body)
}

func stateFor(stamp [33]byte) *State {
	s := state()
	s.Stamp = stamp
	return s
}

func TestEnvelopeForm(t *testing.T) {
	good := readHex(t, "grant.hex")
	cases := []refusal{
		{"no magic", func(m cbor.Map) cbor.Map { return del(m, 0) }, record.ErrMagic},
		{"a record's magic", func(m cbor.Map) cbor.Map { return set(m, 0, []byte(MagicGrant)) }, record.ErrMagic},
		{"key 5", func(m cbor.Map) cbor.Map { return set(m, 5, uint64(1)) }, ErrCritical},
		{"key 64", func(m cbor.Map) cbor.Map { return set(m, 64, uint64(1)) }, ErrCritical},
		{"no kind", func(m cbor.Map) cbor.Map { return del(m, 1) }, record.ErrMissing},
		{"kind 0", func(m cbor.Map) cbor.Map { return set(m, 1, uint64(0)) }, record.ErrRange},
		{"kind 255", func(m cbor.Map) cbor.Map { return set(m, 1, uint64(255)) }, record.ErrRange},
		{"kind 1, a table", func(m cbor.Map) cbor.Map { return set(m, 1, uint64(1)) }, ErrKind},
		{"kind 6", func(m cbor.Map) cbor.Map { return set(m, 1, uint64(6)) }, ErrKind},
		{"kind 200", func(m cbor.Map) cbor.Map { return set(m, 1, uint64(200)) }, ErrKind},
		{"no body", func(m cbor.Map) cbor.Map { return del(m, 2) }, record.ErrMissing},
		{"empty body", func(m cbor.Map) cbor.Map { return set(m, 2, []byte{}) }, record.ErrRange},
		{"body over its bound", func(m cbor.Map) cbor.Map { return set(m, 2, make([]byte, MaxBody+1)) }, record.ErrRange},
		{"body as text", func(m cbor.Map) cbor.Map { return set(m, 2, "x") }, record.ErrType},
		{"no signer", func(m cbor.Map) cbor.Map { return del(m, 3) }, record.ErrMissing},
		{"signer of 32 bytes", func(m cbor.Map) cbor.Map { return set(m, 3, make([]byte, 32)) }, record.ErrRange},
		{"signer off the curve", func(m cbor.Map) cbor.Map {
			return set(m, 3, append([]byte{2}, bytes.Repeat([]byte{0xff}, 32)...))
		}, ErrField},
		{"no signature", func(m cbor.Map) cbor.Map { return del(m, 4) }, record.ErrMissing},
		{"signature of 7 bytes", func(m cbor.Map) cbor.Map { return set(m, 4, make([]byte, 7)) }, record.ErrRange},
		{"signature of 73 bytes", func(m cbor.Map) cbor.Map { return set(m, 4, make([]byte, 73)) }, record.ErrRange},
	}
	runRefusals(t, good, func(b []byte) error { _, err := Parse(b); return err }, cases)
}

// TestCheckRefuses: each refusal of Check under its own error, and in
// order: an envelope that fails two checks fails the earlier one.
func TestCheckRefuses(t *testing.T) {
	grant, route := readHex(t, "grant.hex"), readHex(t, "route.hex")
	other := [32]byte{1}
	edit := func(env []byte, f func(cbor.Map) cbor.Map) []byte { return enc(t, f(asMap(t, env))) }
	flipSig := edit(grant, func(m cbor.Map) cbor.Map {
		s := bytes.Clone(get(t, m, 4).([]byte))
		s[len(s)-1] ^= 1
		return set(m, 4, s)
	})
	flipBody := edit(grant, func(m cbor.Map) cbor.Map {
		b := bytes.Clone(get(t, m, 2).([]byte))
		b[len(b)-1] ^= 1 // the sequence
		return set(m, 2, b)
	})
	otherKind := edit(grant, func(m cbor.Map) cbor.Map { return set(m, 1, uint64(KindRoute)) })
	highS := edit(grant, func(m cbor.Map) cbor.Map {
		return set(m, 4, append(bytes.Clone(get(t, m, 4).([]byte)), 0))
	})
	withEvidence := vecGrant()
	withEvidence.EvidenceData = []byte{1}
	twoAuth := vecRoute()
	twoAuth.Authority = append(twoAuth.Authority, Authority{Kind: EvidenceAttestation})
	grantEvidence := vecRoute()
	grantEvidence.Authority[0].Evidence = []byte{1}
	shortPeer := vecRoutePeering()
	shortPeer.Authority[0].Evidence = netY[:31]
	selfPeer := vecRoutePeering()
	selfPeer.Authority[0].Evidence = netX[:]
	kind2 := vecRoute()
	kind2.Authority[0].Kind = EvidenceAttestation
	kind200 := vecRoute()
	kind200.Authority[0] = Authority{Kind: 200, Evidence: []byte{1}}
	thirdPeer := vecRoutePeering()
	thirdPeer.Authority[0].Evidence = bytes.Repeat([]byte{7}, 32)
	peeringRoute := readHex(t, "route-peering.hex")
	lower := vecGrant()
	lower.Sequence = 2
	changed := vecGrant()
	changed.AS = 64513
	held := func(seq uint64, body []byte) func(Name) *Held {
		return func(Name) *Held { return &Held{Sequence: seq, Hash: Hash(body)} }
	}
	grantBody := readHex(t, "grant.body.hex")

	cases := []struct {
		name string
		env  []byte
		s    func(*State)
		want error
	}{
		{"form", grant[:len(grant)-1], nil, record.ErrCBOR},
		{"envelope key", edit(grant, func(m cbor.Map) cbor.Map { return set(m, 5, uint64(1)) }), nil, ErrCritical},
		{"unknown kind", edit(grant, func(m cbor.Map) cbor.Map { return set(m, 1, uint64(9)) }), nil, ErrKind},
		{"not the stamp's identity", grant, func(s *State) { s.Stamp = gwA }, ErrStamp},
		{"bad signature", flipSig, nil, ErrSignature},
		{"body changed", flipBody, nil, ErrSignature},
		{"kind changed", otherKind, nil, ErrSignature},
		{"signature not strict DER", highS, nil, ErrSignature},
		{"record form", rawEnvelope(t, 0x11, KindGrant, []byte{0xa0}), nil, record.ErrMagic},
		{"record of another kind", rawEnvelope(t, 0x11, KindNetwork, grantBody), nil, record.ErrMagic},
		{"record not canonical", rawEnvelope(t, 0x11, KindGrant, append(bytes.Clone(grantBody), 0)), nil, record.ErrCBOR},
		{"grant with evidence bytes", unchecked(t, 0x11, withEvidence), nil, ErrField},
		{"route with two authorities", unchecked(t, 0x21, twoAuth), func(s *State) { s.Stamp = gwA }, ErrField},
		{"route by grant with evidence", unchecked(t, 0x21, grantEvidence), func(s *State) { s.Stamp = gwA }, ErrField},
		{"route by peering, short peer", unchecked(t, 0x22, shortPeer), func(s *State) { s.Stamp = gwB }, ErrField},
		{"route by peering with itself", unchecked(t, 0x22, selfPeer), func(s *State) { s.Stamp = gwB }, ErrField},
		{"route by authority kind 2", unchecked(t, 0x21, kind2), func(s *State) { s.Stamp = gwA }, ErrField},
		{"route by an authority kind not known", unchecked(t, 0x21, kind200), func(s *State) { s.Stamp = gwA }, ErrField},
		{"route by peering with a peer the owner has not named", unchecked(t, 0x22, thirdPeer), func(s *State) { s.Stamp = gwB }, ErrPeering},
		{"route by peering, no peering record held", peeringRoute, func(s *State) { s.Stamp = gwB; delete(s.Peerings, nameOurs) }, ErrPeering},
		{"route by peering, only the peer's record held", peeringRoute, func(s *State) { s.Stamp = gwB; s.Peerings = map[Name]*Peering{nameTheirs: s.Peerings[nameTheirs]} }, ErrPeering},
		{"route by peering, a record filed under the wrong name", peeringRoute, func(s *State) { s.Stamp = gwB; s.Peerings[nameOurs] = s.Peerings[nameTheirs] }, ErrPeering},
		{"no clock", grant, func(s *State) { s.Now = time.Time{} }, ErrNoClock},
		{"a clock at 1970", grant, func(s *State) { s.Now = time.Unix(0, 0) }, ErrNoClock},
		{"clock before form", grant[:len(grant)-1], func(s *State) { s.Now = time.Time{} }, ErrNoClock},
		{"another network", grant, func(s *State) { s.Network = other }, ErrNetwork},
		{"grant not by the owner", signed(t, 0x21, vecGrant()), func(s *State) { s.Stamp = gwA }, ErrSigner},
		{"network not by the owner", signed(t, 0x21, vecNetwork()), func(s *State) { s.Stamp = gwA }, ErrSigner},
		{"peering not by the owner", signed(t, 0x22, vecPeering()), func(s *State) { s.Stamp = gwB }, ErrSigner},
		{"route by the owner", signed(t, 0x11, vecRoute()), nil, ErrSigner},
		{"route by another gateway", signed(t, 0x22, vecRoute()), func(s *State) { s.Stamp = gwB }, ErrSigner},
		{"no proven owner", grant, func(s *State) { s.Owner = [33]byte{} }, ErrNoOwner},
		{"lower sequence", signed(t, 0x11, lower), func(s *State) { s.Held = held(3, grantBody) }, ErrSequence},
		{"different record", signed(t, 0x11, changed), func(s *State) { s.Held = held(3, grantBody) }, ErrDifferent},
		// Order: the earlier check answers.
		{"stamp before signature", flipSig, func(s *State) { s.Stamp = gwA }, ErrStamp},
		{"signature before network", flipSig, func(s *State) { s.Network = other }, ErrSignature},
		{"network before signer", signed(t, 0x21, vecGrant()), func(s *State) { s.Stamp = gwA; s.Network = other }, ErrNetwork},
		{"signer before sequence", signed(t, 0x21, lower), func(s *State) { s.Stamp = gwA; s.Held = held(3, grantBody) }, ErrSigner},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := stateFor(owner)
			if c.s != nil {
				c.s(s)
			}
			got, err := Check(c.env, s)
			if !errors.Is(err, c.want) || got != nil {
				t.Fatalf("got %v, want %v", err, c.want)
			}
		})
	}
	// A route record needs no proven owner: its gateway signs it.
	s := stateFor(gwA)
	s.Owner = [33]byte{}
	if _, err := Check(route, s); err != nil {
		t.Fatal(err)
	}
	// A route record by peering is kept while this network's peering
	// record for the peer is held, in force or not, and whatever the
	// peer's side holds: using it is Authorized's to refuse.
	s = stateFor(gwB)
	s.Peerings[nameOurs].Expiry = 1
	delete(s.Peerings, nameTheirs)
	delete(s.Grants, nameGrantB)
	c, err := Check(peeringRoute, s)
	if err != nil || c.Decision != Take {
		t.Fatalf("a route by peering whose records are not in force: %v", err)
	}
	if err := Authorized(c.Record.(*Route), s); !errors.Is(err, ErrPeering) {
		t.Fatalf("and its use: %v", err)
	}
}

func TestCheckDecisions(t *testing.T) {
	grant, body := readHex(t, "grant.hex"), readHex(t, "grant.body.hex")
	name, _ := NameOf(vecGrant())
	var asked Name
	with := func(h *Held, at time.Time) *State {
		s := stateFor(owner)
		s.Now = at
		s.Held = func(n Name) *Held { asked = n; return h }
		return s
	}
	cases := []struct {
		name string
		held *Held
		at   time.Time
		want Decision
	}{
		{"nothing held", nil, now, Take},
		{"a lower sequence held", &Held{Sequence: 2}, now, Take},
		{"the same record held", &Held{Sequence: 3, Hash: Hash(body)}, now, Same},
		{"the same record held, expired", &Held{Sequence: 3, Hash: Hash(body)}, time.Unix(vecExpiry, 0), Same},
		{"expired, nothing held", nil, time.Unix(vecExpiry, 0), Withdraw},
		{"expired, a lower sequence held", &Held{Sequence: 2}, time.Unix(vecExpiry+1, 0), Withdraw},
		{"one second before expiry", &Held{Sequence: 2}, time.Unix(vecExpiry-1, 0), Take},
	}
	for _, c := range cases {
		got, err := Check(grant, with(c.held, c.at))
		if err != nil || got.Decision != c.want || asked != name || got.Name != name {
			t.Fatalf("%s: %v, %v", c.name, got, err)
		}
		if got.Held != (Held{Sequence: 3, Hash: Hash(body)}) {
			t.Fatalf("%s: held %+v", c.name, got.Held)
		}
	}
	for d, want := range map[Decision]string{Refuse: "refuse", Take: "take", Same: "same", Withdraw: "withdraw"} {
		if d.String() != want {
			t.Fatalf("%d: %s", d, d)
		}
	}
}

func TestSupersedes(t *testing.T) {
	h := &Held{Sequence: 5, Hash: [32]byte{1}}
	cases := []struct {
		held   *Held
		in     Held
		expiry uint64
		want   Decision
		err    error
	}{
		{nil, Held{Sequence: 1}, 100, Take, nil},
		{nil, Held{Sequence: 1}, 50, Withdraw, nil},
		{nil, Held{Sequence: 1}, 51, Take, nil},
		{h, Held{Sequence: 4, Hash: h.Hash}, 100, Refuse, ErrSequence},
		{h, Held{Sequence: 4}, 1, Refuse, ErrSequence},
		{h, Held{Sequence: 5, Hash: [32]byte{2}}, 100, Refuse, ErrDifferent},
		{h, Held{Sequence: 5, Hash: [32]byte{2}}, 1, Refuse, ErrDifferent},
		{h, Held{Sequence: 5, Hash: h.Hash}, 100, Same, nil},
		{h, Held{Sequence: 6, Hash: h.Hash}, 100, Take, nil},
		{h, Held{Sequence: 6}, 50, Withdraw, nil},
		{h, Held{Sequence: 1 << 63}, 1 << 63, Take, nil},
	}
	for i, c := range cases {
		got, err := Supersedes(c.held, c.in, c.expiry, time.Unix(50, 0))
		if got != c.want || !errors.Is(err, c.err) {
			t.Fatalf("case %d: %v, %v", i, got, err)
		}
	}
	if Expired(1, time.Unix(-5, 0)) {
		t.Fatal("a clock before 1970 expires a record")
	}
}

func TestNameOf(t *testing.T) {
	names := map[Name]string{}
	for _, v := range vectors() {
		n, err := NameOf(v.rec)
		if err != nil {
			t.Fatal(err)
		}
		if prev, ok := names[n]; ok {
			t.Fatalf("%s and %s share a name", prev, v.name)
		}
		names[n] = v.name
		if n.Network != netX || n.Kind != v.rec.Kind() {
			t.Fatalf("%s: %+v", v.name, n)
		}
	}
	// One name whatever else changes; another name when the subject does.
	same := func(a, b Record) bool { x, _ := NameOf(a); y, _ := NameOf(b); return x == y }
	g := vecGrant()
	g.Sequence, g.Expiry, g.Prefixes = 9, 1, []Prefix{gp("fd00::/8", 8)}
	g2 := vecGrant()
	g2.Member = gwB
	if !same(g, vecGrant()) || same(g2, vecGrant()) {
		t.Fatal("grant names")
	}
	// A border gateway's own route record and its record for a peer's
	// prefixes are two names; so are its records for two peers.
	own := vecRoutePeering()
	own.Authority = []Authority{{Kind: EvidenceGrant}}
	third := vecRoutePeering()
	third.Authority[0].Evidence = bytes.Repeat([]byte{7}, 32)
	if same(own, vecRoutePeering()) || same(third, vecRoutePeering()) {
		t.Fatal("route names")
	}
	if n, _ := NameOf(vecRoutePeering()); n.Peer != netY || n.Authority != EvidencePeering || n.Subject != gwB {
		t.Fatalf("route by peering: %+v", n)
	}
	p := vecPeering()
	p.Peer = [32]byte{7}
	if same(p, vecPeering()) {
		t.Fatal("peering names")
	}
	// No authority but a grant and peering names a route record, so a
	// gateway has no names beyond its own and its owner's peers.
	for _, kind := range []uint8{EvidenceAttestation, EvidenceOrigin, 5, 128, 200, 254} {
		r := vecRoute()
		r.Authority = []Authority{{Kind: kind, Evidence: []byte{1, 2}}}
		if _, err := NameOf(r); !errors.Is(err, ErrField) {
			t.Fatalf("authority kind %d names a route record: %v", kind, err)
		}
	}
	ge := vecGrant()
	ge.EvidenceData = []byte{1}
	if _, err := NameOf(ge); !errors.Is(err, ErrField) {
		t.Fatalf("a grant by kind 1 with evidence bytes: %v", err)
	}
	if _, err := NameOf(nil); !errors.Is(err, ErrField) {
		t.Fatalf("no record: %v", err)
	}
}

func TestAuthorized(t *testing.T) {
	type edit struct {
		name  string
		route func(*Route)
		state func(*State)
		want  error
	}
	at := uint64(now.Unix()) //nolint:gosec // positive
	grantCases := []edit{
		{"no grants", nil, func(s *State) { s.Grants = nil }, ErrAuthority},
		{"no grant to this gateway", nil, func(s *State) { delete(s.Grants, nameGrantA) }, ErrAuthority},
		{"a nil grant", nil, func(s *State) { s.Grants[nameGrantA] = nil }, ErrAuthority},
		{"another member's grant filed under this name", nil, func(s *State) {
			g := vecGrant()
			g.Member = gwB
			s.Grants[nameGrantA] = g
		}, ErrAuthority},
		{"grant of another network", nil, func(s *State) { s.Grants[nameGrantA].Network = netY }, ErrAuthority},
		{"grant expired", nil, func(s *State) { s.Grants[nameGrantA].Expiry = at }, ErrAuthority},
		{"grant of a role not known", nil, func(s *State) { s.Grants[nameGrantA].Role = 3 }, ErrAuthority},
		{"grant by other evidence", nil, func(s *State) { s.Grants[nameGrantA].Evidence = EvidenceAttestation }, ErrAuthority},
		// One grant a name: a second grant to the gateway, filed anywhere
		// else, is a record that was replaced and authorizes nothing.
		{"a second grant under another name", func(r *Route) { r.Prefixes = []Prefix{rp("fd00:b::/48")} }, func(s *State) {
			g := vecGrant()
			g.Prefixes = []Prefix{gp("fd00:b::/32", 48)}
			s.Grants[Name{Network: netX, Kind: KindGrant, Subject: gwA, Authority: 1}] = g
			s.Grants[Name{Kind: KindGrant, Subject: gwA}] = g
		}, ErrAuthority},
		{"prefix outside the grant", func(r *Route) { r.Prefixes = []Prefix{rp("2001:db8:c::/64")} }, nil, ErrAuthority},
		{"prefix longer than the maximum", func(r *Route) { r.Prefixes = []Prefix{rp("2001:db8:a:1::/65")} }, nil, ErrAuthority},
		{"prefix shorter than the grant", func(r *Route) { r.Prefixes = []Prefix{rp("2001:db8::/32")} }, nil, ErrAuthority},
		// The route's address is inside the granted prefix and only its
		// length is shorter: a /48 grant never gives the /32 around it.
		{"a /32 route under a /48 grant at the same address", func(r *Route) { r.Prefixes = []Prefix{rp("2001:db8::/32")} },
			func(s *State) { s.Grants[nameGrantA].Prefixes = []Prefix{gp("2001:db8::/48", 64)} }, ErrAuthority},
		{"one prefix of two outside", func(r *Route) { r.Prefixes = append(r.Prefixes, rp("2001:db8:c::/64")) }, nil, ErrAuthority},
		{"another family", func(r *Route) { r.Prefixes = []Prefix{rp("192.0.2.0/24")} }, nil, ErrAuthority},
		{"the route record expired", func(r *Route) { r.Expiry = at }, nil, ErrAuthority},
		{"the route record long expired", func(r *Route) { r.Expiry = 1 }, nil, ErrAuthority},
		{"authority kind 2", func(r *Route) { r.Authority[0].Kind = EvidenceAttestation }, nil, ErrField},
		{"authority kind 3", func(r *Route) { r.Authority[0].Kind = EvidenceOrigin }, nil, ErrField},
		{"authority kind not known", func(r *Route) { r.Authority[0].Kind = 200 }, nil, ErrField},
		{"two authorities", func(r *Route) { r.Authority = append(r.Authority, Authority{Kind: 2}) }, nil, ErrField},
		{"another network's route", nil, func(s *State) { s.Network = netY }, ErrNetwork},
		{"no clock", nil, func(s *State) { s.Now = time.Time{} }, ErrNoClock},
		{"a clock at 1970", nil, func(s *State) { s.Now = time.Unix(0, 0) }, ErrNoClock},
		{"a clock before 1970", nil, func(s *State) { s.Now = time.Unix(-1, 0) }, ErrNoClock},
		{"grant at its maximum length", func(r *Route) { r.Prefixes = []Prefix{rp("2001:db8:a:ffff::/64")} }, nil, nil},
		{"the whole granted prefix", func(r *Route) { r.Prefixes = []Prefix{rp("2001:db8:a::/48")} }, nil, nil},
		{"two prefixes of one grant", func(r *Route) { r.Prefixes = append(r.Prefixes, rp("fd00:a:1::/48")) }, nil, nil},
		{"grant to a border gateway", nil, func(s *State) { s.Grants[nameGrantA].Role = RoleBorder }, nil},
		{"grant one second from expiry", nil, func(s *State) { s.Grants[nameGrantA].Expiry = at + 1 }, nil},
		{"route one second from expiry", func(r *Route) { r.Expiry = at + 1 }, nil, nil},
	}
	for _, c := range grantCases {
		r, s := vecRoute(), state()
		if c.route != nil {
			c.route(r)
		}
		if c.state != nil {
			c.state(s)
		}
		if err := Authorized(r, s); !errors.Is(err, c.want) {
			t.Errorf("by grant, %s: got %v, want %v", c.name, err, c.want)
		}
	}
	peeringCases := []edit{
		{"no peering records", nil, func(s *State) { s.Peerings = nil }, ErrPeering},
		{"only this network's record", nil, func(s *State) { delete(s.Peerings, nameTheirs) }, ErrPeering},
		{"only the peer's record", nil, func(s *State) { delete(s.Peerings, nameOurs) }, ErrPeering},
		{"a nil record", nil, func(s *State) { s.Peerings[nameTheirs] = nil }, ErrPeering},
		{"the peer's record filed under this network's name", nil, func(s *State) { s.Peerings[nameOurs] = s.Peerings[nameTheirs] }, ErrPeering},
		{"this network's record expired", nil, func(s *State) { s.Peerings[nameOurs].Expiry = at }, ErrPeering},
		{"the peer's record expired", nil, func(s *State) { s.Peerings[nameTheirs].Expiry = 1 }, ErrPeering},
		{"this network's record names another border", nil, func(s *State) { s.Peerings[nameOurs].Borders = [][33]byte{gwA} }, ErrPeering},
		{"the peer's record names another border", nil, func(s *State) { s.Peerings[nameTheirs].Borders = [][33]byte{gwA} }, ErrPeering},
		{"the peer's record names a third network", nil, func(s *State) { s.Peerings[nameTheirs].Peer = [32]byte{7} }, ErrPeering},
		{"this network's record is with a third network", nil, func(s *State) { s.Peerings[nameOurs].Peer = [32]byte{7} }, ErrPeering},
		{"the route names a third network", func(r *Route) { r.Authority[0].Evidence = bytes.Repeat([]byte{7}, 32) }, nil, ErrPeering},
		{"prefix outside the import list", func(r *Route) { r.Prefixes = []Prefix{rp("2001:db8:c::/48")} }, nil, ErrPeering},
		{"prefix longer than the import's maximum", func(r *Route) { r.Prefixes = []Prefix{rp("2001:db8:b::/65")} }, nil, ErrPeering},
		{"prefix shorter than the import", func(r *Route) { r.Prefixes = []Prefix{rp("2001:db8::/32")} }, nil, ErrPeering},
		{"prefix only in the peer's import list", func(r *Route) { r.Prefixes = []Prefix{rp("2001:db8:a::/48")} }, nil, ErrPeering},
		{"one prefix of two outside", func(r *Route) { r.Prefixes = append(r.Prefixes, rp("2001:db8:c::/48")) }, nil, ErrPeering},
		{"the route record expired", func(r *Route) { r.Expiry = at }, nil, ErrAuthority},
		// The grant makes the gateway a member with the role border; the
		// peering records give it the prefixes. Neither stands in for the
		// other.
		{"no grant to the gateway", nil, func(s *State) { delete(s.Grants, nameGrantB) }, ErrPeering},
		{"the gateway's grant has the role gateway", nil, func(s *State) { s.Grants[nameGrantB].Role = RoleGateway }, ErrPeering},
		{"the gateway's grant has a role not known", nil, func(s *State) { s.Grants[nameGrantB].Role = 3 }, ErrPeering},
		{"the gateway's grant expired", nil, func(s *State) { s.Grants[nameGrantB].Expiry = at }, ErrPeering},
		{"the gateway's grant is by other evidence", nil, func(s *State) { s.Grants[nameGrantB].Evidence = EvidenceOrigin }, ErrPeering},
		{"a gateway named by no peering record", func(r *Route) { r.Gateway = gwA }, func(s *State) { s.Grants[nameGrantA].Role = RoleBorder }, ErrPeering},
		{"short peer", func(r *Route) { r.Authority[0].Evidence = netY[:31] }, nil, ErrField},
		{"no clock", nil, func(s *State) { s.Now = time.Time{} }, ErrNoClock},
		{"a longer imported prefix", func(r *Route) { r.Prefixes = []Prefix{rp("2001:db8:b:1::/64")} }, nil, nil},
		{"a second border among several", nil, func(s *State) {
			s.Peerings[nameOurs].Borders = [][33]byte{gwA, gwB}
			s.Peerings[nameTheirs].Borders = [][33]byte{gwB, owner}
		}, nil},
		{"the border's grant covers none of the prefixes", nil, func(s *State) { s.Grants[nameGrantB].Prefixes = []Prefix{gp("fd00:9::/32", 32)} }, nil},
	}
	for _, c := range peeringCases {
		r, s := vecRoutePeering(), state()
		if c.route != nil {
			c.route(r)
		}
		if c.state != nil {
			c.state(s)
		}
		if err := Authorized(r, s); !errors.Is(err, c.want) {
			t.Errorf("by peering, %s: got %v, want %v", c.name, err, c.want)
		}
	}
	// Peering is not transitive: a record pair between the peer and a third
	// network gives nothing here.
	z := [32]byte{9}
	s := state()
	s.Peerings = nil
	put(s,
		&Peering{Network: netY, Peer: z, Import: []Prefix{gp("2001:db8:b::/48", 64)}, Borders: [][33]byte{gwB}, Expiry: vecExpiry, Sequence: 1},
		&Peering{Network: z, Peer: netY, Import: []Prefix{gp("2001:db8:b::/48", 64)}, Borders: [][33]byte{gwB}, Expiry: vecExpiry, Sequence: 1})
	if err := Authorized(vecRoutePeering(), s); !errors.Is(err, ErrPeering) {
		t.Fatalf("a third network's peering: %v", err)
	}
}

// otherSigner is a wallet whose signatures are another key's.
type otherSigner struct {
	wallet.Interface
	other wallet.Interface
}

func (w otherSigner) CreateSignature(ctx context.Context, args wallet.CreateSignatureArgs, originator string) (*wallet.CreateSignatureResult, error) {
	return w.other.CreateSignature(ctx, args, originator)
}

// TestSignChecks: Sign hands back nothing a reader would refuse on form or
// on its signature.
func TestSignChecks(t *testing.T) {
	w, _ := walletOf(t, 0x11)
	other, _ := walletOf(t, 0x12)
	// A wallet that signs with a key that is not its identity's: only the
	// signature check in Sign can see it.
	if b, err := Sign(context.Background(), otherSigner{w, other}, orig, vecGrant()); !errors.Is(err, ErrSignature) || b != nil {
		t.Fatalf("a signature that does not verify was handed back: %v", err)
	}
	withEvidence := vecGrant()
	withEvidence.EvidenceData = []byte{1}
	twoAuth := vecRoute()
	twoAuth.Authority = append(twoAuth.Authority, Authority{Kind: EvidencePeering, Evidence: netY[:]})
	kind2 := vecRoute()
	kind2.Authority[0].Kind = EvidenceAttestation
	shortPeer := vecRoutePeering()
	shortPeer.Authority[0].Evidence = netY[:31]
	for name, r := range map[string]Record{"grant with evidence bytes": withEvidence, "two authorities": twoAuth,
		"authority kind 2": kind2, "short peer": shortPeer} {
		if _, err := r.Encode(); err != nil {
			t.Fatalf("%s: the body alone is well formed: %v", name, err)
		}
		if b, err := Sign(context.Background(), w, orig, r); !errors.Is(err, ErrField) || b != nil {
			t.Errorf("%s: Sign: %v", name, err)
		}
	}
}

// TestDerivation pins the signing key's derivation to the static file's:
// [1, "bgateway"], key id "grants", counterparty anyone.
func TestDerivation(t *testing.T) {
	d := Derivation()
	if d.Protocol != (wallet.Protocol{SecurityLevel: wallet.SecurityLevelEveryApp, Protocol: "bgateway"}) || d.KeyID != "grants" ||
		d.Counterparty != nil || d.Party().Type != wallet.CounterpartyTypeAnyone {
		t.Fatalf("derivation: %+v", d)
	}
	if err := d.Validate(); err != nil {
		t.Fatal(err)
	}
}

// Fuzz targets: whatever a decoder takes, the encoder writes back byte for
// byte, so one record has one encoding.

func fuzzSeeds(f *testing.F, names ...string) {
	f.Helper()
	for _, n := range names {
		f.Add(readHex(f, n))
	}
	f.Add([]byte{})
	f.Add([]byte{0xa0})
}

func fuzzRecord(f *testing.F, kind uint8, seeds ...string) {
	f.Helper()
	fuzzSeeds(f, seeds...)
	f.Fuzz(func(t *testing.T, b []byte) {
		r, err := Decode(kind, b)
		if err != nil {
			if r != nil {
				t.Fatal("a record beside an error")
			}
			return
		}
		again, err := r.Encode()
		if err != nil {
			t.Fatalf("a record that was read is not written: %v", err)
		}
		if !bytes.Equal(again, b) {
			t.Fatalf("a record has two encodings:\n%x\n%x", b, again)
		}
		if _, err := NameOf(r); err != nil && !errors.Is(err, ErrField) {
			t.Fatal(err)
		}
	})
}

func FuzzDecodeGrant(f *testing.F) {
	fuzzRecord(f, KindGrant, "grant.body.hex", "grant-border.body.hex")
}

func FuzzDecodeRoute(f *testing.F) {
	fuzzRecord(f, KindRoute, "route.body.hex", "route-peering.body.hex")
}

func FuzzDecodeNetwork(f *testing.F) { fuzzRecord(f, KindNetwork, "network.body.hex") }

func FuzzDecodePeering(f *testing.F) { fuzzRecord(f, KindPeering, "peering.body.hex") }

func FuzzCheck(f *testing.F) {
	fuzzSeeds(f, "grant.hex", "grant-border.hex", "route.hex", "route-peering.hex", "network.hex", "peering.hex")
	f.Fuzz(func(t *testing.T, b []byte) {
		e, err := Parse(b)
		if err != nil {
			return
		}
		back := enc(t, cbor.Map{{Key: uint64(0), Val: []byte(MagicEnvelope)}, {Key: uint64(1), Val: uint64(e.Kind)},
			{Key: uint64(2), Val: e.Body}, {Key: uint64(3), Val: e.Signer[:]}, {Key: uint64(4), Val: e.Signature}})
		if !bytes.Equal(back, b) {
			t.Fatalf("an envelope has two encodings:\n%x\n%x", b, back)
		}
		s := stateFor(e.Signer)
		s.Owner = e.Signer
		if c, err := Check(b, s); err == nil {
			if r, ok := c.Record.(*Route); ok {
				_ = Authorized(r, s)
			}
		}
	})
}
