package vrec

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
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
		{"kind 7", func(m cbor.Map) cbor.Map { return set(m, 1, uint64(7)) }, ErrKind},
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
		// The peer's two records are one name, and so are the gateway's
		// route with and without a via locator and the two transit
		// records, the grant with and without the Internet mark, and the
		// route with and without the default route, and the network record
		// with and without its space: the second replaces the first.
		if prev, ok := names[n]; ok && v.signer != 0x12 && v.name != "route-via" && v.name != "transit-plain" && v.name != "grant-internet" && v.name != "route-default" && v.name != "network-space" {
			t.Fatalf("%s and %s share a name", prev, v.name)
		}
		names[n] = v.name
		if n.Network != NetworkOf(v.rec) || (n.Network != netX) != (v.signer == 0x12 || v.signer == 0x31) || n.Kind != v.rec.Kind() {
			t.Fatalf("%s: %+v", v.name, n)
		}
	}
	// One name whatever else changes; another name when the subject does.
	same := func(a, b Record) bool { x, _ := NameOf(a); y, _ := NameOf(b); return x == y }
	g := vecGrant()
	g.Sequence, g.Expiry, g.Prefixes = 9, 1, []Prefix{gp("fd00::/16", 16)}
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
	// A transit record is named by its topic and its station.
	if n, _ := NameOf(vecTransit()); n != (Name{Network: topicT, Kind: KindTransit, Subject: station}) {
		t.Fatalf("transit: %+v", n)
	}
	tr := vecTransit()
	tr.Station = gwA
	if same(tr, vecTransit()) || !same(vecTransitPlain(), vecTransit()) {
		t.Fatal("transit names")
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
		{"grant by attestation, no verifier", nil, func(s *State) { s.Grants[nameGrantA].Evidence = EvidenceAttestation }, ErrEvidence},
		{"grant by origin, no verifier", nil, func(s *State) { s.Grants[nameGrantA].Evidence = EvidenceOrigin }, ErrEvidence},
		{"grant by peering evidence", nil, func(s *State) { s.Grants[nameGrantA].Evidence = EvidencePeering }, ErrAuthority},
		{"grant by an unknown evidence kind", nil, func(s *State) { s.Grants[nameGrantA].Evidence = 9 }, ErrAuthority},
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
		// A default route: only from the gateway whose grant the owner
		// marked as the network's Internet border.
		{"a default route, Internet border", func(r *Route) { r.Prefixes = []Prefix{rp("::/0")} },
			func(s *State) { s.Grants[nameGrantA].Internet = true }, nil},
		{"both default routes, Internet border", func(r *Route) { r.Prefixes = []Prefix{rp("::/0"), rp("0.0.0.0/0")} },
			func(s *State) { s.Grants[nameGrantA].Internet = true }, ErrAuthority},
		{"the IPv4 default route, Internet border", func(r *Route) { r.Prefixes = []Prefix{rp("0.0.0.0/0")} },
			func(s *State) { s.Grants[nameGrantA].Internet = true }, ErrAuthority},
		{"a default route, border gateway role", func(r *Route) { r.Prefixes = []Prefix{rp("::/0")} },
			func(s *State) { s.Grants[nameGrantA].Internet, s.Grants[nameGrantA].Role = true, RoleBorder }, nil},
		{"a default route, no Internet mark", func(r *Route) { r.Prefixes = []Prefix{rp("::/0")} }, nil, ErrAuthority},
		{"a default route, a border gateway with no Internet mark", func(r *Route) { r.Prefixes = []Prefix{rp("::/0")} },
			func(s *State) { s.Grants[nameGrantA].Role = RoleBorder }, ErrAuthority},
		{"a default route and a granted prefix", func(r *Route) { r.Prefixes = append(r.Prefixes, rp("::/0")) },
			func(s *State) { s.Grants[nameGrantA].Internet = true }, nil},
		{"a /1 is no default route", func(r *Route) { r.Prefixes = []Prefix{rp("8000::/1")} },
			func(s *State) { s.Grants[nameGrantA].Internet = true }, ErrAuthority},
		{"a default route and a prefix outside the grant", func(r *Route) { r.Prefixes = []Prefix{rp("::/0"), rp("2001:db8:c::/64")} },
			func(s *State) { s.Grants[nameGrantA].Internet = true }, ErrAuthority},
		{"a default route, Internet grant by peering evidence", func(r *Route) { r.Prefixes = []Prefix{rp("::/0")} },
			func(s *State) { s.Grants[nameGrantA].Internet, s.Grants[nameGrantA].Evidence = true, EvidencePeering }, ErrAuthority},
		{"a default route, Internet grant expired", func(r *Route) { r.Prefixes = []Prefix{rp("::/0")} },
			func(s *State) { s.Grants[nameGrantA].Internet, s.Grants[nameGrantA].Expiry = true, at }, ErrAuthority},
		{"a default route, Internet grant of a role not known", func(r *Route) { r.Prefixes = []Prefix{rp("::/0")} },
			func(s *State) { s.Grants[nameGrantA].Internet, s.Grants[nameGrantA].Role = true, 3 }, ErrAuthority},
		{"a default route, Internet grant by attestation, no verifier", func(r *Route) { r.Prefixes = []Prefix{rp("::/0")} },
			func(s *State) {
				s.Grants[nameGrantA].Internet, s.Grants[nameGrantA].Evidence = true, EvidenceAttestation
			}, ErrEvidence},
		{"a default route, Internet border, a site it does not name", func(r *Route) { r.Prefixes, r.Site = []Prefix{rp("::/0")}, []byte("b") },
			func(s *State) { s.Grants[nameGrantA].Internet = true }, ErrSite},
		{"another gateway's Internet mark", func(r *Route) { r.Prefixes = []Prefix{rp("::/0")} }, func(s *State) {
			g := vecGrantBorder()
			g.Internet = true
			s.Grants[Name{Network: netX, Kind: KindGrant, Subject: gwB, Authority: 1}] = g
		}, ErrAuthority},
		// The grant carries the site: a route names that site and no other.
		{"a site its grant does not name", func(r *Route) { r.Site = []byte("b") }, nil, ErrSite},
		{"a site, under a grant that names none", nil, func(s *State) { s.Grants[nameGrantA].Site = nil }, ErrSite},
		{"no site, under a grant that names one", func(r *Route) { r.Site = nil }, nil, ErrSite},
		{"a site that only starts as the grant's", func(r *Route) { r.Site = []byte("ab") }, nil, ErrSite},
		// Another member's grant names the site: an overlapping grant does
		// not let this gateway name itself into it.
		{"another member's site", func(r *Route) { r.Site = []byte("z") }, func(s *State) {
			s.Grants[nameGrantB].Site, s.Grants[nameGrantB].Prefixes = []byte("z"), s.Grants[nameGrantA].Prefixes
		}, ErrSite},
		{"a prefix outside the grant, in the wrong site", func(r *Route) { r.Site, r.Prefixes = []byte("b"), []Prefix{rp("2001:db8:c::/64")} }, nil, ErrAuthority},
		{"no site in either", func(r *Route) { r.Site = nil }, func(s *State) { s.Grants[nameGrantA].Site = nil }, nil},
		{"a site of 32 bytes in both", func(r *Route) { r.Site = make([]byte, MaxSite) }, func(s *State) { s.Grants[nameGrantA].Site = make([]byte, MaxSite) }, nil},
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
		// The export list of the peer's record bounds where this network
		// may send: closed by default.
		{"prefix longer than the export's maximum", func(r *Route) { r.Prefixes = []Prefix{rp("2001:db8:b:1::/64")} }, nil, ErrExport},
		{"the peer exports nothing", nil, func(s *State) { s.Peerings[nameTheirs].Export = nil }, ErrExport},
		{"the peer exports another prefix", nil, func(s *State) { s.Peerings[nameTheirs].Export = []Prefix{gp("2001:db8:c::/48", 64)} }, ErrExport},
		{"the peer exports a part of the prefix", nil, func(s *State) { s.Peerings[nameTheirs].Export = []Prefix{gp("2001:db8:b::/49", 64)} }, ErrExport},
		{"only this network exports the prefix", nil, func(s *State) {
			s.Peerings[nameOurs].Export, s.Peerings[nameTheirs].Export = s.Peerings[nameTheirs].Export, nil
		}, ErrExport},
		{"one prefix of two not exported", func(r *Route) { r.Prefixes = append(r.Prefixes, rp("2001:db8:b:8000::/49")) },
			func(s *State) { s.Peerings[nameTheirs].Export = []Prefix{gp("2001:db8:b::/49", 56)} }, ErrExport},
		// A default route never comes by peering, whatever the lists hold.
		{"a default route imported and exported", func(r *Route) { r.Prefixes = []Prefix{rp("::/0")} }, func(s *State) {
			s.Peerings[nameOurs].Import, s.Peerings[nameTheirs].Export = []Prefix{gp("::/0", 64)}, []Prefix{gp("::/0", 64)}
		}, ErrPeering},
		{"a default route beside an imported prefix", func(r *Route) { r.Prefixes = append(r.Prefixes, rp("::/0")) }, func(s *State) {
			s.Peerings[nameOurs].Import, s.Peerings[nameTheirs].Export = []Prefix{gp("::/0", 64)}, []Prefix{gp("::/0", 64)}
		}, ErrPeering},
		{"neither imported nor exported", func(r *Route) { r.Prefixes = []Prefix{rp("2001:db8:c::/48")} }, nil, ErrPeering},
		{"a site, under a border's grant that names none", func(r *Route) { r.Site = []byte("a") }, nil, ErrSite},
		{"a site its border's grant does not name", func(r *Route) { r.Site = []byte("a") }, func(s *State) { s.Grants[nameGrantB].Site = []byte("b") }, ErrSite},
		{"no site, under a border's grant that names one", nil, func(s *State) { s.Grants[nameGrantB].Site = []byte("b") }, ErrSite},
		{"the site of its border's grant", func(r *Route) { r.Site = []byte("b") }, func(s *State) { s.Grants[nameGrantB].Site = []byte("b") }, nil},
		{"this network exports nothing", nil, func(s *State) { s.Peerings[nameOurs].Export = nil }, nil},
		{"a longer imported and exported prefix", func(r *Route) { r.Prefixes = []Prefix{rp("2001:db8:b:100::/56")} }, nil, nil},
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
	open := []Prefix{gp("2001:db8:b::/48", 64)}
	put(s,
		&Peering{Network: netY, Peer: z, Import: open, Export: open, Borders: [][33]byte{gwB}, Expiry: vecExpiry, Sequence: 1},
		&Peering{Network: z, Peer: netY, Import: open, Export: open, Borders: [][33]byte{gwB}, Expiry: vecExpiry, Sequence: 1})
	if err := Authorized(vecRoutePeering(), s); !errors.Is(err, ErrPeering) {
		t.Fatalf("a third network's peering: %v", err)
	}
}

// TestRefusedVectors holds the checks to the vectors the independent
// generator wrote for what a reader refuses: three by their form, and four
// that are well formed and signed and fail against the grants and the
// peering records of the other vectors.
func TestRefusedVectors(t *testing.T) {
	form := []struct {
		name string
		kind uint8
		want error
	}{
		{"refuse-network-period", KindNetwork, record.ErrRange},
		{"refuse-peering-export-empty", KindPeering, record.ErrList},
		{"refuse-grant-default", KindGrant, ErrField},
		{"refuse-grant-short6", KindGrant, ErrField},
		{"refuse-grant-short4", KindGrant, ErrField},
		{"refuse-network-space-default", KindNetwork, ErrField},
	}
	for _, c := range form {
		if _, err := Decode(c.kind, readHex(t, c.name+".body.hex")); !errors.Is(err, c.want) {
			t.Errorf("%s: decoded: %v", c.name, err)
		}
		s := stateFor(owner)
		s.Owner = owner
		if _, err := Check(readHex(t, c.name+".hex"), s); !errors.Is(err, c.want) {
			t.Errorf("%s: checked: %v", c.name, err)
		}
	}
	checks := []struct {
		name   string
		signer [33]byte
		state  func(*State)
		want   error
		reason string
	}{
		{"refuse-route-site", gwA, nil, ErrSite, ReasonSite},
		{"refuse-route-site-none", gwB, nil, ErrSite, ReasonSite},
		{"refuse-route-export", gwB, nil, ErrExport, ReasonExport},
		{"refuse-route-closed", gwB, func(s *State) { put(s, vecPeeringClosed()) }, ErrExport, ReasonExport},
	}
	for _, c := range checks {
		env := readHex(t, c.name+".hex")
		s := state()
		s.Stamp = c.signer
		if c.state != nil {
			c.state(s)
		}
		got, err := Check(env, s)
		if err != nil {
			t.Errorf("%s: the record is well formed and signed: %v", c.name, err)
			continue
		}
		rt := got.Record.(*Route)
		err = Authorized(rt, s)
		if !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", c.name, err, c.want)
		}
		// Its records are held and live, so it does not wait: it is refused.
		if Pending(rt, s) || refuseRecord(err, env).Reason != c.reason {
			t.Errorf("%s: pending %v, reason %q", c.name, Pending(rt, s), refuseRecord(err, env).Reason)
		}
	}
	// The default route record: refused under the grant with no Internet
	// mark, taken under the one that has it.
	env := readHex(t, "route-default.hex")
	s := state()
	s.Stamp = gwA
	got, err := Check(env, s)
	if err != nil {
		t.Fatal(err)
	}
	if err := Authorized(got.Record.(*Route), s); !errors.Is(err, ErrAuthority) || refuseRecord(err, env).Reason != ReasonAuthority {
		t.Fatalf("a default route under a grant with no Internet mark: %v", err)
	}
	gi, err := DecodeGrant(readHex(t, "grant-internet.body.hex"))
	if err != nil || !gi.Internet {
		t.Fatalf("grant-internet: %v", err)
	}
	put(s, gi)
	if err := Authorized(got.Record.(*Route), s); err != nil {
		t.Fatalf("a default route under the Internet border's grant: %v", err)
	}
	// The same route is good against the record that opens its prefix.
	rt, _ := DecodeRoute(readHex(t, "refuse-route-closed.body.hex"))
	if err := Authorized(rt, state()); err != nil {
		t.Fatalf("a /52 under an export to /56: %v", err)
	}
}

// TestCrosses: the two questions a border gateway asks of a pair of
// peering records for one packet.
func TestCrosses(t *testing.T) {
	a := netip.MustParseAddr
	x, y := vecPeering(), vecPeeringFar()
	srcX, dstY := a("2001:db8:a:1::1"), a("2001:db8:b:1::1")
	type c struct {
		name     string
		from, to *Peering
		src, dst netip.Addr
		at       time.Time
		want     error
	}
	expired := vecPeering()
	expired.Expiry = uint64(now.Unix()) //nolint:gosec // positive
	third := vecPeeringFar()
	third.Peer = [32]byte{7}
	v4x, v4y := vecPeering(), vecPeeringFar()
	v4x.Export, v4y.Import = []Prefix{gp("192.0.2.0/24", 32)}, []Prefix{gp("192.0.2.0/24", 32)}
	v4y.Export = []Prefix{gp("198.51.100.0/24", 32)}
	cases := []c{
		{"from this network to the peer", x, y, srcX, dstY, now, nil},
		{"from the peer to this network", y, x, dstY, srcX, now, nil},
		{"a destination past the export's maximum length is an address inside it", x, y, srcX, a("2001:db8:b:ffff::1"), now, nil},
		{"IPv4", v4x, v4y, a("192.0.2.9"), a("198.51.100.9"), now, nil},
		{"IPv4 written as IPv6", v4x, v4y, a("::ffff:192.0.2.9"), a("::ffff:198.51.100.9"), now, nil},
		{"a source the far network does not import", x, y, a("2001:db8:e::1"), dstY, now, ErrPeering},
		{"a source of the far network itself", x, y, dstY, dstY, now, ErrPeering},
		{"a destination outside the export list", x, y, srcX, a("2001:db8:c::1"), now, ErrExport},
		{"a destination this network exports and the far one does not", x, y, srcX, srcX, now, ErrExport},
		{"an empty export list", x, vecPeeringClosed(), srcX, dstY, now, ErrExport},
		{"an empty export list on the sending side", vecPeeringClosed(), x, dstY, srcX, now, nil},
		{"another family", x, y, a("192.0.2.1"), dstY, now, ErrPeering},
		{"no record of the far network", x, nil, srcX, dstY, now, ErrPeering},
		{"no record of this network", nil, y, srcX, dstY, now, ErrPeering},
		{"the same record twice", x, x, srcX, dstY, now, ErrPeering},
		{"a record with a third network", x, third, srcX, dstY, now, ErrPeering},
		{"this network's record expired", expired, y, srcX, dstY, now, ErrPeering},
		{"the far record expired", y, expired, dstY, srcX, now, ErrPeering},
		{"both expired", x, y, srcX, dstY, time.Unix(vecExpiry, 0), ErrPeering},
		{"an address with a zone", x, y, srcX, a("2001:db8:b::1%eth0"), now, ErrExport},
		{"no address", x, y, netip.Addr{}, dstY, now, ErrPeering},
	}
	for _, c := range cases {
		if err := Crosses(c.from, c.to, c.src, c.dst, c.at); !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", c.name, err, c.want)
		}
	}
	if !y.Exports(netip.MustParsePrefix("2001:db8:b:100::/56")) || y.Exports(netip.MustParsePrefix("2001:db8:b:1::/64")) ||
		y.Exports(netip.MustParsePrefix("2001:db8::/32")) || vecPeeringClosed().Exports(netip.MustParsePrefix("2001:db8:b::/48")) {
		t.Fatal("Exports")
	}
	if !y.AcceptsAddr(srcX) || y.AcceptsAddr(dstY) || !y.ExportsAddr(dstY) || y.ExportsAddr(srcX) || vecPeeringClosed().ExportsAddr(dstY) {
		t.Fatal("AcceptsAddr, ExportsAddr")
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
// [1, "ip gateway"], key id "grants", counterparty anyone.
func TestDerivation(t *testing.T) {
	d := Derivation()
	if d.Protocol != (wallet.Protocol{SecurityLevel: wallet.SecurityLevelEveryApp, Protocol: "ip gateway"}) || d.KeyID != "grants" ||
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
	fuzzRecord(f, KindRoute, "route.body.hex", "route-peering.body.hex", "refuse-route-site-none.body.hex", "route-via.body.hex", "refuse-route-via-self.body.hex")
}

func FuzzDecodeNetwork(f *testing.F) {
	fuzzRecord(f, KindNetwork, "network.body.hex", "refuse-network-period.body.hex")
}

func FuzzDecodePeering(f *testing.F) {
	fuzzRecord(f, KindPeering, "peering.body.hex", "peering-far.body.hex", "peering-closed.body.hex", "refuse-peering-export-empty.body.hex")
}

func FuzzCheck(f *testing.F) {
	fuzzSeeds(f, "grant.hex", "grant-border.hex", "route.hex", "route-peering.hex", "network.hex", "peering.hex",
		"peering-far.hex", "peering-closed.hex", "refuse-route-site.hex", "refuse-route-export.hex",
		"route-via.hex", "transit.hex", "transit-plain.hex", "refuse-transit-signer.hex")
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

// TestAuthorizedSpace: with the declared space set, a route by a grant
// carries only prefixes inside it; the default route stays the border's.
func TestAuthorizedSpace(t *testing.T) {
	ns, err := DecodeNetwork(readHex(t, "network-space.body.hex"))
	if err != nil {
		t.Fatal(err)
	}
	s := state()
	s.Space = ns.Space
	if err := Authorized(vecRoute(), s); err != nil {
		t.Fatalf("inside the space: %v", err)
	}
	put(s, vecGrantInternet())
	if err := Authorized(vecRouteDefault(), s); err != nil {
		t.Fatalf("the default route under a space: %v", err)
	}
	for _, sp := range [][]Prefix{{rp("2001:db8:a:2::/64")}, {rp("2001:db8:a:1::/65")}, {rp("192.0.2.0/24")}} {
		s.Space = sp
		if err := Authorized(vecRoute(), s); !errors.Is(err, ErrAuthority) {
			t.Fatalf("outside %v: %v", sp, err)
		}
	}
	s.Space = []Prefix{rp("2001:db8:a:1::/64")}
	if err := Authorized(vecRoute(), s); err != nil {
		t.Fatalf("a space of exactly the prefix: %v", err)
	}
}
