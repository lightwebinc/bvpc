package vrec

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/lightwebinc/bcommon/cbor"
	"github.com/lightwebinc/bcommon/record"
)

const orig = "bvpc.test"

// Test keys are made up: 32 equal bytes.
func keyOf(seed byte) (*ec.PrivateKey, [33]byte) {
	k, _ := ec.PrivateKeyFromBytes(bytes.Repeat([]byte{seed}, 32))
	var id [33]byte
	copy(id[:], k.PubKey().Compressed())
	return k, id
}

func walletOf(t testing.TB, seed byte) (wallet.Interface, [33]byte) {
	t.Helper()
	k, id := keyOf(seed)
	w, err := wallet.NewCompletedProtoWallet(k)
	if err != nil {
		t.Fatal(err)
	}
	return w, id
}

func readHex(t testing.TB, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	out, err := hex.DecodeString(string(bytes.TrimSpace(b)))
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// The vectors' values, as tools/vectors/gen.py has them.
var (
	sheetX     = hex.EncodeToString(sum("bvpc vector sheet x"))
	sheetY     = hex.EncodeToString(sum("bvpc vector sheet y"))
	controlX   = "tm_pt_" + sheetX + "_2"
	netX       = [32]byte(sum("tm_pt_" + sheetX + "_1"))
	netY       = [32]byte(sum("tm_pt_" + sheetY + "_1"))
	_, owner   = keyOf(0x11)
	_, ownerY  = keyOf(0x12)
	_, gwA     = keyOf(0x21)
	_, gwB     = keyOf(0x22)
	_, station = keyOf(0x31)
	sheetT     = hex.EncodeToString(sum("bvpc vector sheet t"))
	topicT     = [32]byte(sum("tm_pt_" + sheetT + "_1"))
	now        = time.Unix(1800000000, 0)
)

const vecExpiry = 1900000000

func sum(s string) []byte { h := sha256.Sum256([]byte(s)); return h[:] }

func gp(s string, maxLen int) Prefix { return Prefix{Prefix: netip.MustParsePrefix(s), MaxLen: maxLen} }
func rp(s string) Prefix             { return Prefix{Prefix: netip.MustParsePrefix(s)} }
func lo(s string, pri, w uint8) Locator {
	return Locator{Addr: netip.MustParseAddrPort(s), Priority: pri, Weight: w, Transport: TransportLink}
}

func vecGrant() *Grant {
	return &Grant{Network: netX, Member: gwA, Prefixes: []Prefix{gp("fd00:a::/32", 48), gp("2001:db8:a::/48", 64)},
		Role: RoleGateway, Evidence: EvidenceGrant, AS: 64512, HasAS: true, Site: []byte("a"), Expiry: vecExpiry, Sequence: 3}
}

func vecGrantBorder() *Grant {
	return &Grant{Network: netX, Member: gwB, Prefixes: []Prefix{gp("2001:db8:e::/48", 64), gp("192.0.2.0/24", 28)},
		Role: RoleBorder, Evidence: EvidenceGrant, Expiry: vecExpiry, Sequence: 1,
		Extra: cbor.Map{{Key: uint64(24), Val: []byte("later")}}}
}

func vecGrantInternet() *Grant {
	g := vecGrant()
	g.Internet, g.Sequence = true, 4
	return g
}

func vecRouteDefault() *Route {
	return &Route{Network: netX, Gateway: gwA, Prefixes: []Prefix{rp("2001:db8:a:1::/64"), rp("::/0")},
		Locators: []Locator{lo("[2001:db8:ffff::a]:8750", 1, 1)}, Site: []byte("a"), Preference: DefaultPreference,
		Authority: []Authority{{Kind: EvidenceGrant}}, Expiry: vecExpiry, Sequence: 6}
}

func vecRoute() *Route {
	return &Route{Network: netX, Gateway: gwA, Prefixes: []Prefix{rp("2001:db8:a:1::/64")},
		Locators: []Locator{lo("[2001:db8:ffff::a]:8750", 1, 3), lo("[2001:db8:ffff::1a]:8750", 1, 1)},
		OriginAS: 64512, HasOriginAS: true, Site: []byte("a"), Preference: DefaultPreference,
		Tags: [][]byte{[]byte("edge"), []byte("blue")}, Authority: []Authority{{Kind: EvidenceGrant}},
		Terms: &Terms{Door: []byte{1}, Endpoint: "https://gateway.example/channel"}, Expiry: vecExpiry, Sequence: 5}
}

func vecRoutePeering() *Route {
	return &Route{Network: netX, Gateway: gwB, Prefixes: []Prefix{rp("2001:db8:b::/48")},
		Locators: []Locator{lo("[2001:db8:ffff::b]:8750", 0, 1)}, Preference: DefaultPreference,
		Authority: []Authority{{Kind: EvidencePeering, Evidence: netY[:]}}, Expiry: vecExpiry, Sequence: 1}
}

func vecNetwork() *Network {
	n := &Network{Network: netX, ControlTopic: controlX, Group: Group{Hall: "bvpc_abcdefghij"},
		SizeLimit: 1280, Period: 3600, Expiry: vecExpiry, Sequence: 1}
	copy(n.Group.Origin[:], sum("bvpc vector origin"))
	copy(n.Group.ID[:], sum("bvpc vector group"))
	return n
}

func vecNetworkSpace() *Network {
	n := vecNetwork()
	n.Space, n.Sequence = []Prefix{rp("fd00:a::/32"), rp("2001:db8:a::/48")}, 2
	return n
}

func vecPeering() *Peering {
	return &Peering{Network: netX, Peer: netY, Import: []Prefix{gp("2001:db8:b::/48", 64)},
		Export: []Prefix{gp("2001:db8:a::/48", 64)}, Borders: [][33]byte{gwB}, Expiry: vecExpiry, Sequence: 2}
}

// vecRouteVia is the grant's gateway reached directly and through the
// transit station.
func vecRouteVia() *Route {
	via := lo("[2001:db8:fffe::1]:8750", 2, 1)
	via.Via = station
	return &Route{Network: netX, Gateway: gwA, Prefixes: []Prefix{rp("2001:db8:a:1::/64")},
		Locators: []Locator{lo("[2001:db8:ffff::a]:8750", 1, 1), via}, Site: []byte("a"), Preference: DefaultPreference,
		Authority: []Authority{{Kind: EvidenceGrant}}, Expiry: vecExpiry, Sequence: 6}
}

func vecTransit() *Transit {
	return &Transit{Topic: topicT, Station: station,
		Locators:  []Locator{lo("[2001:db8:fffe::1]:8750", 1, 1), lo("192.0.2.31:8750", 2, 1)},
		Relations: []uint8{RelationPeer, RelationCustomer},
		Terms:     Terms{Door: []byte{1}, Endpoint: "https://transit.example/channel"},
		AS:        64500, HasAS: true, Evidence: EvidenceAttestation, EvidenceData: []byte("rsc stand-in"),
		Expiry: vecExpiry, Sequence: 1}
}

func vecTransitPlain() *Transit {
	return &Transit{Topic: topicT, Station: station, Locators: []Locator{lo("[2001:db8:fffe::1]:8750", 0, 1)},
		Relations: []uint8{RelationCustomer}, Expiry: vecExpiry, Sequence: 2,
		Extra: cbor.Map{{Key: uint64(24), Val: []byte("later")}}}
}

// vecPeeringFar is the peer's record of the pair, signed by the peer's
// owner: it opens its prefix no longer than a /56.
func vecPeeringFar() *Peering {
	return &Peering{Network: netY, Peer: netX, Import: []Prefix{gp("2001:db8:a::/48", 64)},
		Export: []Prefix{gp("2001:db8:b::/48", 56)}, Borders: [][33]byte{gwB}, Expiry: vecExpiry, Sequence: 1}
}

// vecPeeringClosed is the peer's record with no export list.
func vecPeeringClosed() *Peering {
	return &Peering{Network: netY, Peer: netX, Import: []Prefix{gp("2001:db8:a::/48", 64)},
		Borders: [][33]byte{gwB}, Expiry: vecExpiry, Sequence: 2}
}

// vector is one record of testdata. A record of the peer network is
// checked under that network and its owner.
type vector struct {
	name   string
	rec    Record
	signer byte
}

func vectors() []vector {
	return []vector{
		{"grant", vecGrant(), 0x11},
		{"grant-border", vecGrantBorder(), 0x11},
		{"grant-internet", vecGrantInternet(), 0x11},
		{"route", vecRoute(), 0x21},
		{"route-default", vecRouteDefault(), 0x21},
		{"route-peering", vecRoutePeering(), 0x22},
		{"network", vecNetwork(), 0x11},
		{"network-space", vecNetworkSpace(), 0x11},
		{"peering", vecPeering(), 0x11},
		{"peering-far", vecPeeringFar(), 0x12},
		{"peering-closed", vecPeeringClosed(), 0x12},
		{"route-via", vecRouteVia(), 0x21},
		{"transit", vecTransit(), 0x31},
		{"transit-plain", vecTransitPlain(), 0x31},
	}
}

func state() *State {
	s := &State{Network: netX, Owner: owner, Now: now}
	put(s, vecGrant(), vecGrantBorder(), vecPeering(), vecPeeringFar())
	return s
}

// put files records in a state as a holder does: one a name.
func put(s *State, rs ...Record) {
	if s.Grants == nil {
		s.Grants = map[Name]*Grant{}
	}
	if s.Peerings == nil {
		s.Peerings = map[Name]*Peering{}
	}
	for _, r := range rs {
		n, err := NameOf(r)
		if err != nil {
			panic(err)
		}
		switch v := r.(type) {
		case *Grant:
			s.Grants[n] = v
		case *Peering:
			s.Peerings[n] = v
		}
	}
}

// The names the test state files its records under.
var (
	nameGrantA = Name{Network: netX, Kind: KindGrant, Subject: gwA}
	nameGrantB = Name{Network: netX, Kind: KindGrant, Subject: gwB}
	nameOurs   = Name{Network: netX, Kind: KindPeering, Peer: netY}
	nameTheirs = Name{Network: netY, Kind: KindPeering, Peer: netX}
)

// TestVectors holds the package to the vectors in testdata, which
// tools/vectors/gen.py wrote with its own CBOR, curve, signature and key
// derivation: the package encodes each record to the same body, signs it to
// the same envelope, reads both back and passes its own checks.
func TestVectors(t *testing.T) {
	for _, v := range vectors() {
		t.Run(v.name, func(t *testing.T) {
			body, env := readHex(t, v.name+".body.hex"), readHex(t, v.name+".hex")
			got, err := v.rec.Encode()
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, body) {
				t.Fatalf("Encode differs from the vector:\n%x\n%x", got, body)
			}
			w, id := walletOf(t, v.signer)
			signed, err := Sign(context.Background(), w, orig, v.rec)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(signed, env) {
				t.Fatalf("Sign differs from the vector:\n%x\n%x", signed, env)
			}
			e, err := Parse(env)
			if err != nil {
				t.Fatal(err)
			}
			if err := e.Verify(); err != nil {
				t.Fatal(err)
			}
			if e.Kind != v.rec.Kind() || e.Signer != id || !bytes.Equal(e.Body, body) {
				t.Fatalf("envelope: %+v", e)
			}
			back, err := e.Record()
			if err != nil {
				t.Fatal(err)
			}
			again, err := back.Encode()
			if err != nil || !bytes.Equal(again, body) {
				t.Fatalf("a decoded record encodes to other bytes: %v", err)
			}
			s := state()
			s.Stamp = id
			switch v.signer {
			case 0x12:
				s.Network, s.Owner = netY, ownerY
			case 0x31:
				s.Network, s.Owner = topicT, station
			}
			c, err := Check(env, s)
			if err != nil {
				t.Fatal(err)
			}
			if c.Decision != Take || c.Held.Sequence != SequenceOf(v.rec) || c.Held.Hash != Hash(body) || NetworkOf(c.Record) != s.Network {
				t.Fatalf("checked: %+v", c)
			}
			if r, ok := c.Record.(*Route); ok {
				if v.name == "route-default" {
					put(s, vecGrantInternet()) // a default route needs the Internet mark
				}
				if err := Authorized(r, s); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

// TestStaticFile takes bgateway's static file vector, pulls every grant and
// route record out of its table without this package's help, and shows that
// each, read and written as a single record here, has the same bytes.
func TestStaticFile(t *testing.T) {
	file := readHex(t, "static-v1.hex")
	f, err := record.Decode(file, 1<<20, 4, []byte("gwf\x01"))
	if err != nil {
		t.Fatal(err)
	}
	body, err := f.Bytes(2)
	if err != nil {
		t.Fatal(err)
	}
	tab, err := record.Decode(body, 1<<20, 6, []byte("gwt\x01"))
	if err != nil {
		t.Fatal(err)
	}
	issued, _ := tab.Uint(3, 0, 1<<62)
	gs, _ := tab.Array(5, 1024)
	rs, _ := tab.Array(6, 1024)
	if len(gs) != 3 || len(rs) != 3 {
		t.Fatalf("%d grants, %d routes", len(gs), len(rs))
	}
	s := &State{Now: time.Unix(int64(issued), 0)} //nolint:gosec // bounded above
	if s.Now.Unix() <= 0 {
		t.Fatal("the file has no issue time")
	}
	for i, v := range gs {
		raw, err := cbor.Encode(v)
		if err != nil {
			t.Fatal(err)
		}
		g, err := DecodeGrant(raw)
		if err != nil {
			t.Fatalf("grant %d: %v", i, err)
		}
		got, err := g.Encode()
		if err != nil || !bytes.Equal(got, raw) {
			t.Fatalf("grant %d as a single record:\n%x\n%x (%v)", i, got, raw, err)
		}
		s.Network = g.Network
		put(s, g)
	}
	sites := 0
	for i, v := range rs {
		raw, err := cbor.Encode(v)
		if err != nil {
			t.Fatal(err)
		}
		r, err := DecodeRoute(raw)
		if err != nil {
			t.Fatalf("route %d: %v", i, err)
		}
		got, err := r.Encode()
		if err != nil || !bytes.Equal(got, raw) {
			t.Fatalf("route %d as a single record:\n%x\n%x (%v)", i, got, raw, err)
		}
		// The file's grants carry sites, so every route passes the single
		// record's authority check against the file's grants, the ones
		// that name a site included.
		if err := Authorized(r, s); err != nil {
			t.Fatalf("route %d, site %q: %v", i, r.Site, err)
		}
		sites += min(len(r.Site), 1)
	}
	t.Logf("%d of %d routes name a site", sites, len(rs))
}

// Editing a record's map by hand.

func asMap(t testing.TB, b []byte) cbor.Map {
	t.Helper()
	m, err := record.DecodeMap(b, MaxEnvelope)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func enc(t testing.TB, v cbor.Value) []byte {
	t.Helper()
	b, err := cbor.Encode(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func set(m cbor.Map, k uint64, v cbor.Value) cbor.Map {
	out := cbor.Map{}
	for _, p := range m {
		if p.Key != k {
			out = append(out, p)
		}
	}
	return append(out, cbor.Pair{Key: k, Val: v})
}

func del(m cbor.Map, k uint64) cbor.Map {
	out := cbor.Map{}
	for _, p := range m {
		if p.Key != k {
			out = append(out, p)
		}
	}
	return out
}

func get(t testing.TB, m cbor.Map, k uint64) cbor.Value {
	t.Helper()
	v, ok := m.Get(k)
	if !ok {
		t.Fatalf("no key %d", k)
	}
	return v
}

// first leaves the list at key k with its element 0 alone, edited.
func first(t testing.TB, m cbor.Map, k uint64, edit func(cbor.Map) cbor.Map) cbor.Map {
	t.Helper()
	l := get(t, m, k).([]cbor.Value)
	return set(m, k, []cbor.Value{edit(l[0].(cbor.Map))})
}

func many(n int, at func(i int) cbor.Value) []cbor.Value {
	out := make([]cbor.Value, n)
	for i := range out {
		out[i] = at(i)
	}
	return out
}

func pfx(i int, withMax bool) cbor.Value {
	m := cbor.Map{{Key: uint64(1), Val: uint64(2)}, {Key: uint64(2), Val: []byte{0xfd, byte(i)}}, {Key: uint64(3), Val: uint64(16)}}
	if withMax {
		m = append(m, cbor.Pair{Key: uint64(4), Val: uint64(64)})
	}
	return m
}

type refusal struct {
	name string
	edit func(cbor.Map) cbor.Map
	want error
}

func runRefusals(t *testing.T, body []byte, dec func([]byte) error, cases []refusal) {
	t.Helper()
	if err := dec(body); err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			b := enc(t, c.edit(asMap(t, body)))
			if err := dec(b); !errors.Is(err, c.want) {
				t.Fatalf("got %v, want %v", err, c.want)
			}
		})
	}
}

// common are the refusals every record shares; exp and seq are the keys of
// its expiry and sequence.
func common(magic string, exp, seq uint64) []refusal {
	return []refusal{
		{"no magic", func(m cbor.Map) cbor.Map { return del(m, 0) }, record.ErrMagic},
		{"wrong magic", func(m cbor.Map) cbor.Map { return set(m, 0, []byte("gwx\x01")) }, record.ErrMagic},
		{"wrong version", func(m cbor.Map) cbor.Map { return set(m, 0, []byte(magic[:3]+"\x02")) }, record.ErrMagic},
		{"no network", func(m cbor.Map) cbor.Map { return del(m, 1) }, record.ErrMissing},
		{"short network", func(m cbor.Map) cbor.Map { return set(m, 1, make([]byte, 31)) }, record.ErrRange},
		{"long network", func(m cbor.Map) cbor.Map { return set(m, 1, make([]byte, 33)) }, record.ErrRange},
		{"network not bytes", func(m cbor.Map) cbor.Map { return set(m, 1, "x") }, record.ErrType},
		{"no expiry", func(m cbor.Map) cbor.Map { return del(m, exp) }, record.ErrMissing},
		{"expiry 0", func(m cbor.Map) cbor.Map { return set(m, exp, uint64(0)) }, record.ErrRange},
		{"expiry negative", func(m cbor.Map) cbor.Map { return set(m, exp, int64(-1)) }, record.ErrType},
		{"no sequence", func(m cbor.Map) cbor.Map { return del(m, seq) }, record.ErrMissing},
		{"sequence 0", func(m cbor.Map) cbor.Map { return set(m, seq, uint64(0)) }, record.ErrRange},
		{"key 64", func(m cbor.Map) cbor.Map { return set(m, 64, uint64(1)) }, ErrCritical},
		{"key 1000", func(m cbor.Map) cbor.Map { return set(m, 1000, uint64(1)) }, ErrCritical},
		{"text key", func(m cbor.Map) cbor.Map { return append(m, cbor.Pair{Key: "a", Val: uint64(1)}) }, record.ErrKeyType},
		{"too many keys", func(m cbor.Map) cbor.Map {
			for k := uint64(20); len(m) <= record.MaxKeys; k++ {
				m = set(m, k, uint64(1))
			}
			return m
		}, record.ErrTooLarge},
		{"too large", func(m cbor.Map) cbor.Map { return set(m, 20, make([]byte, MaxBody)) }, record.ErrTooLarge},
	}
}

// prefixRefusals are the refusals of the prefix list at key k.
func prefixRefusals(t *testing.T, k uint64, withMax bool) []refusal {
	t.Helper()
	p := func(edit func(cbor.Map) cbor.Map) func(cbor.Map) cbor.Map {
		return func(m cbor.Map) cbor.Map { return set(m, k, []cbor.Value{edit(pfx(1, withMax).(cbor.Map))}) }
	}
	out := []refusal{
		{"no prefixes", func(m cbor.Map) cbor.Map { return del(m, k) }, record.ErrMissing},
		{"prefixes not a list", func(m cbor.Map) cbor.Map { return set(m, k, uint64(1)) }, record.ErrType},
		{"0 prefixes", func(m cbor.Map) cbor.Map { return set(m, k, []cbor.Value{}) }, record.ErrList},
		{"65 prefixes", func(m cbor.Map) cbor.Map {
			return set(m, k, many(65, func(i int) cbor.Value { return pfx(i, withMax) }))
		}, record.ErrList},
		{"prefixes descending", func(m cbor.Map) cbor.Map {
			return set(m, k, []cbor.Value{pfx(2, withMax), pfx(1, withMax)})
		}, record.ErrList},
		{"prefix twice", func(m cbor.Map) cbor.Map {
			return set(m, k, []cbor.Value{pfx(1, withMax), pfx(1, withMax)})
		}, record.ErrList},
		{"prefix not a map", func(m cbor.Map) cbor.Map { return set(m, k, []cbor.Value{uint64(1)}) }, record.ErrType},
		{"prefix key 0", p(func(m cbor.Map) cbor.Map { return set(m, 0, []byte("gwg\x01")) }), ErrField},
		{"prefix key 64", p(func(m cbor.Map) cbor.Map { return set(m, 64, uint64(1)) }), ErrCritical},
		{"prefix family 0", p(func(m cbor.Map) cbor.Map { return set(m, 1, uint64(0)) }), record.ErrRange},
		{"prefix family 3", p(func(m cbor.Map) cbor.Map { return set(m, 1, uint64(3)) }), record.ErrRange},
		{"prefix no family", p(func(m cbor.Map) cbor.Map { return del(m, 1) }), record.ErrMissing},
		{"prefix length 129", p(func(m cbor.Map) cbor.Map { return set(m, 3, uint64(129)) }), record.ErrRange},
		{"prefix v4 length 33", p(func(m cbor.Map) cbor.Map {
			return set(set(set(m, 1, uint64(1)), 3, uint64(33)), 2, make([]byte, 5))
		}), record.ErrRange},
		{"prefix address too long", p(func(m cbor.Map) cbor.Map { return set(m, 2, []byte{0xfd, 1, 0}) }), record.ErrRange},
		{"prefix address too short", p(func(m cbor.Map) cbor.Map { return set(m, 2, []byte{0xfd}) }), record.ErrRange},
		{"prefix bits past length", p(func(m cbor.Map) cbor.Map { return set(set(m, 3, uint64(12)), 2, []byte{0xfd, 0x01}) }), ErrField},
		{"prefix v4 mapped", p(func(m cbor.Map) cbor.Map {
			return set(set(m, 3, uint64(104)), 2, []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192})
		}), ErrField},
	}
	if withMax {
		return append(out,
			refusal{"prefix no maximum", p(func(m cbor.Map) cbor.Map { return del(m, 4) }), record.ErrMissing},
			refusal{"prefix maximum below length", p(func(m cbor.Map) cbor.Map { return set(m, 4, uint64(15)) }), record.ErrRange},
			refusal{"prefix maximum 129", p(func(m cbor.Map) cbor.Map { return set(m, 4, uint64(129)) }), record.ErrRange},
			refusal{"prefix v4 maximum 33", p(func(m cbor.Map) cbor.Map {
				return set(set(set(set(m, 1, uint64(1)), 3, uint64(8)), 2, []byte{10}), 4, uint64(33))
			}), record.ErrRange})
	}
	return append(out, refusal{"prefix with maximum", p(func(m cbor.Map) cbor.Map { return set(m, 4, uint64(64)) }), ErrField})
}

func keyRefusals(k uint64) []refusal {
	bad := make([]byte, 33)
	bad[0] = 2
	copy(bad[1:], bytes.Repeat([]byte{0xff}, 32)) // x at or above the field prime
	unc := append([]byte{4}, make([]byte, 32)...)
	return []refusal{
		{"no key", func(m cbor.Map) cbor.Map { return del(m, k) }, record.ErrMissing},
		{"key of 32 bytes", func(m cbor.Map) cbor.Map { return set(m, k, make([]byte, 32)) }, record.ErrRange},
		{"key of 34 bytes", func(m cbor.Map) cbor.Map { return set(m, k, make([]byte, 34)) }, record.ErrRange},
		{"key off the curve", func(m cbor.Map) cbor.Map { return set(m, k, bad) }, ErrField},
		{"key with prefix 4", func(m cbor.Map) cbor.Map { return set(m, k, unc) }, ErrField},
	}
}

func TestGrantRefusals(t *testing.T) {
	body := readHex(t, "grant.body.hex")
	cases := append(common(MagicGrant, 8, 9), prefixRefusals(t, 3, true)...)
	cases = append(cases, keyRefusals(2)...)
	cases = append(cases,
		refusal{"role 0", func(m cbor.Map) cbor.Map { return set(m, 4, uint64(0)) }, record.ErrRange},
		refusal{"role 255", func(m cbor.Map) cbor.Map { return set(m, 4, uint64(255)) }, record.ErrRange},
		refusal{"no role", func(m cbor.Map) cbor.Map { return del(m, 4) }, record.ErrMissing},
		refusal{"evidence kind 0", func(m cbor.Map) cbor.Map { return set(m, 5, uint64(0)) }, record.ErrRange},
		refusal{"evidence kind 256", func(m cbor.Map) cbor.Map { return set(m, 5, uint64(256)) }, record.ErrRange},
		refusal{"no evidence", func(m cbor.Map) cbor.Map { return del(m, 6) }, record.ErrMissing},
		refusal{"evidence of 4097 bytes", func(m cbor.Map) cbor.Map { return set(m, 6, make([]byte, MaxEvidence+1)) }, record.ErrRange},
		refusal{"AS of 33 bits", func(m cbor.Map) cbor.Map { return set(m, 7, uint64(1<<32)) }, record.ErrRange},
		refusal{"AS as text", func(m cbor.Map) cbor.Map { return set(m, 7, "64512") }, record.ErrType},
	)
	cases = append(cases,
		refusal{"site of no bytes", func(m cbor.Map) cbor.Map { return set(m, 10, []byte{}) }, record.ErrRange},
		refusal{"site of 33 bytes", func(m cbor.Map) cbor.Map { return set(m, 10, make([]byte, MaxSite+1)) }, record.ErrRange},
		refusal{"site as text", func(m cbor.Map) cbor.Map { return set(m, 10, "a") }, record.ErrType},
	)
	runRefusals(t, body, func(b []byte) error { _, err := DecodeGrant(b); return err }, cases)
	// A grant with no site is a grant, and one with a site of 32 bytes.
	for _, edit := range []func(cbor.Map) cbor.Map{
		func(m cbor.Map) cbor.Map { return del(m, 10) },
		func(m cbor.Map) cbor.Map { return set(m, 10, make([]byte, MaxSite)) },
	} {
		b := enc(t, edit(asMap(t, body)))
		g, err := DecodeGrant(b)
		if err != nil {
			t.Fatal(err)
		}
		if again, err := g.Encode(); err != nil || !bytes.Equal(again, b) {
			t.Fatalf("a grant's site is not written back: %v", err)
		}
	}
	// At the bounds: 64 prefixes, 4096 bytes of evidence, no AS number,
	// roles and evidence kinds this reader does not know.
	m := asMap(t, body)
	m = set(m, 3, many(64, func(i int) cbor.Value { return pfx(i, true) }))
	m = set(set(set(del(m, 7), 6, make([]byte, MaxEvidence)), 4, uint64(254)), 5, uint64(200))
	g, err := DecodeGrant(enc(t, m))
	if err != nil {
		t.Fatal(err)
	}
	if len(g.Prefixes) != 64 || g.HasAS || g.Role != 254 || g.Evidence != 200 || g.Covers(netip.MustParsePrefix("fd01::/16")) {
		t.Fatalf("grant: %+v", g)
	}
}

func TestRouteRefusals(t *testing.T) {
	body := readHex(t, "route.body.hex")
	loc := func(edit func(cbor.Map) cbor.Map) func(cbor.Map) cbor.Map {
		return func(m cbor.Map) cbor.Map { return first(t, m, 4, edit) }
	}
	auth := func(edit func(cbor.Map) cbor.Map) func(cbor.Map) cbor.Map {
		return func(m cbor.Map) cbor.Map { return first(t, m, 9, edit) }
	}
	terms := func(edit func(cbor.Map) cbor.Map) func(cbor.Map) cbor.Map {
		return func(m cbor.Map) cbor.Map { return set(m, 10, edit(get(t, m, 10).(cbor.Map))) }
	}
	locN := func(i int) cbor.Value {
		return cbor.Map{{Key: uint64(1), Val: uint64(1)}, {Key: uint64(2), Val: []byte{192, 0, 2, byte(i)}}, {Key: uint64(3), Val: uint64(8750)},
			{Key: uint64(4), Val: uint64(0)}, {Key: uint64(5), Val: uint64(0)}, {Key: uint64(6), Val: uint64(1)}}
	}
	authN := func(i int) cbor.Value {
		return cbor.Map{{Key: uint64(1), Val: uint64(i + 1)}, {Key: uint64(2), Val: []byte{}}} //nolint:gosec // small
	}
	cases := append(common(MagicRoute, 11, 12), prefixRefusals(t, 3, false)...)
	cases = append(cases, keyRefusals(2)...)
	cases = append(cases,
		refusal{"no locators", func(m cbor.Map) cbor.Map { return del(m, 4) }, record.ErrMissing},
		refusal{"0 locators", func(m cbor.Map) cbor.Map { return set(m, 4, []cbor.Value{}) }, record.ErrList},
		refusal{"17 locators", func(m cbor.Map) cbor.Map { return set(m, 4, many(17, locN)) }, record.ErrList},
		refusal{"locators descending", func(m cbor.Map) cbor.Map { return set(m, 4, []cbor.Value{locN(2), locN(1)}) }, record.ErrList},
		refusal{"locator key 0", loc(func(m cbor.Map) cbor.Map { return set(m, 0, uint64(1)) }), ErrField},
		refusal{"locator key 64", loc(func(m cbor.Map) cbor.Map { return set(m, 64, uint64(1)) }), ErrCritical},
		refusal{"locator family 3", loc(func(m cbor.Map) cbor.Map { return set(m, 1, uint64(3)) }), record.ErrRange},
		refusal{"locator short address", loc(func(m cbor.Map) cbor.Map { return set(m, 2, make([]byte, 4)) }), record.ErrRange},
		refusal{"locator v4 written as v6", loc(func(m cbor.Map) cbor.Map {
			return set(m, 2, []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 0, 2, 1})
		}), ErrField},
		refusal{"locator port 0", loc(func(m cbor.Map) cbor.Map { return set(m, 3, uint64(0)) }), record.ErrRange},
		refusal{"locator port 65536", loc(func(m cbor.Map) cbor.Map { return set(m, 3, uint64(65536)) }), record.ErrRange},
		refusal{"locator priority 256", loc(func(m cbor.Map) cbor.Map { return set(m, 4, uint64(256)) }), record.ErrRange},
		refusal{"locator weight 256", loc(func(m cbor.Map) cbor.Map { return set(m, 5, uint64(256)) }), record.ErrRange},
		refusal{"locator transport 0", loc(func(m cbor.Map) cbor.Map { return set(m, 6, uint64(0)) }), record.ErrRange},
		refusal{"locator transport 255", loc(func(m cbor.Map) cbor.Map { return set(m, 6, uint64(255)) }), record.ErrRange},
		refusal{"locator no transport", loc(func(m cbor.Map) cbor.Map { return del(m, 6) }), record.ErrMissing},
		refusal{"origin AS of 33 bits", func(m cbor.Map) cbor.Map { return set(m, 5, uint64(1<<32)) }, record.ErrRange},
		refusal{"empty site", func(m cbor.Map) cbor.Map { return set(m, 6, []byte{}) }, record.ErrRange},
		refusal{"site of 33 bytes", func(m cbor.Map) cbor.Map { return set(m, 6, make([]byte, 33)) }, record.ErrRange},
		refusal{"no preference", func(m cbor.Map) cbor.Map { return del(m, 7) }, record.ErrMissing},
		refusal{"preference of 33 bits", func(m cbor.Map) cbor.Map { return set(m, 7, uint64(1<<32)) }, record.ErrRange},
		refusal{"no tags", func(m cbor.Map) cbor.Map { return del(m, 8) }, record.ErrMissing},
		refusal{"33 tags", func(m cbor.Map) cbor.Map {
			return set(m, 8, many(33, func(i int) cbor.Value { return []byte{byte(i)} }))
		}, record.ErrList},
		refusal{"empty tag", func(m cbor.Map) cbor.Map { return set(m, 8, []cbor.Value{[]byte{}}) }, ErrField},
		refusal{"tag of 33 bytes", func(m cbor.Map) cbor.Map { return set(m, 8, []cbor.Value{make([]byte, 33)}) }, ErrField},
		refusal{"tag as text", func(m cbor.Map) cbor.Map { return set(m, 8, []cbor.Value{"blue"}) }, ErrField},
		refusal{"tags descending", func(m cbor.Map) cbor.Map { return set(m, 8, []cbor.Value{[]byte("b"), []byte("a")}) }, record.ErrList},
		refusal{"tag twice", func(m cbor.Map) cbor.Map { return set(m, 8, []cbor.Value{[]byte("a"), []byte("a")}) }, record.ErrList},
		refusal{"no authority", func(m cbor.Map) cbor.Map { return del(m, 9) }, record.ErrMissing},
		refusal{"0 authorities", func(m cbor.Map) cbor.Map { return set(m, 9, []cbor.Value{}) }, record.ErrList},
		refusal{"9 authorities", func(m cbor.Map) cbor.Map { return set(m, 9, many(9, authN)) }, record.ErrList},
		refusal{"authority kind 0", auth(func(m cbor.Map) cbor.Map { return set(m, 1, uint64(0)) }), record.ErrRange},
		refusal{"authority kind 255", auth(func(m cbor.Map) cbor.Map { return set(m, 1, uint64(255)) }), record.ErrRange},
		refusal{"authority no evidence", auth(func(m cbor.Map) cbor.Map { return del(m, 2) }), record.ErrMissing},
		refusal{"authority evidence of 4097 bytes", auth(func(m cbor.Map) cbor.Map { return set(m, 2, make([]byte, MaxEvidence+1)) }), record.ErrRange},
		refusal{"authority key 64", auth(func(m cbor.Map) cbor.Map { return set(m, 64, uint64(1)) }), ErrCritical},
		refusal{"authority key 0", auth(func(m cbor.Map) cbor.Map { return set(m, 0, uint64(1)) }), ErrField},
		refusal{"terms not a map", func(m cbor.Map) cbor.Map { return set(m, 10, uint64(1)) }, record.ErrType},
		refusal{"terms no door", terms(func(m cbor.Map) cbor.Map { return del(m, 1) }), record.ErrMissing},
		refusal{"terms door of 1025 bytes", terms(func(m cbor.Map) cbor.Map { return set(m, 1, make([]byte, MaxTerms+1)) }), record.ErrRange},
		refusal{"terms endpoint as bytes", terms(func(m cbor.Map) cbor.Map { return set(m, 2, []byte("x")) }), record.ErrType},
		refusal{"terms endpoint of 256 bytes", terms(func(m cbor.Map) cbor.Map { return set(m, 2, strings.Repeat("x", 256)) }), ErrField},
		refusal{"terms key 64", terms(func(m cbor.Map) cbor.Map { return set(m, 64, uint64(1)) }), ErrCritical},
		refusal{"terms key 0", terms(func(m cbor.Map) cbor.Map { return set(m, 0, uint64(1)) }), ErrField},
	)
	runRefusals(t, body, func(b []byte) error { _, err := DecodeRoute(b); return err }, cases)
	// At the bounds, and without every optional field.
	m := asMap(t, body)
	m = set(m, 3, many(64, func(i int) cbor.Value { return pfx(i, false) }))
	m = set(set(m, 4, many(16, locN)), 9, many(8, authN))
	m = set(m, 8, many(32, func(i int) cbor.Value { return bytes.Repeat([]byte{byte(i)}, 32) }))
	m = set(del(del(m, 5), 10), 6, make([]byte, 32))
	r, err := DecodeRoute(enc(t, m))
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Prefixes) != 64 || len(r.Locators) != 16 || len(r.Authority) != 8 || len(r.Tags) != 32 || r.HasOriginAS || r.Terms != nil {
		t.Fatalf("route: %+v", r)
	}
	if _, err := NameOf(r); !errors.Is(err, ErrField) {
		t.Fatalf("a route record with 8 authorities has a name: %v", err)
	}
}

func TestNetworkRefusals(t *testing.T) {
	body := readHex(t, "network.body.hex")
	grp := func(edit func(cbor.Map) cbor.Map) func(cbor.Map) cbor.Map {
		return func(m cbor.Map) cbor.Map { return set(m, 3, edit(get(t, m, 3).(cbor.Map))) }
	}
	name := func(s string) func(cbor.Map) cbor.Map {
		return func(m cbor.Map) cbor.Map { return set(m, 2, s) }
	}
	cases := append(common(MagicNetwork, 8, 9),
		refusal{"no control topic", func(m cbor.Map) cbor.Map { return del(m, 2) }, record.ErrMissing},
		refusal{"control topic as bytes", func(m cbor.Map) cbor.Map { return set(m, 2, []byte(controlX)) }, record.ErrType},
		refusal{"control topic short", name("tm_pt_" + sheetX), ErrField},
		refusal{"control topic long", name("tm_pt_" + sheetX + "_12345678901"), ErrField},
		refusal{"control topic counter of 33 bits", name("tm_pt_" + sheetX + "_4294967296"), ErrField},
		refusal{"control topic leading zero", name("tm_pt_" + sheetX + "_02"), ErrField},
		refusal{"control topic uppercase hex", name("tm_pt_" + strings.ToUpper(sheetX) + "_2"), ErrField},
		refusal{"control topic other prefix", name("tm_xx_" + sheetX + "_2"), ErrField},
		refusal{"no group", func(m cbor.Map) cbor.Map { return del(m, 3) }, record.ErrMissing},
		refusal{"group not a map", func(m cbor.Map) cbor.Map { return set(m, 3, []byte("g")) }, record.ErrType},
		refusal{"group key 0", grp(func(m cbor.Map) cbor.Map { return set(m, 0, uint64(1)) }), ErrField},
		refusal{"group key 64", grp(func(m cbor.Map) cbor.Map { return set(m, 64, uint64(1)) }), ErrCritical},
		refusal{"group no hall", grp(func(m cbor.Map) cbor.Map { return del(m, 1) }), record.ErrMissing},
		refusal{"group hall as bytes", grp(func(m cbor.Map) cbor.Map { return set(m, 1, []byte("bvpc_abcdefghij")) }), record.ErrType},
		refusal{"group hall of 11 bytes", grp(func(m cbor.Map) cbor.Map { return set(m, 1, strings.Repeat("a", 11)) }), ErrField},
		refusal{"group hall of 43 bytes", grp(func(m cbor.Map) cbor.Map { return set(m, 1, strings.Repeat("a", 43)) }), ErrField},
		refusal{"group hall uppercase", grp(func(m cbor.Map) cbor.Map { return set(m, 1, "Bvpc_abcdefghij") }), ErrField},
		refusal{"group origin of 35 bytes", grp(func(m cbor.Map) cbor.Map { return set(m, 2, make([]byte, 35)) }), record.ErrRange},
		refusal{"group origin of 37 bytes", grp(func(m cbor.Map) cbor.Map { return set(m, 2, make([]byte, 37)) }), record.ErrRange},
		refusal{"group id of 15 bytes", grp(func(m cbor.Map) cbor.Map { return set(m, 3, make([]byte, 15)) }), record.ErrRange},
		refusal{"group id of 17 bytes", grp(func(m cbor.Map) cbor.Map { return set(m, 3, make([]byte, 17)) }), record.ErrRange},
		refusal{"group no id", grp(func(m cbor.Map) cbor.Map { return del(m, 3) }), record.ErrMissing},
		refusal{"size limit 1279", func(m cbor.Map) cbor.Map { return set(m, 4, uint64(1279)) }, record.ErrRange},
		refusal{"size limit 9001", func(m cbor.Map) cbor.Map { return set(m, 4, uint64(9001)) }, record.ErrRange},
		refusal{"no size limit", func(m cbor.Map) cbor.Map { return del(m, 4) }, record.ErrMissing},
		refusal{"period 0", func(m cbor.Map) cbor.Map { return set(m, 5, uint64(0)) }, record.ErrRange},
		refusal{"period of 33 bits", func(m cbor.Map) cbor.Map { return set(m, 5, uint64(1<<32)) }, record.ErrRange},
		refusal{"period 86401", func(m cbor.Map) cbor.Map { return set(m, 5, uint64(86401)) }, record.ErrRange},
		refusal{"no period", func(m cbor.Map) cbor.Map { return del(m, 5) }, record.ErrMissing},
		refusal{"clear topic 2", func(m cbor.Map) cbor.Map { return set(m, 6, uint64(2)) }, record.ErrRange},
		refusal{"clear topic as a boolean", func(m cbor.Map) cbor.Map { return set(m, 6, true) }, record.ErrType},
		refusal{"no clear topic", func(m cbor.Map) cbor.Map { return del(m, 6) }, record.ErrMissing},
		refusal{"derivation 256", func(m cbor.Map) cbor.Map { return set(m, 7, uint64(256)) }, record.ErrRange},
		refusal{"no derivation", func(m cbor.Map) cbor.Map { return del(m, 7) }, record.ErrMissing},
	)
	runRefusals(t, body, func(b []byte) error { _, err := DecodeNetwork(b); return err }, cases)
	m := asMap(t, body)
	m = set(set(set(set(m, 4, uint64(9000)), 5, uint64(MaxPeriod)), 6, uint64(1)), 7, uint64(255))
	m = set(m, 2, "tm_pt_"+sheetX+"_4294967295")
	n, err := DecodeNetwork(enc(t, m))
	if err != nil {
		t.Fatal(err)
	}
	if n.SizeLimit != 9000 || n.Period != MaxPeriod || !n.ClearTopic || n.Derivation != 255 || len(n.ControlTopic) != MaxControlTopic {
		t.Fatalf("network: %+v", n)
	}
}

func TestPeeringRefusals(t *testing.T) {
	body := readHex(t, "peering.body.hex")
	keyN := func(i int) cbor.Value {
		_, k := keyOf(byte(0x40 + i))
		return k[:]
	}
	cases := append(common(MagicPeering, 5, 6), prefixRefusals(t, 3, true)...)
	cases = append(cases,
		refusal{"no peer", func(m cbor.Map) cbor.Map { return del(m, 2) }, record.ErrMissing},
		refusal{"short peer", func(m cbor.Map) cbor.Map { return set(m, 2, make([]byte, 31)) }, record.ErrRange},
		refusal{"peer is the network", func(m cbor.Map) cbor.Map { return set(m, 2, netX[:]) }, ErrField},
		refusal{"no borders", func(m cbor.Map) cbor.Map { return del(m, 4) }, record.ErrMissing},
		refusal{"0 borders", func(m cbor.Map) cbor.Map { return set(m, 4, []cbor.Value{}) }, record.ErrList},
		refusal{"17 borders", func(m cbor.Map) cbor.Map { return set(m, 4, many(17, keyN)) }, record.ErrList},
		refusal{"border twice", func(m cbor.Map) cbor.Map { return set(m, 4, []cbor.Value{keyN(1), keyN(1)}) }, record.ErrList},
		refusal{"border of 32 bytes", func(m cbor.Map) cbor.Map { return set(m, 4, []cbor.Value{make([]byte, 32)}) }, ErrField},
		refusal{"border as text", func(m cbor.Map) cbor.Map { return set(m, 4, []cbor.Value{"x"}) }, ErrField},
		refusal{"border off the curve", func(m cbor.Map) cbor.Map {
			return set(m, 4, []cbor.Value{append([]byte{2}, bytes.Repeat([]byte{0xff}, 32)...)})
		}, ErrField},
	)
	// The export list is held to the rules of the import list, but that it
	// may be left out: given, it holds a prefix.
	for _, c := range prefixRefusals(t, 7, true) {
		if c.name != "no prefixes" {
			c.name = "export " + c.name
			cases = append(cases, c)
		}
	}
	runRefusals(t, body, func(b []byte) error { _, err := DecodePeering(b); return err }, cases)
	if _, err := DecodePeering(readHex(t, "refuse-peering-export-empty.body.hex")); !errors.Is(err, record.ErrList) {
		t.Fatalf("an export list that is given and empty: %v", err)
	}
	closed, err := DecodePeering(enc(t, del(asMap(t, body), 7)))
	if err != nil || len(closed.Export) != 0 || closed.Exports(netip.MustParsePrefix("2001:db8:a::/48")) {
		t.Fatalf("a peering record with no export list: %+v %v", closed, err)
	}
	// Borders out of order: sort 16 keys, then swap two.
	p := vecPeering()
	p.Borders = nil
	for i := range 16 {
		p.Borders = append(p.Borders, [33]byte(keyN(i).([]byte)))
	}
	p.Import = nil
	for i := range 64 {
		p.Import = append(p.Import, Prefix{Prefix: netip.PrefixFrom(netip.AddrFrom16([16]byte{0xfd, byte(i)}), 16), MaxLen: 128})
	}
	full, err := p.Encode()
	if err != nil {
		t.Fatal(err)
	}
	back, err := DecodePeering(full)
	if err != nil || len(back.Borders) != 16 || len(back.Import) != 64 {
		t.Fatalf("at the bounds: %v", err)
	}
	m := asMap(t, full)
	l := get(t, m, 4).([]cbor.Value)
	l[0], l[1] = l[1], l[0]
	if _, err := DecodePeering(enc(t, m)); !errors.Is(err, record.ErrList) {
		t.Fatalf("borders descending: %v", err)
	}
}

// TestUnknownKeys: a key below 64 that this reader does not know is kept,
// ignored and written back, at the top of each record and in each nested
// map.
func TestUnknownKeys(t *testing.T) {
	extra := func(k uint64) cbor.Map { return cbor.Map{{Key: k, Val: []byte("later")}} }
	g := vecGrant()
	g.Extra, g.Prefixes[0].Extra = extra(12), extra(5)
	r := vecRoute()
	r.Extra, r.Prefixes[0].Extra, r.Locators[0].Extra, r.Authority[0].Extra, r.Terms.Extra = extra(63), extra(5), extra(8), extra(3), extra(3)
	n := vecNetwork()
	n.Extra, n.Group.Extra = extra(11), extra(4)
	p := vecPeering()
	p.Extra, p.Import[0].Extra, p.Export[0].Extra = extra(8), extra(63), extra(5)
	tr := vecTransit()
	tr.Extra, tr.Locators[0].Extra, tr.Terms.Extra = extra(11), extra(8), extra(3)
	for _, rec := range []Record{g, r, n, p, tr} {
		plainBody, _ := vectorOf(rec).Encode()
		b, err := rec.Encode()
		if err != nil {
			t.Fatal(err)
		}
		if len(b) <= len(plainBody) {
			t.Fatalf("kind %d: the kept keys were not written", rec.Kind())
		}
		back, err := Decode(rec.Kind(), b)
		if err != nil {
			t.Fatalf("kind %d: %v", rec.Kind(), err)
		}
		again, err := back.Encode()
		if err != nil || !bytes.Equal(again, b) {
			t.Fatalf("kind %d: kept keys are not written back: %v", rec.Kind(), err)
		}
		// What the reader knows is unchanged by them.
		a, _ := NameOf(back)
		z, _ := NameOf(vectorOf(rec))
		if a != z || SequenceOf(back) != SequenceOf(rec) || ExpiryOf(back) != ExpiryOf(rec) {
			t.Fatalf("kind %d: kept keys changed the record", rec.Kind())
		}
	}
	// The writer holds to the same rules: a kept key at or below the last
	// defined one, or of 64 and above, is refused.
	g = vecGrant()
	g.Extra = extra(10)
	if _, err := g.Encode(); !errors.Is(err, ErrField) {
		t.Fatalf("a kept key that shadows a field: %v", err)
	}
	g.Extra = extra(64)
	if _, err := g.Encode(); !errors.Is(err, ErrCritical) {
		t.Fatalf("a kept key of 64: %v", err)
	}
	n = vecNetwork()
	n.Group.Extra = extra(64)
	if _, err := n.Encode(); !errors.Is(err, ErrCritical) {
		t.Fatalf("a kept key of 64 in a group: %v", err)
	}
}

func vectorOf(r Record) Record {
	switch r.(type) {
	case *Grant:
		return vecGrant()
	case *Route:
		return vecRoute()
	case *Network:
		return vecNetwork()
	case *Transit:
		return vecTransit()
	}
	return vecPeering()
}

// TestNotCanonical: bytes that are not the one deterministic encoding of
// what they decode to are refused, for every record and the envelope.
func TestNotCanonical(t *testing.T) {
	for _, v := range vectors() {
		for _, file := range []string{v.name + ".body.hex", v.name + ".hex"} {
			good := readHex(t, file)
			dec := func(b []byte) error {
				if strings.HasSuffix(file, ".body.hex") {
					_, err := Decode(v.rec.Kind(), b)
					return err
				}
				_, err := Parse(b)
				return err
			}
			if err := dec(good); err != nil {
				t.Fatal(err)
			}
			n := int(good[0] & 0x1f) // a map of fewer than 24 entries
			if good[0]>>5 != 5 || n >= 24 {
				t.Fatalf("%s: head %x", file, good[0])
			}
			// The magic is "00 44 g w x 01": six bytes after the head.
			if !bytes.Equal(good[1:3], []byte{0x00, 0x44}) {
				t.Fatalf("%s: magic head %x", file, good[1:3])
			}
			magic, rest := good[1:7], good[7:]
			cases := map[string][]byte{
				"trailing byte":        append(bytes.Clone(good), 0),
				"truncated":            good[:len(good)-1],
				"empty":                {},
				"indefinite map":       append(append([]byte{0xbf}, good[1:]...), 0xff),
				"map head on 2 bytes":  append([]byte{0xb8, byte(n)}, good[1:]...),
				"key on 2 bytes":       append([]byte{good[0], 0x18, 0x00}, good[2:]...),
				"magic length 2 bytes": append([]byte{good[0], 0x00, 0x58, 0x04}, good[3:]...),
				"keys out of order":    append(append([]byte{good[0]}, rest...), magic...),
				"duplicate key":        append(append([]byte{good[0] + 1}, magic...), good[1:]...),
				"tagged":               append([]byte{0xc1}, good...),
				"an array":             append([]byte{0x80 | byte(n)}, good[1:]...),
				"a float value":        append(append([]byte{good[0] + 1}, good[1:]...), 0x17, 0xf9, 0x3c, 0x00),
			}
			for name, b := range cases {
				err := dec(b)
				if err == nil {
					t.Fatalf("%s: %s was read", file, name)
				}
				if !errors.Is(err, record.ErrCBOR) && !errors.Is(err, record.ErrTooLarge) {
					t.Fatalf("%s: %s: %v", file, name, err)
				}
			}
		}
	}
	// Over the bound, before anything is decoded.
	if _, err := DecodeGrant(make([]byte, MaxBody+1)); !errors.Is(err, record.ErrTooLarge) {
		t.Fatalf("a body over its bound: %v", err)
	}
	if _, err := Parse(make([]byte, MaxEnvelope+1)); !errors.Is(err, record.ErrTooLarge) {
		t.Fatalf("an envelope over its bound: %v", err)
	}
}

// TestEncodeRefuses: the writer refuses what the reader would.
func TestEncodeRefuses(t *testing.T) {
	var zero [33]byte
	cases := map[string]Record{}
	g := func(name string, edit func(*Grant)) { x := vecGrant(); edit(x); cases["grant "+name] = x }
	r := func(name string, edit func(*Route)) { x := vecRoute(); edit(x); cases["route "+name] = x }
	n := func(name string, edit func(*Network)) { x := vecNetwork(); edit(x); cases["network "+name] = x }
	p := func(name string, edit func(*Peering)) { x := vecPeering(); edit(x); cases["peering "+name] = x }
	g("member", func(x *Grant) { x.Member = zero })
	g("no prefix", func(x *Grant) { x.Prefixes = nil })
	g("65 prefixes", func(x *Grant) {
		for i := range 65 {
			x.Prefixes = append(x.Prefixes, Prefix{Prefix: netip.PrefixFrom(netip.AddrFrom16([16]byte{0xfc, byte(i)}), 16), MaxLen: 16})
		}
	})
	g("prefix twice", func(x *Grant) { x.Prefixes = append(x.Prefixes, x.Prefixes[0]) })
	g("unmasked prefix", func(x *Grant) { x.Prefixes[0].Prefix = netip.PrefixFrom(netip.MustParseAddr("fd00::1"), 16) })
	g("mapped prefix", func(x *Grant) { x.Prefixes[0] = gp("::ffff:192.0.2.0/120", 128) })
	g("maximum below length", func(x *Grant) { x.Prefixes[0].MaxLen = 8 })
	g("maximum 129", func(x *Grant) { x.Prefixes[0].MaxLen = 129 })
	g("role 0", func(x *Grant) { x.Role = 0 })
	g("role 255", func(x *Grant) { x.Role = 255 })
	g("evidence kind 0", func(x *Grant) { x.Evidence = 0 })
	g("evidence too long", func(x *Grant) { x.EvidenceData = make([]byte, MaxEvidence+1) })
	g("expiry 0", func(x *Grant) { x.Expiry = 0 })
	g("sequence 0", func(x *Grant) { x.Sequence = 0 })
	g("AS not marked", func(x *Grant) { x.HasAS = false })
	g("site too long", func(x *Grant) { x.Site = make([]byte, MaxSite+1) })
	r("gateway", func(x *Route) { x.Gateway = zero })
	r("prefix with maximum", func(x *Route) { x.Prefixes[0].MaxLen = 64 })
	r("no locator", func(x *Route) { x.Locators = nil })
	r("17 locators", func(x *Route) {
		for i := range 17 {
			x.Locators = append(x.Locators, lo("[2001:db8::1]:1", uint8(i), 0)) //nolint:gosec // small
		}
	})
	r("locator port 0", func(x *Route) { x.Locators[0].Addr = netip.AddrPortFrom(x.Locators[0].Addr.Addr(), 0) })
	r("locator mapped", func(x *Route) { x.Locators[0].Addr = netip.MustParseAddrPort("[::ffff:192.0.2.1]:1") })
	r("locator zone", func(x *Route) { x.Locators[0].Addr = netip.MustParseAddrPort("[fe80::1%eth0]:1") })
	r("locator transport 0", func(x *Route) { x.Locators[0].Transport = 0 })
	r("locator twice", func(x *Route) { x.Locators = append(x.Locators, x.Locators[0]) })
	r("site too long", func(x *Route) { x.Site = make([]byte, MaxSite+1) })
	r("empty tag", func(x *Route) { x.Tags = [][]byte{{}} })
	r("long tag", func(x *Route) { x.Tags = [][]byte{make([]byte, MaxTag+1)} })
	r("33 tags", func(x *Route) {
		x.Tags = nil
		for i := range 33 {
			x.Tags = append(x.Tags, []byte{byte(i)})
		}
	})
	r("no authority", func(x *Route) { x.Authority = nil })
	r("authority kind 0", func(x *Route) { x.Authority[0].Kind = 0 })
	r("authority evidence too long", func(x *Route) { x.Authority[0].Evidence = make([]byte, MaxEvidence+1) })
	r("9 authorities", func(x *Route) {
		x.Authority = nil
		for i := range 9 {
			x.Authority = append(x.Authority, Authority{Kind: uint8(i + 1)}) //nolint:gosec // small
		}
	})
	r("door too long", func(x *Route) { x.Terms.Door = make([]byte, MaxTerms+1) })
	r("endpoint too long", func(x *Route) { x.Terms.Endpoint = strings.Repeat("x", MaxEndpoint+1) })
	r("endpoint not UTF-8", func(x *Route) { x.Terms.Endpoint = "\xff" })
	r("origin AS not marked", func(x *Route) { x.HasOriginAS = false })
	r("expiry 0", func(x *Route) { x.Expiry = 0 })
	r("sequence 0", func(x *Route) { x.Sequence = 0 })
	n("control topic", func(x *Network) { x.ControlTopic = "tm_bvpc_x" })
	n("hall", func(x *Network) { x.Group.Hall = "short" })
	n("size limit low", func(x *Network) { x.SizeLimit = 1279 })
	n("size limit high", func(x *Network) { x.SizeLimit = 9001 })
	n("period 0", func(x *Network) { x.Period = 0 })
	n("period 86401", func(x *Network) { x.Period = MaxPeriod + 1 })
	n("expiry 0", func(x *Network) { x.Expiry = 0 })
	n("sequence 0", func(x *Network) { x.Sequence = 0 })
	p("itself", func(x *Peering) { x.Peer = x.Network })
	p("no import", func(x *Peering) { x.Import = nil })
	p("import without maximum", func(x *Peering) { x.Import[0].MaxLen = 0 })
	p("export without maximum", func(x *Peering) { x.Export[0].MaxLen = 0 })
	p("export twice", func(x *Peering) { x.Export = append(x.Export, x.Export[0]) })
	p("65 exports", func(x *Peering) {
		x.Export = nil
		for i := range 65 {
			x.Export = append(x.Export, Prefix{Prefix: netip.PrefixFrom(netip.AddrFrom16([16]byte{0xfc, byte(i)}), 16), MaxLen: 16})
		}
	})
	p("no border", func(x *Peering) { x.Borders = nil })
	p("border", func(x *Peering) { x.Borders = [][33]byte{zero} })
	p("border twice", func(x *Peering) { x.Borders = [][33]byte{gwB, gwB} })
	p("17 borders", func(x *Peering) {
		x.Borders = nil
		for i := range 17 {
			_, k := keyOf(byte(0x40 + i))
			x.Borders = append(x.Borders, k)
		}
	})
	p("expiry 0", func(x *Peering) { x.Expiry = 0 })
	p("sequence 0", func(x *Peering) { x.Sequence = 0 })
	w, _ := walletOf(t, 0x11)
	for name, rec := range cases {
		if _, err := rec.Encode(); !errors.Is(err, ErrField) {
			t.Errorf("%s: Encode: %v", name, err)
		}
		if _, err := Sign(context.Background(), w, orig, rec); !errors.Is(err, ErrField) {
			t.Errorf("%s: Sign: %v", name, err)
		}
	}
	if _, err := Sign(context.Background(), nil, orig, vecGrant()); !errors.Is(err, ErrField) {
		t.Fatalf("no wallet: %v", err)
	}
	if _, err := Sign(context.Background(), w, orig, nil); !errors.Is(err, ErrField) {
		t.Fatalf("no record: %v", err)
	}
	// A body over its bound: kept keys that fit their own rules.
	big := vecGrant()
	big.Extra = cbor.Map{{Key: uint64(10), Val: make([]byte, MaxBody)}}
	if _, err := big.Encode(); !errors.Is(err, ErrField) {
		t.Fatalf("a body over its bound: %v", err)
	}
	// The writer sorts: any order in, one encoding out.
	a, b := vecRoute(), vecRoute()
	b.Locators[0], b.Locators[1] = b.Locators[1], b.Locators[0]
	b.Tags[0], b.Tags[1] = b.Tags[1], b.Tags[0]
	ab, _ := a.Encode()
	bb, _ := b.Encode()
	if !bytes.Equal(ab, bb) {
		t.Fatal("two orders of one set have two encodings")
	}
}

func TestGrantMinimumLength(t *testing.T) {
	for _, c := range []struct {
		p  Prefix
		ok bool
	}{
		{gp("2001::/16", 64), true}, {gp("2000::/15", 64), false}, {gp("8000::/1", 1), false},
		{gp("10.0.0.0/8", 24), true}, {gp("10.0.0.0/7", 24), false}, {gp("0.0.0.0/1", 1), false},
	} {
		g := vecGrant()
		g.Prefixes = []Prefix{c.p}
		if _, err := g.Encode(); (err == nil) != c.ok || (err != nil && !errors.Is(err, ErrField)) {
			t.Errorf("%v: %v", c.p.Prefix, err)
		}
	}
}

func TestIPv4(t *testing.T) {
	g := vecGrant()
	g.Prefixes = []Prefix{gp("192.0.2.0/24", 32), gp("10.0.0.0/8", 8)}
	b, err := g.Encode()
	if err != nil {
		t.Fatal(err)
	}
	back, err := DecodeGrant(b)
	if err != nil {
		t.Fatal(err)
	}
	if !back.Covers(netip.MustParsePrefix("192.0.2.128/25")) || back.Covers(netip.MustParsePrefix("2001:db8::/32")) ||
		back.Covers(netip.MustParsePrefix("198.51.100.0/24")) {
		t.Fatalf("grant: %+v", back)
	}
	r := vecRoute()
	r.Prefixes = []Prefix{rp("192.0.2.0/25")}
	r.Locators = []Locator{lo("192.0.2.1:8750", 0, 0)}
	b, err = r.Encode()
	if err != nil {
		t.Fatal(err)
	}
	rb, err := DecodeRoute(b)
	if err != nil || rb.Locators[0].Addr != r.Locators[0].Addr || rb.Prefixes[0].Prefix != r.Prefixes[0].Prefix {
		t.Fatalf("route: %v", err)
	}
}

// TestSizes prints the size of each vector, body and signed envelope:
// docs/records.md quotes them. Run with -v.
func TestSizes(t *testing.T) {
	for _, v := range vectors() {
		body, env := readHex(t, v.name+".body.hex"), readHex(t, v.name+".hex")
		t.Logf("%-14s body %4d bytes, signed envelope %4d bytes", v.name, len(body), len(env))
	}
	// The smallest of each, and the largest a writer can make without kept keys.
	g := &Grant{Network: netX, Member: gwA, Prefixes: []Prefix{gp("2001::/16", 16)}, Role: 1, Evidence: 1, Expiry: 1, Sequence: 1}
	r := &Route{Network: netX, Gateway: gwA, Prefixes: []Prefix{rp("::/0")}, Locators: []Locator{lo("192.0.2.1:1", 0, 0)},
		Authority: []Authority{{Kind: 1}}, Expiry: 1, Sequence: 1}
	p := &Peering{Network: netX, Peer: netY, Import: []Prefix{gp("::/0", 0)}, Borders: [][33]byte{gwB}, Expiry: 1, Sequence: 1}
	n := vecNetwork()
	n.ControlTopic, n.Group.Hall, n.Expiry = "tm_pt_"+sheetX+"_1", "a_abcdefghij", 1
	tr := &Transit{Topic: topicT, Station: station, Locators: []Locator{lo("192.0.2.1:1", 0, 0)}, Relations: []uint8{1}, Expiry: 1, Sequence: 1}
	for _, rec := range []Record{g, r, n, p, tr} {
		b, err := rec.Encode()
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("smallest kind %d: body %d bytes", rec.Kind(), len(b))
	}
	for i := range 63 {
		a := netip.AddrFrom16([16]byte{0xfd, byte(i), 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1})
		g.Prefixes = append(g.Prefixes, Prefix{Prefix: netip.PrefixFrom(a, 128), MaxLen: 128})
		r.Prefixes = append(r.Prefixes, Prefix{Prefix: netip.PrefixFrom(a, 128)})
		p.Import = append(p.Import, Prefix{Prefix: netip.PrefixFrom(a, 128), MaxLen: 128})
	}
	p.Export = append([]Prefix{gp("::/0", 0)}, p.Import[1:]...)
	g.Site = make([]byte, MaxSite)
	g.EvidenceData, g.Evidence, g.AS, g.HasAS, g.Expiry, g.Sequence = make([]byte, MaxEvidence), 2, 1<<32-1, true, 1<<63, 1<<63
	r.Locators, r.Authority = nil, nil
	for i := range 16 {
		l := lo("[2001:db8::1]:65535", uint8(i+24), 255) //nolint:gosec // small
		l.Via = station
		r.Locators = append(r.Locators, l)
		tr.Locators = append(tr.Locators, lo("[2001:db8::1]:65535", uint8(i+24), 255)) //nolint:gosec // small
	}
	tr.Locators = tr.Locators[1:]
	for i := range MaxRelations - 1 {
		tr.Relations = append(tr.Relations, uint8(i+2)) //nolint:gosec // small
	}
	tr.Terms = Terms{Door: make([]byte, MaxTerms), Endpoint: strings.Repeat("x", MaxEndpoint)}
	tr.AS, tr.HasAS, tr.Evidence, tr.EvidenceData, tr.Expiry, tr.Sequence = 1<<32-1, true, 254, make([]byte, MaxEvidence), 1<<63, 1<<63
	for i := range 8 {
		r.Authority = append(r.Authority, Authority{Kind: uint8(i + 24), Evidence: make([]byte, MaxEvidence)}) //nolint:gosec // small
	}
	for i := range 32 {
		r.Tags = append(r.Tags, bytes.Repeat([]byte{byte(i)}, 32))
	}
	r.Site, r.OriginAS, r.HasOriginAS, r.Preference = make([]byte, 32), 1<<32-1, true, 1<<32-1
	r.Terms = &Terms{Door: make([]byte, MaxTerms), Endpoint: strings.Repeat("x", MaxEndpoint)}
	r.Expiry, r.Sequence, p.Expiry, p.Sequence = 1<<63, 1<<63, 1<<63, 1<<63
	for i := range 15 {
		_, k := keyOf(byte(0x40 + i))
		p.Borders = append(p.Borders, k)
	}
	n.ControlTopic, n.Group.Hall = "tm_pt_"+sheetX+"_4294967295", strings.Repeat("a", MaxHall)
	n.SizeLimit, n.Period, n.Derivation, n.Expiry, n.Sequence = 9000, MaxPeriod, 255, 1<<63, 1<<63
	for _, rec := range []Record{g, r, n, p, tr} {
		b, err := rec.Encode()
		if err != nil {
			t.Fatal(err)
		}
		if len(b)+256 > MaxEnvelope {
			t.Fatalf("kind %d: the largest record does not fit an envelope", rec.Kind())
		}
		t.Logf("largest kind %d: body %d bytes", rec.Kind(), len(b))
	}
}

// TestGrantInternet: the Internet border mark is grant key 11, value 1,
// written only when set; any other value is refused.
func TestGrantInternet(t *testing.T) {
	g := vecGrant()
	plain, err := g.Encode()
	if err != nil {
		t.Fatal(err)
	}
	g.Internet = true
	b, err := g.Encode()
	if err != nil || len(b) != len(plain)+2 {
		t.Fatalf("marked: %v, %d bytes against %d", err, len(b), len(plain))
	}
	back, err := Decode(KindGrant, b)
	if err != nil || !back.(*Grant).Internet {
		t.Fatalf("decoded: %v %+v", err, back)
	}
	if back, err := Decode(KindGrant, plain); err != nil || back.(*Grant).Internet {
		t.Fatalf("unmarked: %v", err)
	}
	// Key 11 with another value: written as an unknown key 12, then
	// renamed in the bytes (0x0c to 0x0b; the map stays in order).
	for _, v := range []cbor.Value{uint64(0), uint64(2), []byte{1}} {
		g := vecGrant()
		g.Extra = cbor.Map{{Key: uint64(12), Val: v}}
		raw, err := g.Encode()
		if err != nil {
			t.Fatal(err)
		}
		i := bytes.LastIndexByte(raw, 0x0c)
		raw = bytes.Clone(raw)
		raw[i] = 0x0b
		if _, err := Decode(KindGrant, raw); err == nil {
			t.Fatalf("key 11 as %v: %v", v, err)
		}
	}
	// A default route is no prefix to grant: refused by the writer.
	for _, d := range []string{"::/0", "0.0.0.0/0"} {
		g := vecGrant()
		g.Prefixes = append(g.Prefixes, gp(d, 64))
		if _, err := g.Encode(); !errors.Is(err, ErrField) {
			t.Fatalf("a grant of %s: %v", d, err)
		}
	}
	if !IsDefault(netip.MustParsePrefix("::/0")) || !IsDefault(netip.MustParsePrefix("0.0.0.0/0")) || IsDefault(netip.MustParsePrefix("2000::/3")) || IsDefault(netip.MustParsePrefix("::/1")) || IsDefault(netip.Prefix{}) {
		t.Fatal("IsDefault")
	}
}

// TestNetworkSpace: the network record's declared space (key 10), written
// only when given, read back in order, never a default route; Holds reads
// it.
func TestNetworkSpace(t *testing.T) {
	n := vecNetworkSpace()
	b, err := n.Encode()
	if err != nil {
		t.Fatal(err)
	}
	back, err := DecodeNetwork(b)
	if err != nil || len(back.Space) != 2 {
		t.Fatalf("decoded: %v %+v", err, back)
	}
	if plain, _ := DecodeNetwork(must(vecNetwork().Encode())); len(plain.Space) != 0 || plain.Holds(netip.MustParseAddr("2001:db8:a::1")) {
		t.Fatal("a network with no space holds an address")
	}
	a := netip.MustParseAddr
	for _, c := range []struct {
		addr string
		in   bool
	}{{"2001:db8:a:ffff::1", true}, {"fd00:a:1::1", true}, {"2001:db8:b::1", false}, {"192.0.2.1", false}, {"2001:db8::1", false}} {
		if back.Holds(a(c.addr)) != c.in {
			t.Errorf("%s: holds %v", c.addr, !c.in)
		}
	}
	v4 := vecNetwork()
	v4.Space = []Prefix{rp("192.0.2.0/24")}
	b4, err := v4.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if n4, err := DecodeNetwork(b4); err != nil || !n4.Holds(a("::ffff:192.0.2.9")) || n4.Holds(a("192.0.3.1")) {
		t.Fatalf("IPv4 space: %v", err)
	}
	for _, d := range []string{"::/0", "0.0.0.0/0"} {
		bad := vecNetwork()
		bad.Space = []Prefix{rp("2001:db8:a::/48"), rp(d)}
		if _, err := bad.Encode(); !errors.Is(err, ErrField) {
			t.Fatalf("a space of %s: %v", d, err)
		}
	}
	bad := vecNetwork()
	bad.Space = []Prefix{gp("2001:db8:a::/48", 64)}
	if _, err := bad.Encode(); err == nil {
		t.Fatal("a space prefix with a maximum length")
	}
}

func must(b []byte, err error) []byte {
	if err != nil {
		panic(err)
	}
	return b
}
