package vcli

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lightwebinc/bcommon/bwallet"
	"github.com/lightwebinc/bcommon/nodeapi"
	"github.com/lightwebinc/bcommon/postage"
	"github.com/lightwebinc/bcommon/testchain"
	"github.com/lightwebinc/bcommon/verify"

	"github.com/lightwebinc/bvpc/internal/vtest"
	"github.com/lightwebinc/bvpc/vrec"
)

func readVector(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "vrec", "testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	out, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func key(seed byte) [33]byte { return vtestKey(seed) }

func prefixes(t *testing.T, withMax bool, in ...string) []vrec.Prefix {
	t.Helper()
	ps, err := parsePrefixes(in, withMax)
	if err != nil {
		t.Fatal(err)
	}
	return ps
}

func TestParse(t *testing.T) {
	p, err := parsePrefix("2001:db8:a::/48,64", true)
	if err != nil || p.MaxLen != 64 || p.Bits() != 48 {
		t.Fatalf("%+v %v", p, err)
	}
	if p, err = parsePrefix("2001:db8:a::/48", true); err != nil || p.MaxLen != 48 {
		t.Fatalf("a prefix with no maximum length: %+v %v", p, err)
	}
	for _, bad := range []string{"2001:db8:a::1/48", "nonsense", "2001:db8::/32,x"} {
		if _, err := parsePrefix(bad, true); err == nil {
			t.Errorf("%q: read", bad)
		}
	}
	if _, err := parsePrefix("2001:db8::/32,48", false); err == nil {
		t.Error("a route's prefix with a maximum length: read")
	}
	l, err := parseLocator("[2001:db8:ffff::a]:8750,2,3", true)
	if err != nil || l.Priority != 2 || l.Weight != 3 || l.Addr != netip.MustParseAddrPort("[2001:db8:ffff::a]:8750") {
		t.Fatalf("%+v %v", l, err)
	}
	if l, err = parseLocator("192.0.2.1:8750", true); err != nil || l.Priority != 1 || l.Weight != 1 {
		t.Fatalf("%+v %v", l, err)
	}
	for _, bad := range []string{"2001:db8::1", "192.0.2.1:8750,1", "192.0.2.1:8750,1,900"} {
		if _, err := parseLocator(bad, true); err == nil {
			t.Errorf("%q: read", bad)
		}
	}
	viaKey := key(0x31)
	via := hex.EncodeToString(viaKey[:])
	if l, err = parseLocator("[2001:db8:fffe::1]:8750,2,1,"+via, true); err != nil || l.Via != key(0x31) || l.Priority != 2 {
		t.Fatalf("a via locator: %+v %v", l, err)
	}
	for _, bad := range []string{"[2001:db8:fffe::1]:8750,2,1," + via[:64], "[2001:db8:fffe::1]:8750,2,1,zz", "[2001:db8:fffe::1]:8750,2,1,a,b", "[2001:db8:fffe::1]:8750," + via} {
		if _, err := parseLocator(bad, true); err == nil {
			t.Errorf("%q: read", bad)
		}
	}
	if _, err := parseLocator("[2001:db8:fffe::1]:8750,2,1,"+via, false); err == nil {
		t.Error("a via locator where none is read")
	}
}

func TestBuildTransit(t *testing.T) {
	topic, st := [32]byte{3}, key(0x31)
	loc, _ := parseLocator("[2001:db8:fffe::1]:8750", false)
	tr, err := buildTransit(topic, st, transitArgs{Locators: []vrec.Locator{loc}, Endpoint: "https://transit.example/channel"}, 1, vtest.Later)
	if err != nil || len(tr.Relations) != 1 || tr.Relations[0] != vrec.RelationCustomer || tr.HasAS {
		t.Fatalf("%+v %v", tr, err)
	}
	if n, _ := vrec.NameOf(tr); n != (vrec.Name{Network: topic, Kind: vrec.KindTransit, Subject: st}) {
		t.Fatalf("name %+v", n)
	}
	tr, err = buildTransit(topic, st, transitArgs{Locators: []vrec.Locator{loc}, Relations: []string{"peer", "customer"}, AS: 64500, EvidenceKind: 2, Evidence: []byte("x")}, 1, vtest.Later)
	if err != nil || !tr.Offers(vrec.RelationPeer) || !tr.HasAS || tr.Evidence != vrec.EvidenceAttestation {
		t.Fatalf("%+v %v", tr, err)
	}
	viaLoc := loc
	viaLoc.Via = key(0x22)
	for name, a := range map[string]transitArgs{
		"no locator":            {},
		"a via locator":         {Locators: []vrec.Locator{viaLoc}},
		"an unknown relation":   {Locators: []vrec.Locator{loc}, Relations: []string{"sibling"}},
		"a relation twice":      {Locators: []vrec.Locator{loc}, Relations: []string{"peer", "peer"}},
		"evidence without AS":   {Locators: []vrec.Locator{loc}, EvidenceKind: 2, Evidence: []byte("x")},
		"AS without evidence":   {Locators: []vrec.Locator{loc}, AS: 64500},
		"AS by evidence kind 1": {Locators: []vrec.Locator{loc}, AS: 64500, EvidenceKind: 1, Evidence: []byte("x")},
		"AS with no bytes":      {Locators: []vrec.Locator{loc}, AS: 64500, EvidenceKind: 3},
		"AS of 33 bits":         {Locators: []vrec.Locator{loc}, AS: 1 << 32, EvidenceKind: 2, Evidence: []byte("x")},
		"endpoint too long":     {Locators: []vrec.Locator{loc}, Endpoint: strings.Repeat("x", 256)},
	} {
		if _, err := buildTransit(topic, st, a, 1, vtest.Later); err == nil {
			t.Errorf("%s: built", name)
		}
	}
	w, err := withdrawal(tr, 2)
	if err != nil || vrec.Live(w, vtest.Now) || vrec.SequenceOf(w) != 2 {
		t.Fatalf("withdrawal: %v", err)
	}
}

func TestBuildGrant(t *testing.T) {
	net := [32]byte{1}
	a := grantArgs{Member: key(0x21), Prefixes: prefixes(t, true, "2001:db8:a::/48,64"), Role: "border", AS: 64512}
	g, err := buildGrant(net, a, 3, 2_000_000_000)
	if err != nil || g.Role != vrec.RoleBorder || !g.HasAS || g.AS != 64512 || g.Sequence != 3 || g.Evidence != vrec.EvidenceGrant {
		t.Fatalf("%+v %v", g, err)
	}
	a.Role, a.AS = "member", 0
	if g, err = buildGrant(net, a, 1, 2_000_000_000); err != nil || g.Role != vrec.RoleGateway || g.HasAS || len(g.Site) != 0 {
		t.Fatalf("%+v %v", g, err)
	}
	a.Site = "east"
	if g, err = buildGrant(net, a, 1, 2_000_000_000); err != nil || string(g.Site) != "east" {
		t.Fatalf("a grant with a site: %+v %v", g, err)
	}
	a.Site = strings.Repeat("s", vrec.MaxSite+1)
	if _, err = buildGrant(net, a, 1, 2_000_000_000); err == nil {
		t.Fatal("a grant with a site of 33 bytes: built")
	}
	a.Site = ""
	// A public AS number, a role nobody has, a maximum length below the
	// prefix: each refused.
	for name, bad := range map[string]grantArgs{
		"a public AS number":     {Member: a.Member, Prefixes: a.Prefixes, AS: 64496},
		"an AS number too large": {Member: a.Member, Prefixes: a.Prefixes, AS: 1 << 32},
		"an unknown role":        {Member: a.Member, Prefixes: a.Prefixes, Role: "owner"},
		"a short maximum":        {Member: a.Member, Prefixes: prefixes(t, true, "2001:db8:a::/48,40")},
		"no key":                 {Prefixes: a.Prefixes},
	} {
		if _, err := buildGrant(net, bad, 1, 2_000_000_000); err == nil {
			t.Errorf("%s: built", name)
		}
	}
	for _, as := range []uint32{64512, 65534, 4200000000, 4294967294} {
		if !privateAS(as) {
			t.Errorf("%d is private", as)
		}
	}
	for _, as := range []uint32{0, 64511, 65535, 4199999999, 4294967295} {
		if privateAS(as) {
			t.Errorf("%d is not private", as)
		}
	}
}

func TestBuildRoute(t *testing.T) {
	net, peer := [32]byte{1}, [32]byte{2}
	loc, _ := parseLocator("[2001:db8:ffff::a]:8750", true)
	a := routeArgs{Prefixes: prefixes(t, false, "2001:db8:a:1::/64"), Locators: []vrec.Locator{loc}, Site: "a", Preference: 100, Tags: []string{"blue"}}
	r, err := buildRoute(net, key(0x21), a, 1, 2_000_000_000)
	if err != nil || len(r.Authority) != 1 || r.Authority[0].Kind != vrec.EvidenceGrant {
		t.Fatalf("%+v %v", r, err)
	}
	a.Peer = &peer
	r, err = buildRoute(net, key(0x21), a, 1, 2_000_000_000)
	n, _ := vrec.NameOf(r)
	if err != nil || n.Authority != vrec.EvidencePeering || n.Peer != peer {
		t.Fatalf("a route by peering: %+v %v", n, err)
	}
	a.Peer = &net
	if _, err := buildRoute(net, key(0x21), a, 1, 2_000_000_000); err == nil {
		t.Error("a route for the network itself as its peer: built")
	}
	a.Peer, a.Locators = nil, nil
	if _, err := buildRoute(net, key(0x21), a, 1, 2_000_000_000); err == nil {
		t.Error("a route with no locator: built")
	}
}

// TestPeeringClash: a peering whose import list overlaps a prefix this
// network granted is refused, whichever of the two is the wider.
func TestPeeringClash(t *testing.T) {
	net, peer := [32]byte{1}, [32]byte{2}
	own := []*vrec.Grant{
		vtest.Grant(net, key(0x21), "2001:db8:a::/48", 64, 1, 2_000_000_000),
		vtest.Grant(net, key(0x22), "192.0.2.0/24", 28, 1, 2_000_000_000),
	}
	borders := [][33]byte{key(0x22)}
	for _, imp := range []string{"2001:db8:a::/48", "2001:db8:a:5::/64", "2001:db8::/32", "192.0.2.128/25"} {
		_, err := buildPeering(net, peer, prefixes(t, true, imp), nil, borders, own, 1, 2_000_000_000)
		if !errors.Is(err, errClash) {
			t.Errorf("import %s: %v, want the clash refused", imp, err)
		}
	}
	p, err := buildPeering(net, peer, prefixes(t, true, "2001:db8:b::/48,64", "198.51.100.0/24"), prefixes(t, true, "2001:db8:a::/48,64"), borders, own, 2, 2_000_000_000)
	if err != nil || p.Sequence != 2 || len(p.Import) != 2 || len(p.Export) != 1 || !p.Exports(netip.MustParsePrefix("2001:db8:a:1::/64")) {
		t.Fatalf("%+v %v", p, err)
	}
	// No export list is a record that opens nothing; an export that
	// overlaps the import list is a clash.
	if p, err = buildPeering(net, peer, prefixes(t, true, "2001:db8:b::/48"), nil, borders, own, 3, 2_000_000_000); err != nil || len(p.Export) != 0 {
		t.Fatalf("a peering with no export list: %+v %v", p, err)
	}
	for _, ex := range []string{"2001:db8:b::/48", "2001:db8:b:1::/64", "2001:db8::/32"} {
		if _, err := buildPeering(net, peer, prefixes(t, true, "2001:db8:b::/48"), prefixes(t, true, ex), borders, nil, 1, 2_000_000_000); !errors.Is(err, errClash) {
			t.Errorf("export %s over the import list: %v, want the clash refused", ex, err)
		}
	}
	if got := ungranted(prefixes(t, true, "2001:db8:a:1::/64", "2001:db8:f::/48", "192.0.2.0/25", "2001:db8::/32"), own); strings.Join(got, " ") != "2001:db8::/32 2001:db8:f::/48" {
		t.Errorf("ungranted: %v", got)
	}
	if _, err := buildPeering(net, net, prefixes(t, true, "2001:db8:b::/48"), nil, borders, nil, 1, 2_000_000_000); err == nil {
		t.Error("a network peering with itself: built")
	}
	if _, err := buildPeering(net, peer, prefixes(t, true, "2001:db8:b::/48"), nil, nil, nil, 1, 2_000_000_000); err == nil {
		t.Error("a peering with no border: built")
	}
}

// TestWithdrawal: a withdrawal is the same record under a higher sequence
// with an expiry already passed, which a holder takes as a withdrawal and
// which grants nothing.
func TestWithdrawal(t *testing.T) {
	net := [32]byte{1}
	g := vtest.Grant(net, key(0x21), "2001:db8:a::/48", 64, 4, vtest.Later)
	loc, _ := parseLocator("[2001:db8:ffff::a]:8750", true)
	rt, _ := buildRoute(net, key(0x21), routeArgs{Prefixes: prefixes(t, false, "2001:db8:a:1::/64"), Locators: []vrec.Locator{loc}}, 2, vtest.Later)
	p, _ := buildPeering(net, [32]byte{2}, prefixes(t, true, "2001:db8:b::/48"), prefixes(t, true, "2001:db8:a::/48"), [][33]byte{key(0x22)}, nil, 1, vtest.Later)
	for _, r := range []vrec.Record{g, rt, p, &vrec.Network{Network: net, Sequence: 1, Expiry: vtest.Later}} {
		w, err := withdrawal(r, vrec.SequenceOf(r)+1)
		if err != nil {
			t.Fatal(err)
		}
		was, _ := vrec.NameOf(r)
		if n, err := vrec.NameOf(w); err != nil || n != was {
			t.Fatalf("the withdrawal has another name: %v", err)
		}
		if vrec.Live(w, vtest.Now) || vrec.SequenceOf(w) != vrec.SequenceOf(r)+1 || !vrec.Live(r, vtest.Now) {
			t.Fatalf("%T: the withdrawal is live, or the record it withdraws was changed", r)
		}
		body, _ := r.Encode()
		d, err := vrec.Supersedes(&vrec.Held{Sequence: vrec.SequenceOf(r), Hash: vrec.Hash(body)},
			vrec.Held{Sequence: vrec.SequenceOf(w)}, vrec.ExpiryOf(w), vtest.Now)
		if err != nil || d != vrec.Withdraw {
			t.Fatalf("%T: a holder decides %v (%v), want withdraw", r, d, err)
		}
	}
	if w, _ := withdrawal(g, 5); w.(*vrec.Grant).Prefixes[0].Prefix != g.Prefixes[0].Prefix {
		t.Error("the withdrawal does not carry the record's prefixes")
	}
}

// TestAssertions holds the assertion file to RFC 8416: exactly its
// members, one assertion a prefix of a grant with an AS number, and a
// grant without one left out and named.
func TestAssertions(t *testing.T) {
	net := [32]byte{1}
	with := vtest.Grant(net, key(0x21), "2001:db8:a::/48", 64, 3, vtest.Later)
	with.AS, with.HasAS = 64512, true
	with.Prefixes = append(with.Prefixes, vrec.Prefix{Prefix: netip.MustParsePrefix("192.0.2.0/24"), MaxLen: 28})
	without := vtest.Grant(net, key(0x22), "2001:db8:b::/48", 64, 1, vtest.Later)
	file, skipped, err := assertions(net, []*vrec.Grant{without, with})
	if err != nil {
		t.Fatal(err)
	}
	if len(skipped) != 1 || !strings.Contains(skipped[0], hex.EncodeToString(without.Member[:])) {
		t.Fatalf("skipped: %v", skipped)
	}
	var got map[string]json.RawMessage
	if err := json.Unmarshal(file, &got); err != nil {
		t.Fatal(err)
	}
	want := `{"slurmVersion":1,"validationOutputFilters":{"prefixFilters":[],"bgpsecFilters":[]},"locallyAddedAssertions":{"prefixAssertions":[` +
		`{"asn":64512,"prefix":"192.0.2.0/24","maxPrefixLength":28,"comment":"bvpc network 0100000000000000, grant to ` + hex.EncodeToString(with.Member[:8]) + `, sequence 3"},` +
		`{"asn":64512,"prefix":"2001:db8:a::/48","maxPrefixLength":64,"comment":"bvpc network 0100000000000000, grant to ` + hex.EncodeToString(with.Member[:8]) + `, sequence 3"}` +
		`],"bgpsecAssertions":[]}}`
	var compact bytes.Buffer
	if err := json.Compact(&compact, file); err != nil {
		t.Fatal(err)
	}
	if compact.String() != want {
		t.Fatalf("the file:\n%s\nwant\n%s", compact.String(), want)
	}
	// No grant with an AS number: the lists are empty lists, not null.
	file, skipped, _ = assertions(net, []*vrec.Grant{without})
	compact.Reset()
	_ = json.Compact(&compact, file)
	if len(skipped) != 1 || compact.String() != `{"slurmVersion":1,"validationOutputFilters":{"prefixFilters":[],"bgpsecFilters":[]},"locallyAddedAssertions":{"prefixAssertions":[],"bgpsecAssertions":[]}}` {
		t.Fatalf("with no AS number: %s %v", compact.String(), skipped)
	}
}

// TestStaticTable: the table of the vector's records has the bytes of the
// independent generator's table, with a route by peering and a border
// gateway's own route left out, since a static file's reader refuses both.
func TestStaticTable(t *testing.T) {
	g1, _ := vrec.DecodeGrant(readVector(t, "grant.body.hex"))
	g2, _ := vrec.DecodeGrant(readVector(t, "grant-border.body.hex"))
	r1, _ := vrec.DecodeRoute(readVector(t, "route.body.hex"))
	r2, _ := vrec.DecodeRoute(readVector(t, "route-peering.body.hex"))
	loc, _ := parseLocator("[2001:db8:ffff::b]:8750", true)
	r3, err := buildRoute(g2.Network, g2.Member, routeArgs{Prefixes: prefixes(t, false, "2001:db8:e:1::/64"), Locators: []vrec.Locator{loc}, Preference: 100}, 9, 1900000000)
	if err != nil {
		t.Fatal(err)
	}
	tab, left := staticTable(g1.Network, []*vrec.Grant{g1, g2}, []*vrec.Route{r3, r2, r1}, 7, 1800000000, 1900000000)
	if len(left) != 2 || !strings.Contains(strings.Join(left, "\n"), "by peering") || !strings.Contains(strings.Join(left, "\n"), "role border") {
		t.Fatalf("left out: %v", left)
	}
	body, err := tab.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if want := readVector(t, "table.body.hex"); !bytes.Equal(body, want) {
		t.Fatalf("the table:\n%x\nwant\n%x", body, want)
	}
}

// world is an owner and a gateway with homes of their own, each holding a
// sheet of record stamps, a network the owner owns, and a headers file.
type world struct {
	owner, gw   string // homes
	ownerID     [33]byte
	gwID        [33]byte
	net         *vtest.Net
	proof, hdrs string
	dir         string
}

// newHome makes a home with the command and gives it a sheet of record
// stamps proven at height, through sheet add.
func newHome(t *testing.T, dir string, height uint32, roots map[uint32]string) [33]byte {
	t.Helper()
	h, err := initHome(dir)
	if err != nil {
		t.Fatal(err)
	}
	lock, err := h.stampLock(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	id := h.id
	h.Close()
	sheet := vtest.Sheet(lock, 16, height)
	beef, err := sheet.AtomicBEEF(false)
	if err != nil {
		t.Fatal(err)
	}
	roots[height] = sheet.TxID().String()
	hdrs := filepath.Join(filepath.Dir(dir), filepath.Base(dir)+".headers")
	if err := os.WriteFile(hdrs, []byte(fmt.Sprintf("%d %s\n", height, sheet.TxID())), 0o600); err != nil {
		t.Fatal(err)
	}
	in := filepath.Join(filepath.Dir(dir), filepath.Base(dir)+".sheet")
	if err := os.WriteFile(in, []byte(hex.EncodeToString(beef)), 0o600); err != nil {
		t.Fatal(err)
	}
	run(t, 0, "sheet", "add", "-home", dir, "-in", in, "-headers", hdrs)
	return id
}

func newWorld(t *testing.T) *world {
	t.Helper()
	dir := t.TempDir()
	w := &world{dir: dir, owner: filepath.Join(dir, "owner"), gw: filepath.Join(dir, "gw")}
	roots := map[uint32]string{}
	w.ownerID = newHome(t, w.owner, 201, roots)
	w.gwID = newHome(t, w.gw, 202, roots)
	// The network is owned by the owner's home identity.
	h, err := openHome(w.owner, false)
	if err != nil {
		t.Fatal(err)
	}
	w.net = vtest.NewNet(t, &vtest.Party{W: h.w, ID: h.id}, 1, 100)
	h.Close()
	roots[w.net.Height] = w.net.Sheet.TxID().String()
	w.proof, w.hdrs = filepath.Join(dir, "net.proof"), filepath.Join(dir, "headers")
	var lines strings.Builder
	for h, r := range roots {
		fmt.Fprintf(&lines, "%d %s\n", h, r)
	}
	for name, data := range map[string][]byte{w.proof: w.net.Proof, w.hdrs: []byte(lines.String())} {
		if err := os.WriteFile(name, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return w
}

// network are the flags that name the world's network, with no host.
func (w *world) network() []string {
	return []string{"-topic", w.net.Topic, "-topic-proof", w.proof, "-headers", w.hdrs}
}

// run runs the command and wants an exit code; it returns both outputs.
func run(t *testing.T, want int, args ...string) (string, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	if got := Run(context.Background(), args, &out, &errOut); got != want {
		t.Fatalf("bvpc %s: exit %d, want %d\n%s%s", strings.Join(args, " "), got, want, out.String(), errOut.String())
	}
	return out.String(), errOut.String()
}

// TestOffline signs records to files with no host and verifies them in the
// order a holder would receive them: each good one is taken, and each bad
// case is refused by its own reason.
func TestOffline(t *testing.T) {
	w := newWorld(t)
	f := func(name string) string { return filepath.Join(w.dir, name) }
	gw := hex.EncodeToString(w.gwID[:])
	nw := w.network()
	run(t, 0, append([]string{"network", "create", "-home", w.owner, "-out", f("network"),
		"-group-hall", "bvpc_abcdefghij", "-group-origin", strings.Repeat("ab", 36), "-group-id", strings.Repeat("cd", 16)}, nw...)...)
	run(t, 0, append([]string{"grant", "-home", w.owner, "-out", f("grant"), "-member", gw, "-prefix", "2001:db8:a::/48,64", "-as", "64512", "-site", "a"}, nw...)...)
	out, _ := run(t, 0, append([]string{"route", "publish", "-home", w.gw, "-out", f("route"), "-prefix", "2001:db8:a:1::/64",
		"-locator", "[2001:db8:ffff::a]:8750", "-site", "a"}, nw...)...)
	if !strings.Contains(out, "sequence 1") || !strings.Contains(out, "15 stamps left") {
		t.Fatalf("route publish said: %s", out)
	}
	// The same command again is the reissue: the next sequence, on the
	// next stamp.
	out, _ = run(t, 0, append([]string{"route", "publish", "-home", w.gw, "-out", f("route2"), "-prefix", "2001:db8:a:1::/64",
		"-locator", "[2001:db8:ffff::a]:8750", "-site", "a"}, nw...)...)
	if !strings.Contains(out, "sequence 2") || !strings.Contains(out, "14 stamps left") {
		t.Fatalf("the reissue said: %s", out)
	}
	// A gateway's home is not the owner's: it signs no grant.
	_, errOut := run(t, 1, append([]string{"grant", "-home", w.gw, "-out", f("x"), "-member", gw, "-prefix", "2001:db8:a::/48"}, nw...)...)
	if !strings.Contains(errOut, "not the network's owner") {
		t.Fatalf("a grant by a gateway: %s", errOut)
	}
	// Neither a host nor a file: nothing is signed and no stamp is used.
	run(t, 1, append([]string{"grant", "-home", w.owner, "-member", gw, "-prefix", "2001:db8:a::/48"}, nw...)...)
	// A route outside the grant, a lower sequence, and a different record
	// under a sequence held.
	run(t, 0, append([]string{"route", "publish", "-home", w.gw, "-out", f("outside"), "-prefix", "2001:db8:b:1::/64",
		"-locator", "[2001:db8:ffff::a]:8750"}, nw...)...)
	run(t, 0, append([]string{"grant", "-home", w.owner, "-out", f("grant-low"), "-sequence", "1", "-member", gw, "-prefix", "2001:db8:c::/48"}, nw...)...)

	out, _ = run(t, 0, append([]string{"verify", "-in", f("network"), "-in", f("grant"), "-in", f("route"), "-in", f("route2")}, nw...)...)
	if strings.Count(out, "good ") != 4 || strings.Contains(out, "waiting") {
		t.Fatalf("verify said: %s", out)
	}
	// A route before any grant to its gateway is refused for now.
	if out, _ = run(t, 1, append([]string{"verify", "-in", f("route")}, nw...)...); !strings.Contains(out, "no_authority (not yet") {
		t.Fatalf("a route alone: %s", out)
	}

	// The bad cases of the module, each refused under its reason.
	stranger := vtest.NewParty(t, 0x31, 203)
	owner := ownerParty(t, w)
	forged := owner.Envelope(t, vtest.Grant(w.net.ID, w.gwID, "2001:db8:a::/48", 64, 9, uint64(time.Now().Add(time.Hour).Unix())))
	forged[len(forged)-1] ^= 1
	hdrs, _ := os.ReadFile(w.hdrs)
	if err := os.WriteFile(w.hdrs, append(hdrs, []byte(fmt.Sprintf("%d %s\n", stranger.Height, stranger.Sheet.TxID()))...), 0o600); err != nil {
		t.Fatal(err)
	}
	later := uint64(time.Now().Add(time.Hour).Unix())
	for name, data := range map[string][]byte{
		"forged":   owner.CarryOn(t, forged, 15),
		"stranger": stranger.Carry(t, vtest.Grant(w.net.ID, w.gwID, "2001:db8:a::/48", 64, 9, later)),
		"other":    owner.CarryOn(t, owner.Envelope(t, vtest.Grant([32]byte{9}, w.gwID, "2001:db8:a::/48", 64, 9, later)), 14),
	} {
		if err := os.WriteFile(f(name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(f("junk"), []byte("not a carrier"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, errOut = run(t, 1, append([]string{"verify", "-in", f("network"), "-in", f("grant"), "-in", f("route2"),
		"-in", f("forged"), "-in", f("stranger"), "-in", f("route"), "-in", f("grant-low"), "-in", f("outside"), "-in", f("other"), "-in", f("junk")}, nw...)...)
	for file, reason := range map[string]string{"forged": vrec.ReasonSignature, "stranger": vrec.ReasonSigner, "route": vrec.ReasonSequence,
		"grant-low": vrec.ReasonDifferent, "outside": vrec.ReasonAuthority, "other": vrec.ReasonNetwork, "junk": "stamp_decode"} {
		if want := fmt.Sprintf("refused %s: %s:", f(file), reason); !strings.Contains(out, want) {
			t.Errorf("verify lacks %q in:\n%s", want, out)
		}
	}
	if strings.Count(out, "good ") != 3 || !strings.Contains(errOut, "7 refused") {
		t.Fatalf("verify said:\n%s%s", out, errOut)
	}
	// Headers that do not hold the sheet's block: refused, not taken.
	if err := os.WriteFile(f("empty.headers"), []byte(fmt.Sprintf("%d %s\n", w.net.Height, w.net.Sheet.TxID())), 0o600); err != nil {
		t.Fatal(err)
	}
	out, _ = run(t, 1, "verify", "-topic", w.net.Topic, "-topic-proof", w.proof, "-headers", f("empty.headers"), "-in", f("network"))
	if !strings.Contains(out, "refused "+f("network")+": stamp_") {
		t.Fatalf("with headers that lack the block: %s", out)
	}
}

// ownerParty is the owner's home as a party that signs outside the
// command, on the stamps the command has not reached.
func ownerParty(t *testing.T, w *world) *vtest.Party {
	t.Helper()
	h, err := openHome(w.owner, false)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	sheet, err := h.st.Sheets[0].transaction()
	if err != nil {
		t.Fatal(err)
	}
	return &vtest.Party{W: h.w, ID: h.id, Sheet: sheet, Height: h.st.Sheets[0].Height}
}

func TestHome(t *testing.T) {
	w := newWorld(t)
	h, err := openHome(w.owner, false)
	if err != nil {
		t.Fatal(err)
	}
	// One process at a time.
	if _, err := openHome(w.owner, false); err == nil {
		t.Fatal("a home opened twice")
	}
	if h.stampsLeft() != 16 {
		t.Fatalf("%d stamps left", h.stampsLeft())
	}
	seen := map[uint32]bool{}
	for range 16 {
		_, vout, err := h.takeStamp()
		if err != nil || seen[vout] {
			t.Fatalf("stamp %d: %v", vout, err)
		}
		seen[vout] = true
	}
	if _, _, err := h.takeStamp(); !errors.Is(err, errNoStamp) {
		t.Fatalf("a seventeenth stamp: %v", err)
	}
	if err := h.keepSequence("k", 5); err != nil {
		t.Fatal(err)
	}
	_ = h.keepSequence("k", 3)
	h.Close()
	// What was used and signed is on disk.
	if h, err = openHome(w.owner, false); err != nil || h.stampsLeft() != 0 || h.st.Sequences["k"] != 5 {
		t.Fatalf("reopened: %v", err)
	}
	h.Close()
	// A home that others can read, and one inside a repository.
	if err := os.Chmod(w.gw, 0o755); err != nil { //nolint:gosec // the test's point
		t.Fatal(err)
	}
	if _, err := openHome(w.gw, false); !errors.Is(err, errHome) {
		t.Fatalf("a home of mode 0755: %v", err)
	}
	repo := filepath.Join(w.dir, "repo")
	if err := os.MkdirAll(filepath.Join(repo, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := initHome(filepath.Join(repo, "home")); !errors.Is(err, errHome) {
		t.Fatalf("a home inside a repository: %v", err)
	}
	// The same sheet twice, and a sheet of another identity's stamps.
	run(t, 1, "sheet", "add", "-home", w.owner, "-in", w.owner+".sheet", "-headers", w.owner+".headers")
	if err := os.Chmod(w.gw, 0o700); err != nil {
		t.Fatal(err)
	}
	_, errOut := run(t, 1, "sheet", "add", "-home", w.gw, "-in", w.owner+".sheet", "-headers", w.owner+".headers")
	if !strings.Contains(errOut, "not a record stamp of this home's identity") {
		t.Fatalf("another identity's sheet: %s", errOut)
	}
	// No output names a private key.
	out, _ := run(t, 0, "home", "show", "-home", w.owner)
	raw, _ := os.ReadFile(filepath.Join(w.owner, identityFile))
	var idf struct {
		WIF string `json:"wif"`
	}
	if err := json.Unmarshal(raw, &idf); err != nil || idf.WIF == "" || strings.Contains(out, idf.WIF) {
		t.Fatalf("home show: %v", err)
	}
}

// TestSheetMint mints a sheet of record stamps on a local chain from the
// home's coin, and signs a record on one of its stamps that the postage
// check passes against that chain's headers.
func TestSheetMint(t *testing.T) {
	chain := testchain.New(0)
	srv := httptest.NewServer(chain)
	defer srv.Close()
	dir := filepath.Join(t.TempDir(), "home")
	run(t, 0, "home", "init", "-home", dir)
	h, err := openHome(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	rpc, asset := &nodeapi.RPC{URL: srv.URL + "/rpc", ID: "t"}, &nodeapi.Asset{Base: srv.URL}
	if _, _, err := bwallet.FundFromCoinbase(ctx, h.w.Signer(), h.w.Pool, rpc, asset, 101, 0); err != nil {
		t.Fatal(err)
	}
	h.Close()
	// The chain mines what it is sent while the command waits.
	done := make(chan struct{})
	go func() {
		for {
			select {
			case <-done:
				return
			case <-time.After(20 * time.Millisecond):
				chain.Mine()
			}
		}
	}()
	out, errOut := run(t, 0, "sheet", "mint", "-home", dir, "-asset", srv.URL, "-settle", "rpc:"+srv.URL+"/rpc", "-stamps", "8", "-sat", "2", "-headers", srv.URL)
	close(done)
	if !strings.Contains(out, "8 stamps of 2 sat") || !strings.Contains(out, "8 record stamps left") {
		t.Fatalf("sheet mint said: %s%s", out, errOut)
	}
	topic := postage.TopicName([32]byte{7}, 1)
	carrier := filepath.Join(filepath.Dir(dir), "grant")
	run(t, 0, "grant", "-home", dir, "-topic", topic, "-out", carrier, "-member", hex.EncodeToString(vtestKeySlice(0x21)), "-prefix", "2001:db8:a::/48")
	proof, _ := os.ReadFile(carrier)
	stamp, code, why := (&postage.Verifier{Headers: chain, Policy: postage.Policy{MinValue: 2}, MaxBytes: vrec.MaxProof}).Check(ctx, proof, vrec.Profile())
	if code != verify.Verified || stamp.Value != 2 {
		t.Fatalf("the record's stamp: %s %s", code, why)
	}
	if out, _ = run(t, 0, "home", "show", "-home", dir); !strings.Contains(out, "7 record stamps left") {
		t.Fatalf("home show: %s", out)
	}
}

func TestUsage(t *testing.T) {
	run(t, 2)
	run(t, 2, "nonsense")
	run(t, 2, "show")
	run(t, 2, "grant", "-topic", "tm_plain")
	run(t, 2, "verify", "-topic", postage.TopicName([32]byte{7}, 1))
	run(t, 0, "grant", "-h")
}
