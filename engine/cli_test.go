package engine_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/lightwebinc/overlay-engine/pkg/hosttest"

	"github.com/lightwebinc/bvpc/engine"
	"github.com/lightwebinc/bvpc/internal/vcli"
	"github.com/lightwebinc/bvpc/internal/vtest"
	"github.com/lightwebinc/bvpc/vrec"
)

// bvpc runs the command and wants an exit code.
func bvpc(t *testing.T, want int, args ...string) (string, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	if got := vcli.Run(context.Background(), args, &out, &errOut); got != want {
		t.Fatalf("bvpc %s: exit %d, want %d\n%s%s", strings.Join(args, " "), got, want, out.String(), errOut.String())
	}
	return out.String(), errOut.String()
}

// cliHome is a home the command made, with a sheet of record stamps.
type cliHome struct {
	dir   string
	id    string // the identity key, hex
	sheet []byte // the sheet as BEEF, hex
}

var (
	identityLine = regexp.MustCompile(`identity ([0-9a-f]{66})`)
	lockLine     = regexp.MustCompile(`record stamp lock: ([0-9a-f]+)`)
)

// newCLIHome makes a home with the command and a sheet of record stamps
// for it, proven at height.
func newCLIHome(t *testing.T, dir string, height uint32, roots map[uint32]chainhash.Hash) *cliHome {
	t.Helper()
	bvpc(t, 0, "home", "init", "-home", dir)
	out, _ := bvpc(t, 0, "home", "show", "-home", dir)
	id, lock := identityLine.FindStringSubmatch(out), lockLine.FindStringSubmatch(out)
	if id == nil || lock == nil {
		t.Fatalf("home show said: %s", out)
	}
	lb, _ := hex.DecodeString(lock[1])
	ls := script.Script(lb)
	sheet := vtest.Sheet(&ls, 16, height)
	beef, err := sheet.AtomicBEEF(false)
	if err != nil {
		t.Fatal(err)
	}
	roots[height] = *sheet.TxID()
	return &cliHome{dir: dir, id: id[1], sheet: []byte(hex.EncodeToString(beef))}
}

// party is a test home's identity as a wallet, to mint the network's
// ownership proof with: the test reads the made-up key of a home it made.
func (h *cliHome) party(t *testing.T) *vtest.Party {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(h.dir, "identity.json"))
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		WIF string `json:"wif"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	k, err := ec.PrivateKeyFromWif(f.WIF)
	if err != nil {
		t.Fatal(err)
	}
	w, err := wallet.NewCompletedProtoWallet(k)
	if err != nil {
		t.Fatal(err)
	}
	p := &vtest.Party{W: w}
	copy(p.ID[:], k.PubKey().Compressed())
	return p
}

// TestCommand builds a network of two gateways from nothing with the
// command alone, against two overlay hosts: create the network, grant two
// gateways, publish two routes, show, verify, export, withdraw a route,
// show again.
func TestCommand(t *testing.T) {
	dir := t.TempDir()
	roots := map[uint32]chainhash.Hash{}
	owner := newCLIHome(t, filepath.Join(dir, "owner"), 201, roots)
	gwA := newCLIHome(t, filepath.Join(dir, "gw-a"), 202, roots)
	gwB := newCLIHome(t, filepath.Join(dir, "gw-b"), 203, roots)
	net := vtest.NewNet(t, owner.party(t), 1, 100)
	roots[net.Height] = *net.Sheet.TxID()
	hdrs := hosttest.NewHeaders(t, 300, roots)
	proof := filepath.Join(dir, "net.proof")
	if err := os.WriteFile(proof, net.Proof, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, h := range []*cliHome{owner, gwA, gwB} {
		in := h.dir + ".sheet"
		if err := os.WriteFile(in, h.sheet, 0o600); err != nil {
			t.Fatal(err)
		}
		bvpc(t, 0, "sheet", "add", "-home", h.dir, "-in", in, "-headers", hdrs.URL())
	}
	host := func() *hosttest.Host {
		return hosttest.New(t, hosttest.Options{Modules: []string{engine.Name}, Headers: hdrs, Settings: map[string]string{
			"OVERLAY_TOPICS": vrec.CarryName(net.ID), "BVPC_NETWORKS": net.Topic + "=" + proof, "BVPC_STATE_DIR": t.TempDir()}})
	}
	a, b := host(), host()
	base := []string{"-topic", net.Topic, "-topic-proof", proof, "-headers", hdrs.URL()}
	both := append(append([]string{}, base...), "-host", a.URL(), "-host", b.URL())
	onlyA := append(append([]string{}, base...), "-host", a.URL())
	with := func(nw []string, args ...string) []string { return append(args, nw...) }

	out, _ := bvpc(t, 0, with(both, "network", "create", "-home", owner.dir, "-group-hall", "bvpc_abcdefghij",
		"-group-origin", strings.Repeat("ab", 36), "-group-id", strings.Repeat("cd", 16))...)
	if strings.Count(out, ": taken") != 2 {
		t.Fatalf("network create said: %s", out)
	}
	bvpc(t, 0, with(both, "grant", "-home", owner.dir, "-member", gwA.id, "-prefix", "2001:db8:a::/48,64", "-as", "64512", "-site", "a")...)
	bvpc(t, 0, with(both, "grant", "-home", owner.dir, "-member", gwB.id, "-prefix", "2001:db8:b::/48,64", "-site", "b")...)
	// A gateway signs no grant, and a route outside its grant is refused
	// before a stamp is used.
	_, errOut := bvpc(t, 1, with(both, "grant", "-home", gwA.dir, "-member", gwA.id, "-prefix", "2001:db8:c::/48")...)
	if !strings.Contains(errOut, vrec.ReasonSigner) {
		t.Fatalf("a grant by a gateway: %s", errOut)
	}
	_, errOut = bvpc(t, 1, with(both, "route", "publish", "-home", gwA.dir, "-prefix", "2001:db8:b:1::/64", "-locator", "[2001:db8:ffff::a]:8750")...)
	if !strings.Contains(errOut, "a holder would refuse this route") {
		t.Fatalf("a route outside its grant: %s", errOut)
	}
	out, _ = bvpc(t, 0, with(both, "route", "publish", "-home", gwA.dir, "-prefix", "2001:db8:a:1::/64", "-locator", "[2001:db8:ffff::a]:8750", "-site", "a")...)
	if !strings.Contains(out, "sequence 1") || !strings.Contains(out, "15 stamps left") {
		t.Fatalf("route publish said: %s", out)
	}
	bvpc(t, 0, with(both, "route", "publish", "-home", gwB.dir, "-prefix", "2001:db8:b:1::/64", "-locator", "[2001:db8:ffff::b]:8750,1,3", "-site", "b")...)
	// A timer's run before half the route's life: nothing is issued.
	if out, _ = bvpc(t, 0, with(both, "route", "publish", "-renew", "-home", gwB.dir, "-prefix", "2001:db8:b:1::/64", "-locator", "[2001:db8:ffff::b]:8750,1,3", "-site", "b")...); !strings.Contains(out, "nothing issued") {
		t.Fatalf("-renew said: %s", out)
	}

	out, _ = bvpc(t, 0, with(both, "show")...)
	for _, want := range []string{"in force (5):", "network record: sequence 1", "grant to " + gwA.id + ": member, AS 64512", "grant to " + gwB.id + ": member, no AS number",
		"route of " + gwA.id + " by its grant", "2001:db8:b:1::/64 at [2001:db8:ffff::b]:8750 (priority 1, weight 3)",
		"routes waiting for their authority (0):", "withdrawn (0):", "differences between hosts (0):", a.URL() + ": 5 records", b.URL() + ": 5 records"} {
		if !strings.Contains(out, want) {
			t.Fatalf("show lacks %q:\n%s", want, out)
		}
	}
	if out, _ = bvpc(t, 0, with(both, "verify")...); strings.Count(out, "good ") != 2 || !strings.Contains(out, "5 records, each checked") {
		t.Fatalf("verify said: %s", out)
	}

	// Peering: a clash with this network's own granted prefixes is refused.
	peer := strings.Repeat("7e", 32)
	_, errOut = bvpc(t, 1, with(both, "peer", "-home", owner.dir, "-peer", peer, "-import", "2001:db8:a:8000::/49", "-border", gwB.id)...)
	if !strings.Contains(errOut, "the prefixes clash") || !strings.Contains(errOut, "2001:db8:a::/48") {
		t.Fatalf("a clashing peering: %s", errOut)
	}
	out, errOut = bvpc(t, 0, with(both, "peer", "-home", owner.dir, "-peer", peer, "-import", "2001:db8:e::/48,64", "-border", gwB.id)...)
	if !strings.Contains(out, "peering with "+peer) || !strings.Contains(errOut, "holds no grant in force with the role border") {
		t.Fatalf("peer said: %s%s", out, errOut)
	}

	// The exports.
	static, slurmFile := filepath.Join(dir, "static"), filepath.Join(dir, "slurm.json")
	_, errOut = bvpc(t, 1, with(both, "export", "static", "-home", gwA.dir, "-out", static)...)
	if !strings.Contains(errOut, "not the network's owner") {
		t.Fatalf("a static file by a gateway: %s", errOut)
	}
	if out, _ = bvpc(t, 0, with(both, "export", "static", "-home", owner.dir, "-out", static)...); !strings.Contains(out, "sequence 1, 2 grants, 2 routes") {
		t.Fatalf("export static said: %s", out)
	}
	bgwVerify(t, dir, static, net, proof, roots)
	_, errOut = bvpc(t, 0, with(both, "export", "assertions", "-out", slurmFile)...)
	if !strings.Contains(errOut, "not exported: grant to "+gwB.id) {
		t.Fatalf("export assertions said: %s", errOut)
	}
	var s struct {
		Assertions struct {
			Prefix []struct {
				ASN    uint32 `json:"asn"`
				Prefix string `json:"prefix"`
				Max    int    `json:"maxPrefixLength"`
			} `json:"prefixAssertions"`
		} `json:"locallyAddedAssertions"`
	}
	raw, _ := os.ReadFile(slurmFile)
	if err := json.Unmarshal(raw, &s); err != nil || len(s.Assertions.Prefix) != 1 || s.Assertions.Prefix[0].ASN != 64512 ||
		s.Assertions.Prefix[0].Prefix != "2001:db8:a::/48" || s.Assertions.Prefix[0].Max != 64 {
		t.Fatalf("the assertion file: %s (%v)", raw, err)
	}

	// Host A alone is given gateway B's next route record: show names the
	// difference, and the view is the newer record.
	bvpc(t, 0, with(onlyA, "route", "publish", "-home", gwB.dir, "-out", filepath.Join(dir, "b2.carrier"), "-prefix", "2001:db8:b:2::/64", "-locator", "[2001:db8:ffff::b]:8750", "-site", "b")...)
	out, _ = bvpc(t, 0, with(both, "show")...)
	if !strings.Contains(out, "differences between hosts (1):") || !strings.Contains(out, b.URL()+" holds the route of "+gwB.id+" at sequence 1, another host at 2") ||
		!strings.Contains(out, "2001:db8:b:2::/64 at") {
		t.Fatalf("show with one host behind:\n%s", out)
	}

	// Withdraw gateway A's route and its grant.
	if out, _ = bvpc(t, 0, with(both, "route", "withdraw", "-home", gwA.dir)...); !strings.Contains(out, "withdrawn by "+gwA.id+", sequence 2") {
		t.Fatalf("route withdraw said: %s", out)
	}
	out, _ = bvpc(t, 0, with(both, "show")...)
	if !strings.Contains(out, "in force (5):") || !strings.Contains(out, "withdrawn (1):\n  route of "+gwA.id+", sequence 2") || strings.Contains(out, "2001:db8:a:1::/64 at") {
		t.Fatalf("show after the withdrawal:\n%s", out)
	}
	if out, _ = bvpc(t, 0, with(both, "route", "withdraw", "-home", gwA.dir)...); !strings.Contains(out, "already withdrawn") {
		t.Fatalf("a second withdrawal said: %s", out)
	}
	bvpc(t, 0, with(both, "grant", "withdraw", "-home", owner.dir, "-member", gwA.id)...)
	if out, _ = bvpc(t, 0, with(both, "export", "assertions")...); !strings.Contains(out, `"prefixAssertions": []`) {
		t.Fatalf("the assertions after the grant's withdrawal: %s", out)
	}
	// The gateway publishes again after its grant is gone: the route is
	// taken and waits.
	if _, errOut = bvpc(t, 0, with(both, "route", "publish", "-home", gwA.dir, "-prefix", "2001:db8:a:1::/64", "-locator", "[2001:db8:ffff::a]:8750")...); !strings.Contains(errOut, "it waits until they do") {
		t.Fatalf("a route with its grant withdrawn: %s", errOut)
	}
	if out, _ = bvpc(t, 0, with(both, "show")...); !strings.Contains(out, "routes waiting for their authority (1):") {
		t.Fatalf("show with a waiting route:\n%s", out)
	}
	// A host that is behind another fails verify, until it is sent the
	// record it lacks.
	if out, _ = bvpc(t, 1, with(both, "verify")...); !strings.Contains(out, "behind "+b.URL()+" holds the route of "+gwB.id+" at sequence 1, another host at 2") {
		t.Fatalf("verify with a host behind said: %s", out)
	}
	if out, _ = bvpc(t, 0, "submit", "-topic", net.Topic, "-in", filepath.Join(dir, "b2.carrier"), "-host", b.URL()); !strings.Contains(out, ": taken") {
		t.Fatalf("submit said: %s", out)
	}
	// Withdrawals and a waiting route are not refusals: both hosts
	// verify.
	if out, _ = bvpc(t, 0, with(both, "verify")...); strings.Count(out, "good ") != 2 {
		t.Fatalf("verify after the withdrawals said: %s", out)
	}
}

// TestPeering peers two networks with the command alone, against two
// overlay hosts that carry both: a border gateway's route for the peer's
// prefix is signed only inside this network's import list and the peer's
// export list, which the command reads from the peer's own peering record
// through the lookup. A peer that exports nothing is reached nowhere.
func TestPeering(t *testing.T) {
	dir := t.TempDir()
	roots := map[uint32]chainhash.Hash{}
	ownerX := newCLIHome(t, filepath.Join(dir, "owner-x"), 201, roots)
	ownerY := newCLIHome(t, filepath.Join(dir, "owner-y"), 202, roots)
	gw := newCLIHome(t, filepath.Join(dir, "gw"), 203, roots)
	netX, netY := vtest.NewNet(t, ownerX.party(t), 1, 100), vtest.NewNet(t, ownerY.party(t), 1, 101)
	roots[netX.Height], roots[netY.Height] = *netX.Sheet.TxID(), *netY.Sheet.TxID()
	hdrs := hosttest.NewHeaders(t, 300, roots)
	proofX, proofY := filepath.Join(dir, "x.proof"), filepath.Join(dir, "y.proof")
	for path, b := range map[string][]byte{proofX: netX.Proof, proofY: netY.Proof} {
		if err := os.WriteFile(path, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, h := range []*cliHome{ownerX, ownerY, gw} {
		in := h.dir + ".sheet"
		if err := os.WriteFile(in, h.sheet, 0o600); err != nil {
			t.Fatal(err)
		}
		bvpc(t, 0, "sheet", "add", "-home", h.dir, "-in", in, "-headers", hdrs.URL())
	}
	host := func() *hosttest.Host {
		return hosttest.New(t, hosttest.Options{Modules: []string{engine.Name}, Headers: hdrs, Settings: map[string]string{
			"OVERLAY_TOPICS": vrec.CarryName(netX.ID) + "," + vrec.CarryName(netY.ID),
			"BVPC_NETWORKS":  netX.Topic + "=" + proofX + "," + netY.Topic + "=" + proofY, "BVPC_STATE_DIR": t.TempDir()}})
	}
	a, b := host(), host()
	hosts := []string{"-host", a.URL(), "-host", b.URL()}
	x := append([]string{"-topic", netX.Topic, "-topic-proof", proofX, "-headers", hdrs.URL()}, hosts...)
	y := append([]string{"-topic", netY.Topic, "-topic-proof", proofY, "-headers", hdrs.URL()}, hosts...)
	with := func(nw []string, args ...string) []string { return append(args, nw...) }
	left := func() string {
		t.Helper()
		out, _ := bvpc(t, 0, "home", "show", "-home", gw.dir)
		return regexp.MustCompile(`\d+ record stamps left`).FindString(out)
	}

	bvpc(t, 0, with(x, "grant", "-home", ownerX.dir, "-member", gw.id, "-prefix", "2001:db8:a::/48,64", "-role", "border", "-site", "edge")...)
	_, errOut := bvpc(t, 0, with(x, "peer", "-home", ownerX.dir, "-peer", netY.Topic, "-import", "2001:db8:b::/48,64", "-export", "2001:db8:a::/48,64", "-export", "2001:db8:f::/48", "-border", gw.id)...)
	if !strings.Contains(errOut, "the exported prefix 2001:db8:f::/48 lies inside no grant in force") || strings.Contains(errOut, "2001:db8:a::/48 lies") {
		t.Fatalf("peer said: %s", errOut)
	}
	if out, _ := bvpc(t, 0, with(x, "show")...); !strings.Contains(out, "exports 2001:db8:a::/48 (to /64), 2001:db8:f::/48 (to /48)") ||
		!strings.Contains(out, "border, no AS number, site \"edge\"") {
		t.Fatalf("show:\n%s", out)
	}
	route := func(prefix string, more ...string) []string {
		return with(x, append([]string{"route", "publish", "-home", gw.dir, "-prefix", prefix, "-locator", "[2001:db8:ffff::b]:8750",
			"-peer", netY.Topic}, more...)...)
	}
	peerProof := []string{"-peer-topic-proof", proofY}
	// The peer's record is checked against the peer's own proof, so the
	// command asks for it.
	if _, errOut = bvpc(t, 2, route("2001:db8:b:1::/64")...); !strings.Contains(errOut, "-peer-topic-proof is required") {
		t.Fatalf("a route by peering with no proof of the peer: %s", errOut)
	}
	if _, errOut = bvpc(t, 1, route("2001:db8:b:1::/64", "-peer-topic-proof", proofX)...); !strings.Contains(errOut, "the peer's peering record") {
		t.Fatalf("a route by peering with another network's proof: %s", errOut)
	}
	before := left()
	// The peer has signed nothing yet: the route is taken and waits.
	if _, errOut = bvpc(t, 0, route("2001:db8:b:1::/64", peerProof...)...); !strings.Contains(errOut, "it waits until they do") {
		t.Fatalf("a route before the peer's record: %s", errOut)
	}
	if out, _ := bvpc(t, 0, with(x, "show")...); !strings.Contains(out, "routes waiting for their authority (1):") || !strings.Contains(out, "site \"edge\"") {
		t.Fatalf("show with the route waiting:\n%s", out)
	}
	// The peer names the border and exports nothing: closed by default.
	peerY := func(exports ...string) string {
		t.Helper()
		args := []string{"peer", "-home", ownerY.dir, "-peer", netX.Topic, "-import", "2001:db8:a::/48,64", "-border", gw.id}
		for _, e := range exports {
			args = append(args, "-export", e)
		}
		_, errOut := bvpc(t, 0, with(y, args...)...)
		return errOut
	}
	if errOut = peerY(); !strings.Contains(errOut, "no -export: the record opens nothing") {
		t.Fatalf("a peering with no export list said: %s", errOut)
	}
	if out, _ := bvpc(t, 0, with(y, "show")...); !strings.Contains(out, "exports nothing") {
		t.Fatalf("show of the peer:\n%s", out)
	}
	before = left()
	refusedRoute := func(name, want string, args []string) {
		t.Helper()
		if _, errOut := bvpc(t, 1, args...); !strings.Contains(errOut, "a holder would refuse this route") || !strings.Contains(errOut, want) {
			t.Fatalf("%s: %s", name, errOut)
		}
		if got := left(); got != before {
			t.Fatalf("%s: a refused route used a stamp: %s, was %s", name, got, before)
		}
	}
	refusedRoute("the peer exports nothing", "does not export", route("2001:db8:b:1::/64", peerProof...))
	// The route that waited is not in force either: the hosts hold both
	// records now, and the peer's opens nothing.
	if out, _ := bvpc(t, 0, with(x, "show")...); !strings.Contains(out, "routes waiting for their authority (1):") {
		t.Fatalf("show with the peer closed:\n%s", out)
	}
	// The peer opens half of its prefix.
	peerY("2001:db8:b:8000::/49,64")
	refusedRoute("outside the export list", "2001:db8:b:1::/64 is not in the export list", route("2001:db8:b:1::/64", peerProof...))
	// The peer opens the prefix: the route is signed, in its grant's site.
	peerY("2001:db8:b::/48,64")
	refusedRoute("outside the import list", "is not in the import list", route("2001:db8:c:1::/64", peerProof...))
	refusedRoute("another site", "names the site \"other\"", route("2001:db8:b:1::/64", append(peerProof, "-site", "other")...))
	out, errOut := bvpc(t, 0, route("2001:db8:b:1::/64", append(peerProof, "-peer-host", a.URL())...)...)
	if strings.Contains(errOut, "waits") || strings.Count(out, ": taken") != 2 {
		t.Fatalf("a route inside both lists said: %s%s", out, errOut)
	}
	// The peer withdraws: the next route waits again.
	bvpc(t, 0, with(y, "peer", "withdraw", "-home", ownerY.dir, "-peer", netX.Topic)...)
	if _, errOut = bvpc(t, 0, route("2001:db8:b:1::/64", peerProof...)...); !strings.Contains(errOut, "it waits until they do") {
		t.Fatalf("a route after the peer withdrew: %s", errOut)
	}
}

// bgwVerify runs bgateway's own bgw-site grants verify on an exported
// static file, when BVPC_BGW_SITE names the binary (tools/bgw-verify.sh
// builds it and runs this test).
func bgwVerify(t *testing.T, dir, static string, net *vtest.Net, proof string, roots map[uint32]chainhash.Hash) {
	t.Helper()
	bin := os.Getenv("BVPC_BGW_SITE")
	if bin == "" {
		t.Log("BVPC_BGW_SITE is not set: bgw-site grants verify was not run")
		return
	}
	var lines strings.Builder
	for h, r := range roots {
		fmt.Fprintf(&lines, "%d %s\n", h, r)
	}
	hdrs := filepath.Join(dir, "headers.txt")
	if err := os.WriteFile(hdrs, []byte(lines.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "grants", "verify", "-in", static, "-topic", net.Topic, "-topic-proof", proof, "-headers", hdrs) //nolint:gosec // the test's own binary
	out, err := cmd.CombinedOutput()
	t.Logf("bgw-site grants verify: %s", out)
	if err != nil || !bytes.HasPrefix(out, []byte("good: signed by the owner")) || !bytes.Contains(out, []byte("sequence 1, 2 grants, 2 routes")) {
		t.Fatalf("bgw-site grants verify refused the exported file: %v\n%s", err, out)
	}
	// A file bgw-site must refuse, so that "good" above means something:
	// the same file with one byte of its table changed.
	raw, _ := os.ReadFile(static)
	raw[len(raw)/2] ^= 1
	bad := static + ".bad"
	if err := os.WriteFile(bad, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	cmd = exec.Command(bin, "grants", "verify", "-in", bad, "-topic", net.Topic, "-topic-proof", proof, "-headers", hdrs) //nolint:gosec // the test's own binary
	if out, err := cmd.CombinedOutput(); err == nil {
		t.Fatalf("bgw-site grants verify took a changed file: %s", out)
	}
}

// TestRouteBeforeGrant: a host defers a route record whose gateway it
// holds no grant for. The command says so, tries again a bounded number of
// times, and the route is taken once the owner's grant has arrived.
func TestRouteBeforeGrant(t *testing.T) {
	dir := t.TempDir()
	roots := map[uint32]chainhash.Hash{}
	owner := newCLIHome(t, filepath.Join(dir, "owner"), 201, roots)
	gw := newCLIHome(t, filepath.Join(dir, "gw"), 202, roots)
	net := vtest.NewNet(t, owner.party(t), 1, 100)
	roots[net.Height] = *net.Sheet.TxID()
	hdrs := hosttest.NewHeaders(t, 300, roots)
	proof := filepath.Join(dir, "net.proof")
	if err := os.WriteFile(proof, net.Proof, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, h := range []*cliHome{owner, gw} {
		if err := os.WriteFile(h.dir+".sheet", h.sheet, 0o600); err != nil {
			t.Fatal(err)
		}
		bvpc(t, 0, "sheet", "add", "-home", h.dir, "-in", h.dir+".sheet", "-headers", hdrs.URL())
	}
	var urls []string
	for range 2 {
		host := hosttest.New(t, hosttest.Options{Modules: []string{engine.Name}, Headers: hdrs, Settings: map[string]string{
			"OVERLAY_TOPICS": vrec.CarryName(net.ID), "BVPC_NETWORKS": net.Topic + "=" + proof, "BVPC_STATE_DIR": t.TempDir()}})
		urls = append(urls, host.URL())
	}
	base := []string{"-topic", net.Topic, "-topic-proof", proof, "-headers", hdrs.URL()}
	nw := append(append([]string{}, base...), "-host", urls[0], "-host", urls[1])
	route := append([]string{"route", "publish", "-home", gw.dir, "-prefix", "2001:db8:a:1::/64", "-locator", "[2001:db8:ffff::a]:8750"}, nw...)
	carrier := filepath.Join(dir, "grant.carrier")

	was := vcli.RetryWaits
	defer func() { vcli.RetryWaits = was }()
	vcli.RetryWaits = []time.Duration{10 * time.Millisecond, 10 * time.Millisecond}
	// No host holds a grant: the route is refused before a stamp is used.
	_, errOut := bvpc(t, 1, route...)
	if !strings.Contains(errOut, "no stamp is used") {
		t.Fatalf("a route with no grant said:\n%s", errOut)
	}
	if out, _ := bvpc(t, 0, "home", "show", "-home", gw.dir); !strings.Contains(out, "16 record stamps left") {
		t.Fatalf("a route with no grant used a stamp: %s", out)
	}
	// The grant is on the first host only. The second defers the route:
	// two tries more, then a plain failure that names it.
	bvpc(t, 0, append(append([]string{"grant", "-home", owner.dir, "-out", carrier, "-member", gw.id, "-prefix", "2001:db8:a::/48,64"}, base...), "-host", urls[0])...)
	out, errOut := bvpc(t, 1, route...)
	if !strings.Contains(out, urls[0]+": taken") || strings.Count(out, urls[1]+": the grant is not on this host yet; trying again") != 2 ||
		!strings.Contains(out, urls[1]+": not taken: the grant is still not on this host") ||
		!strings.Contains(errOut, "1 of 2 hosts did not take the record: "+urls[1]) || !strings.Contains(errOut, "bvpc submit -topic "+net.Topic+" -in "+gw.dir) {
		t.Fatalf("a route one host has no grant for said:\n%s%s", out, errOut)
	}
	// The grant comes while the command waits: the route is taken.
	vcli.RetryWaits = []time.Duration{time.Second, time.Second, 2 * time.Second, 4 * time.Second}
	var o lockedBuffer
	done := make(chan int, 1)
	go func() { done <- vcli.Run(context.Background(), route, &o, &o) }()
	// The grant is given only once the command has said it is waiting.
	for end := time.Now().Add(20 * time.Second); !strings.Contains(o.String(), "trying again"); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("the command never waited:\n%s", o.String())
		}
	}
	bvpc(t, 0, "submit", "-topic", net.Topic, "-in", carrier, "-host", urls[1])
	if code := <-done; code != 0 || strings.Count(o.String(), ": taken") != 2 {
		t.Fatalf("a route whose grant arrived while it waited: exit %d\n%s", code, o.String())
	}
	if out, _ = bvpc(t, 0, append([]string{"show"}, nw...)...); !strings.Contains(out, "in force (2):") || !strings.Contains(out, "conflicts (0):") {
		t.Fatalf("show:\n%s", out)
	}
	if out, _ = bvpc(t, 0, append([]string{"verify"}, nw...)...); strings.Count(out, "good ") != 2 {
		t.Fatalf("verify:\n%s", out)
	}
}

// lockedBuffer is a buffer a command writes while the test reads it.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}
