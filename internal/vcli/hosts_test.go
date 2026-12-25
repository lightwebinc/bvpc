package vcli

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lightwebinc/bvpc/internal/vtest"
	"github.com/lightwebinc/bvpc/vlook"
	"github.com/lightwebinc/bvpc/vrec"
)

// fakeHost is a made-up overlay host: it keeps every carrier it is sent
// and answers all of them to every question, judging nothing. The command
// must not believe it.
type fakeHost struct {
	mu     sync.Mutex
	proofs [][]byte
	// incomplete makes every answer say there is more and give no cursor.
	incomplete bool
	// refuse, while above zero, answers that many submissions with status
	// and body.
	refuse int
	status int
	body   string
	url    string
}

func (h *fakeHost) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.mu.Lock()
	defer h.mu.Unlock()
	body, _ := io.ReadAll(r.Body)
	if r.URL.Path == "/submit" {
		if h.refuse > 0 {
			h.refuse--
			http.Error(w, h.body, h.status)
			return
		}
		h.proofs = append(h.proofs, body)
		_ = json.NewEncoder(w).Encode(map[string]any{"STEAK": map[string]any{r.Header.Get("x-topics"): map[string]any{"outputsToAdmit": []int{0}}}})
		return
	}
	type out struct {
		Beef    []byte `json:"beef"`
		Context []byte `json:"context"`
	}
	outs := []out{}
	var req struct {
		Query vlook.Question `json:"query"`
	}
	_ = json.Unmarshal(body, &req)
	for i, proof := range h.proofs {
		// The one-record questions are answered with that kind only.
		if req.Query.Q == vlook.QTransit {
			if e, err := vrec.Peek(proof); err != nil || e.Kind != vrec.KindTransit {
				continue
			}
		}
		c := vlook.Context{Mark: uint64(i + 1), Host: "feedfacefeedface"}
		if i == len(h.proofs)-1 && h.incomplete {
			c.More = true
		}
		b, _ := json.Marshal(c)
		outs = append(outs, out{proof, b})
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"type": "output-list", "outputs": outs})
}

func (h *fakeHost) set(f func()) {
	h.mu.Lock()
	defer h.mu.Unlock()
	f()
}

func (h *fakeHost) count() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.proofs)
}

func newFake(t *testing.T) *fakeHost {
	t.Helper()
	h := &fakeHost{}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	h.url = srv.URL
	return h
}

// served is a world with two hosts and the records of a small network on
// both: the network record, a grant to the gateway and its route.
type served struct {
	*world
	a, b *fakeHost
	key  string // the gateway's key, hex
}

func (s *served) on(hosts ...*fakeHost) []string {
	nw := s.network()
	for _, h := range hosts {
		nw = append(nw, "-host", h.url)
	}
	return nw
}

func (s *served) cmd(hosts []*fakeHost, args ...string) []string {
	return append(args, s.on(hosts...)...)
}

func (s *served) both() []*fakeHost { return []*fakeHost{s.a, s.b} }

var routeFlags = []string{"-prefix", "2001:db8:a:1::/64", "-locator", "[2001:db8:ffff::a]:8750", "-site", "a"}

func newServed(t *testing.T, grantLife string) *served {
	t.Helper()
	s := &served{world: newWorld(t), a: newFake(t), b: newFake(t)}
	s.key = hex.EncodeToString(s.gwID[:])
	run(t, 0, s.cmd(s.both(), "network", "create", "-home", s.owner, "-group-hall", "bvpc_abcdefghij",
		"-group-origin", strings.Repeat("ab", 36), "-group-id", strings.Repeat("cd", 16))...)
	run(t, 0, s.cmd(s.both(), "grant", "-home", s.owner, "-member", s.key, "-prefix", "2001:db8:a::/48,64", "-as", "64512", "-site", "a", "-lifetime", grantLife)...)
	run(t, 0, s.cmd(s.both(), append([]string{"route", "publish", "-home", s.gw}, routeFlags...)...)...)
	return s
}

func stampsLeft(t *testing.T, home string) int {
	t.Helper()
	h, err := openHome(home, false)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	return h.stampsLeft()
}

// TestExportWholeView: an export is made only from the whole answer of at
// least two hosts that agree, unless -partial says otherwise, and never
// from hosts that are behind what this owner signed.
func TestExportWholeView(t *testing.T) {
	s := newServed(t, "24h")
	static := filepath.Join(s.dir, "static")
	for _, export := range [][]string{{"export", "assertions"}, {"export", "static", "-home", s.owner, "-out", static}} {
		name := strings.Join(export[:2], " ")
		if _, errOut := run(t, 2, s.cmd([]*fakeHost{s.a}, export...)...); !strings.Contains(errOut, "at least two hosts") {
			t.Fatalf("%s from one host: %s", name, errOut)
		}
		if _, errOut := run(t, 0, s.cmd([]*fakeHost{s.a}, append(export, "-partial")...)...); !strings.Contains(errOut, "WARNING: exporting from a partial view: only one host was asked") {
			t.Fatalf("%s -partial from one host: %s", name, errOut)
		}
		run(t, 0, s.cmd(s.both(), export...)...)
		s.b.set(func() { s.b.incomplete = true })
		if _, errOut := run(t, 1, s.cmd(s.both(), export...)...); !strings.Contains(errOut, "the view is not whole") || !strings.Contains(errOut, "incomplete answer") {
			t.Fatalf("%s with an incomplete host: %s", name, errOut)
		}
		if _, errOut := run(t, 0, s.cmd(s.both(), append(export, "-partial")...)...); !strings.Contains(errOut, "WARNING") {
			t.Fatalf("%s -partial with an incomplete host: %s", name, errOut)
		}
		s.b.set(func() { s.b.incomplete = false })
		// A host that does not answer.
		dead := &fakeHost{url: "http://127.0.0.1:1"}
		if _, errOut := run(t, 1, s.cmd([]*fakeHost{s.a, dead}, export...)...); !strings.Contains(errOut, "did not answer") {
			t.Fatalf("%s with a dead host: %s", name, errOut)
		}
	}
	// The static file's sequence is kept only once the file is in place.
	run(t, 1, s.cmd(s.both(), "export", "static", "-home", s.owner, "-out", filepath.Join(s.dir, "none", "static"))...)
	if out, _ := run(t, 0, s.cmd(s.both(), "export", "static", "-home", s.owner, "-out", static)...); !strings.Contains(out, "sequence 4,") {
		t.Fatalf("after a file that could not be written: %s", out)
	}
	// A file that cannot be put in place whole leaves the one there as it
	// was.
	locked := filepath.Join(s.dir, "locked")
	if err := os.Mkdir(locked, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(locked, "static"), []byte("the file before"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(locked, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o700) })
	run(t, 1, s.cmd(s.both(), "export", "static", "-home", s.owner, "-out", filepath.Join(locked, "static"))...)
	run(t, 1, s.cmd(s.both(), "export", "assertions", "-out", filepath.Join(locked, "static"))...)
	if err := os.Chmod(locked, 0o700); err != nil {
		t.Fatal(err)
	}
	if was, _ := os.ReadFile(filepath.Join(locked, "static")); string(was) != "the file before" {
		t.Fatalf("a failed export changed the file in place: %q", was)
	}
	// The owner signs a newer grant that reaches no host: the hosts are
	// behind, and no static file is made from them.
	run(t, 0, append([]string{"grant", "-home", s.owner, "-out", filepath.Join(s.dir, "g2"), "-member", s.key, "-prefix", "2001:db8:a::/48,56"}, s.network()...)...)
	if _, errOut := run(t, 1, s.cmd(s.both(), "export", "static", "-home", s.owner, "-out", static)...); !strings.Contains(errOut, "behind what the owner signed") {
		t.Fatalf("export static with hosts behind the home: %s", errOut)
	}
	run(t, 0, "submit", "-topic", s.net.Topic, "-in", filepath.Join(s.dir, "g2"), "-host", s.a.url, "-host", s.b.url)
	run(t, 0, s.cmd(s.both(), "export", "static", "-home", s.owner, "-out", static)...)
	// Two hosts answer different grants under one sequence.
	owner := ownerParty(t, s.world)
	other := owner.CarryOn(t, owner.Envelope(t, vtest.Grant(s.net.ID, s.gwID, "2001:db8:c::/48", 64, 2, uint64(time.Now().Add(time.Hour).Unix()))), 15)
	s.b.set(func() { s.b.proofs = append(s.b.proofs[:len(s.b.proofs)-1], other) })
	for _, export := range [][]string{{"export", "assertions"}, {"export", "static", "-home", s.owner, "-out", static}} {
		if _, errOut := run(t, 1, s.cmd(s.both(), export...)...); !strings.Contains(errOut, "answers another record for the grant") {
			t.Fatalf("%v with a conflict: %s", export[:2], errOut)
		}
	}
	if out, _ := run(t, 1, s.cmd(s.both(), "verify")...); !strings.Contains(out, "conflict "+s.b.url) {
		t.Fatalf("verify with a conflict: %s", out)
	}
	if out, _ := run(t, 0, s.cmd(s.both(), "show")...); !strings.Contains(out, "conflicts (1):") {
		t.Fatalf("show with a conflict: %s", out)
	}
}

// TestExportLeavesOutExpiredAndWaiting: a grant past its expiry is in no
// export, and neither is a route that waits because its grant has expired.
func TestExportLeavesOutExpiredAndWaiting(t *testing.T) {
	s := newServed(t, "30m")
	other := hex.EncodeToString(vtestKeySlice(0x22))
	run(t, 0, s.cmd(s.both(), "grant", "-home", s.owner, "-member", other, "-prefix", "2001:db8:b::/48,64", "-as", "64513")...)
	static := filepath.Join(s.dir, "static")
	export := func() (string, string) {
		out, _ := run(t, 0, s.cmd(s.both(), "export", "static", "-home", s.owner, "-out", static)...)
		slurmOut, _ := run(t, 0, s.cmd(s.both(), "export", "assertions")...)
		return out, slurmOut
	}
	if out, as := export(); !strings.Contains(out, "2 grants, 1 routes") || !strings.Contains(as, "64512") || !strings.Contains(as, "64513") {
		t.Fatalf("with every record live: %s%s", out, as)
	}
	// 45 minutes on: the gateway's grant (30 minutes) has expired, its
	// route (an hour) has not and waits.
	defer func() { Clock = time.Now }()
	Clock = func() time.Time { return time.Now().Add(45 * time.Minute) }
	if out, as := export(); !strings.Contains(out, "1 grants, 0 routes") || strings.Contains(as, "64512") || !strings.Contains(as, "64513") {
		t.Fatalf("with an expired grant: %s%s", out, as)
	}
	if out, _ := run(t, 0, s.cmd(s.both(), "show")...); !strings.Contains(out, "routes waiting for their authority (1):") || !strings.Contains(out, "expired (1):") {
		t.Fatalf("show: %s", out)
	}
}

// TestGrantImportClash: the owner cannot grant a prefix that overlaps one
// the network imports from a peer.
func TestGrantImportClash(t *testing.T) {
	s := newServed(t, "24h")
	peer := strings.Repeat("7e", 32)
	run(t, 0, s.cmd(s.both(), "peer", "-home", s.owner, "-peer", peer, "-import", "2001:db8:e::/48,64", "-border", s.key)...)
	other := hex.EncodeToString(vtestKeySlice(0x22))
	left := stampsLeft(t, s.owner)
	for _, p := range []string{"2001:db8:e:1::/64", "2001:db8::/32", "2001:db8:e::/48"} {
		if _, errOut := run(t, 1, s.cmd(s.both(), "grant", "-home", s.owner, "-member", other, "-prefix", p)...); !strings.Contains(errOut, "the prefixes clash") {
			t.Fatalf("a grant of %s: %s", p, errOut)
		}
	}
	if stampsLeft(t, s.owner) != left {
		t.Fatal("a refused grant used a stamp")
	}
	run(t, 0, s.cmd(s.both(), "grant", "-home", s.owner, "-member", other, "-prefix", "2001:db8:f::/48")...)
	// A withdrawn peering no longer stands in a grant's way.
	run(t, 0, s.cmd(s.both(), "peer", "withdraw", "-home", s.owner, "-peer", peer)...)
	run(t, 0, s.cmd(s.both(), "grant", "-home", s.owner, "-member", other, "-prefix", "2001:db8:e:1::/64")...)
}

// TestRenew: -renew issues nothing before half life, issues after it, and
// never undoes a withdrawal.
func TestRenew(t *testing.T) {
	s := newServed(t, "24h")
	renew := s.cmd(s.both(), append([]string{"route", "publish", "-renew", "-home", s.gw}, routeFlags...)...)
	left, held := stampsLeft(t, s.gw), s.a.count()
	if out, _ := run(t, 0, renew...); !strings.Contains(out, "nothing issued") || stampsLeft(t, s.gw) != left || s.a.count() != held {
		t.Fatalf("-renew before half life: %s", out)
	}
	func() {
		defer func() { Clock = time.Now }()
		Clock = func() time.Time { return time.Now().Add(31 * time.Minute) }
		if out, _ := run(t, 0, renew...); !strings.Contains(out, "sequence 2") || stampsLeft(t, s.gw) != left-1 {
			t.Fatalf("-renew past half life: %s", out)
		}
	}()
	run(t, 0, s.cmd(s.both(), "route", "withdraw", "-home", s.gw)...)
	left, held = stampsLeft(t, s.gw), s.a.count()
	_, errOut := run(t, 1, renew...)
	if !strings.Contains(errOut, "-renew never undoes a withdrawal") || stampsLeft(t, s.gw) != left || s.a.count() != held {
		t.Fatalf("-renew of a withdrawn route: %s", errOut)
	}
	// A plain run issues it again.
	if out, _ := run(t, 0, s.cmd(s.both(), append([]string{"route", "publish", "-home", s.gw}, routeFlags...)...)...); !strings.Contains(out, "sequence 4") {
		t.Fatalf("a plain run after a withdrawal: %s", out)
	}
}

// TestVerifyHosts: verify fails on a host's refusals, an incomplete host,
// a host that is behind another, and a host that holds nothing.
func TestVerifyHosts(t *testing.T) {
	s := newServed(t, "24h")
	if out, _ := run(t, 0, s.cmd(s.both(), "verify")...); strings.Count(out, "good ") != 2 {
		t.Fatalf("verify: %s", out)
	}
	// Host b is given the gateway's next route; host a is behind.
	run(t, 0, s.cmd([]*fakeHost{s.b}, append([]string{"route", "publish", "-home", s.gw}, routeFlags...)...)...)
	out, _ := run(t, 1, s.cmd(s.both(), "verify")...)
	if !strings.Contains(out, "behind "+s.a.url+" holds the route of "+s.key+" at sequence 1, another host at 2") {
		t.Fatalf("verify with a host behind: %s", out)
	}
	// A host with no record at all.
	empty := newFake(t)
	if out, _ = run(t, 1, s.cmd([]*fakeHost{s.b, empty}, "verify")...); strings.Count(out, "behind "+empty.url+" lacks") != 3 {
		t.Fatalf("verify with an empty host: %s", out)
	}
	// A host that serves a record the owner did not sign.
	stranger := vtest.NewParty(t, 0x31, 203)
	hdrs, _ := os.ReadFile(s.hdrs)
	if err := os.WriteFile(s.hdrs, append(hdrs, []byte("203 "+stranger.Sheet.TxID().String()+"\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	bad := newFake(t)
	bad.proofs = append(append([][]byte{}, s.b.proofs...), stranger.Carry(t, vtest.Grant(s.net.ID, s.gwID, "2001:db8:a::/48", 64, 9, uint64(time.Now().Add(time.Hour).Unix()))))
	if out, _ = run(t, 1, s.cmd([]*fakeHost{s.b, bad}, "verify")...); !strings.Contains(out, "refused "+bad.url+": 1 of 5 records: 1 refused as "+vrec.ReasonSigner) {
		t.Fatalf("verify with a host that serves a forged grant: %s", out)
	}
	// A host that does not answer.
	if out, _ = run(t, 1, s.cmd([]*fakeHost{s.b, {url: "http://127.0.0.1:1"}}, "verify")...); !strings.Contains(out, "refused http://127.0.0.1:1: no answer") {
		t.Fatalf("verify with a dead host: %s", out)
	}
	// A host whose answer stops early.
	s.a.set(func() { s.a.incomplete = true })
	if out, _ = run(t, 1, s.cmd([]*fakeHost{s.a}, "verify")...); !strings.Contains(out, "refused "+s.a.url+": its answer stopped early") {
		t.Fatalf("verify with an incomplete host: %s", out)
	}
	if out, _ = run(t, 0, s.cmd(s.both(), "show")...); !strings.Contains(out, s.a.url+": INCOMPLETE") {
		t.Fatalf("show with an incomplete host: %s", out)
	}
}

// TestNoStampForNothing: a route no host named would keep is refused before
// a stamp is used, with -renew too.
func TestNoStampForNothing(t *testing.T) {
	s := &served{world: newWorld(t), a: newFake(t), b: newFake(t)}
	s.key = hex.EncodeToString(s.gwID[:])
	run(t, 0, s.cmd(s.both(), "network", "create", "-home", s.owner, "-group-hall", "bvpc_abcdefghij",
		"-group-origin", strings.Repeat("ab", 36), "-group-id", strings.Repeat("cd", 16))...)
	for _, renew := range [][]string{nil, {"-renew"}} {
		args := append(append([]string{"route", "publish", "-home", s.gw}, renew...), routeFlags...)
		_, errOut := run(t, 1, s.cmd(s.both(), args...)...)
		if !strings.Contains(errOut, "no stamp is used") || stampsLeft(t, s.gw) != 16 || s.a.count() != 1 {
			t.Fatalf("a route with no grant on any host (%v): %s", renew, errOut)
		}
	}
}

// TestHostsSequence: a home that lost what it signed takes the sequence
// the hosts hold.
func TestHostsSequence(t *testing.T) {
	s := newServed(t, "24h")
	run(t, 0, s.cmd(s.both(), append([]string{"route", "publish", "-home", s.gw}, routeFlags...)...)...)
	h, err := openHome(s.gw, false)
	if err != nil {
		t.Fatal(err)
	}
	h.st.Sequences = map[string]uint64{}
	if err := h.save(); err != nil {
		t.Fatal(err)
	}
	h.Close()
	if out, _ := run(t, 0, s.cmd(s.both(), append([]string{"route", "publish", "-home", s.gw}, routeFlags...)...)...); !strings.Contains(out, "sequence 3") {
		t.Fatalf("with the home's sequences lost: %s", out)
	}
	// A sequence that leaves no room is refused, by its cause: 2^62 itself
	// too, since nothing could follow it.
	for _, top := range []string{"4611686018427387905", "4611686018427387904"} {
		_, errOut := run(t, 2, s.cmd(s.both(), append([]string{"route", "publish", "-home", s.gw, "-sequence", top}, routeFlags...)...)...)
		if !strings.Contains(errOut, "leaves no room") {
			t.Fatalf("sequence %s: %s", top, errOut)
		}
	}
	// The highest sequence that may be given still leaves room for one more.
	run(t, 0, s.cmd(s.both(), append([]string{"route", "publish", "-home", s.gw, "-sequence", "4611686018427387902"}, routeFlags...)...)...)
	run(t, 0, s.cmd(s.both(), append([]string{"route", "publish", "-home", s.gw}, routeFlags...)...)...)
}

// TestResend: a record one host did not take is kept, the command says
// which host and how to send it again, and submit sends the same carrier.
func TestResend(t *testing.T) {
	s := newServed(t, "24h")
	s.b.set(func() { s.b.refuse, s.b.status, s.b.body = 1, 500, "busy" })
	held := s.b.count()
	out, errOut := run(t, 1, s.cmd(s.both(), "grant", "-home", s.owner, "-member", s.key, "-prefix", "2001:db8:a::/48,64", "-site", "a")...)
	files, _ := filepath.Glob(filepath.Join(s.owner, "unsent-grant-2-*.carrier"))
	if len(files) != 1 {
		t.Fatalf("the unsent carrier was not kept: %v\n%s", files, errOut)
	}
	file := files[0]
	want := "1 of 2 hosts did not take the record: " + s.b.url + ". The carrier is in " + file + "; send it again with: bvpc submit -topic " + s.net.Topic + " -in " + file + " -host " + s.b.url
	if !strings.Contains(errOut, want) || !strings.Contains(out, s.a.url+": taken") || !strings.Contains(out, s.b.url+": refused: the host answered 500") {
		t.Fatalf("a grant one host refused:\n%s%s", out, errOut)
	}
	left := stampsLeft(t, s.owner)
	if out, _ = run(t, 0, "submit", "-topic", s.net.Topic, "-in", file, "-host", s.b.url); !strings.Contains(out, "grant record signed by") || !strings.Contains(out, ": taken") {
		t.Fatalf("submit: %s", out)
	}
	if s.b.count() != held+1 || stampsLeft(t, s.owner) != left {
		t.Fatal("submit did not send the carrier, or used a stamp")
	}
	if out, _ = run(t, 0, s.cmd(s.both(), "verify")...); strings.Count(out, "good ") != 2 {
		t.Fatalf("verify after the resend: %s", out)
	}
	run(t, 1, "submit", "-topic", s.net.Topic, "-in", s.hdrs, "-host", s.b.url)
	run(t, 2, "submit", "-topic", s.net.Topic, "-in", file)

	// A deferral is a 503 that names the reason, by its status: a route is
	// sent again, and a text that only looks like one is not a deferral.
	if !deferred(&hostError{Status: 503, Body: `{"reason":"no_authority"}`}) || deferred(&hostError{Status: 400, Body: "503 no_authority"}) ||
		deferred(errors.New("503 no_authority")) || deferred(&hostError{Status: 503, Body: "busy"}) {
		t.Fatal("deferred does not go by the status code")
	}
	was := RetryWaits
	defer func() { RetryWaits = was }()
	RetryWaits = []time.Duration{time.Millisecond, time.Millisecond}
	s.b.set(func() { s.b.refuse, s.b.status, s.b.body = 2, 503, `{"reason":"no_authority"}` })
	out, _ = run(t, 0, s.cmd(s.both(), append([]string{"route", "publish", "-home", s.gw}, routeFlags...)...)...)
	if strings.Count(out, "the grant is not on this host yet; trying again") != 2 || strings.Count(out, ": taken") != 2 {
		t.Fatalf("a route a host deferred twice: %s", out)
	}
	s.b.set(func() { s.b.refuse, s.b.status, s.b.body = 2, 400, "503 no_authority" })
	if out, _ = run(t, 1, s.cmd(s.both(), append([]string{"route", "publish", "-home", s.gw}, routeFlags...)...)...); strings.Contains(out, "trying again") {
		t.Fatalf("a refusal that is no deferral was tried again: %s", out)
	}
}

// One host named twice is one host: the two-host rule of an export must
// not count it as two.
func TestDistinctHosts(t *testing.T) {
	for _, same := range [][]string{
		{"http://a.example:8080", "http://a.example:8080"},
		{"http://a.example:8080", "http://a.example:8080/"},
		{"http://a.example:8080", "HTTP://A.EXAMPLE:8080//"},
	} {
		if err := distinctHosts(same); err == nil {
			t.Errorf("%v accepted", same)
		}
	}
	if err := distinctHosts([]string{"http://a.example:8080", "http://b.example:8080", "http://a.example:8080/x"}); err != nil {
		t.Errorf("distinct hosts refused: %v", err)
	}
}

// TestSiteFromGrant: the grant carries the site. A route with no -site
// takes its grant's, and one that names another site, or any site under a
// grant that names none, is refused before a stamp is used.
func TestSiteFromGrant(t *testing.T) {
	s := newServed(t, "24h")
	publish := func(want int, more ...string) (string, string) {
		t.Helper()
		return run(t, want, s.cmd(s.both(), append([]string{"route", "publish", "-home", s.gw, "-prefix", "2001:db8:a:1::/64", "-locator", "[2001:db8:ffff::a]:8750"}, more...)...)...)
	}
	publish(0)
	out, _ := run(t, 0, s.cmd(s.both(), "show")...)
	if !strings.Contains(out, "member, AS 64512, site \"a\"") || !strings.Contains(out, "by its grant: site \"a\", preference 100, sequence 2") {
		t.Fatalf("show: %s", out)
	}
	left := stampsLeft(t, s.gw)
	if _, errOut := publish(1, "-site", "b"); !strings.Contains(errOut, "a holder would refuse this route") || !strings.Contains(errOut, "names the site \"b\" and the grant") {
		t.Fatalf("a route in another site: %s", errOut)
	}
	// The grant again with no -site names none: then no route names one.
	run(t, 0, s.cmd(s.both(), "grant", "-home", s.owner, "-member", s.key, "-prefix", "2001:db8:a::/48,64")...)
	if _, errOut := publish(1, "-site", "a"); !strings.Contains(errOut, "names none") {
		t.Fatalf("a site under a grant that names none: %s", errOut)
	}
	if stampsLeft(t, s.gw) != left {
		t.Fatal("a refused route used a stamp")
	}
	publish(0)
	if out, _ = run(t, 0, s.cmd(s.both(), "show")...); !strings.Contains(out, "no site") || !strings.Contains(out, "by its grant: site \"\"") || !strings.Contains(out, "routes waiting for their authority (0):") {
		t.Fatalf("show after the grant lost its site: %s", out)
	}
	if _, errOut := run(t, 2, s.cmd(s.both(), "grant", "-home", s.owner, "-member", s.key, "-prefix", "2001:db8:a::/48", "-site", strings.Repeat("s", 33))...); !strings.Contains(errOut, "-site is at most 32 bytes") {
		t.Fatalf("a site of 33 bytes: %s", errOut)
	}
}

// TestPeriodBound: a network's period is at most 24 hours.
func TestPeriodBound(t *testing.T) {
	s := newServed(t, "24h")
	create := func(want int, period string) string {
		t.Helper()
		_, errOut := run(t, want, s.cmd(s.both(), "network", "create", "-home", s.owner, "-group-hall", "bvpc_abcdefghij",
			"-group-origin", strings.Repeat("ab", 36), "-group-id", strings.Repeat("cd", 16), "-period", period)...)
		return errOut
	}
	left := stampsLeft(t, s.owner)
	for _, p := range []string{"24h0m1s", "86401s", "48h", "0s"} {
		if errOut := create(2, p); !strings.Contains(errOut, "-period is a second to 24 hours") {
			t.Fatalf("a period of %s: %s", p, errOut)
		}
	}
	if stampsLeft(t, s.owner) != left {
		t.Fatal("a refused period used a stamp")
	}
	create(0, "24h")
	if out, _ := run(t, 0, s.cmd(s.both(), "show")...); !strings.Contains(out, "period 86400s") {
		t.Fatalf("show: %s", out)
	}
}

// TestPeerFlags: the export list on the command line, and the flags that
// go with a route for a peer.
func TestPeerFlags(t *testing.T) {
	s := newServed(t, "24h")
	peer := strings.Repeat("7e", 32)
	left := stampsLeft(t, s.owner)
	_, errOut := run(t, 1, s.cmd(s.both(), "peer", "-home", s.owner, "-peer", peer, "-import", "2001:db8:e::/48,64", "-export", "2001:db8:e:1::/64", "-border", s.key)...)
	if !strings.Contains(errOut, "the prefixes clash") || !strings.Contains(errOut, "of the export list") {
		t.Fatalf("an export inside the import list: %s", errOut)
	}
	if _, errOut = run(t, 2, s.cmd(s.both(), "peer", "-home", s.owner, "-peer", peer, "-import", "2001:db8:e::/48,64", "-export", "2001:db8:a::1/48", "-border", s.key)...); !strings.Contains(errOut, "bits set beyond its length") {
		t.Fatalf("an export that is not a prefix: %s", errOut)
	}
	if stampsLeft(t, s.owner) != left {
		t.Fatal("a refused peering used a stamp")
	}
	run(t, 0, s.cmd(s.both(), "peer", "-home", s.owner, "-peer", peer, "-import", "2001:db8:e::/48,64", "-export", "2001:db8:a::/48,56", "-export", "2001:db8:a:ff00::/56", "-border", s.key)...)
	if out, _ := run(t, 0, s.cmd(s.both(), "show")...); !strings.Contains(out, "exports 2001:db8:a::/48 (to /56), 2001:db8:a:ff00::/56 (to /56)") {
		t.Fatalf("show: %s", out)
	}
	if out, _ := run(t, 0, s.cmd(s.both(), "verify")...); strings.Count(out, "good ") != 2 {
		t.Fatalf("verify: %s", out)
	}
	route := []string{"route", "publish", "-home", s.gw, "-prefix", "2001:db8:e:1::/64", "-locator", "[2001:db8:ffff::a]:8750"}
	for want, more := range map[string][]string{
		"-peer-topic-proof is required with -peer and -host": {"-peer", peer},
		"-peer-topic-proof and -peer-host go with -peer":     {"-peer-host", s.a.url},
		"is the same host as":                                {"-peer", peer, "-peer-topic-proof", s.proof, "-peer-host", s.a.url, "-peer-host", s.a.url + "/"},
	} {
		if _, errOut := run(t, 2, s.cmd(s.both(), append(route, more...)...)...); !strings.Contains(errOut, want) {
			t.Fatalf("%v: %s", more, errOut)
		}
	}
	if _, errOut := run(t, 2, append(append(route, "-peer", peer, "-peer-host", s.a.url, "-out", filepath.Join(s.dir, "x")), s.network()...)...); !strings.Contains(errOut, "-peer-host goes with -host") {
		t.Fatalf("-peer-host with no -host: %s", errOut)
	}
}

// TestTransit: a station publishes its transit record under the topic it
// owns, the hosts are shown it, and it withdraws it; a gateway publishes a
// route with a via locator, and one through itself is refused before a
// stamp is used.
func TestTransit(t *testing.T) {
	s := newServed(t, "24h")
	run(t, 0, s.cmd(s.both(), "transit", "publish", "-home", s.owner, "-locator", "[2001:db8:fffe::1]:8750,1,1",
		"-relation", "customer", "-relation", "peer", "-endpoint", "https://transit.example/channel", "-door", "01")...)
	out, _ := run(t, 0, s.cmd(s.both(), "show")...)
	if !strings.Contains(out, "transit record of") || !strings.Contains(out, "offers customer, peer") {
		t.Fatalf("show: %s", out)
	}
	via := hex.EncodeToString(s.ownerID[:])
	run(t, 0, s.cmd(s.both(), "route", "publish", "-home", s.gw, "-prefix", "2001:db8:a:1::/64", "-locator", "[2001:db8:ffff::a]:8750",
		"-locator", "[2001:db8:fffe::1]:8750,2,1,"+via, "-site", "a")...)
	_, errOut := run(t, 0, s.cmd(s.both(), "route", "publish", "-home", s.gw, "-prefix", "2001:db8:a:1::/64",
		"-locator", "[2001:db8:fffe::1]:8750,2,1,"+via, "-site", "a", "-via-topic", s.net.Topic, "-via-topic-proof", s.proof)...)
	if strings.Contains(errOut, "warning") {
		t.Fatalf("a station whose record is held: %s", errOut)
	}
	other := key(0x44)
	if _, errOut = run(t, 0, s.cmd(s.both(), "route", "publish", "-home", s.gw, "-prefix", "2001:db8:a:1::/64",
		"-locator", "[2001:db8:fffe::1]:8750,2,1,"+hex.EncodeToString(other[:]), "-site", "a", "-via-topic", s.net.Topic, "-via-topic-proof", s.proof)...); !strings.Contains(errOut, "no host holds a transit record") {
		t.Fatalf("a station with no record: %s", errOut)
	}
	if _, errOut = run(t, 0, s.cmd(s.both(), "route", "publish", "-home", s.gw, "-prefix", "2001:db8:a:1::/64",
		"-locator", "[2001:db8:fffe::1]:8750,2,1,"+via, "-site", "a")...); !strings.Contains(errOut, "not checked") {
		t.Fatalf("no via topic: %s", errOut)
	}
	if out, _ = run(t, 0, s.cmd(s.both(), "show")...); !strings.Contains(out, "via "+via) {
		t.Fatalf("show: %s", out)
	}
	left := stampsLeft(t, s.gw)
	if _, errOut := run(t, 2, s.cmd(s.both(), "route", "publish", "-home", s.gw, "-prefix", "2001:db8:a:1::/64",
		"-locator", "[2001:db8:fffe::1]:8750,2,1,"+s.key)...); !strings.Contains(errOut, "not its own transit") {
		t.Fatalf("a route through itself: %s", errOut)
	}
	if stampsLeft(t, s.gw) != left {
		t.Fatal("a refused route used a stamp")
	}
	// Only the topic's owner publishes a transit record under it.
	if _, errOut := run(t, 1, s.cmd(s.both(), "transit", "publish", "-home", s.gw, "-locator", "[2001:db8:fffe::2]:8750")...); !strings.Contains(errOut, "wrong_signer") {
		t.Fatalf("a station that does not own the topic: %s", errOut)
	}
	for _, bad := range [][]string{
		{"-locator", "[2001:db8:fffe::1]:8750,1,1," + via},
		{"-locator", "[2001:db8:fffe::1]:8750", "-relation", "sibling"},
		{"-locator", "[2001:db8:fffe::1]:8750", "-as", "64500"},
		{"-locator", "[2001:db8:fffe::1]:8750", "-door", "zz"},
		{},
	} {
		if _, errOut := run(t, 2, s.cmd(s.both(), append([]string{"transit", "publish", "-home", s.owner}, bad...)...)...); errOut == "" {
			t.Errorf("%v: no usage error", bad)
		}
	}
	run(t, 0, s.cmd(s.both(), "transit", "withdraw", "-home", s.owner)...)
	if out, _ = run(t, 0, s.cmd(s.both(), "show")...); strings.Contains(out, "offers customer") {
		t.Fatalf("a withdrawn transit record is shown in force: %s", out)
	}
}

// TestGrantInternetNote: a second Internet border is allowed, for
// failover, and the command notes the first; a default route is published
// only by a marked gateway.
func TestGrantInternetNote(t *testing.T) {
	s := newServed(t, "24h")
	a, b := hex.EncodeToString(vtestKeySlice(0x22)), hex.EncodeToString(vtestKeySlice(0x23))
	if _, errOut := run(t, 0, s.cmd(s.both(), "grant", "-home", s.owner, "-member", a, "-prefix", "2001:db8:f::/48", "-internet")...); strings.Contains(errOut, "also marks an Internet border") {
		t.Fatalf("a first border noted: %s", errOut)
	}
	if _, errOut := run(t, 0, s.cmd(s.both(), "grant", "-home", s.owner, "-member", b, "-prefix", "2001:db8:f1::/48", "-internet")...); !strings.Contains(errOut, "also marks an Internet border") {
		t.Fatalf("a second border not noted: %s", errOut)
	}
	if _, errOut := run(t, 0, s.cmd(s.both(), "grant", "-home", s.owner, "-member", b, "-prefix", "2001:db8:f1::/48")...); strings.Contains(errOut, "also marks an Internet border") {
		t.Fatalf("an unmarked grant noted: %s", errOut)
	}
	// Issued again, a's own mark is not another border.
	if _, errOut := run(t, 0, s.cmd(s.both(), "grant", "-home", s.owner, "-member", a, "-prefix", "2001:db8:f::/48", "-internet")...); strings.Contains(errOut, "also marks an Internet border") {
		t.Fatalf("a's own grant noted: %s", errOut)
	}
}

// TestNetworkSpaceFlag: network create -space declares the network's
// space, show prints it, a default route is refused, and grant -internet
// notes a network with no space.
func TestNetworkSpaceFlag(t *testing.T) {
	s := newServed(t, "24h")
	a := hex.EncodeToString(vtestKeySlice(0x22))
	if _, errOut := run(t, 0, s.cmd(s.both(), "grant", "-home", s.owner, "-member", a, "-prefix", "2001:db8:f::/48", "-internet")...); !strings.Contains(errOut, "declares no address space") {
		t.Fatalf("no space not noted: %s", errOut)
	}
	create := func(want int, space ...string) string {
		t.Helper()
		args := []string{"network", "create", "-home", s.owner, "-group-hall", "bvpc_abcdefghij",
			"-group-origin", strings.Repeat("ab", 36), "-group-id", strings.Repeat("cd", 16)}
		for _, p := range space {
			args = append(args, "-space", p)
		}
		_, errOut := run(t, want, s.cmd(s.both(), args...)...)
		return errOut
	}
	left := stampsLeft(t, s.owner)
	for _, bad := range []string{"::/0", "2001:db8::/32,48", "2001:db8::1/32"} {
		if errOut := create(2, bad); errOut == "" {
			t.Fatalf("a space of %s taken", bad)
		}
	}
	if stampsLeft(t, s.owner) != left {
		t.Fatal("a refused space used a stamp")
	}
	create(0, "2001:db8::/32", "fd00::/8")
	if out, _ := run(t, 0, s.cmd(s.both(), "show")...); !strings.Contains(out, "space ") || !strings.Contains(out, "2001:db8::/32") {
		t.Fatalf("show: %s", out)
	}
	if _, errOut := run(t, 0, s.cmd(s.both(), "grant", "-home", s.owner, "-member", a, "-prefix", "2001:db8:f::/48", "-internet")...); strings.Contains(errOut, "declares no address space") {
		t.Fatalf("a space noted as none: %s", errOut)
	}
}

// TestNetworkSpaceDrops: network create -space notes each live grant's
// prefix the new space leaves out.
func TestNetworkSpaceDrops(t *testing.T) {
	s := newServed(t, "24h")
	a := hex.EncodeToString(vtestKeySlice(0x22))
	run(t, 0, s.cmd(s.both(), "grant", "-home", s.owner, "-member", a, "-prefix", "2001:db8:f::/48")...)
	create := func(space string) string {
		t.Helper()
		_, errOut := run(t, 0, s.cmd(s.both(), "network", "create", "-home", s.owner, "-group-hall", "bvpc_abcdefghij",
			"-group-origin", strings.Repeat("ab", 36), "-group-id", strings.Repeat("cd", 16), "-space", space)...)
		return errOut
	}
	if errOut := create("2001:db8:f::/56"); !strings.Contains(errOut, "outside the new space") || !strings.Contains(errOut, "2001:db8:f::/48") {
		t.Fatalf("a dropped prefix not noted: %s", errOut)
	}
	if errOut := create("2001:db8::/32"); strings.Contains(errOut, "outside the new space") {
		t.Fatalf("a held prefix noted: %s", errOut)
	}
}
