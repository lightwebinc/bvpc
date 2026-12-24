package vmod

import (
	"context"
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

	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/bsv-blockchain/go-sdk/overlay/lookup"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/transaction/chaintracker"
	"github.com/lightwebinc/bcommon/goldentest"
	bmodule "github.com/lightwebinc/bcommon/module"

	"github.com/lightwebinc/bvpc/internal/vtest"
	"github.com/lightwebinc/bvpc/vlook"
	"github.com/lightwebinc/bvpc/vrec"
)

// store is an engine's storage in memory: outputs by outpoint with the
// Atomic BEEF of their transaction.
type store struct {
	mu      sync.Mutex
	outs    map[transaction.Outpoint]*bmodule.Output
	deleted int
}

func (s *store) FindOutput(_ context.Context, o *transaction.Outpoint, _ string) (*bmodule.Output, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.outs[*o], nil
}

func (s *store) DeleteOutput(_ context.Context, o *transaction.Outpoint, _ string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.outs[*o]; ok {
		s.deleted++
	}
	delete(s.outs, *o)
	return nil
}

func (s *store) rows() []bmodule.Output {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []bmodule.Output
	for _, o := range s.outs {
		out = append(out, *o)
	}
	return out
}

// rig is the admission path of an overlay engine over one module: it
// records nothing for a raised refusal, and stores what is admitted and
// tells the lookup service.
type rig struct {
	t       *testing.T
	host    *vtest.Host
	m       *Mounted
	st      *store
	now     time.Time
	owner   *vtest.Party
	gw      *vtest.Party
	net     *vtest.Net
	tracker *goldentest.Tracker
	cfg     *Config
	journal Journal
	seen    *memSeen
}

func newRig(t *testing.T) *rig {
	t.Helper()
	owner := vtest.NewParty(t, 0x11, 101)
	return newRigOf(t, owner, vtest.NewParty(t, 0x21, 102), vtest.NewNet(t, owner, 1, 100))
}

// newRigOf is a host of its own for fixtures several hosts share.
func newRigOf(t *testing.T, owner, gw *vtest.Party, net *vtest.Net) *rig {
	t.Helper()
	r := &rig{t: t, host: vtest.NewHost(), st: &store{outs: map[transaction.Outpoint]*bmodule.Output{}}, now: vtest.Now,
		owner: owner, gw: gw, net: net, journal: &MemoryJournal{}, seen: &memSeen{m: map[[36]byte][32]byte{}}}
	r.tracker = vtest.Tracker(r.owner, r.gw, r.net)
	n, err := NewNetwork(r.net.Topic, r.net.Proof)
	if err != nil {
		t.Fatal(err)
	}
	r.cfg = &Config{Networks: []Network{n}, StateDir: t.TempDir(), MinStamp: 1, Listen: "127.0.0.1:0"}
	r.mount(r.tracker)
	return r
}

// mount builds the module again on the same journal, stamps and store, as
// a restart does.
func (r *rig) mount(hdrs chaintracker.ChainTracker) {
	r.t.Helper()
	m, err := Mount(r.host, r.cfg, []string{r.cfg.Networks[0].Carry}, r.journal, r.seen, hdrs, func() time.Time { return r.now })
	if err != nil {
		r.t.Fatal(err)
	}
	r.m = m
	if _, err := m.LS.Restore(context.Background(), r.st.rows(), r.st); err != nil {
		r.t.Fatal(err)
	}
}

func (r *rig) tm() *TopicManager {
	return r.m.Module.Topics[r.cfg.Networks[0].Carry].(*TopicManager)
}

// submit is one submission; the error is the manager's.
func (r *rig) submit(proof []byte) error {
	r.t.Helper()
	ctx := context.Background()
	tm := r.tm()
	ai, err := tm.IdentifyAdmissibleOutputs(bmodule.WithSubmission(ctx, proof), nil, nil, nil)
	if err != nil {
		return err
	}
	tx, err := transaction.NewTransactionFromBEEF(proof)
	if err != nil {
		r.t.Fatal(err)
	}
	for _, vout := range ai.OutputsToAdmit {
		op := transaction.Outpoint{Txid: *tx.TxID(), Index: vout}
		r.st.mu.Lock()
		r.st.outs[op] = &bmodule.Output{Outpoint: op, Topic: tm.Topic, Beef: proof}
		r.st.mu.Unlock()
		if err := r.m.LS.OutputAdmittedByTopic(ctx, &bmodule.OutputAdmittedByTopic{Mode: bmodule.AdmitWholeTx, Outpoint: op, Topic: tm.Topic, AtomicBEEF: proof}); err != nil {
			r.t.Fatal(err)
		}
	}
	return nil
}

func (r *rig) must(proof []byte) {
	r.t.Helper()
	if err := r.submit(proof); err != nil {
		r.t.Fatalf("refused: %v", err)
	}
}

// refused submits and wants a refusal by reason, counted once more.
func (r *rig) refused(name string, proof []byte, reason string, notYet bool) {
	r.t.Helper()
	before := r.host.Count("bvpc_refused_total", "reason="+reason)
	err := r.submit(proof)
	var ref *Refused
	if !errors.As(err, &ref) {
		r.t.Fatalf("%s: got %v, want a refusal by %s", name, err, reason)
	}
	if ref.Reason != reason || ref.NotYet != notYet {
		r.t.Fatalf("%s: refused by %s (not yet %v): %s; want %s (not yet %v)", name, ref.Reason, ref.NotYet, ref.Detail, reason, notYet)
	}
	if got := r.host.Count("bvpc_refused_total", "reason="+reason); got != before+1 {
		r.t.Fatalf("%s: the counter of %s went from %v to %v", name, reason, before, got)
	}
}

func (r *rig) question(q string) vlook.Question {
	return vlook.Question{Q: q, Network: hex.EncodeToString(r.net.ID[:])}
}

type answered struct {
	rec vrec.Record
	ctx vlook.Context
}

func (r *rig) ask(q vlook.Question) []answered {
	r.t.Helper()
	raw, _ := json.Marshal(q)
	a, err := r.m.LS.Lookup(context.Background(), &lookup.LookupQuestion{Service: vrec.LookupService, Query: raw})
	if err != nil {
		r.t.Fatal(err)
	}
	outs := a.Result.([]bmodule.HydratedOutput)
	if a.Type != lookup.AnswerTypeOutputList || len(outs) != len(a.Outputs) {
		r.t.Fatalf("the answer is %s with %d and %d outputs", a.Type, len(outs), len(a.Outputs))
	}
	var out []answered
	for _, o := range outs {
		e, err := vrec.Peek(o.Beef)
		if err != nil {
			r.t.Fatal(err)
		}
		rec, err := e.Record()
		if err != nil {
			r.t.Fatal(err)
		}
		var c vlook.Context
		if err := json.Unmarshal(o.Context, &c); err != nil {
			r.t.Fatal(err)
		}
		out = append(out, answered{rec, c})
	}
	return out
}

func (r *rig) grant(seq, expiry uint64) *vrec.Grant {
	return vtest.Grant(r.net.ID, r.gw.ID, "2001:db8:a::/48", 64, seq, expiry)
}

func (r *rig) route(prefix string, seq, expiry uint64) *vrec.Route {
	return vtest.Route(r.net.ID, r.gw.ID, prefix, seq, expiry)
}

// TestRefusals: every refusal is raised under its own reason and counted
// there, and nothing refused is stored or indexed.
func TestRefusals(t *testing.T) {
	r := newRig(t)
	for _, reason := range vrec.Reasons {
		if !r.host.Has("bvpc_refused_total", "reason="+reason) {
			t.Errorf("the counter of %s is not preset", reason)
		}
	}
	stranger := vtest.NewParty(t, 0x31, 103)
	unproven := vtest.NewParty(t, 0x32, 104)
	r.tracker.Roots[103] = vtest.Tracker(stranger).Roots[103]

	// A forged signature: the envelope's last signature byte is changed,
	// and the gateway carries it on a stamp of its own.
	forged := r.gw.Envelope(t, r.route("2001:db8:a:1::/64", 1, vtest.Later))
	forged[len(forged)-1] ^= 1
	r.refused("forged signature", r.gw.CarryEnvelope(t, forged), vrec.ReasonSignature, false)

	// A wrong signer: a grant the owner did not sign, and a route record
	// that names another gateway than its signer.
	r.refused("grant by a stranger", stranger.Carry(t, r.grant(1, vtest.Later)), vrec.ReasonSigner, false)
	r.refused("route for another gateway", stranger.Carry(t, r.route("2001:db8:a:1::/64", 1, vtest.Later)), vrec.ReasonSigner, false)

	// A signer that is not the stamp's identity: the owner's envelope on
	// a stranger's stamp.
	r.refused("another's stamp", stranger.CarryEnvelope(t, r.owner.Envelope(t, r.grant(1, vtest.Later))), vrec.ReasonStamp, false)

	// Form and network.
	r.refused("not an envelope", r.owner.CarryEnvelope(t, []byte("not a record")), vrec.ReasonForm, false)
	other := vtest.Grant([32]byte{9}, r.gw.ID, "2001:db8:a::/48", 64, 1, vtest.Later)
	r.refused("another network", r.owner.Carry(t, other), vrec.ReasonNetwork, false)

	// The stamp.
	r.refused("unproven sheet", unproven.Carry(t, r.route("2001:db8:a:1::/64", 1, vtest.Later)), "stamp_bump", true)

	// Sequence.
	r.must(r.owner.Carry(t, r.grant(2, vtest.Later)))
	r.refused("lower sequence", r.owner.Carry(t, r.grant(1, vtest.Later)), vrec.ReasonSequence, false)
	r.refused("different record", r.owner.Carry(t, r.grant(2, vtest.Later+1)), vrec.ReasonDifferent, false)

	// One stamp used twice: the grant's own carrier again, and another
	// carrier on the stamp it used.
	g3 := r.owner.Envelope(t, r.grant(3, vtest.Later))
	first := r.owner.CarryOn(t, g3, 40)
	r.must(first)
	r.refused("the same carrier again", first, "stamp_replay", false)
	r.refused("two carriers on one stamp", r.owner.CarryOn(t, r.owner.Envelope(t, r.grant(4, vtest.Later)), 40), "stamp_fork", false)

	// A route outside its grant, with the grant held.
	r.refused("route outside its grant", r.gw.Carry(t, r.route("2001:db8:b:1::/64", 1, vtest.Later)), vrec.ReasonAuthority, true)
	r.refused("route longer than the grant allows", r.gw.Carry(t, r.route("2001:db8:a:1:2::/80", 1, vtest.Later)), vrec.ReasonAuthority, true)

	// A route by peering with a peer the owner has named no record for.
	peer := [32]byte{7}
	byPeering := r.route("2001:db8:c:1::/64", 1, vtest.Later)
	byPeering.Authority = []vrec.Authority{{Kind: vrec.EvidencePeering, Evidence: peer[:]}}
	r.refused("route by a peering nobody made", r.gw.Carry(t, byPeering), vrec.ReasonPeering, true)

	// The same record on another carrier changes nothing and uses no
	// stamp.
	before := len(r.seen.m)
	r.must(r.owner.CarryEnvelope(t, g3))
	if len(r.seen.m) != before || r.host.Count("bvpc_admitted_total", "kind=grant decision=same") != 1 {
		t.Fatalf("a record already held used a stamp or was not counted as the same")
	}
	if got := r.ask(r.question(vlook.QRecords)); len(got) != 1 || vrec.SequenceOf(got[0].rec) != 3 {
		t.Fatalf("after the refusals the host answers %d records", len(got))
	}
	if n := len(r.st.outs); n != 1 {
		t.Fatalf("storage holds %d outputs, want the one grant in force", n)
	}
}

// TestRefusedStampIsNotUsed: a carrier refused after its stamp passed has
// not used the stamp, so it is taken when what it waited for is there.
func TestRefusedStampIsNotUsed(t *testing.T) {
	r := newRig(t)
	r.must(r.owner.Carry(t, r.grant(1, vtest.Later)))
	out := r.gw.Carry(t, r.route("2001:db8:b:1::/64", 1, vtest.Later))
	r.refused("outside", out, vrec.ReasonAuthority, true)
	r.must(r.owner.Carry(t, vtest.Grant(r.net.ID, r.gw.ID, "2001:db8::/32", 64, 2, vtest.Later)))
	r.must(out)
}

// TestOwner: the owner is proven from headers when the first record
// arrives. A proof for another topic, or a proof the headers do not reach,
// refuses every record until it is proven.
func TestOwner(t *testing.T) {
	r := newRig(t)
	grant := r.owner.Carry(t, r.grant(1, vtest.Later))
	root := r.tracker.Roots[r.net.Height]
	delete(r.tracker.Roots, r.net.Height)
	r.refused("headers behind the ownership proof", grant, vrec.ReasonOwner, true)
	r.tracker.Roots[r.net.Height] = root
	r.must(grant)

	// Another topic's proof under this network's name.
	wrong := vtest.NewNet(t, r.owner, 2, 105)
	r.tracker.Roots[105] = vtest.Tracker(wrong).Roots[105]
	n, err := NewNetwork(r.net.Topic, wrong.Proof)
	if err != nil {
		t.Fatal(err)
	}
	r.cfg.Networks = []Network{n}
	r.mount(r.tracker)
	r.refused("a proof for another topic", r.owner.Carry(t, r.grant(2, vtest.Later)), vrec.ReasonOwner, false)

	// A header source that cannot answer is no verdict.
	good, err := NewNetwork(r.net.Topic, r.net.Proof)
	if err != nil {
		t.Fatal(err)
	}
	r.cfg.Networks = []Network{good}
	r.mount(downTracker{})
	r.refused("headers down", r.owner.Carry(t, r.grant(2, vtest.Later)), vrec.ReasonUnavailable, true)
}

type downTracker struct{}

func (downTracker) IsValidRootForHeight(context.Context, *chainhash.Hash, uint32) (bool, error) {
	return false, errors.New("down")
}
func (downTracker) CurrentHeight(context.Context) (uint32, error) { return 0, errors.New("down") }

// TestReplaceWithdrawExpire: one record a name. The highest sequence wins
// and its carrier replaces the older one in storage; a withdrawal leaves
// the answers and keeps the sequence; an expired record leaves the answers.
func TestReplaceWithdrawExpire(t *testing.T) {
	r := newRig(t)
	r.must(r.owner.Carry(t, vtest.NetworkRecord(r.net, 1, vtest.Later)))
	r.must(r.owner.Carry(t, r.grant(1, vtest.Later)))
	r.must(r.gw.Carry(t, r.route("2001:db8:a:1::/64", 1, vtest.Later)))
	r.must(r.gw.Carry(t, r.route("2001:db8:a:2::/64", 2, vtest.Later+60)))
	if r.st.deleted != 1 || r.host.Count("bvpc_dropped_total", "why=replaced") != 1 {
		t.Fatalf("the replaced route's carrier was not deleted from storage")
	}
	got := r.ask(r.question(vlook.QRecords))
	if len(got) != 3 {
		t.Fatalf("%d records in force, want 3", len(got))
	}
	for i, a := range got {
		if i > 0 && a.ctx.Mark <= got[i-1].ctx.Mark {
			t.Fatalf("marks are not ascending: %+v", got)
		}
		if rt, ok := a.rec.(*vrec.Route); ok && (rt.Sequence != 2 || a.ctx.Waiting) {
			t.Fatalf("the route in force is sequence %d, waiting %v", rt.Sequence, a.ctx.Waiting)
		}
	}
	if n := r.ask(r.question(vlook.QNetwork)); len(n) != 1 || n[0].rec.Kind() != vrec.KindNetwork {
		t.Fatalf("the network question answers %d records", len(n))
	}
	gq := r.question(vlook.QGateway)
	gq.Gateway = hex.EncodeToString(r.gw.ID[:])
	if g := r.ask(gq); len(g) != 2 {
		t.Fatalf("the gateway question answers %d records, want its grant and its route", len(g))
	}
	oq := gq
	oq.Gateway = hex.EncodeToString(r.owner.ID[:])
	if g := r.ask(oq); len(g) != 0 {
		t.Fatalf("a key with no record is answered %d", len(g))
	}

	// The gateway withdraws its route: a higher sequence, already expired.
	mark := got[len(got)-1].ctx.Mark
	r.must(r.gw.Carry(t, r.route("2001:db8:a:2::/64", 3, vtest.Past)))
	if r.host.Count("bvpc_admitted_total", "kind=route decision=withdraw") != 1 {
		t.Fatal("the withdrawal was not counted")
	}
	if got := r.ask(r.question(vlook.QRecords)); len(got) != 2 {
		t.Fatalf("%d records in force after the withdrawal, want 2", len(got))
	}
	if g := r.ask(gq); len(g) != 1 || g[0].rec.Kind() != vrec.KindGrant {
		t.Fatalf("the gateway question answers %d records after the withdrawal, want its grant", len(g))
	}
	ch := r.question(vlook.QChanges)
	ch.After, ch.Host = mark, got[0].ctx.Host
	changes := r.ask(ch)
	if len(changes) != 1 || !changes[0].ctx.Withdrawn || vrec.SequenceOf(changes[0].rec) != 3 {
		t.Fatalf("the changes after the mark are %+v, want the withdrawal", changes)
	}
	// A mark from a host that lost its state starts from the beginning.
	ch.Host = "0000000000000000"
	if all := r.ask(ch); len(all) != 3 {
		t.Fatalf("another host's mark is answered %d records, want all 3", len(all))
	}
	// The name keeps its sequence: the withdrawn route cannot come back.
	r.refused("the withdrawn route again", r.gw.Carry(t, r.route("2001:db8:a:2::/64", 2, vtest.Later+60)), vrec.ReasonSequence, false)
	r.must(r.gw.Carry(t, r.route("2001:db8:a:2::/64", 4, vtest.Later)))
	if got := r.ask(r.question(vlook.QRecords)); len(got) != 3 {
		t.Fatalf("%d records in force after the route came back at a higher sequence", len(got))
	}

	// Past every expiry nothing is in force.
	r.now = time.Unix(vtest.Later+1, 0)
	if got := r.ask(r.question(vlook.QRecords)); len(got) != 0 {
		t.Fatalf("%d records in force after they expired", len(got))
	}
	if got := r.ask(r.question(vlook.QNetwork)); len(got) != 0 {
		t.Fatal("an expired network record is answered")
	}
}

// TestWaitingRoute: a route record whose grant is not held is kept and
// marked waiting, and is in force once the grant arrives. When the grant
// expires it waits again.
func TestWaitingRoute(t *testing.T) {
	r := newRig(t)
	r.must(r.gw.Carry(t, r.route("2001:db8:a:1::/64", 1, vtest.Later)))
	got := r.ask(r.question(vlook.QRecords))
	if len(got) != 1 || !got[0].ctx.Waiting {
		t.Fatalf("a route with no grant is answered as %+v, want waiting", got)
	}
	r.must(r.owner.Carry(t, r.grant(1, vtest.Later-600)))
	if got := r.ask(r.question(vlook.QRecords)); len(got) != 2 || got[0].ctx.Waiting || got[1].ctx.Waiting {
		t.Fatalf("with its grant held the host answers %+v, want two records, none waiting", got)
	}
	r.now = time.Unix(vtest.Later-300, 0)
	got = r.ask(r.question(vlook.QRecords))
	if len(got) != 1 || !got[0].ctx.Waiting {
		t.Fatalf("after the grant expired the host answers %+v, want the route, waiting", got)
	}
}

// TestPaging: an answer is bounded, its last record says there is more,
// and asking after its mark gives the rest.
func TestPaging(t *testing.T) {
	r := newRig(t)
	for i := range 5 {
		gw := vtest.NewParty(t, byte(0x40+i), uint32(110+i))
		r.must(r.owner.Carry(t, vtest.Grant(r.net.ID, gw.ID, "2001:db8:a::/48", 64, 1, vtest.Later)))
	}
	q := r.question(vlook.QRecords)
	q.Limit = 2
	seen := 0
	for page := 0; ; page++ {
		got := r.ask(q)
		seen += len(got)
		last := got[len(got)-1].ctx
		for _, a := range got[:len(got)-1] {
			if a.ctx.More {
				t.Fatal("a record that is not the last says there is more")
			}
		}
		if !last.More {
			break
		}
		if len(got) != 2 || page > 3 {
			t.Fatalf("page %d holds %d records", page, len(got))
		}
		q.After, q.Host = last.Mark, last.Host
	}
	if seen != 5 {
		t.Fatalf("paging answered %d records, want 5", seen)
	}
}

// TestQuestions: a question the host does not read is refused.
func TestQuestions(t *testing.T) {
	r := newRig(t)
	net := hex.EncodeToString(r.net.ID[:])
	for _, q := range []string{
		`{}`, `{"q":"records"}`, `{"q":"everything","network":"` + net + `"}`, `{"q":"records","network":"` + strings.ToUpper(net) + `"}`,
		`{"q":"records","network":"` + net + `","limit":100000}`, `{"q":"gateway","network":"` + net + `"}`,
		`{"q":"network","network":"` + net + `","after":3}`, `{"q":"records","network":"` + net + `","extra":1}`,
		`{"q":"records","network":"` + strings.Repeat("00", 32) + `"}`, `{"q":"records","network":"` + net + `"} {}`,
	} {
		if _, err := r.m.LS.Lookup(context.Background(), &lookup.LookupQuestion{Service: vrec.LookupService, Query: []byte(q)}); !errors.Is(err, vlook.ErrQuestion) {
			t.Errorf("%s: %v, want a refused question", q, err)
		}
	}
}

// TestRestart: the index, the sequences of withdrawn names and the marks
// come back from the journal file; a carrier the store holds and the
// journal lacks is indexed at restore.
func TestRestart(t *testing.T) {
	r := newRig(t)
	fj, err := NewFileJournal(r.cfg.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	r.journal = fj
	r.mount(r.tracker)
	r.must(r.owner.Carry(t, r.grant(1, vtest.Later)))
	r.must(r.gw.Carry(t, r.route("2001:db8:a:1::/64", 2, vtest.Later)))
	r.must(r.gw.Carry(t, r.route("2001:db8:a:1::/64", 3, vtest.Past)))
	before := r.ask(r.question(vlook.QChanges))

	// A crash cuts the last line short and loses the line of a carrier
	// the store already holds.
	if err := fj.Close(); err != nil {
		t.Fatal(err)
	}
	lost := r.owner.Carry(t, vtest.NetworkRecord(r.net, 1, vtest.Later))
	tx, _ := transaction.NewTransactionFromBEEF(lost)
	op := transaction.Outpoint{Txid: *tx.TxID()}
	r.st.outs[op] = &bmodule.Output{Outpoint: op, Topic: r.tm().Topic, Beef: lost}
	path := filepath.Join(r.cfg.StateDir, JournalFile)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(f, `{"m":9,"c":"00`); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()

	r.mount(r.tracker)
	after := r.ask(r.question(vlook.QChanges))
	if len(before) != 2 || len(after) != 3 {
		t.Fatalf("%d changes before the restart and %d after, want 2 and 3", len(before), len(after))
	}
	for i := range before {
		if after[i].ctx != before[i].ctx {
			t.Fatalf("change %d came back as %+v, was %+v", i, after[i].ctx, before[i].ctx)
		}
	}
	if after[2].rec.Kind() != vrec.KindNetwork {
		t.Fatal("the carrier the journal lacked was not restored")
	}
	r.refused("below a withdrawn name's sequence, after a restart", r.gw.Carry(t, r.route("2001:db8:a:1::/64", 2, vtest.Later)), vrec.ReasonSequence, false)

	// A journal with a line that does not parse in its middle is refused.
	_ = fj.Close()
	text, _ := os.ReadFile(path)
	lines := strings.SplitAfter(string(text), "\n")
	lines[1] = "{broken\n"
	if err := os.WriteFile(path, []byte(strings.Join(lines, "")), 0o600); err != nil {
		t.Fatal(err)
	}
	m, err := Mount(r.host, r.cfg, nil, fj, r.seen, r.tracker, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.LS.Restore(context.Background(), nil, r.st); err == nil {
		t.Fatal("a journal with a broken line was loaded")
	}
	_ = fj.Close()
}

// TestEvicted: a record whose carrier the host evicts is answered no more
// and its name keeps its sequence.
func TestEvicted(t *testing.T) {
	r := newRig(t)
	proof := r.owner.Carry(t, r.grant(2, vtest.Later))
	r.must(proof)
	tx, _ := transaction.NewTransactionFromBEEF(proof)
	if err := r.m.LS.OutputEvicted(context.Background(), &transaction.Outpoint{Txid: *tx.TxID()}); err != nil {
		t.Fatal(err)
	}
	if got := r.ask(r.question(vlook.QChanges)); len(got) != 0 {
		t.Fatalf("an evicted record is answered")
	}
	r.refused("below an evicted record's sequence", r.owner.Carry(t, r.grant(1, vtest.Later)), vrec.ReasonSequence, false)
}

// TestConfig: the settings a host refuses to start on, and the ones it
// takes.
func TestConfig(t *testing.T) {
	r := newRig(t)
	dir := t.TempDir()
	proof := filepath.Join(dir, "net.proof")
	if err := os.WriteFile(proof, r.net.Proof, 0o600); err != nil {
		t.Fatal(err)
	}
	good := map[string]string{"BVPC_NETWORKS": r.net.Topic + "=" + proof, "BVPC_STATE_DIR": filepath.Join(dir, "state"),
		"BVPC_HEADERS_URL": "http://127.0.0.1:1", "OVERLAY_TOPICS": vrec.CarryName(r.net.ID) + ",tm_other"}
	env := func(over map[string]string) func(string) string {
		return func(k string) string {
			if v, ok := over[k]; ok {
				return v
			}
			return good[k]
		}
	}
	m, err := New(r.host, env(nil))
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Module.Topics) != 1 || m.Module.Lookups[vrec.LookupService] == nil || m.Front != nil || r.m.Front == nil {
		t.Fatalf("the module mounts %d topics", len(m.Module.Topics))
	}
	if len(vrec.CarryName(r.net.ID)) != 64 || vrec.CarryName(r.net.ID) != "tm_bvpc_"+hex.EncodeToString(r.net.ID[:])[:56] {
		t.Fatalf("the carry name is %s", vrec.CarryName(r.net.ID))
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- m.Start(ctx) }()
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	for name, over := range map[string]map[string]string{
		"no networks":        {"BVPC_NETWORKS": ""},
		"no proof":           {"BVPC_NETWORKS": r.net.Topic},
		"a relative proof":   {"BVPC_NETWORKS": r.net.Topic + "=net.proof"},
		"a missing proof":    {"BVPC_NETWORKS": r.net.Topic + "=" + proof + ".none"},
		"not a topic name":   {"BVPC_NETWORKS": "tm_demo=" + proof},
		"a network twice":    {"BVPC_NETWORKS": r.net.Topic + "=" + proof + "," + r.net.Topic + "=" + proof},
		"no state directory": {"BVPC_STATE_DIR": ""},
		"a relative state":   {"BVPC_STATE_DIR": "state"},
		"a bad stamp floor":  {"BVPC_MIN_STAMP_SAT": "-1"},
		"a bad listen":       {"BVPC_LISTEN": "8080"},
		"a bad payee key":    {"BVPC_PAYEE_KEY": "zz"},
		"an unowned topic":   {"OVERLAY_TOPICS": "tm_bvpc_" + strings.Repeat("0", 56)},
	} {
		if m, err := New(r.host, env(over)); err == nil {
			_ = m.Close()
			t.Errorf("%s: the module was built", name)
		}
	}
}

// TestTermsRoute: the terms route is mounted with no price. It answers a
// question free, and serves no terms document while nothing is priced.
func TestTermsRoute(t *testing.T) {
	r := newRig(t)
	if r.m.Front == nil {
		t.Fatal("no terms route")
	}
	for _, c := range Classes {
		if !c.Free {
			t.Fatalf("the class %s can be priced", c.Name)
		}
	}
	r.must(r.owner.Carry(t, r.grant(1, vtest.Later)))
	srv := httptest.NewServer(r.m.Front)
	defer srv.Close()
	q, _ := json.Marshal(map[string]any{"service": vrec.LookupService, "query": r.question(vlook.QRecords)})
	res, err := http.Post(srv.URL+"/lookup", "application/json", strings.NewReader(string(q)))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	_ = res.Body.Close()
	var list struct {
		Type    string `json:"type"`
		Outputs []struct {
			Beef    []int `json:"beef"`
			Context []int `json:"context"`
		} `json:"outputs"`
	}
	if err := json.Unmarshal(body, &list); err != nil || res.StatusCode != 200 || list.Type != "output-list" || len(list.Outputs) != 1 || len(list.Outputs[0].Beef) == 0 {
		t.Fatalf("the terms route answered %d %s (%v)", res.StatusCode, body, err)
	}
	res, err = http.Get(srv.URL + "/" + vrec.LookupService + "/terms")
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.StatusCode != 404 {
		t.Fatalf("a host that prices nothing answered its terms with %d", res.StatusCode)
	}
}
