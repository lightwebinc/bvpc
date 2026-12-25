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
	"slices"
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

	// The gateway's grant is held: a route of a key with none stops
	// before any of these checks.
	r.must(r.owner.Carry(t, r.grant(2, vtest.Later)))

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
	r.refused("lower sequence", r.owner.Carry(t, r.grant(1, vtest.Later)), vrec.ReasonSequence, false)
	r.refused("different record", r.owner.Carry(t, r.grant(2, vtest.Later+1)), vrec.ReasonDifferent, false)

	// One stamp used twice. The carrier the host holds, sent again, is
	// answered as admitted and changes nothing. Another carrier on its
	// stamp is refused, and so is the first one once the host no longer
	// holds it.
	g3 := r.owner.Envelope(t, r.grant(3, vtest.Later))
	first := r.owner.CarryOn(t, g3, 40)
	r.must(first)
	r.must(first)
	if len(r.st.outs) != 1 || r.host.Count("bvpc_admitted_total", "kind=held decision=same") != 1 {
		t.Fatal("a carrier the host holds, sent again, changed something")
	}
	r.refused("two carriers on one stamp", r.owner.CarryOn(t, r.owner.Envelope(t, r.grant(4, vtest.Later)), 40), "stamp_fork", false)
	g4 := r.owner.Envelope(t, r.grant(4, vtest.Later))
	r.must(r.owner.CarryEnvelope(t, g4))
	r.refused("a replaced carrier again", first, "stamp_replay", false)

	// A route outside its grant, with the grant held.
	r.refused("route outside its grant", r.gw.Carry(t, r.route("2001:db8:b:1::/64", 1, vtest.Later)), vrec.ReasonAuthority, false)
	r.refused("route longer than the grant allows", r.gw.Carry(t, r.route("2001:db8:a:1:2::/80", 1, vtest.Later)), vrec.ReasonAuthority, false)

	// A route by peering with a peer the owner has named no record for.
	peer := [32]byte{7}
	byPeering := r.route("2001:db8:c:1::/64", 1, vtest.Later)
	byPeering.Authority = []vrec.Authority{{Kind: vrec.EvidencePeering, Evidence: peer[:]}}
	r.refused("route by a peering nobody made", r.gw.Carry(t, byPeering), vrec.ReasonPeering, true)
	// A route record of a key the owner never granted is not kept.
	r.refused("route of a key with no grant", stranger.Carry(t, vtest.Route(r.net.ID, stranger.ID, "2001:db8:a:1::/64", 1, vtest.Later)), vrec.ReasonAuthority, true)

	// The same record on another carrier changes nothing and uses no
	// stamp.
	before := len(r.seen.m)
	r.must(r.owner.CarryEnvelope(t, g4))
	if len(r.seen.m) != before || len(r.m.LS.stamps.reserved) != 0 || r.host.Count("bvpc_admitted_total", "kind=grant decision=same") != 1 {
		t.Fatalf("a record already held used a stamp or was not counted as the same")
	}
	if got := r.ask(r.question(vlook.QRecords)); len(got) != 1 || vrec.SequenceOf(got[0].rec) != 4 {
		t.Fatalf("after the refusals the host answers %d records", len(got))
	}
	if n := len(r.st.outs); n != 1 {
		t.Fatalf("storage holds %d outputs, want the one grant in force", n)
	}
}

// TestRouteNeedsItsGrant: a route record sent before the host holds its
// gateway's grant is refused for now, is not stored, and has not used its
// stamp: the same carrier is taken once the grant is there.
func TestRouteNeedsItsGrant(t *testing.T) {
	r := newRig(t)
	route := r.gw.Carry(t, r.route("2001:db8:a:1::/64", 1, vtest.Later))
	r.refused("before its grant", route, vrec.ReasonAuthority, true)
	if len(r.st.outs) != 0 || len(r.seen.m) != 0 || len(r.m.LS.stamps.reserved) != 0 {
		t.Fatal("a route refused for now was stored or used its stamp")
	}
	r.must(r.owner.Carry(t, r.grant(1, vtest.Later)))
	r.must(route)
	if got := r.ask(r.question(vlook.QRecords)); len(got) != 2 || got[1].rec.Kind() != vrec.KindRoute || got[1].ctx.Waiting {
		t.Fatalf("after its grant the route is answered as %+v", got)
	}
}

// TestNoGrantNoName: route records from 100 keys the owner never granted
// leave nothing on the host: no name, no stored carrier, no answer.
func TestNoGrantNoName(t *testing.T) {
	r := newRig(t)
	r.must(r.owner.Carry(t, r.grant(1, vtest.Later)))
	for i := range 100 {
		k := vtest.NewParty(t, byte(0x60+i), uint32(300+i))
		r.tracker.Roots[k.Height] = vtest.Tracker(k).Roots[k.Height]
		r.refused("a key with no grant", k.Carry(t, vtest.Route(r.net.ID, k.ID, "2001:db8:a:1::/64", 1, vtest.Later)), vrec.ReasonAuthority, true)
	}
	names, stored, _ := r.m.LS.Index.Counts(r.now)
	if names != 1 || stored != 1 || len(r.st.outs) != 1 || len(r.seen.m) != 1 {
		t.Fatalf("the host keeps %d names, %d records, %d outputs and %d stamps, want one of each", names, stored, len(r.st.outs), len(r.seen.m))
	}
	for _, q := range []string{vlook.QRecords, vlook.QChanges, vlook.QNetwork} {
		for _, a := range r.ask(r.question(q)) {
			if a.rec.Kind() == vrec.KindRoute {
				t.Fatalf("%s answers a route of a key with no grant", q)
			}
		}
	}
}

// TestOwner: the owner is proven from headers when the first record
// arrives. A proof for another topic, or a proof the headers do not reach,
// refuses every record until it is proven.
func TestOwner(t *testing.T) {
	r := newRig(t)
	grant := r.owner.Carry(t, r.grant(1, vtest.Later))
	root := r.tracker.Roots[r.net.Height]
	delete(r.tracker.Roots, r.net.Height)
	logs := len(r.host.Logs)
	r.mount(r.tracker)
	if !slices.ContainsFunc(r.host.Logs[logs:], func(l string) bool { return strings.Contains(l, "not proven") }) {
		t.Fatal("a mount that could not prove the owner said nothing")
	}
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

// TestWaitingRoute: a route record whose grant is held and not live is
// kept and marked waiting, after the owner's records and the routes in
// force. A grant that expires or is withdrawn makes its routes wait, and a
// route sent under a withdrawn grant is taken and waits.
func TestWaitingRoute(t *testing.T) {
	r := newRig(t)
	gw2 := vtest.NewParty(t, 0x23, 107)
	r.tracker.Roots[107] = vtest.Tracker(gw2).Roots[107]
	r.must(r.owner.Carry(t, r.grant(1, vtest.Later-600)))
	r.must(r.gw.Carry(t, r.route("2001:db8:a:1::/64", 1, vtest.Later)))
	r.must(r.owner.Carry(t, vtest.Grant(r.net.ID, gw2.ID, "2001:db8:b::/48", 64, 1, vtest.Later)))
	r.must(gw2.Carry(t, vtest.Route(r.net.ID, gw2.ID, "2001:db8:b:1::/64", 1, vtest.Later)))
	kinds := func(got []answered) string {
		var b strings.Builder
		for _, a := range got {
			b.WriteString(map[uint8]string{vrec.KindGrant: "g", vrec.KindRoute: "r", vrec.KindNetwork: "n"}[a.rec.Kind()])
			if a.ctx.Waiting {
				b.WriteString("w")
			}
			if a.ctx.Withdrawn {
				b.WriteString("x")
			}
		}
		return b.String()
	}
	if got := kinds(r.ask(r.question(vlook.QRecords))); got != "ggrr" {
		t.Fatalf("the records are answered as %s, want the grants and then the routes", got)
	}
	// The first grant expires: its route waits and goes last.
	r.now = time.Unix(vtest.Later-300, 0)
	got := r.ask(r.question(vlook.QRecords))
	if kinds(got) != "grrw" || got[1].rec.(*vrec.Route).Gateway != gw2.ID {
		t.Fatalf("after a grant expired the records are %s, want the route in force before the one that waits", kinds(got))
	}
	// The second grant is withdrawn: its route waits too, and a new route
	// of that gateway is taken and waits.
	r.must(r.owner.Carry(t, vtest.Grant(r.net.ID, gw2.ID, "2001:db8:b::/48", 64, 2, vtest.Past)))
	if got := kinds(r.ask(r.question(vlook.QRecords))); got != "rwrw" {
		t.Fatalf("after a grant was withdrawn the records are %s", got)
	}
	r.must(gw2.Carry(t, vtest.Route(r.net.ID, gw2.ID, "2001:db8:b:2::/64", 2, vtest.Later)))
	if got := kinds(r.ask(r.question(vlook.QChanges))); got != "gxrwrw" {
		t.Fatalf("the changes are %s, want the withdrawn grant and two routes that wait", got)
	}
	// Pages keep the order.
	q := r.question(vlook.QChanges)
	q.Limit = 1
	var paged string
	for range 4 {
		got := r.ask(q)
		paged += kinds(got)
		if len(got) != 1 || !got[0].ctx.More {
			break
		}
		q.Cursor, q.Host = got[0].ctx.Next, got[0].ctx.Host
	}
	if paged != "gxrwrw" {
		t.Fatalf("page by page the changes are %s", paged)
	}
}

// TestStoredAgain: the record a name holds, sent on a new stamp when the
// host no longer stores its carrier, is stored again.
func TestStoredAgain(t *testing.T) {
	r := newRig(t)
	env := r.owner.Envelope(t, r.grant(2, vtest.Later))
	first := r.owner.CarryEnvelope(t, env)
	r.must(first)
	tx, _ := transaction.NewTransactionFromBEEF(first)
	if err := r.m.LS.OutputEvicted(context.Background(), &transaction.Outpoint{Txid: *tx.TxID()}); err != nil {
		t.Fatal(err)
	}
	delete(r.st.outs, transaction.Outpoint{Txid: *tx.TxID()})
	if got := r.ask(r.question(vlook.QRecords)); len(got) != 0 {
		t.Fatal("an evicted record is answered")
	}
	r.must(r.owner.CarryEnvelope(t, env))
	if got := r.ask(r.question(vlook.QRecords)); len(got) != 1 || vrec.SequenceOf(got[0].rec) != 2 || len(r.seen.m) != 2 {
		t.Fatalf("the record sent again is answered as %+v", got)
	}
}

// TestTwoNetworks: a question about one network reads and answers only
// that network's records, and a carrier on one network's topic that names
// the other is refused there and left out of the index.
func TestTwoNetworks(t *testing.T) {
	r := newRig(t)
	other := vtest.NewNet(t, r.owner, 2, 108)
	r.tracker.Roots[108] = vtest.Tracker(other).Roots[108]
	n2, err := NewNetwork(other.Topic, other.Proof)
	if err != nil {
		t.Fatal(err)
	}
	r.cfg.Networks = append(r.cfg.Networks, n2)
	r.mount(r.tracker)
	for i := range 3 {
		r.must(r.owner.Carry(t, r.grant(uint64(i+1), vtest.Later)))
	}
	tm2 := r.m.Module.Topics[n2.Carry].(*TopicManager)
	theirs := r.owner.Carry(t, vtest.Grant(other.ID, r.gw.ID, "2001:db8:c::/48", 64, 7, vtest.Later))
	if _, err := tm2.Admit(context.Background(), theirs); err != nil {
		t.Fatal(err)
	}
	if err := r.m.LS.take(context.Background(), r.m.LS.nets[other.ID], theirs); err != nil {
		t.Fatal(err)
	}
	tx, _ := transaction.NewTransactionFromBEEF(theirs)
	op := transaction.Outpoint{Txid: *tx.TxID()}
	r.st.outs[op] = &bmodule.Output{Outpoint: op, Topic: n2.Carry, Beef: theirs}

	mine := r.ask(r.question(vlook.QChanges))
	q := r.question(vlook.QChanges)
	q.Network = hex.EncodeToString(other.ID[:])
	its := r.ask(q)
	if len(mine) != 1 || vrec.SequenceOf(mine[0].rec) != 3 || len(its) != 1 || vrec.SequenceOf(its[0].rec) != 7 {
		t.Fatalf("the two networks answer %+v and %+v", mine, its)
	}
	seen := 0
	r.m.LS.Index.Scan(r.net.ID, false, 0, func(row Row) bool {
		seen++
		if row.Name.Network != r.net.ID {
			t.Fatal("a scan of one network read another's record")
		}
		return true
	})
	if seen != 1 {
		t.Fatalf("a scan of one network read %d records, want its one", seen)
	}
	// On the wrong topic: the manager refuses it, and the index does too
	// when it is handed the stored carrier directly.
	wrong := r.owner.Carry(t, vtest.Grant(other.ID, r.gw.ID, "2001:db8:c::/48", 64, 8, vtest.Later))
	r.refused("another network's record", wrong, vrec.ReasonNetwork, false)
	if _, _, err := r.m.LS.Index.Take(r.net.ID, r.owner.Envelope(t, vtest.Grant(other.ID, r.gw.ID, "2001:db8:c::/48", 64, 8, vtest.Later)), chainhash.Hash{1}, r.now); !errors.Is(err, vrec.ErrNetwork) {
		t.Fatalf("the index took another network's record: %v", err)
	}
	if err := r.m.LS.take(context.Background(), r.m.LS.nets[r.net.ID], wrong); err != nil {
		t.Fatal(err)
	}
	if got := r.ask(q); len(got) != 1 || vrec.SequenceOf(got[0].rec) != 7 {
		t.Fatal("a carrier stored under the wrong topic was indexed")
	}
}

// TestPeeringQuestion: the one peering record a network's owner signed
// about one other network, and nothing else; its withdrawal too, so that
// an asker that holds the record learns it is gone.
func TestPeeringQuestion(t *testing.T) {
	r := newRig(t)
	peer, third := [32]byte{7}, [32]byte{8}
	r.must(r.owner.Carry(t, vtest.NetworkRecord(r.net, 1, vtest.Later)))
	r.must(r.owner.Carry(t, r.grant(1, vtest.Later)))
	r.must(r.owner.Carry(t, vtest.Peering(r.net.ID, peer, "2001:db8:b::/48", "2001:db8:a::/48", r.gw.ID, 1, vtest.Later)))
	r.must(r.owner.Carry(t, vtest.Peering(r.net.ID, third, "2001:db8:c::/48", "", r.gw.ID, 1, vtest.Later)))
	q := r.question(vlook.QPeering)
	q.Peer = hex.EncodeToString(peer[:])
	got := r.ask(q)
	if len(got) != 1 || got[0].ctx.Withdrawn || got[0].ctx.More {
		t.Fatalf("the peering question answers %+v, want one record", got)
	}
	if p := got[0].rec.(*vrec.Peering); p.Peer != peer || len(p.Export) != 1 || p.Export[0].String() != "2001:db8:a::/48" {
		t.Fatalf("the peering question answers %+v", p)
	}
	q3 := q
	q3.Peer = hex.EncodeToString(third[:])
	if got := r.ask(q3); len(got) != 1 || got[0].rec.(*vrec.Peering).Peer != third || len(got[0].rec.(*vrec.Peering).Export) != 0 {
		t.Fatalf("the question for the third network answers %+v", got)
	}
	none := q
	none.Peer = hex.EncodeToString(make([]byte, 32))
	if got := r.ask(none); len(got) != 0 {
		t.Fatalf("a network with no peering record is answered %d records", len(got))
	}
	net := hex.EncodeToString(r.net.ID[:])
	for _, bad := range []string{
		`{"q":"peering","network":"` + net + `"}`,
		`{"q":"peering","network":"` + net + `","peer":"` + net + `"}`,
		`{"q":"peering","network":"` + net + `","peer":"` + strings.Repeat("AB", 32) + `"}`,
		`{"q":"peering","network":"` + net + `","peer":"` + q.Peer + `","after":1}`,
		`{"q":"peering","network":"` + net + `","peer":"` + q.Peer + `","gateway":"` + hex.EncodeToString(r.gw.ID[:]) + `"}`,
		`{"q":"records","network":"` + net + `","peer":"` + q.Peer + `"}`,
	} {
		if _, err := r.m.LS.Lookup(context.Background(), &lookup.LookupQuestion{Service: vrec.LookupService, Query: []byte(bad)}); !errors.Is(err, vlook.ErrQuestion) {
			t.Errorf("%s: %v, want a refused question", bad, err)
		}
	}
	// Withdrawn: the question answers the withdrawal, and the records in
	// force do not hold it.
	r.must(r.owner.Carry(t, vtest.Peering(r.net.ID, peer, "2001:db8:b::/48", "2001:db8:a::/48", r.gw.ID, 2, vtest.Past)))
	if got := r.ask(q); len(got) != 1 || !got[0].ctx.Withdrawn || vrec.SequenceOf(got[0].rec) != 2 {
		t.Fatalf("after the withdrawal the peering question answers %+v", got)
	}
	for _, a := range r.ask(r.question(vlook.QRecords)) {
		if p, ok := a.rec.(*vrec.Peering); ok && p.Peer == peer {
			t.Fatal("a withdrawn peering record is answered as in force")
		}
	}
	// Expired and not withdrawn: answered no more.
	r.now = time.Unix(vtest.Later+1, 0)
	if got := r.ask(q3); len(got) != 0 {
		t.Fatalf("an expired peering record is answered: %+v", got)
	}
}

// TestRouteByPeering: a border gateway's route for a peer's prefix is in
// force only inside this network's import list and the peer's export list,
// and waits while the host does not hold the peer's record.
func TestRouteByPeering(t *testing.T) {
	r := newRig(t)
	farOwner := vtest.NewParty(t, 0x12, 110)
	far := vtest.NewNet(t, farOwner, 1, 111)
	for h, root := range vtest.Tracker(farOwner, far).Roots {
		r.tracker.Roots[h] = root
	}
	n2, err := NewNetwork(far.Topic, far.Proof)
	if err != nil {
		t.Fatal(err)
	}
	r.cfg.Networks = append(r.cfg.Networks, n2)
	r.mount(r.tracker)
	theirs := func(proof []byte) {
		t.Helper()
		tm2 := r.m.Module.Topics[n2.Carry].(*TopicManager)
		if _, err := tm2.Admit(context.Background(), proof); err != nil {
			t.Fatal(err)
		}
		if err := r.m.LS.take(context.Background(), r.m.LS.nets[far.ID], proof); err != nil {
			t.Fatal(err)
		}
		tx, _ := transaction.NewTransactionFromBEEF(proof)
		op := transaction.Outpoint{Txid: *tx.TxID()}
		r.st.outs[op] = &bmodule.Output{Outpoint: op, Topic: n2.Carry, Beef: proof}
	}
	border := r.grant(1, vtest.Later)
	border.Role = vrec.RoleBorder
	r.must(r.owner.Carry(t, border))
	r.must(r.owner.Carry(t, vtest.Peering(r.net.ID, far.ID, "2001:db8:b::/48", "2001:db8:a::/48", r.gw.ID, 1, vtest.Later)))
	route := func(prefix string, seq uint64) []byte {
		rt := r.route(prefix, seq, vtest.Later)
		rt.Authority = []vrec.Authority{{Kind: vrec.EvidencePeering, Evidence: far.ID[:]}}
		return r.gw.Carry(t, rt)
	}
	waiting := func() bool {
		t.Helper()
		for _, a := range r.ask(r.question(vlook.QRecords)) {
			if _, ok := a.rec.(*vrec.Route); ok {
				return a.ctx.Waiting
			}
		}
		t.Fatal("no route is answered")
		return false
	}
	// The peer's record is not on this host: the route is kept and waits.
	r.must(route("2001:db8:b:1::/64", 1))
	if !waiting() {
		t.Fatal("a route by peering is in force with no record of the peer")
	}
	// The peer opens nothing: closed by default.
	theirs(farOwner.Carry(t, vtest.Peering(far.ID, r.net.ID, "2001:db8:a::/48", "", r.gw.ID, 1, vtest.Later)))
	if !waiting() {
		t.Fatal("a route by peering is in force though the peer exports nothing")
	}
	r.refused("the peer exports nothing", route("2001:db8:b:1::/64", 2), vrec.ReasonExport, false)
	// The peer opens another prefix.
	theirs(farOwner.Carry(t, vtest.Peering(far.ID, r.net.ID, "2001:db8:a::/48", "2001:db8:b:8000::/49", r.gw.ID, 2, vtest.Later)))
	r.refused("a destination outside the export list", route("2001:db8:b:1::/64", 2), vrec.ReasonExport, false)
	// The peer opens the prefix: the route held is in force, and so is a new one.
	theirs(farOwner.Carry(t, vtest.Peering(far.ID, r.net.ID, "2001:db8:a::/48", "2001:db8:b::/48", r.gw.ID, 3, vtest.Later)))
	if waiting() {
		t.Fatal("a route inside the import list and the export list waits")
	}
	r.must(route("2001:db8:b:2::/64", 2))
	r.refused("outside the import list", route("2001:db8:c:1::/64", 3), vrec.ReasonPeering, false)
	// The grant carries the site, for a route by peering too.
	sited := r.route("2001:db8:b:2::/64", 3, vtest.Later)
	sited.Authority, sited.Site = []vrec.Authority{{Kind: vrec.EvidencePeering, Evidence: far.ID[:]}}, []byte("a")
	r.refused("a site the border's grant does not name", r.gw.Carry(t, sited), vrec.ReasonSite, false)
}

// TestSite: the grant carries the site, and a route names that site and no
// other.
func TestSite(t *testing.T) {
	r := newRig(t)
	r.must(r.owner.Carry(t, r.grant(1, vtest.Later)))
	route := func(site string, seq uint64) []byte {
		rt := r.route("2001:db8:a:1::/64", seq, vtest.Later)
		rt.Site = []byte(site)
		return r.gw.Carry(t, rt)
	}
	r.refused("a site under a grant that names none", route("a", 1), vrec.ReasonSite, false)
	r.must(route("", 1))
	g := r.grant(2, vtest.Later)
	g.Site = []byte("a")
	r.must(r.owner.Carry(t, g))
	// The route held names no site: it waits until one in the grant's site
	// replaces it.
	got := r.ask(r.question(vlook.QRecords))
	if len(got) != 2 || !got[1].ctx.Waiting {
		t.Fatalf("a route with no site under a grant with one: %+v", got)
	}
	r.refused("a site its grant does not name", route("b", 2), vrec.ReasonSite, false)
	r.refused("no site under a grant that names one", route("", 2), vrec.ReasonSite, false)
	r.must(route("a", 2))
	if got := r.ask(r.question(vlook.QRecords)); len(got) != 2 || got[1].ctx.Waiting {
		t.Fatalf("a route in its grant's site: %+v", got)
	}
}

// TestIndexRules: the index itself keeps the rules of replacement, for a
// carrier that reaches it without the manager (a restore, or two
// admissions that cross).
func TestIndexRules(t *testing.T) {
	r := newRig(t)
	x := r.m.LS.Index
	env := func(seq, expiry uint64) []byte { return r.owner.Envelope(t, r.grant(seq, expiry)) }
	if d, _, err := x.Take(r.net.ID, env(5, vtest.Later), chainhash.Hash{5}, r.now); err != nil || d != vrec.Take {
		t.Fatal(d, err)
	}
	if _, _, err := x.Take(r.net.ID, env(4, vtest.Later), chainhash.Hash{4}, r.now); !errors.Is(err, vrec.ErrSequence) {
		t.Fatalf("the index took a lower sequence: %v", err)
	}
	if _, _, err := x.Take(r.net.ID, env(5, vtest.Later+1), chainhash.Hash{6}, r.now); !errors.Is(err, vrec.ErrDifferent) {
		t.Fatalf("the index took a different record under the held sequence: %v", err)
	}
	if d, _, err := x.Take(r.net.ID, env(5, vtest.Later), chainhash.Hash{7}, r.now); err != nil || d != vrec.Same || !x.Holds(chainhash.Hash{5}) {
		t.Fatal("the same record replaced the one held", d, err)
	}
	d, replaced, err := x.Take(r.net.ID, env(6, vtest.Past), chainhash.Hash{8}, r.now)
	if err != nil || d != vrec.Withdraw || replaced == nil || *replaced != (chainhash.Hash{5}) {
		t.Fatal(d, replaced, err)
	}
	// A stored carrier with a lower sequence, handed over at a restore,
	// is left out and deleted.
	low := r.owner.Carry(t, r.grant(2, vtest.Later))
	tx, _ := transaction.NewTransactionFromBEEF(low)
	op := transaction.Outpoint{Txid: *tx.TxID()}
	r.st.outs[op] = &bmodule.Output{Outpoint: op, Topic: r.tm().Topic, Beef: low}
	r.mount(r.tracker)
	if r.st.outs[op] != nil || r.m.LS.Index.Held(vrec.Name{Network: r.net.ID, Kind: vrec.KindGrant, Subject: r.gw.ID}).Sequence != 6 {
		t.Fatal("a stored carrier below the held sequence was restored")
	}
}

// TestSweepAndCompact: an expired record's carrier, and a withdrawal's,
// leave storage after KeepExpired and their names keep their sequences;
// the journal is written again with one line a name, at start and when it
// grows.
func TestSweepAndCompact(t *testing.T) {
	r := newRig(t)
	fj, err := NewFileJournal(r.cfg.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	r.journal = fj
	r.mount(r.tracker)
	r.must(r.owner.Carry(t, vtest.NetworkRecord(r.net, 1, vtest.Later+7*86400)))
	r.must(r.owner.Carry(t, r.grant(1, vtest.Later)))
	for seq := uint64(1); seq <= 5; seq++ {
		r.must(r.gw.Carry(t, r.route("2001:db8:a:1::/64", seq, vtest.Later)))
	}
	r.must(r.gw.Carry(t, r.route("2001:db8:a:1::/64", 6, vtest.Past)))
	lines := func() int {
		text, err := os.ReadFile(filepath.Join(r.cfg.StateDir, JournalFile))
		if err != nil {
			t.Fatal(err)
		}
		return strings.Count(string(text), "\n")
	}
	if lines() != 9 || len(r.st.outs) != 3 {
		t.Fatalf("%d journal lines and %d outputs before the sweep, want 9 and 3", lines(), len(r.st.outs))
	}
	// Within KeepExpired nothing leaves.
	r.now = time.Unix(vtest.Later+3600, 0)
	r.m.LS.Sweep(context.Background())
	if len(r.st.outs) != 3 {
		t.Fatal("a record left storage before KeepExpired")
	}
	r.now = time.Unix(vtest.Later+int64(KeepExpired/time.Second)+1, 0)
	r.m.LS.Sweep(context.Background())
	if len(r.st.outs) != 1 || r.host.Count("bvpc_dropped_total", "why=expired") != 2 {
		t.Fatalf("%d outputs after the sweep, want the network record alone", len(r.st.outs))
	}
	if got := r.ask(r.question(vlook.QChanges)); len(got) != 1 || got[0].rec.Kind() != vrec.KindNetwork {
		t.Fatalf("after the sweep the changes are %+v", got)
	}
	// A restart writes the journal again: the host line and one line a
	// name. The floors hold.
	_ = fj.Close()
	r.mount(r.tracker)
	if lines() != 4 {
		t.Fatalf("%d journal lines after the restart, want 4", lines())
	}
	r.now = vtest.Now
	r.refused("below a floor", r.gw.Carry(t, r.route("2001:db8:a:1::/64", 5, vtest.Later)), vrec.ReasonSequence, false)
	r.refused("a different record at a floor", r.owner.Carry(t, r.grant(1, vtest.Later+5)), vrec.ReasonDifferent, false)
	if got := r.ask(r.question(vlook.QRecords)); len(got) != 1 {
		t.Fatalf("after the restart the host answers %d records", len(got))
	}
	// A journal that grows past its bound is written again while running.
	r.must(r.owner.Carry(t, r.grant(2, vtest.Later)))
	x := r.m.LS.Index
	for i := range 2*3 + CompactSlack {
		if _, _, err := x.Take(r.net.ID, r.gw.Envelope(t, r.route("2001:db8:a:1::/64", uint64(10+i), vtest.Later)), chainhash.Hash{byte(i), byte(i >> 8), 1}, r.now); err != nil {
			t.Fatal(err)
		}
	}
	if n := lines(); n > 2*3+CompactSlack {
		t.Fatalf("the journal holds %d lines for 3 names", n)
	}
	_ = fj.Close()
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
		q.Cursor, q.Host = last.Next, last.Host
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
	// The owner's records come first: the grant, the restored network
	// record, then the withdrawn route.
	// The read's top moved with the restored record.
	if before[1].ctx.Top != 3 || after[2].ctx.Top != 4 {
		t.Fatalf("the reads end at %d and %d, want 3 and 4", before[1].ctx.Top, after[2].ctx.Top)
	}
	before[1].ctx.Top, after[2].ctx.Top = 0, 0
	if after[0].ctx != before[0].ctx || after[2].ctx != before[1].ctx || !after[2].ctx.Withdrawn {
		t.Fatalf("the changes came back as %+v, were %+v", after, before)
	}
	if after[1].rec.Kind() != vrec.KindNetwork {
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
		"a bad validator":    {"BVPC_EVIDENCE_ROUTINATOR": "routinator"},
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

// TestStrangersExpiredRoutes: a route record that has already expired, from
// a key the owner never granted, is refused for now like any other and
// leaves no name and no floor, and its stamp and the headers are not
// looked at.
func TestStrangersExpiredRoutes(t *testing.T) {
	r := newRig(t)
	for i := range 50 {
		// No header proves the stranger's sheet: the refusal comes first.
		k := vtest.NewParty(t, byte(0x60+i), uint32(300+i))
		r.refused("an expired route of a key with no grant", k.Carry(t, vtest.Route(r.net.ID, k.ID, "2001:db8:a:1::/64", 1, vtest.Past)), vrec.ReasonAuthority, true)
	}
	names, stored, _ := r.m.LS.Index.Counts(r.now)
	if names != 0 || stored != 0 || len(r.st.outs) != 0 || len(r.seen.m) != 0 || len(r.m.LS.stamps.reserved) != 0 || r.m.LS.Index.Mark() != 0 {
		t.Fatalf("the host keeps %d names, %d records, %d outputs", names, stored, len(r.st.outs))
	}
	// With its grant held, a gateway's withdrawal is taken.
	r.must(r.owner.Carry(t, r.grant(1, vtest.Later)))
	r.must(r.gw.Carry(t, r.route("2001:db8:a:1::/64", 1, vtest.Past)))
	if names, _, _ := r.m.LS.Index.Counts(r.now); names != 2 {
		t.Fatalf("the host keeps %d names, want 2", names)
	}
}

// TestSameAgainNeedsAuthority: the record held for a name whose carrier
// the host dropped is stored again only with the authority a new route
// needs.
func TestSameAgainNeedsAuthority(t *testing.T) {
	r := newRig(t)
	r.must(r.owner.Carry(t, r.grant(1, vtest.Later)))
	env := r.gw.Envelope(t, r.route("2001:db8:a:1::/64", 1, vtest.Later))
	first := r.gw.CarryEnvelope(t, env)
	r.must(first)
	tx, _ := transaction.NewTransactionFromBEEF(first)
	if err := r.m.LS.OutputEvicted(context.Background(), &transaction.Outpoint{Txid: *tx.TxID()}); err != nil {
		t.Fatal(err)
	}
	// The grant now covers another prefix.
	r.must(r.owner.Carry(t, vtest.Grant(r.net.ID, r.gw.ID, "2001:db8:b::/48", 64, 2, vtest.Later)))
	r.refused("the same route outside its grant", r.gw.CarryEnvelope(t, env), vrec.ReasonAuthority, false)
	if _, stored, _ := r.m.LS.Index.Counts(r.now); stored != 1 {
		t.Fatalf("%d records stored, want the grant alone", stored)
	}
}

// admitOnly is the manager's decision with nothing stored: the engine has
// not stored the carrier yet, or never does.
func (r *rig) admitOnly(tm *TopicManager, proof []byte) error {
	_, err := tm.Admit(context.Background(), proof)
	return err
}

// TestReservations: a stamp held for a carrier that passed is held until
// the carrier is stored, is refused, or ReserveFor has gone by; and a
// submission releases only what it reserved itself.
func TestReservations(t *testing.T) {
	owner := vtest.NewParty(t, 0x11, 101)
	gw := vtest.NewParty(t, 0x21, 102)
	one, two := vtest.NewNet(t, owner, 1, 100), vtest.NewNet(t, owner, 2, 99)
	r := newRigOf(t, owner, gw, one)
	n2, err := NewNetwork(two.Topic, two.Proof)
	if err != nil {
		t.Fatal(err)
	}
	r.cfg.Networks = append(r.cfg.Networks, n2)
	r.tracker = vtest.Tracker(owner, gw, one, two)
	r.mount(r.tracker)
	tm1 := r.tm()
	tm2 := r.m.Module.Topics[n2.Carry].(*TopicManager)
	wantNotYet := func(name string, err error) {
		t.Helper()
		var ref *Refused
		if !errors.As(err, &ref) || !ref.NotYet {
			t.Fatalf("%s: got %v, want a refusal for now", name, err)
		}
	}

	// A passes on network one and is not stored yet. Sent to network
	// two it is refused, and that must not free A's stamp for B.
	a := owner.CarryOn(t, owner.Envelope(t, vtest.Grant(one.ID, gw.ID, "2001:db8:a::/48", 64, 1, vtest.Later)), 7)
	b := owner.CarryOn(t, owner.Envelope(t, vtest.Grant(one.ID, gw.ID, "2001:db8:a::/48", 64, 2, vtest.Later)), 7)
	if err := r.admitOnly(tm1, a); err != nil {
		t.Fatal(err)
	}
	var ref *Refused
	if err := r.admitOnly(tm2, a); !errors.As(err, &ref) || ref.Reason != vrec.ReasonNetwork {
		t.Fatalf("A on the other network: %v", err)
	}
	wantNotYet("B on A's stamp after A was refused elsewhere", r.admitOnly(tm1, b))
	// A again, while it holds its stamp, passes.
	if err := r.admitOnly(tm1, a); err != nil {
		t.Fatal(err)
	}
	// The engine never stored A: after ReserveFor the stamp is B's, and A
	// stored late is left out.
	r.now = r.now.Add(ReserveFor)
	r.must(b)
	if err := r.m.LS.take(context.Background(), r.m.LS.carry[tm1.Topic], a); err != nil {
		t.Fatal(err)
	}
	if h := r.m.LS.Index.Held(vrec.Name{Network: one.ID, Kind: vrec.KindGrant, Subject: gw.ID}); h == nil || h.Sequence != 2 || r.m.LS.Index.Mark() != 1 {
		t.Fatalf("the name holds %+v", h)
	}

	// C passes and holds stamp 8, and loses its name to D before it is
	// stored: the index refuses C, and its stamp is free at once for E.
	c := owner.CarryOn(t, owner.Envelope(t, vtest.Grant(one.ID, gw.ID, "2001:db8:a::/48", 64, 3, vtest.Later)), 8)
	if err := r.admitOnly(tm1, c); err != nil {
		t.Fatal(err)
	}
	r.must(owner.CarryOn(t, owner.Envelope(t, vtest.Grant(one.ID, gw.ID, "2001:db8:a::/48", 64, 4, vtest.Later)), 9))
	e := owner.CarryOn(t, owner.Envelope(t, vtest.Grant(one.ID, gw.ID, "2001:db8:a::/48", 64, 5, vtest.Later)), 8)
	wantNotYet("E while C holds the stamp", r.admitOnly(tm1, e))
	if err := r.m.LS.take(context.Background(), r.m.LS.carry[tm1.Topic], c); err != nil {
		t.Fatal(err)
	}
	r.must(e)
	if len(r.m.LS.stamps.reserved) != 0 {
		t.Fatalf("%d stamps are still reserved", len(r.m.LS.stamps.reserved))
	}
}

// TestReadTop: a record that changes while a read is paged is not in the
// read, and a read of changes after the read's top gives it.
func TestReadTop(t *testing.T) {
	r := newRig(t)
	var gws []*vtest.Party
	for i := range 3 {
		gw := vtest.NewParty(t, byte(0x40+i), uint32(110+i))
		r.tracker.Roots[gw.Height] = vtest.Tracker(gw).Roots[gw.Height]
		gws = append(gws, gw)
		r.must(r.owner.Carry(t, vtest.Grant(r.net.ID, gw.ID, "2001:db8:a::/48", 64, 1, vtest.Later)))
	}
	for _, gw := range gws {
		r.must(gw.Carry(t, vtest.Route(r.net.ID, gw.ID, "2001:db8:a:1::/64", 1, vtest.Later)))
	}
	q := r.question(vlook.QChanges)
	q.Limit = 2
	got := r.ask(q)
	last := got[len(got)-1].ctx
	if last.Top != 6 || !last.More {
		t.Fatalf("the first page ends as %+v", last)
	}
	// A grant arrives in the class the read has already passed.
	late := vtest.NewParty(t, 0x50, 120)
	r.must(r.owner.Carry(t, vtest.Grant(r.net.ID, late.ID, "2001:db8:a::/48", 64, 1, vtest.Later)))
	seen := len(got)
	for last.More {
		q.Cursor, q.Host = last.Next, last.Host
		got = r.ask(q)
		for _, a := range got {
			if a.ctx.Mark > 6 {
				t.Fatalf("the read answers mark %d, past its top", a.ctx.Mark)
			}
		}
		seen += len(got)
		last = got[len(got)-1].ctx
	}
	if seen != 6 || last.Top != 6 {
		t.Fatalf("the read gave %d records and ends as %+v", seen, last)
	}
	q = r.question(vlook.QChanges)
	q.After, q.Host = last.Top, last.Host
	if got = r.ask(q); len(got) != 1 || got[0].ctx.Mark != 7 || got[0].ctx.Top != 7 {
		t.Fatalf("the changes after the top are %+v", got)
	}
}

// padded is a store whose carriers come back with their BEEF made longer.
type padded struct {
	*store
	pad int
}

func (p *padded) FindOutput(ctx context.Context, o *transaction.Outpoint, topic string) (*bmodule.Output, error) {
	got, err := p.store.FindOutput(ctx, o, topic)
	if got == nil || err != nil {
		return got, err
	}
	c := *got
	c.Beef = append(append([]byte{}, got.Beef...), make([]byte, p.pad)...)
	return &c, nil
}

// TestAnswerBytes: an answer stops at vlook.MaxAnswerBytes of BEEF and
// says there is more.
func TestAnswerBytes(t *testing.T) {
	r := newRig(t)
	for i := range 6 {
		gw := vtest.NewParty(t, byte(0x40+i), uint32(110+i))
		r.must(r.owner.Carry(t, vtest.Grant(r.net.ID, gw.ID, "2001:db8:a::/48", 64, 1, vtest.Later)))
	}
	r.m.LS.mu.Lock()
	r.m.LS.storage = &padded{r.st, 1 << 20}
	r.m.LS.mu.Unlock()
	q := r.question(vlook.QRecords)
	total := 0
	for page := 0; ; page++ {
		raw, _ := json.Marshal(q)
		outs, err := r.m.LS.Answer(context.Background(), vrec.LookupService, raw)
		if err != nil {
			t.Fatal(err)
		}
		size := 0
		for _, o := range outs {
			size += len(o.Beef)
		}
		var last vlook.Context
		if err := json.Unmarshal(outs[len(outs)-1].Context, &last); err != nil {
			t.Fatal(err)
		}
		total += len(outs)
		if size > vlook.MaxAnswerBytes {
			t.Fatalf("page %d holds %d bytes of BEEF", page, size)
		}
		if !last.More {
			break
		}
		if len(outs) != 3 || page > 1 {
			t.Fatalf("page %d holds %d records", page, len(outs))
		}
		q.Cursor, q.Host = last.Next, last.Host
	}
	if total != 6 {
		t.Fatalf("the pages hold %d records, want 6", total)
	}
}
