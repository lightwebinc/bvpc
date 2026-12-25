package vmod

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/bsv-blockchain/go-sdk/overlay"
	"github.com/bsv-blockchain/go-sdk/overlay/lookup"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/transaction/chaintracker"
	bmodule "github.com/lightwebinc/bcommon/module"
	"github.com/lightwebinc/bcommon/postage"

	"github.com/lightwebinc/bvpc/vlook"
	"github.com/lightwebinc/bvpc/vrec"
)

// SeenFile is the record of stamps used, in the state directory.
const SeenFile = "bvpc-stamps.log"

// Refused is raised for every refusal, so the engine stores nothing and
// does not record the carrier as applied (bcommon module.Refused).
type Refused = bmodule.Refused

// Deleter is a storage that can delete an output: a replaced record's
// carrier leaves storage when the storage can do it.
type Deleter interface {
	DeleteOutput(ctx context.Context, outpoint *transaction.Outpoint, topic string) error
}

// Decisions are the decisions an admitted carrier is counted by.
var Decisions = []string{vrec.Take.String(), vrec.Same.String(), vrec.Withdraw.String()}

// Kinds name the five records in the admission counter.
var Kinds = map[uint8]string{vrec.KindGrant: "grant", vrec.KindRoute: "route", vrec.KindNetwork: "network", vrec.KindPeering: "peering", vrec.KindTransit: "transit"}

// Options build a Service.
type Options struct {
	Networks []Network
	Host     bmodule.Host
	Journal  Journal
	// Seen is the record of stamps used; nil keeps it in memory.
	Seen postage.Seen
	// Headers are the host's block headers.
	Headers chaintracker.ChainTracker
	// MinStamp is the least face value of a record's stamp.
	MinStamp uint64
	// Now is the host's clock; time.Now when nil.
	Now func() time.Time
	// Evidence checks a grant by evidence kind 2 or 3. nil refuses every
	// route under such a grant (evidence_rsc), never takes it.
	Evidence vrec.GrantVerifier
}

// KeepExpired is how long a record's carrier stays in storage after the
// record expired, or after it was taken as a withdrawal: long enough for
// an asker that polls for changes to learn of a withdrawal, and for the
// record a withdrawal replaced to expire by itself at the default
// lifetimes.
const KeepExpired = 24 * time.Hour

// network is one carried network and its owner, once proven.
type network struct {
	Network
	// admit makes one admission to the network's topic one step: its
	// check reads the index and the record of stamps used as they stand.
	admit sync.Mutex
	mu    sync.Mutex
	owner *[33]byte
}

// stamps is the record of stamps used, shared by every network's
// admissions. A stamp is written to the record only when the engine has
// stored its carrier (Service.take); between a carrier's check and that
// moment the stamp is reserved in memory, so no other carrier passes on
// it.
type stamps struct {
	mu       sync.Mutex
	now      func() time.Time
	seen     postage.Seen
	reserved map[postage.Outpoint]reservation
}

// reservation is a stamp held for a carrier that passed its check, since
// at.
type reservation struct {
	carrier [32]byte
	at      time.Time
}

// ReserveFor is how long a stamp stays reserved for a carrier the engine
// has not stored: the module is not told when the engine fails to store,
// so after this another carrier may pass on the stamp. A carrier stored
// later than this finds its stamp claimed and is left out (stamps.claim).
const ReserveFor = time.Minute

// claim reports whether a stored carrier may use a stamp: no other
// carrier used it or holds it. The stamp is then held for the carrier.
func (s *stamps) claim(o postage.Outpoint, carrier [32]byte) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if by, ok := s.seen.Lookup(o); ok {
		return by == carrier
	}
	if r, ok := s.reserved[o]; ok && r.carrier != carrier {
		return false
	}
	s.reserved[o] = reservation{carrier, s.now()}
	return true
}

// free gives up a carrier's hold of a stamp.
func (s *stamps) free(o postage.Outpoint, carrier [32]byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r, ok := s.reserved[o]; ok && r.carrier == carrier {
		delete(s.reserved, o)
	}
}

// record writes a stamp as used by a carrier, once.
func (s *stamps) record(o postage.Outpoint, carrier [32]byte, height uint32) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.reserved, o)
	if _, ok := s.seen.Lookup(o); ok {
		return nil
	}
	if err := s.seen.Add(o, carrier, height); err != nil {
		return err
	}
	return s.seen.Sync()
}

// checkSeen is the record of stamps used as one check sees it: the
// record, and the stamps other carriers have reserved. What the verifier
// adds is a reservation, not a record. adds are the reservations this
// check made: it releases those, never one an earlier check holds.
type checkSeen struct {
	s       *stamps
	carrier [32]byte
	adds    []postage.Outpoint
}

func (c *checkSeen) Lookup(o postage.Outpoint) ([32]byte, bool) {
	c.s.mu.Lock()
	defer c.s.mu.Unlock()
	return c.s.seen.Lookup(o)
}

func (c *checkSeen) Add(o postage.Outpoint, carrier [32]byte, _ uint32) error {
	c.s.mu.Lock()
	defer c.s.mu.Unlock()
	now := c.s.now()
	if r, ok := c.s.reserved[o]; ok && now.Sub(r.at) < ReserveFor {
		if r.carrier != carrier {
			return fmt.Errorf("the stamp is being used by the carrier %s", chainhash.Hash(r.carrier))
		}
		return nil
	}
	c.s.reserved[o] = reservation{carrier, now}
	c.carrier = carrier
	c.adds = append(c.adds, o)
	return nil
}

func (c *checkSeen) Sync() error { return nil }

func (c *checkSeen) Floor() uint32 {
	c.s.mu.Lock()
	defer c.s.mu.Unlock()
	return c.s.seen.Floor()
}

// release gives up the check's reservations: its carrier was not taken.
func (c *checkSeen) release() {
	c.s.mu.Lock()
	defer c.s.mu.Unlock()
	for _, o := range c.adds {
		if r, ok := c.s.reserved[o]; ok && r.carrier == c.carrier {
			delete(c.s.reserved, o)
		}
	}
}

// Service is the module's one state: the index, the door the topic
// managers admit through, and ls_bvpc. Its methods are safe for concurrent
// use.
type Service struct {
	o      Options
	Index  *Index
	nets   map[[32]byte]*network
	carry  map[string]*network
	stamps *stamps

	mu       sync.Mutex
	storage  bmodule.RestoreStorage
	restored bool
}

var (
	_ bmodule.LookupService = (*Service)(nil)
	_ bmodule.Restorer      = (*Service)(nil)
)

// NewService makes the service of the networks configured.
func NewService(o Options) (*Service, error) {
	if len(o.Networks) == 0 || o.Host == nil || o.Journal == nil || o.Headers == nil {
		return nil, errors.New("vmod: networks, a host, a journal and headers are required")
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Seen == nil {
		o.Seen = &memSeen{m: map[postage.Outpoint][32]byte{}}
	}
	s := &Service{o: o, Index: NewIndex(o.Journal), nets: map[[32]byte]*network{}, carry: map[string]*network{},
		stamps: &stamps{now: o.Now, seen: o.Seen, reserved: map[postage.Outpoint]reservation{}}}
	for _, n := range o.Networks {
		if s.carry[n.Carry] != nil {
			return nil, fmt.Errorf("vmod: two networks are carried under %s", n.Carry)
		}
		nw := &network{Network: n}
		s.nets[n.ID], s.carry[n.Carry] = nw, nw
	}
	return s, nil
}

// memSeen is a record of stamps used, in memory.
type memSeen struct {
	m map[postage.Outpoint][32]byte
}

func (s *memSeen) Lookup(o postage.Outpoint) ([32]byte, bool) { c, ok := s.m[o]; return c, ok }
func (s *memSeen) Add(o postage.Outpoint, c [32]byte, _ uint32) error {
	if _, ok := s.m[o]; !ok {
		s.m[o] = c
	}
	return nil
}
func (s *memSeen) Sync() error   { return nil }
func (s *memSeen) Floor() uint32 { return 0 }

// ownerOf is the network's owner, proven against headers the first time
// it is asked and kept from then on.
func (s *Service) ownerOf(ctx context.Context, n *network) ([33]byte, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.owner != nil {
		return *n.owner, nil
	}
	t, err := vrec.ProveOwner(ctx, s.o.Headers, n.Proof, n.ID)
	if err != nil {
		return [33]byte{}, err
	}
	n.owner = &t.Owner
	return t.Owner, nil
}

// Prove proves every network's owner that is not proven yet, and logs
// each that cannot be: a host whose headers have not reached a proof
// starts, and proves the owner when the first record arrives.
func (s *Service) Prove(ctx context.Context) {
	for _, n := range s.o.Networks {
		if _, err := s.ownerOf(ctx, s.nets[n.ID]); err != nil {
			s.o.Host.Log("bvpc: the owner of a network is not proven; its records are refused until it is", map[string]any{"network": n.Topic, "topic": n.Carry, "err": err.Error()})
		}
	}
}

// check is the whole check of one stamp proof for a network this host
// carries, against the index as it stands: vrec.CheckCarrier with the
// host's headers, the proven owner and the record of stamps used. A
// carrier that passes holds a reservation of its stamp; the caller
// releases it when it does not take the record.
// state is what a check of a record of network reads: the index's state
// and this host's evidence checker.
func (s *Service) state(network [32]byte, owner [33]byte, now time.Time) *vrec.State {
	st := s.Index.State(network, owner, now)
	st.Evidence = s.o.Evidence
	return st
}

func (s *Service) check(ctx context.Context, n *network, proof []byte) (*vrec.Carried, *checkSeen, error) {
	owner, err := s.ownerOf(ctx, n)
	if err != nil {
		return nil, nil, err
	}
	seen := &checkSeen{s: s.stamps}
	v := &postage.Verifier{Headers: s.o.Headers, Policy: postage.Policy{MinValue: s.o.MinStamp, Seen: seen}, MaxBytes: vrec.MaxProof}
	c, err := vrec.CheckCarrier(ctx, v, proof, s.state(n.ID, owner, s.o.Now()))
	if err != nil {
		seen.release()
		return nil, nil, err
	}
	return c, seen, nil
}

// TopicManager is the manager of one network's control topic.
type TopicManager struct {
	Topic string
	s     *Service
	n     *network
}

var _ bmodule.TopicManager = (*TopicManager)(nil)

// proofOf is the submission as a stamp proof: the carrier with its sheet
// and the sheet's Merkle path, as Atomic BEEF.
func proofOf(ctx context.Context, beef *transaction.Beef, txid *chainhash.Hash) ([]byte, error) {
	if beef != nil && txid != nil {
		if tx := beef.FindTransactionForSigningByHash(txid); tx != nil {
			return tx.AtomicBEEF(false)
		}
	}
	if raw, ok := bmodule.Submission(ctx); ok {
		return raw, nil
	}
	return nil, errors.New("vmod: the host handed the manager no transaction")
}

// IdentifyAdmissibleOutputs implements bcommon's module.TopicManager: a
// carrier that passes admits its one output, and every refusal is raised.
func (t *TopicManager) IdentifyAdmissibleOutputs(ctx context.Context, beef *transaction.Beef, txid *chainhash.Hash, _ []uint32) (overlay.AdmittanceInstructions, error) {
	none := overlay.AdmittanceInstructions{OutputsToAdmit: []uint32{}, CoinsToRetain: []uint32{}}
	proof, err := proofOf(ctx, beef, txid)
	if err != nil {
		return none, err
	}
	return t.Admit(ctx, proof)
}

// Admit decides one stamp proof.
//
// A crash must not turn a good carrier into one refused for good, so the
// order is: the manager checks and reserves the stamp in memory; the
// engine stores the carrier; the lookup service journals the record and
// only then writes the stamp as used (Service.take). A crash before the
// engine stores leaves nothing, and the carrier is taken when sent again.
// A crash after it leaves a stored carrier that Restore indexes and whose
// stamp it writes. A carrier sent again after all of it is answered as
// admitted, not as a replay: the store is idempotent.
func (t *TopicManager) Admit(ctx context.Context, proof []byte) (overlay.AdmittanceInstructions, error) {
	none := overlay.AdmittanceInstructions{OutputsToAdmit: []uint32{}, CoinsToRetain: []uint32{}}
	take := overlay.AdmittanceInstructions{OutputsToAdmit: []uint32{0}, CoinsToRetain: []uint32{}}
	m := t.s.o.Host.Metrics()
	t.n.admit.Lock()
	defer t.n.admit.Unlock()
	c, seen, err := t.s.check(ctx, t.n, proof)
	if err != nil {
		var r *vrec.Refusal
		if !errors.As(err, &r) {
			return none, err
		}
		if r.Reason == "stamp_replay" {
			if tx, _, perr := vrec.Carrier(proof); perr == nil && t.s.Index.Holds(*tx.TxID()) {
				m.Inc("bvpc_admitted_total", map[string]string{"kind": "held", "decision": vrec.Same.String()}, 1)
				return take, nil
			}
		}
		m.Inc("bvpc_refused_total", map[string]string{"reason": r.Reason}, 1)
		t.s.o.Host.Log("tm_bvpc refused", map[string]any{"topic": t.Topic, "reason": r.Reason, "detail": r.Err.Error()})
		return none, &Refused{App: Name, Reason: r.Reason, Detail: r.Err.Error(), NotYet: r.NotYet}
	}
	m.Inc("bvpc_admitted_total", map[string]string{"kind": Kinds[c.Record.Kind()], "decision": c.Decision.String()}, 1)
	if c.Decision == vrec.Same && t.s.Index.Stored(c.Name) {
		// The record held, on another carrier: nothing changes, and the
		// stamp is not used.
		seen.release()
		return none, nil
	}
	// Taken, or the record held whose carrier the host no longer stores:
	// the new carrier is stored in its place.
	return take, nil
}

// GetDocumentation implements module.TopicManager.
func (t *TopicManager) GetDocumentation() string {
	return strings.Join([]string{
		"# " + t.Topic,
		"",
		"The control topic of the network " + t.n.Topic + ": carriers that can never be",
		"mined, each on a stamp of its signer, each holding one signed record (a network",
		"record, a grant, a route record or a peering record). A carrier is admitted on its",
		"own bytes, the host's headers and the records the topic already holds. Every",
		"refusal is raised, so nothing refused is recorded.",
	}, "\n")
}

// GetMetaData implements module.TopicManager.
func (t *TopicManager) GetMetaData() *overlay.MetaData {
	return &overlay.MetaData{Name: t.Topic, Description: "Admits the records of the network " + t.n.Topic + "."}
}

// AdmissionMode implements module.LookupService: the whole transaction.
func (*Service) AdmissionMode() bmodule.AdmissionMode { return bmodule.AdmitWholeTx }

// SpendNotificationMode implements module.LookupService: a carrier is
// never spent.
func (*Service) SpendNotificationMode() bmodule.SpendNotificationMode { return bmodule.SpendNone }

// Restored reports whether Restore has run.
func (s *Service) Restored() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.restored
}

// OutputAdmittedByTopic implements module.LookupService: the index takes
// the record the manager admitted and the engine stored.
func (s *Service) OutputAdmittedByTopic(ctx context.Context, p *bmodule.OutputAdmittedByTopic) error {
	n := s.carry[p.Topic]
	if n == nil || p.Outpoint.Index != 0 {
		return nil
	}
	return s.take(ctx, n, p.AtomicBEEF)
}

// take indexes one stored carrier of a network's topic and writes its
// stamp as used. It takes the same carrier any number of times. A record
// the index refuses (another took its name between the manager's check
// and here, or it names another network), or whose stamp another carrier
// has, is logged, deleted from storage and left out, and its hold of the
// stamp is given up.
func (s *Service) take(ctx context.Context, n *network, beef []byte) error {
	tx, env, err := vrec.Carrier(beef)
	if err != nil {
		return err
	}
	id := *tx.TxID()
	var op *postage.Outpoint
	if in := tx.Inputs[0]; in.SourceTXID != nil && in.SourceTransaction != nil && in.SourceTransaction.MerklePath != nil {
		o := postage.NewOutpoint(*in.SourceTXID, in.SourceTxOutIndex)
		op = &o
		if !s.stamps.claim(o, id) {
			s.o.Host.Log("ls_bvpc left a stored record out", map[string]any{"txid": id.String(), "why": "another carrier has its stamp"})
			s.delete(ctx, n, id, "refused")
			return nil
		}
	}
	d, replaced, err := s.Index.Take(n.ID, env, id, s.o.Now())
	if err != nil && op != nil {
		// Not taken: the stamp is free for another carrier.
		s.stamps.free(*op, id)
	}
	switch {
	case errors.Is(err, vrec.ErrSequence), errors.Is(err, vrec.ErrDifferent), errors.Is(err, vrec.ErrNetwork):
		s.o.Host.Log("ls_bvpc left a stored record out", map[string]any{"txid": id.String(), "why": err.Error()})
		s.delete(ctx, n, id, "refused")
		return nil
	case err != nil:
		return err
	}
	if d != vrec.Same {
		s.o.Host.Metrics().Inc("bvpc_journal_lines_total", nil, 1)
	}
	if op != nil {
		if err := s.stamps.record(*op, id, tx.Inputs[0].SourceTransaction.MerklePath.BlockHeight); err != nil {
			s.o.Host.Log("ls_bvpc could not write a stamp as used", map[string]any{"txid": id.String(), "err": err.Error()})
		}
	}
	if replaced != nil {
		s.delete(ctx, n, *replaced, "replaced")
	}
	return nil
}

// delete removes a carrier's output from the host's storage, when the
// storage can delete.
func (s *Service) delete(ctx context.Context, n *network, id chainhash.Hash, why string) {
	s.o.Host.Metrics().Inc("bvpc_dropped_total", map[string]string{"why": why}, 1)
	s.mu.Lock()
	st := s.storage
	s.mu.Unlock()
	if d, ok := st.(Deleter); ok {
		if err := d.DeleteOutput(ctx, &transaction.Outpoint{Txid: id}, n.Carry); err != nil {
			s.o.Host.Log("ls_bvpc could not delete a carrier", map[string]any{"txid": id.String(), "err": err.Error()})
		}
	}
}

// OutputEvicted implements module.LookupService: the record an evicted
// carrier holds is answered no more, and its name keeps its sequence.
func (s *Service) OutputEvicted(_ context.Context, o *transaction.Outpoint) error {
	dropped, err := s.Index.Drop(o.Txid)
	if dropped {
		s.o.Host.Metrics().Inc("bvpc_dropped_total", map[string]string{"why": "evicted"}, 1)
	}
	return err
}

// Sweep drops the records that expired, or were taken as withdrawals,
// more than KeepExpired ago, and deletes their carriers from storage. Each
// name keeps its sequence.
func (s *Service) Sweep(ctx context.Context) {
	gone, err := s.Index.Expire(s.o.Now(), KeepExpired)
	if err != nil {
		s.o.Host.Log("ls_bvpc could not drop expired records", map[string]any{"err": err.Error()})
	}
	for _, g := range gone {
		if n := s.nets[g.Network]; n != nil {
			s.delete(ctx, n, g.Carrier, "expired")
		}
	}
}

// Restore implements module.Restorer: the index from the journal, then
// every carrier of this module's topics the host hands over that the
// index does not hold, then a sweep of what expired.
func (s *Service) Restore(ctx context.Context, outputs []bmodule.Output, storage bmodule.RestoreStorage) (int, error) {
	n, err := s.Index.Load()
	if err != nil {
		return 0, err
	}
	s.mu.Lock()
	s.storage = storage
	s.mu.Unlock()
	for _, o := range outputs {
		nw := s.carry[o.Topic]
		if nw == nil || o.Outpoint.Index != 0 || s.Index.Holds(o.Outpoint.Txid) {
			continue
		}
		beef := o.Beef
		if beef == nil && storage != nil {
			full, err := storage.FindOutput(ctx, &o.Outpoint, o.Topic)
			if err != nil {
				return n, err
			}
			if full != nil {
				beef = full.Beef
			}
		}
		if beef == nil {
			continue
		}
		if err := s.take(ctx, nw, beef); err != nil {
			s.o.Host.Log("ls_bvpc could not restore a stored carrier", map[string]any{"txid": o.Outpoint.Txid.String(), "err": err.Error()})
			continue
		}
		n++
	}
	s.Sweep(ctx)
	s.mu.Lock()
	s.restored = true
	s.mu.Unlock()
	return n, nil
}

// The classes an answer is ordered by: the owner's records first, then
// the route records in force, then those that wait, then those withdrawn.
const (
	classOwner = iota
	classRoute
	classWaiting
	classWithdrawn
)

// found is one record chosen for an answer.
type found struct {
	row   Row
	class int
}

// parseCursor reads a cursor: the class and mark of the last record
// answered, and top, the index's mark when the read began. A read answers
// no record marked after its top, so a record that changes while the
// read is paged is left to a later read of changes after top.
func parseCursor(c string) (class int, mark, top uint64, err error) {
	if c == "" {
		return 0, 0, 0, nil
	}
	if _, err := fmt.Sscanf(c, "%d.%d.%d", &class, &mark, &top); err != nil || class < classOwner || class > classWithdrawn || c != cursor(class, mark, top) {
		return 0, 0, 0, fmt.Errorf("%w: cursor", vlook.ErrQuestion)
	}
	return class, mark, top, nil
}

func cursor(class int, mark, top uint64) string { return fmt.Sprintf("%d.%d.%d", class, mark, top) }

// choose lists the records that answer a question, in the answer's order,
// and stops at one more than most: the caller then knows there are more.
// It reads only the question's network, each of its two lists in mark
// order, and sorts nothing. top is the mark the read began at.
func (s *Service) choose(q *vlook.Question, most int) (out []found, top uint64, err error) {
	id, gw, err := q.IDs()
	if err != nil {
		return nil, 0, err
	}
	if s.nets[id] == nil {
		return nil, 0, fmt.Errorf("%w: this host does not carry the network %s", vlook.ErrQuestion, q.Network)
	}
	from, fromMark, top, err := parseCursor(q.Cursor)
	if err != nil {
		return nil, 0, err
	}
	after := q.After
	if q.Host != "" && q.Host != s.Index.Host() {
		// Another state's marks: the answer starts from the beginning.
		after, from, fromMark, top = 0, 0, 0, 0
	}
	if mark := s.Index.Mark(); top == 0 || top > mark {
		top = mark
	}
	now := s.o.Now()
	st := s.state(id, [33]byte{}, now)
	peer := q.PeerID()
	for class := from; class <= classWithdrawn && len(out) <= most; class++ {
		if (q.Q == vlook.QNetwork || q.Q == vlook.QPeering || q.Q == vlook.QTransit) && class != classOwner {
			break
		}
		start := after
		if class == from {
			start = max64(after, fromMark)
		}
		s.Index.Scan(id, class != classOwner, start, func(r Row) bool {
			if r.Mark > top {
				return false // the list is in mark order
			}
			switch q.Q {
			case vlook.QNetwork:
				if r.Name.Kind != vrec.KindNetwork {
					return true
				}
			case vlook.QGateway:
				if (r.Name.Kind != vrec.KindGrant && r.Name.Kind != vrec.KindRoute) || r.Name.Subject != gw {
					return true
				}
			case vlook.QPeering:
				if r.Name.Kind != vrec.KindPeering || r.Name.Peer != peer {
					return true
				}
			case vlook.QTransit:
				if r.Name.Kind != vrec.KindTransit || r.Name.Subject != gw {
					return true
				}
			}
			is := classOwner
			switch rt, route := r.Record.(*vrec.Route); {
			case r.Withdrawn:
				// A withdrawal answers the two questions an asker keeps a
				// record by: without it the asker would go on using the
				// record it holds.
				if q.Q != vlook.QChanges && q.Q != vlook.QPeering && q.Q != vlook.QTransit {
					return true
				}
				if route {
					is = classWithdrawn
				}
			case !vrec.Live(r.Record, now):
				return true
			case route:
				// The same judgment admission makes of a route's authority.
				if is = classRoute; vrec.Authorized(rt, st) != nil {
					is = classWaiting
				}
			}
			if is == class {
				out = append(out, found{r, class})
			}
			return len(out) <= most
		})
	}
	return out, top, nil
}

func max64(a, b uint64) uint64 {
	if a > b {
		return a
	}
	return b
}

// Answer answers one question: the carriers, each with its BEEF from the
// host's storage and its context, within the bounds of one answer. A
// carrier storage no longer has is left out.
func (s *Service) Answer(ctx context.Context, service string, query []byte) ([]bmodule.HydratedOutput, error) {
	if service != vrec.LookupService {
		return nil, fmt.Errorf("%w: service %q", vlook.ErrQuestion, service)
	}
	q, err := vlook.ParseQuestion(query)
	if err != nil {
		return nil, err
	}
	limit := q.Limit
	if limit == 0 {
		limit = vlook.DefaultLimit
	}
	rows, top, err := s.choose(q, limit)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	storage, restored := s.storage, s.restored
	s.mu.Unlock()
	if storage == nil || !restored {
		return nil, errNoStorage
	}
	host := s.Index.Host()
	out := make([]bmodule.HydratedOutput, 0, min(len(rows), limit))
	var last *vlook.Context
	size := 0
	more := false
	for _, f := range rows {
		got, err := storage.FindOutput(ctx, &transaction.Outpoint{Txid: f.row.Carrier}, "")
		if err != nil {
			return nil, err
		}
		if got == nil || got.Beef == nil {
			continue
		}
		if len(out) > 0 && (len(out) >= limit || size+len(got.Beef) > vlook.MaxAnswerBytes) {
			more = true
			break
		}
		last = &vlook.Context{Mark: f.row.Mark, Host: host, Waiting: f.class == classWaiting, Withdrawn: f.row.Withdrawn, Next: cursor(f.class, f.row.Mark, top)}
		size += len(got.Beef)
		out = append(out, bmodule.HydratedOutput{Beef: got.Beef})
		last.Top = top
		c := *last
		c.Next, c.Top = "", 0
		if err := setContext(&out[len(out)-1], &c); err != nil {
			return nil, err
		}
	}
	if last != nil {
		// The last record says where the read stands: whether there is
		// more, and the mark to read changes from when it is done.
		last.More = more
		if !more {
			last.Next = ""
		}
		if err := setContext(&out[len(out)-1], last); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func setContext(o *bmodule.HydratedOutput, c *vlook.Context) error {
	b, err := json.Marshal(c)
	o.Context = b
	return err
}

// Lookup implements module.LookupService: an output list, each output
// with its BEEF and its context.
func (s *Service) Lookup(ctx context.Context, q *lookup.LookupQuestion) (*lookup.LookupAnswer, error) {
	outs, err := s.Answer(ctx, q.Service, q.Query)
	if err != nil {
		return nil, err
	}
	ans := &lookup.LookupAnswer{Type: lookup.AnswerTypeOutputList, Outputs: make([]*lookup.OutputListItem, 0, len(outs)), Result: outs}
	for _, o := range outs {
		ans.Outputs = append(ans.Outputs, &lookup.OutputListItem{Beef: o.Beef, OutputIndex: o.OutputIndex})
	}
	return ans, nil
}

// GetDocumentation implements module.LookupService.
func (s *Service) GetDocumentation() string {
	return strings.Join([]string{
		"# " + vrec.LookupService,
		"",
		"Questions are JSON objects with `q` and `network` (a TopicID, 64 hex characters):",
		"`network` (the network record), `records` (every record in force), `gateway` (the",
		"grant and the route records of one `gateway` key), `changes` (records marked",
		"after `after`, withdrawals included) and `peering` (the one peering record the",
		"network's owner signed about the network `peer`). An answer is a list of carriers with their",
		"sheets, the owner's records first, each with a context: the host's `mark` and",
		"`host`, `waiting`, `withdrawn`, and on the last `more`, `next` and `top`. To page, ask",
		"again with `cursor` set to `next` and `host` to the host's. Every question is free.",
	}, "\n")
}

// GetMetaData implements module.LookupService.
func (s *Service) GetMetaData() *overlay.MetaData {
	return &overlay.MetaData{Name: vrec.LookupService, Description: "Answers for the records of the networks this host carries."}
}

// seenPath is the record of stamps used in a state directory.
func seenPath(dir string) string { return filepath.Join(dir, SeenFile) }
