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
	"github.com/lightwebinc/bcommon/carrier"
	"github.com/lightwebinc/bcommon/guard"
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

// Kinds name the four records in the admission counter.
var Kinds = map[uint8]string{vrec.KindGrant: "grant", vrec.KindRoute: "route", vrec.KindNetwork: "network", vrec.KindPeering: "peering"}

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
}

// network is one carried network and its owner, once proven.
type network struct {
	Network
	mu    sync.Mutex
	owner *[33]byte
}

// Service is the module's one state: the index, the door the topic
// managers admit through, and ls_bvpc. Its methods are safe for concurrent
// use.
type Service struct {
	o     Options
	Index *Index
	nets  map[[32]byte]*network
	carry map[string]*network

	// admit makes one admission's check and its stamp's record one step.
	admit sync.Mutex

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
	s := &Service{o: o, Index: NewIndex(o.Journal), nets: map[[32]byte]*network{}, carry: map[string]*network{}}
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

// heldSeen is the record of stamps used for one check: it reads the
// record and holds back what the verifier adds, so a stamp is recorded as
// used only once the whole check has passed. A carrier refused at a later
// step, which may be sent again, has not used its stamp.
type heldSeen struct {
	postage.Seen
	adds []func() error
}

func (h *heldSeen) Add(o postage.Outpoint, c [32]byte, height uint32) error {
	h.adds = append(h.adds, func() error { return h.Seen.Add(o, c, height) })
	return nil
}

func (h *heldSeen) commit() error {
	for _, add := range h.adds {
		if err := add(); err != nil {
			return err
		}
	}
	return h.Sync()
}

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

// check is the whole check of one stamp proof for a network this host
// carries, against the index as it stands: vrec.CheckCarrier with the
// host's headers, the proven owner and the record of stamps used. commit
// records the stamp as used; the caller calls it once it takes the record.
func (s *Service) check(ctx context.Context, n *network, proof []byte) (c *vrec.Carried, commit func() error, err error) {
	owner, err := s.ownerOf(ctx, n)
	if err != nil {
		return nil, nil, err
	}
	seen := &heldSeen{Seen: s.o.Seen}
	v := &postage.Verifier{Headers: s.o.Headers, Policy: postage.Policy{MinValue: s.o.MinStamp, Seen: seen}, MaxBytes: vrec.MaxProof}
	c, err = vrec.CheckCarrier(ctx, v, proof, s.Index.State(n.ID, owner, s.o.Now()))
	if err != nil {
		return nil, nil, err
	}
	return c, seen.commit, nil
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
func (t *TopicManager) Admit(ctx context.Context, proof []byte) (overlay.AdmittanceInstructions, error) {
	none := overlay.AdmittanceInstructions{OutputsToAdmit: []uint32{}, CoinsToRetain: []uint32{}}
	m := t.s.o.Host.Metrics()
	t.s.admit.Lock()
	defer t.s.admit.Unlock()
	c, commit, err := t.s.check(ctx, t.n, proof)
	if err != nil {
		var r *vrec.Refusal
		if !errors.As(err, &r) {
			return none, err
		}
		m.Inc("bvpc_refused_total", map[string]string{"reason": r.Reason}, 1)
		t.s.o.Host.Log("tm_bvpc refused", map[string]any{"topic": t.Topic, "reason": r.Reason, "detail": r.Err.Error()})
		return none, &Refused{App: Name, Reason: r.Reason, Detail: r.Err.Error(), NotYet: r.NotYet}
	}
	m.Inc("bvpc_admitted_total", map[string]string{"kind": Kinds[c.Record.Kind()], "decision": c.Decision.String()}, 1)
	if c.Decision == vrec.Same {
		// The record held, on another carrier: nothing changes, and the
		// stamp is not used.
		return none, nil
	}
	if err := commit(); err != nil {
		return none, fmt.Errorf("vmod: the record of stamps used: %w", err)
	}
	return overlay.AdmittanceInstructions{OutputsToAdmit: []uint32{0}, CoinsToRetain: []uint32{}}, nil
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

// envelopeOf reads the envelope a stored carrier holds.
func envelopeOf(beef []byte) (*transaction.Transaction, []byte, error) {
	_, tx, _, err := guard.ParseBEEFWithin(beef, vrec.MaxProof, guard.DefaultLimits())
	if err != nil {
		return nil, nil, err
	}
	if tx == nil {
		return nil, nil, errors.New("vmod: the BEEF names no transaction")
	}
	c, err := carrier.Decode(tx, vrec.Profile().Classify)
	if err != nil {
		return nil, nil, err
	}
	return tx, c.Payload, nil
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

// take indexes one stored carrier. A record the index refuses now (another
// took its name between the manager's check and here) is logged and left.
func (s *Service) take(ctx context.Context, n *network, beef []byte) error {
	tx, env, err := envelopeOf(beef)
	if err != nil {
		return err
	}
	id := *tx.TxID()
	d, replaced, err := s.Index.Take(env, id, s.o.Now())
	switch {
	case errors.Is(err, vrec.ErrSequence), errors.Is(err, vrec.ErrDifferent):
		s.o.Host.Log("ls_bvpc left a stored record out", map[string]any{"txid": id.String(), "why": err.Error()})
		s.delete(ctx, n, id, "refused")
		return nil
	case err != nil:
		return err
	}
	if d != vrec.Same {
		s.o.Host.Metrics().Inc("bvpc_journal_lines_total", nil, 1)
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

// Restore implements module.Restorer: the index from the journal, then
// every carrier of this module's topics the host hands over that the
// journal lacks.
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
		if nw == nil || o.Outpoint.Index != 0 || s.Index.Known(o.Outpoint.Txid) {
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
	s.mu.Lock()
	s.restored = true
	s.mu.Unlock()
	return n, nil
}

// rows are the index's answer to a question, before the bounds.
func (s *Service) rows(q *vlook.Question) ([]Row, error) {
	id, gw, err := q.IDs()
	if err != nil {
		return nil, err
	}
	if s.nets[id] == nil {
		return nil, fmt.Errorf("%w: this host does not carry the network %s", vlook.ErrQuestion, q.Network)
	}
	now := s.o.Now()
	after := q.After
	if q.Host != "" && q.Host != s.Index.Host() {
		after = 0
	}
	switch q.Q {
	case vlook.QNetwork:
		return s.Index.List(id, 0, false, now, func(n vrec.Name) bool { return n.Kind == vrec.KindNetwork }), nil
	case vlook.QGateway:
		return s.Index.List(id, after, false, now, func(n vrec.Name) bool {
			return (n.Kind == vrec.KindGrant || n.Kind == vrec.KindRoute) && n.Subject == gw
		}), nil
	case vlook.QChanges:
		return s.Index.List(id, after, true, now, nil), nil
	}
	return s.Index.List(id, after, false, now, nil), nil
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
	rows, err := s.rows(q)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	storage, restored := s.storage, s.restored
	s.mu.Unlock()
	if storage == nil || !restored {
		return nil, errNoStorage
	}
	limit := q.Limit
	if limit == 0 {
		limit = vlook.DefaultLimit
	}
	host, now := s.Index.Host(), s.o.Now()
	out := make([]bmodule.HydratedOutput, 0, min(len(rows), limit))
	var last *vlook.Context
	size := 0
	more := false
	for _, r := range rows {
		found, err := storage.FindOutput(ctx, &transaction.Outpoint{Txid: r.Carrier}, "")
		if err != nil {
			return nil, err
		}
		if found == nil || found.Beef == nil {
			continue
		}
		if len(out) > 0 && (len(out) >= limit || size+len(found.Beef) > vlook.MaxAnswerBytes) {
			more = true
			break
		}
		c := &vlook.Context{Mark: r.Mark, Host: host, Withdrawn: r.Withdrawn}
		if rt, ok := r.Record.(*vrec.Route); ok && !r.Withdrawn {
			c.Waiting = s.Index.Waiting(rt, now)
		}
		size += len(found.Beef)
		out = append(out, bmodule.HydratedOutput{Beef: found.Beef})
		last = c
		if err := setContext(&out[len(out)-1], c); err != nil {
			return nil, err
		}
	}
	if more && last != nil {
		last.More = true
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
		"grant and the route records of one `gateway` key) and `changes` (records marked",
		"after `after`, withdrawals included). `records`, `gateway` and `changes` page by",
		"`after`, `host` and `limit`. An answer is a list of carriers with their sheets,",
		"each with a context: the host's `mark`, `waiting`, `withdrawn` and `more`. Every",
		"question is free.",
	}, "\n")
}

// GetMetaData implements module.LookupService.
func (s *Service) GetMetaData() *overlay.MetaData {
	return &overlay.MetaData{Name: vrec.LookupService, Description: "Answers for the records of the networks this host carries."}
}

// seenPath is the record of stamps used in a state directory.
func seenPath(dir string) string { return filepath.Join(dir, SeenFile) }
