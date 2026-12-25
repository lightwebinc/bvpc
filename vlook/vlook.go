// Package vlook is the lookup of a network's records: the questions
// ls_bvpc answers, as an overlay host reads them and as a client asks them,
// and a client that asks several hosts, checks every carrier it is given
// with vrec.CheckCarrier, and keeps the highest sequence of each name.
//
// A client asks only the hosts its caller names (bcommon lookup).
package vlook

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/bsv-blockchain/go-sdk/transaction/chaintracker"
	"github.com/lightwebinc/bcommon/hostset"
	"github.com/lightwebinc/bcommon/lookup"
	"github.com/lightwebinc/bcommon/postage"

	"github.com/lightwebinc/bvpc/vrec"
)

// The six questions.
const (
	// QNetwork asks for the network record of a network.
	QNetwork = "network"
	// QRecords asks for every record in force for a network.
	QRecords = "records"
	// QGateway asks for the records in force for one gateway key: its
	// grant and its route records.
	QGateway = "gateway"
	// QChanges asks for the records of a network that changed after a
	// mark the host gave. Unlike the others it also answers a withdrawal,
	// so the asker learns that a record it holds is gone.
	QChanges = "changes"
	// QPeering asks for the one peering record a network's owner signed
	// about one other network. A gateway asks a peer network's hosts for
	// it: a route by peering needs the peer's record as well as its own
	// network's.
	QPeering = "peering"
	// QTransit asks for the one transit record of a station, under the
	// transit operator's topic: a sender asks it of the station a via
	// locator names.
	QTransit = "transit"
)

// Classes are the questions, in the order the terms document lists them.
var Classes = []string{QNetwork, QRecords, QGateway, QChanges, QPeering, QTransit}

// The bounds of one answer. A host answers at least one record.
const (
	DefaultLimit   = 256
	MaxLimit       = 1024
	MaxAnswerBytes = 4 << 20
	// MaxQuestion bounds a question's JSON.
	MaxQuestion = 1024
)

// ErrQuestion is a question a host does not read.
var ErrQuestion = errors.New("vlook: bad question")

// Question is one question to ls_bvpc.
type Question struct {
	// Q is the question: QNetwork, QRecords, QGateway, QChanges, QPeering
	// or QTransit.
	Q string `json:"q"`
	// Network is the network's TopicID, 64 hex characters; for QTransit,
	// the transit operator's topic.
	Network string `json:"network"`
	// Gateway is a gateway's identity key, 66 hex characters: QGateway
	// only.
	Gateway string `json:"gateway,omitempty"`
	// Peer is the other network's TopicID, 64 hex characters: QPeering
	// only. Network is the network whose owner signed the record, and Peer
	// the network the record is about.
	Peer string `json:"peer,omitempty"`
	// Station is a transit station's identity key, 66 hex characters:
	// QTransit only.
	Station string `json:"station,omitempty"`
	// After is a mark: the answer holds records the host marked after it.
	// Zero starts from the beginning. QRecords and QChanges page by it.
	After uint64 `json:"after,omitempty"`
	// Host is the host identifier that came with After. A host whose
	// identifier differs has lost the state the mark was counted in, and
	// answers from the beginning.
	Host string `json:"host,omitempty"`
	// Cursor continues an answer that was cut at a bound: the Next of its
	// last record, with Host set to that record's.
	Cursor string `json:"cursor,omitempty"`
	// Limit bounds the records of one answer; zero is DefaultLimit.
	Limit int `json:"limit,omitempty"`
}

// ParseQuestion reads a question strictly: no key but its own.
func ParseQuestion(raw []byte) (*Question, error) {
	if len(raw) > MaxQuestion {
		return nil, fmt.Errorf("%w: over %d bytes", ErrQuestion, MaxQuestion)
	}
	var q Question
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&q); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrQuestion, err)
	}
	if d.More() {
		return nil, fmt.Errorf("%w: bytes after the question", ErrQuestion)
	}
	if _, _, err := q.IDs(); err != nil {
		return nil, err
	}
	return &q, nil
}

func lowerHex(s string, n int) ([]byte, bool) {
	b, err := hex.DecodeString(s)
	return b, err == nil && len(b) == n && hex.EncodeToString(b) == s
}

// IDs checks the question and returns its network and, for QGateway, its
// gateway key, or for QTransit, its station key.
func (q *Question) IDs() (network [32]byte, gateway [33]byte, err error) {
	n, ok := lowerHex(q.Network, 32)
	if !ok {
		return network, gateway, fmt.Errorf("%w: network is not 64 lowercase hex characters", ErrQuestion)
	}
	copy(network[:], n)
	switch q.Q {
	case QGateway:
		g, ok := lowerHex(q.Gateway, 33)
		if !ok {
			return network, gateway, fmt.Errorf("%w: gateway is not 66 lowercase hex characters", ErrQuestion)
		}
		copy(gateway[:], g)
	case QTransit:
		st, ok := lowerHex(q.Station, 33)
		if !ok {
			return network, gateway, fmt.Errorf("%w: station is not 66 lowercase hex characters", ErrQuestion)
		}
		if q.Gateway != "" {
			return network, gateway, fmt.Errorf("%w: %s takes no gateway", ErrQuestion, q.Q)
		}
		copy(gateway[:], st)
	case QNetwork, QRecords, QChanges, QPeering:
		if q.Gateway != "" {
			return network, gateway, fmt.Errorf("%w: %s takes no gateway", ErrQuestion, q.Q)
		}
	default:
		return network, gateway, fmt.Errorf("%w: unknown question %q", ErrQuestion, q.Q)
	}
	if q.Limit < 0 || q.Limit > MaxLimit {
		return network, gateway, fmt.Errorf("%w: limit over %d", ErrQuestion, MaxLimit)
	}
	if len(q.Cursor) > 32 || len(q.Host) > 32 {
		return network, gateway, fmt.Errorf("%w: cursor or host too long", ErrQuestion)
	}
	if (q.Q == QNetwork || q.Q == QPeering || q.Q == QTransit) && (q.After != 0 || q.Host != "" || q.Cursor != "") {
		return network, gateway, fmt.Errorf("%w: %s takes no mark", ErrQuestion, q.Q)
	}
	if q.Q != QTransit && q.Station != "" {
		return network, gateway, fmt.Errorf("%w: %s takes no station", ErrQuestion, q.Q)
	}
	switch p, ok := lowerHex(q.Peer, 32); {
	case q.Q != QPeering && q.Peer != "":
		return network, gateway, fmt.Errorf("%w: %s takes no peer", ErrQuestion, q.Q)
	case q.Q == QPeering && !ok:
		return network, gateway, fmt.Errorf("%w: peer is not 64 lowercase hex characters", ErrQuestion)
	case q.Q == QPeering && [32]byte(p) == network:
		return network, gateway, fmt.Errorf("%w: a network does not peer with itself", ErrQuestion)
	}
	return network, gateway, nil
}

// PeerID is the other network of a QPeering question that passed IDs, and
// zero for any other question.
func (q *Question) PeerID() (peer [32]byte) {
	if p, ok := lowerHex(q.Peer, 32); ok && q.Q == QPeering {
		copy(peer[:], p)
	}
	return peer
}

// Context is what a host says beside one carrier of an answer.
type Context struct {
	// Mark is the host's mark of this record, and Host the identifier of
	// the state it was counted in. Both are the host's own and mean
	// nothing to another host.
	Mark uint64 `json:"mark"`
	Host string `json:"host"`
	// Waiting is a route record the host keeps and whose authority it
	// does not hold. It is a hint: the asker decides for itself.
	Waiting bool `json:"waiting,omitempty"`
	// Withdrawn is a record that has withdrawn its name (QChanges only).
	Withdrawn bool `json:"withdrawn,omitempty"`
	// More, on the last record of an answer, says the answer was cut at a
	// bound, and Next is the cursor to ask again with.
	More bool   `json:"more,omitempty"`
	Next string `json:"next,omitempty"`
	// Top, on the last record of an answer, is the host's mark when the
	// read began. The read answers nothing marked after it, so a later
	// QChanges after Top misses nothing that changed during the read.
	Top uint64 `json:"top,omitempty"`
}

// Item is one record of an answer: its stamp proof (the carrier, its sheet
// and the sheet's Merkle path, as Atomic BEEF) and the host's context.
type Item struct {
	Proof   []byte
	Context Context
}

// MaxBody bounds the body of one answer as a client reads it: the answer's
// bytes written as a JSON array of numbers, the widest form a host writes,
// and room for the contexts.
const MaxBody = 4*(MaxAnswerBytes+vrec.MaxProof) + 1<<20

// ErrIncomplete is a host whose answer stopped before its end: it failed
// part way, broke a bound, or went past the page bound. What it gave
// before that was kept.
var ErrIncomplete = errors.New("vlook: the host's answer is incomplete")

// Client asks hosts for records.
type Client struct {
	// Headers is the asker's own header source. Required by Collect.
	Headers chaintracker.ChainTracker
	// MinValue is the least face value of a record's stamp the asker takes.
	MinValue uint64
	// Hosts is how a base URL's addresses are reached; nil asks the
	// addresses the name resolves to. Its MaxBody, when zero, is set to
	// MaxBody, so no answer is read past that.
	Hosts *hostset.Client
	// Now is the asker's clock; time.Now when nil.
	Now func() time.Time
	// MaxPages bounds the pages asked of one host for one question; zero
	// is 64.
	MaxPages int
	// Evidence checks a grant by evidence kind 2 or 3 (package evidence).
	// nil refuses every route under such a grant (evidence_rsc).
	Evidence vrec.GrantVerifier

	once sync.Once
}

func (c *Client) hosts() *hostset.Client {
	c.once.Do(func() {
		if c.Hosts == nil {
			c.Hosts = &hostset.Client{}
		}
		if c.Hosts.MaxBody == 0 {
			c.Hosts.MaxBody = MaxBody
		}
	})
	return c.Hosts
}

// Ask asks one host one question and returns one answer, unchecked but
// within the bounds of an answer: the body is read no further than
// MaxBody, and an answer with more records than the question's limit, a
// proof over vrec.MaxProof or more than MaxAnswerBytes of proofs is an
// error.
func (c *Client) Ask(ctx context.Context, base string, q Question) ([]Item, error) {
	if _, _, err := q.IDs(); err != nil {
		return nil, err
	}
	answers, err := lookup.Query(ctx, c.hosts(), base, lookup.Question{Service: vrec.LookupService, Query: q})
	if err != nil {
		return nil, err
	}
	if len(answers) == 0 {
		return nil, fmt.Errorf("vlook: %s did not answer", base)
	}
	outs := answers[0].Answer.Outputs
	limit := q.Limit
	if limit == 0 {
		limit = DefaultLimit
	}
	if len(outs) > limit {
		return nil, fmt.Errorf("vlook: %s answered %d records, over the %d asked for", base, len(outs), limit)
	}
	items := make([]Item, 0, len(outs))
	size := 0
	for i, o := range outs {
		if len(o.Beef) > vrec.MaxProof {
			return nil, fmt.Errorf("vlook: %s answered a proof of %d bytes, over %d", base, len(o.Beef), vrec.MaxProof)
		}
		// A host answers at least one record, whatever its size.
		if size += len(o.Beef); i > 0 && size > MaxAnswerBytes {
			return nil, fmt.Errorf("vlook: %s answered more than %d bytes of proofs", base, MaxAnswerBytes)
		}
		it := Item{Proof: o.Beef}
		if len(o.Context) > 0 {
			if err := json.Unmarshal(o.Context, &it.Context); err != nil {
				return nil, fmt.Errorf("vlook: %s: a record's context does not parse: %w", base, err)
			}
		}
		items = append(items, it)
	}
	return items, nil
}

// Pages asks one host a question page after page and hands each page to
// each as it arrives, so the caller holds one page at a time. It returns
// the mark to read changes from next (the host's mark when the read
// began, or the highest mark seen when the host gives none) and the
// host's identifier (q's own when nothing came). An error of each stops it and is returned. A host that fails
// after its first page, or answers more than MaxPages pages, is an error
// that wraps ErrIncomplete: the pages before it were handed over.
func (c *Client) Pages(ctx context.Context, base string, q Question, each func([]Item) error) (Context, error) {
	last := Context{Mark: q.After, Host: q.Host}
	pages := c.MaxPages
	if pages <= 0 {
		pages = 64
	}
	for page := range pages {
		items, err := c.Ask(ctx, base, q)
		if err != nil {
			if page > 0 {
				err = fmt.Errorf("%w: %w", ErrIncomplete, err)
			}
			return last, err
		}
		if len(items) == 0 {
			return last, nil
		}
		for _, it := range items {
			last.Mark = max(last.Mark, it.Context.Mark)
		}
		end := items[len(items)-1].Context
		last.Host = end.Host
		last.Mark = max(last.Mark, end.Top)
		if err := each(items); err != nil {
			return last, err
		}
		if !end.More {
			return last, nil
		}
		if end.Next == "" || end.Next == q.Cursor {
			return last, fmt.Errorf("%w: %s says there is more and gives no new cursor", ErrIncomplete, base)
		}
		q.Cursor, q.Host = end.Next, end.Host
	}
	return last, fmt.Errorf("%w: %s answered more than %d pages", ErrIncomplete, base, pages)
}

// All is Pages into one list: every record a host answers, unchecked. On
// an error that wraps ErrIncomplete the records before it are returned
// with it. It holds every page at once: at most MaxPages answers.
func (c *Client) All(ctx context.Context, base string, q Question) ([]Item, Context, error) {
	var all []Item
	last, err := c.Pages(ctx, base, q, func(items []Item) error {
		all = append(all, items...)
		return nil
	})
	if err != nil && !errors.Is(err, ErrIncomplete) {
		return nil, last, err
	}
	return all, last, err
}

// Request is what Collect is asked.
type Request struct {
	// Network is the network's TopicID, and OwnerProof its data topic's
	// ownership proof, which the asker holds from its own configuration.
	Network    [32]byte
	OwnerProof []byte
	// Hosts are the base URLs of the overlay hosts to ask: at least two,
	// from operators that are independent where there are any.
	Hosts []string
	// Held returns the sequence and hash the asker already keeps for a
	// name, or nil: a record below it is refused. A nil function holds
	// nothing.
	Held func(vrec.Name) *vrec.Held
	// Peerings are the peering records of other networks that name this
	// one, which the asker took and checked under their own owners. A
	// route by peering needs them.
	Peerings []*vrec.Peering
}

// HostReport is what one host contributed.
type HostReport struct {
	Base string
	// Err is why the host gave nothing, or gave only part (Incomplete),
	// or nil.
	Err error
	// Incomplete is a host whose answer stopped before its end. The
	// records it gave before that were checked and count.
	Incomplete bool
	// Records is how many records the host answered, and Refused how many
	// of them did not pass, by reason. A lower sequence here is a host that
	// is behind another.
	Records int
	Refused map[string]int
	// Mark and Host are where the host's answer ended, for a later
	// QChanges. They are not to be used when the answer is incomplete.
	Mark uint64
	Host string
}

// Conflict is two different records under one name and one sequence. Only
// the signer can make them: it signed both. The view keeps the one it saw
// first.
type Conflict struct {
	Name     vrec.Name
	Sequence uint64
	// Kept is the hash of the record the view keeps, and Other the hash
	// of the one it refused, which Host answered.
	Kept, Other [32]byte
	Host        string
}

// Kept is one record of a view.
type Kept struct {
	*vrec.Carried
	// Proof is the stamp proof the record came in, to keep on disk.
	Proof []byte
	// Withdrawn is a record that withdrew its name: only its sequence and
	// hash are kept.
	Withdrawn bool
}

// View is what several hosts hold of one network, checked: for each name
// the record with the highest sequence any host gave.
type View struct {
	Network [32]byte
	// Owner is the owner the ownership proof names.
	Owner [33]byte
	// At is the clock the view was checked at.
	At time.Time
	// Names holds, for each name, the record taken: in force, waiting or
	// withdrawn.
	Names map[vrec.Name]*Kept
	// Hosts is one report a host asked, in the order asked.
	Hosts []HostReport
	// Conflicts are the names two hosts answered different records for
	// under one sequence.
	Conflicts []Conflict
}

// collect is one Collect at work.
type collect struct {
	v        *View
	r        *Request
	ver      *postage.Verifier
	deferred []deferred
}

// deferred is a route record refused for now because no grant to its
// gateway was in the view yet: another host may still give the grant.
type deferred struct {
	proof []byte
	host  int
}

func (c *collect) held(n vrec.Name) *vrec.Held {
	if k := c.v.Names[n]; k != nil {
		h := k.Held
		return &h
	}
	if c.r.Held != nil {
		return c.r.Held(n)
	}
	return nil
}

// check runs vrec.CheckCarrier on one proof and files the result. It
// reports the reason of a refusal, or "".
func (c *collect) check(ctx context.Context, proof []byte, base string) (reason string, notYet bool) {
	v := c.v
	st := &vrec.State{Network: v.Network, Owner: v.Owner, Now: v.At, Held: c.held, Peerings: v.peerings(c.r.Peerings)}
	got, err := vrec.CheckCarrier(ctx, c.ver, proof, st)
	if err != nil {
		var ref *vrec.Refusal
		if !errors.As(err, &ref) {
			return "error", false
		}
		if ref.Reason == vrec.ReasonDifferent {
			if e, perr := vrec.Peek(proof); perr == nil {
				if rec, rerr := e.Record(); rerr == nil {
					if n, nerr := vrec.NameOf(rec); nerr == nil && c.held(n) != nil {
						v.Conflicts = append(v.Conflicts, Conflict{Name: n, Sequence: vrec.SequenceOf(rec), Kept: c.held(n).Hash, Other: vrec.Hash(e.Body), Host: base})
					}
				}
			}
		}
		return ref.Reason, ref.NotYet
	}
	switch got.Decision {
	case vrec.Take:
		v.Names[got.Name] = &Kept{Carried: got, Proof: proof}
	case vrec.Withdraw:
		v.Names[got.Name] = &Kept{Carried: got, Proof: proof, Withdrawn: true}
	case vrec.Same:
		// The record the asker's own floor names: the view holds it too.
		if v.Names[got.Name] == nil {
			v.Names[got.Name] = &Kept{Carried: got, Proof: proof, Withdrawn: !vrec.Live(got.Record, v.At)}
		}
	}
	return "", false
}

// Collect asks every host for all the records of a network, checks each
// page as it arrives with vrec.CheckCarrier against the asker's own
// headers and the proven owner, and keeps for each name the highest
// sequence any host gave. A host that fails, that serves older records,
// or whose answer is cut short does not hold the view back while another
// host answers: what it gave and what it did not is in its report. Collect
// fails only when the owner is not proven or no host gives an answer.
//
// The asker keeps no record of stamps used: several hosts answer the same
// carrier, and a carrier asked for again is not a replay. So a signer that
// uses one stamp for several records is refused by the hosts, which keep
// that record, and not by the asker.
func (c *Client) Collect(ctx context.Context, r Request) (*View, error) {
	if c.Headers == nil {
		return nil, errors.New("vlook: no header source")
	}
	if len(r.Hosts) == 0 {
		return nil, errors.New("vlook: no host to ask")
	}
	topic, err := vrec.ProveOwner(ctx, c.Headers, r.OwnerProof, r.Network)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	if c.Now != nil {
		now = c.Now()
	}
	v := &View{Network: r.Network, Owner: topic.Owner, At: now, Names: map[vrec.Name]*Kept{}}
	w := &collect{v: v, r: &r, ver: &postage.Verifier{Headers: c.Headers, Policy: postage.Policy{MinValue: c.MinValue}, MaxBytes: vrec.MaxProof}}
	q := Question{Q: QChanges, Network: hex.EncodeToString(r.Network[:]), Limit: MaxLimit}
	answered := 0
	var errs []error
	for i, base := range r.Hosts {
		rep := HostReport{Base: base, Refused: map[string]int{}}
		gave := false
		last, err := c.Pages(ctx, base, q, func(items []Item) error {
			gave = true
			rep.Records += len(items)
			// The owner's records first, as a host orders them: a route
			// is read only once its gateway's grant is in the view.
			sort.SliceStable(items, func(i, j int) bool { return !isRoute(items[i].Proof) && isRoute(items[j].Proof) })
			for _, it := range items {
				reason, notYet := w.check(ctx, it.Proof, base)
				switch {
				case reason == "":
				case notYet && (reason == vrec.ReasonAuthority || reason == vrec.ReasonPeering) && len(w.deferred) < MaxLimit:
					w.deferred = append(w.deferred, deferred{it.Proof, i})
				default:
					rep.Refused[reason]++
				}
			}
			return nil
		})
		rep.Mark, rep.Host = last.Mark, last.Host
		switch {
		case err == nil:
			answered++
		case errors.Is(err, ErrIncomplete) && gave:
			answered++
			rep.Err, rep.Incomplete = err, true
		default:
			rep.Err = err
			errs = append(errs, err)
		}
		v.Hosts = append(v.Hosts, rep)
	}
	if answered == 0 {
		return nil, fmt.Errorf("vlook: no host answered: %w", errors.Join(errs...))
	}
	// A route one host gave before another host gave its grant.
	for _, d := range w.deferred {
		if reason, _ := w.check(ctx, d.proof, r.Hosts[d.host]); reason != "" {
			v.Hosts[d.host].Refused[reason]++
		}
	}
	v.authorize(r.Peerings, c.Evidence)
	return v, nil
}

// PeerRequest is what PeerRecord is asked.
type PeerRequest struct {
	// Network is the network whose owner signed the record: the peer of
	// the asker's network. OwnerProof is that network's data topic's
	// ownership proof, which the asker holds from its own configuration.
	Network    [32]byte
	OwnerProof []byte
	// About is the network the record is about: the asker's own.
	About [32]byte
	// Hosts are the base URLs of overlay hosts that carry Network.
	Hosts []string
	// Held returns the sequence and hash the asker already keeps for the
	// record's name, or nil. A nil function holds nothing.
	Held func(vrec.Name) *vrec.Held
}

// PeerRecord asks every host for the peering record Network's owner signed
// about About, checks each answer with vrec.CheckCarrier against the
// asker's own headers and the owner Network's proof names, and keeps the
// highest sequence any host gave. The record comes back as it stands: in
// force, expired, or withdrawn (Kept.Withdrawn), so the caller files it
// only when it is live and not withdrawn. Nil with no error is hosts that
// answered and hold no such record. It fails when the owner is not proven
// or no host answers.
func (c *Client) PeerRecord(ctx context.Context, r PeerRequest) (*Kept, []HostReport, error) {
	want := vrec.Name{Network: r.Network, Kind: vrec.KindPeering, Peer: r.About}
	q := Question{Q: QPeering, Network: hex.EncodeToString(r.Network[:]), Peer: hex.EncodeToString(r.About[:]), Limit: 1}
	return c.one(ctx, r.OwnerProof, r.Hosts, r.Held, want, q)
}

// TransitRequest is what TransitRecord is asked.
type TransitRequest struct {
	// Topic is the transit operator's topic the record travels on, and
	// OwnerProof that topic's ownership proof, which names the station.
	Topic      [32]byte
	OwnerProof []byte
	// Station is the transit station's identity key: the key a via
	// locator names.
	Station [33]byte
	// Hosts are the base URLs of overlay hosts that carry Topic.
	Hosts []string
	// Held returns the sequence and hash the asker already keeps for the
	// record's name, or nil. A nil function holds nothing.
	Held func(vrec.Name) *vrec.Held
}

// TransitRecord asks every host for the transit record of Station under
// Topic, checks each answer as PeerRecord does, under the owner Topic's
// proof names, and keeps the highest sequence any host gave. A record
// signed by a station that is not the topic's owner is refused
// (wrong_signer). The record comes back as it stands: in force, expired,
// or withdrawn.
func (c *Client) TransitRecord(ctx context.Context, r TransitRequest) (*Kept, []HostReport, error) {
	want := vrec.Name{Network: r.Topic, Kind: vrec.KindTransit, Subject: r.Station}
	q := Question{Q: QTransit, Network: hex.EncodeToString(r.Topic[:]), Station: hex.EncodeToString(r.Station[:]), Limit: 1}
	return c.one(ctx, r.OwnerProof, r.Hosts, r.Held, want, q)
}

// one asks every host a question whose answer is the one record named
// want, checked under the owner proof names.
func (c *Client) one(ctx context.Context, proof []byte, hosts []string, held func(vrec.Name) *vrec.Held, want vrec.Name, q Question) (*Kept, []HostReport, error) {
	if c.Headers == nil {
		return nil, nil, errors.New("vlook: no header source")
	}
	if len(hosts) == 0 {
		return nil, nil, errors.New("vlook: no host to ask")
	}
	topic, err := vrec.ProveOwner(ctx, c.Headers, proof, want.Network)
	if err != nil {
		return nil, nil, err
	}
	now := time.Now()
	if c.Now != nil {
		now = c.Now()
	}
	v := &View{Network: want.Network, Owner: topic.Owner, At: now, Names: map[vrec.Name]*Kept{}}
	w := &collect{v: v, r: &Request{Held: held}, ver: &postage.Verifier{Headers: c.Headers, Policy: postage.Policy{MinValue: c.MinValue}, MaxBytes: vrec.MaxProof}}
	answered := 0
	var errs []error
	for _, base := range hosts {
		rep := HostReport{Base: base, Refused: map[string]int{}}
		items, err := c.Ask(ctx, base, q)
		if err != nil {
			rep.Err = err
			errs = append(errs, err)
			v.Hosts = append(v.Hosts, rep)
			continue
		}
		answered++
		rep.Records = len(items)
		for _, it := range items {
			// A host answers the one record asked for: anything else it
			// gives is not taken, whatever it is.
			if e, err := vrec.Peek(it.Proof); err != nil || e.Kind != want.Kind {
				rep.Refused[vrec.ReasonKind]++
				continue
			} else if rec, err := e.Record(); err != nil {
				rep.Refused[vrec.ReasonField]++
				continue
			} else if n, err := vrec.NameOf(rec); err != nil || n != want {
				rep.Refused["other_record"]++
				continue
			}
			if reason, _ := w.check(ctx, it.Proof, base); reason != "" {
				rep.Refused[reason]++
			}
		}
		v.Hosts = append(v.Hosts, rep)
	}
	if answered == 0 {
		return nil, v.Hosts, fmt.Errorf("vlook: no host answered: %w", errors.Join(errs...))
	}
	return v.Names[want], v.Hosts, nil
}

func isRoute(proof []byte) bool {
	e, err := vrec.Peek(proof)
	return err == nil && e.Kind == vrec.KindRoute
}

// peerings are the view's own peering records that were not withdrawn,
// and the given ones of other networks, by name.
func (v *View) peerings(others []*vrec.Peering) map[vrec.Name]*vrec.Peering {
	out := map[vrec.Name]*vrec.Peering{}
	for _, p := range others {
		if n, err := vrec.NameOf(p); err == nil && p.Peer == v.Network {
			out[n] = p
		}
	}
	for n, k := range v.Names {
		if p, ok := k.Record.(*vrec.Peering); ok && !k.Withdrawn {
			out[n] = p
		}
	}
	return out
}

// authorize marks each route as waiting or not against the grants, the
// peering records and the declared space of the finished view.
func (v *View) authorize(others []*vrec.Peering, ev vrec.GrantVerifier) {
	s := &vrec.State{Network: v.Network, Owner: v.Owner, Now: v.At, Grants: map[vrec.Name]*vrec.Grant{}, Peerings: v.peerings(others), Evidence: ev}
	if nr := v.NetworkRecord(); nr != nil {
		s.Space = nr.Space
	}
	for n, k := range v.Names {
		if g, ok := k.Record.(*vrec.Grant); ok && !k.Withdrawn {
			s.Grants[n] = g
		}
	}
	for _, k := range v.Names {
		if rt, ok := k.Record.(*vrec.Route); ok && !k.Withdrawn {
			k.Waiting = vrec.Authorized(rt, s) != nil
		}
	}
}

// live lists the view's records in force, in a fixed order.
func (v *View) live() []*Kept {
	var out []*Kept
	for _, k := range v.Names {
		if !k.Withdrawn && vrec.Live(k.Record, v.At) {
			out = append(out, k)
		}
	}
	sort.Slice(out, func(i, j int) bool { return bytes.Compare(out[i].Held.Hash[:], out[j].Held.Hash[:]) < 0 })
	return out
}

// NetworkRecord is the network record in force, or nil.
func (v *View) NetworkRecord() *vrec.Network {
	for _, k := range v.live() {
		if n, ok := k.Record.(*vrec.Network); ok {
			return n
		}
	}
	return nil
}

// Grants are the grants in force.
func (v *View) Grants() []*vrec.Grant {
	var out []*vrec.Grant
	for _, k := range v.live() {
		if g, ok := k.Record.(*vrec.Grant); ok {
			out = append(out, g)
		}
	}
	return out
}

// Peerings are this network's peering records in force.
func (v *View) Peerings() []*vrec.Peering {
	var out []*vrec.Peering
	for _, k := range v.live() {
		if p, ok := k.Record.(*vrec.Peering); ok {
			out = append(out, p)
		}
	}
	return out
}

// Transits are the transit records in force.
func (v *View) Transits() []*vrec.Transit {
	var out []*vrec.Transit
	for _, k := range v.live() {
		if t, ok := k.Record.(*vrec.Transit); ok {
			out = append(out, t)
		}
	}
	return out
}

// Routes are the route records a gateway may use: in force and with their
// authority held.
func (v *View) Routes() []*vrec.Route {
	var out []*vrec.Route
	for _, k := range v.live() {
		if rt, ok := k.Record.(*vrec.Route); ok && !k.Waiting {
			out = append(out, rt)
		}
	}
	return out
}

// Held is the sequence and hash the view keeps for a name, withdrawn names
// included, or nil.
func (v *View) Held(n vrec.Name) *vrec.Held {
	if k := v.Names[n]; k != nil {
		h := k.Held
		return &h
	}
	return nil
}
