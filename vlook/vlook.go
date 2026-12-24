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
	"time"

	"github.com/bsv-blockchain/go-sdk/transaction/chaintracker"
	"github.com/lightwebinc/bcommon/hostset"
	"github.com/lightwebinc/bcommon/lookup"
	"github.com/lightwebinc/bcommon/postage"

	"github.com/lightwebinc/bvpc/vrec"
)

// The four questions.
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
)

// Classes are the questions, in the order the terms document lists them.
var Classes = []string{QNetwork, QRecords, QGateway, QChanges}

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
	// Q is the question: QNetwork, QRecords, QGateway or QChanges.
	Q string `json:"q"`
	// Network is the network's TopicID, 64 hex characters.
	Network string `json:"network"`
	// Gateway is a gateway's identity key, 66 hex characters: QGateway
	// only.
	Gateway string `json:"gateway,omitempty"`
	// After is a mark: the answer holds records the host marked after it.
	// Zero starts from the beginning. QRecords and QChanges page by it.
	After uint64 `json:"after,omitempty"`
	// Host is the host identifier that came with After. A host whose
	// identifier differs has lost the state the mark was counted in, and
	// answers from the beginning.
	Host string `json:"host,omitempty"`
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
// gateway key.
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
	case QNetwork, QRecords, QChanges:
		if q.Gateway != "" {
			return network, gateway, fmt.Errorf("%w: %s takes no gateway", ErrQuestion, q.Q)
		}
	default:
		return network, gateway, fmt.Errorf("%w: unknown question %q", ErrQuestion, q.Q)
	}
	if q.Limit < 0 || q.Limit > MaxLimit {
		return network, gateway, fmt.Errorf("%w: limit over %d", ErrQuestion, MaxLimit)
	}
	if q.Q == QNetwork && (q.After != 0 || q.Host != "") {
		return network, gateway, fmt.Errorf("%w: %s takes no mark", ErrQuestion, q.Q)
	}
	return network, gateway, nil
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
	// bound: ask again after this record's mark.
	More bool `json:"more,omitempty"`
}

// Item is one record of an answer: its stamp proof (the carrier, its sheet
// and the sheet's Merkle path, as Atomic BEEF) and the host's context.
type Item struct {
	Proof   []byte
	Context Context
}

// Client asks hosts for records.
type Client struct {
	// Headers is the asker's own header source. Required by Collect.
	Headers chaintracker.ChainTracker
	// MinValue is the least face value of a record's stamp the asker takes.
	MinValue uint64
	// Hosts is how a base URL's addresses are reached; nil asks the
	// addresses the name resolves to.
	Hosts *hostset.Client
	// Now is the asker's clock; time.Now when nil.
	Now func() time.Time
	// MaxPages bounds the pages asked of one host for one question; zero
	// is 64.
	MaxPages int
}

// Ask asks one host one question and returns one answer, unchecked.
func (c *Client) Ask(ctx context.Context, base string, q Question) ([]Item, error) {
	if _, _, err := q.IDs(); err != nil {
		return nil, err
	}
	answers, err := lookup.Query(ctx, c.Hosts, base, lookup.Question{Service: vrec.LookupService, Query: q})
	if err != nil {
		return nil, err
	}
	if len(answers) == 0 {
		return nil, fmt.Errorf("vlook: %s did not answer", base)
	}
	outs := answers[0].Answer.Outputs
	if len(outs) > MaxLimit {
		return nil, fmt.Errorf("vlook: %s answered %d records, over %d", base, len(outs), MaxLimit)
	}
	items := make([]Item, 0, len(outs))
	for _, o := range outs {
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

// All asks one host a question page after page until the host says there
// is no more, and returns every record, unchecked, with the last mark and
// host identifier seen (q's own when the answer is empty).
func (c *Client) All(ctx context.Context, base string, q Question) ([]Item, Context, error) {
	last := Context{Mark: q.After, Host: q.Host}
	pages := c.MaxPages
	if pages <= 0 {
		pages = 64
	}
	var all []Item
	for range pages {
		items, err := c.Ask(ctx, base, q)
		if err != nil {
			return nil, last, err
		}
		if len(items) == 0 {
			return all, last, nil
		}
		all = append(all, items...)
		end := items[len(items)-1].Context
		if end.Mark <= q.After && end.More {
			return nil, last, fmt.Errorf("vlook: %s does not advance its mark", base)
		}
		last = Context{Mark: end.Mark, Host: end.Host}
		if !end.More {
			return all, last, nil
		}
		q.After, q.Host = end.Mark, end.Host
	}
	return nil, last, fmt.Errorf("vlook: %s answered more than %d pages", base, pages)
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
	// Err is why the host gave nothing, or nil.
	Err error
	// Records is how many records the host answered, and Refused how many
	// of them did not pass, by reason. A lower sequence here is a host that
	// is behind another.
	Records int
	Refused map[string]int
	// Mark and Host are where the host's answer ended, for a later
	// QChanges.
	Mark uint64
	Host string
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
}

// Collect asks every host for all the records of a network, checks each
// carrier with vrec.CheckCarrier against the asker's own headers and the
// proven owner, and keeps for each name the highest sequence any host
// gave. A host that fails, or that serves older records, does not hold the
// view back while another host answers. It fails only when the owner is not
// proven or no host answers.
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
	held := func(n vrec.Name) *vrec.Held {
		if k := v.Names[n]; k != nil {
			h := k.Held
			return &h
		}
		if r.Held != nil {
			return r.Held(n)
		}
		return nil
	}
	// The verifier keeps no record of stamps used: several hosts answer
	// the same carrier, and a carrier asked for again is not a replay.
	ver := &postage.Verifier{Headers: c.Headers, Policy: postage.Policy{MinValue: c.MinValue}, MaxBytes: vrec.MaxProof}
	q := Question{Q: QChanges, Network: hex.EncodeToString(r.Network[:]), Limit: MaxLimit}
	answered := 0
	var errs []error
	for _, base := range r.Hosts {
		rep := HostReport{Base: base, Refused: map[string]int{}}
		items, last, err := c.All(ctx, base, q)
		if err != nil {
			rep.Err = err
			errs = append(errs, err)
			v.Hosts = append(v.Hosts, rep)
			continue
		}
		answered++
		rep.Records, rep.Mark, rep.Host = len(items), last.Mark, last.Host
		// Owner records first: a route by peering is read only once this
		// network's peering record for its peer is held. Whether a route
		// has its authority is judged when every host has answered.
		sort.SliceStable(items, func(i, j int) bool { return !isRoute(items[i].Proof) && isRoute(items[j].Proof) })
		for _, it := range items {
			st := &vrec.State{Network: r.Network, Owner: v.Owner, Now: now, Held: held, Peerings: v.peerings(nil)}
			got, err := vrec.CheckCarrier(ctx, ver, it.Proof, st)
			if err != nil {
				reason := vrec.Reason(err)
				if reason == "" {
					reason = "error"
				}
				rep.Refused[reason]++
				continue
			}
			switch got.Decision {
			case vrec.Take:
				v.Names[got.Name] = &Kept{Carried: got, Proof: it.Proof}
			case vrec.Withdraw:
				v.Names[got.Name] = &Kept{Carried: got, Proof: it.Proof, Withdrawn: true}
			case vrec.Same:
				// The record the asker's own floor names: the view holds
				// it too.
				if v.Names[got.Name] == nil {
					v.Names[got.Name] = &Kept{Carried: got, Proof: it.Proof, Withdrawn: !vrec.Live(got.Record, now)}
				}
			}
		}
		v.Hosts = append(v.Hosts, rep)
	}
	if answered == 0 {
		return nil, fmt.Errorf("vlook: no host answered: %w", errors.Join(errs...))
	}
	v.authorize(r.Peerings)
	return v, nil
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

// authorize marks each route as waiting or not against the grants and the
// peering records of the finished view.
func (v *View) authorize(others []*vrec.Peering) {
	s := &vrec.State{Network: v.Network, Owner: v.Owner, Now: v.At, Grants: map[vrec.Name]*vrec.Grant{}, Peerings: v.peerings(others)}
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
