package vmod

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/bsv-blockchain/go-sdk/transaction/chaintracker"
	"github.com/lightwebinc/bcommon/bwallet"
	"github.com/lightwebinc/bcommon/headers"
	bmodule "github.com/lightwebinc/bcommon/module"
	"github.com/lightwebinc/bcommon/postage"
	"github.com/lightwebinc/bcommon/termsroute"

	"github.com/lightwebinc/bvpc/vlook"
	"github.com/lightwebinc/bvpc/vrec"
)

// ProveTimeout bounds the proof of the networks' owners at mount, and
// SweepEvery is how often expired records are dropped.
const (
	ProveTimeout = 5 * time.Second
	SweepEvery   = time.Hour
)

// Build is the version the host logs; a binary sets it.
var Build = "unversioned"

// Mounted is the module for one configuration: the contract's Module, the
// lookup service, and what Start runs.
type Mounted struct {
	Module bmodule.Module
	LS     *Service
	// Front is the terms route, when configured, and Addr where it
	// listens.
	Front *termsroute.Front
	Addr  string
	close []func() error
}

// Mount builds the module for c. overlayTopics is OVERLAY_TOPICS, when
// known; journal and seen replace the state directory's, hdrs the
// configured header source and now the host's clock, for tests.
func Mount(host bmodule.Host, c *Config, overlayTopics []string, journal Journal, seen postage.Seen, hdrs chaintracker.ChainTracker, now func() time.Time) (*Mounted, error) {
	names := map[string]bool{}
	for _, n := range c.Networks {
		names[n.Carry] = true
	}
	for _, t := range overlayTopics {
		if strings.HasPrefix(t, vrec.TopicPrefix) && !names[t] {
			return nil, fmt.Errorf("OVERLAY_TOPICS names %s but BVPC_NETWORKS configures no network carried under it; it would be admitted by the default manager", t)
		}
	}
	m := host.Metrics()
	for _, reason := range vrec.Reasons {
		m.Preset("bvpc_refused_total", map[string]string{"reason": reason})
	}
	for _, kind := range Kinds {
		for _, d := range Decisions {
			m.Preset("bvpc_admitted_total", map[string]string{"kind": kind, "decision": d})
		}
	}
	for _, why := range []string{"replaced", "refused", "evicted", "expired"} {
		m.Preset("bvpc_dropped_total", map[string]string{"why": why})
	}
	m.Preset("bvpc_journal_lines_total", nil)
	out := &Mounted{}
	supplied := hdrs != nil
	if hdrs == nil {
		hdrs = headers.New(c.HeadersURL)
	}
	if journal == nil {
		fj, err := NewFileJournal(c.StateDir)
		if err != nil {
			return nil, err
		}
		journal = fj
		out.close = append(out.close, fj.Close)
	}
	if seen == nil {
		if err := os.MkdirAll(c.StateDir, 0o700); err != nil {
			return nil, err
		}
		log, err := postage.OpenLog(seenPath(c.StateDir))
		if err != nil {
			_ = out.Close()
			return nil, err
		}
		seen = log
		out.close = append(out.close, log.Close)
	}
	var ev vrec.GrantVerifier = c.Evidence.Checker()
	evName := c.Evidence.Names()
	if c.Verifier != nil {
		ev, evName = c.Verifier, "supplied"
	} else if w := c.Evidence.Warning(); w != "" {
		host.Log("bvpc evidence: warning: "+w, map[string]any{"validators": evName})
	}
	ls, err := NewService(Options{Networks: c.Networks, Host: host, Journal: journal, Seen: seen, Headers: hdrs, MinStamp: c.MinStamp, Now: now,
		Evidence: ev})
	if err != nil {
		_ = out.Close()
		return nil, err
	}
	m.Gauge("bvpc_networks", func() float64 { return float64(len(c.Networks)) })
	m.Gauge("bvpc_names", func() float64 { n, _, _ := ls.Index.Counts(ls.o.Now()); return float64(n) })
	m.Gauge("bvpc_stored", func() float64 { _, n, _ := ls.Index.Counts(ls.o.Now()); return float64(n) })
	m.Gauge("bvpc_records", func() float64 { _, _, n := ls.Index.Counts(ls.o.Now()); return float64(n) })
	topics := map[string]bmodule.TopicManager{}
	topicNames := make([]string, 0, len(c.Networks))
	for _, n := range c.Networks {
		topics[n.Carry] = &TopicManager{Topic: n.Carry, s: ls, n: ls.carry[n.Carry]}
		topicNames = append(topicNames, n.Carry)
	}
	sort.Strings(topicNames)
	out.Module = bmodule.Module{Topics: topics, Lookups: map[string]bmodule.LookupService{vrec.LookupService: ls}}
	out.LS = ls
	terms := "none"
	if c.Listen != "" {
		f, err := termsroute.New(termsroute.Options{App: Name, Service: vrec.LookupService, Classes: Classes, PaymentProtocol: bwallet.PaymentProtocol,
			LS: RouteAnswerer{LS: ls}, Host: host, Payee: c.PayeeKey, Headers: hdrs, Now: now})
		if err != nil {
			_ = out.Close()
			return nil, err
		}
		out.Front, out.Addr, terms = f, c.Listen, c.Listen
	}
	headersLine := c.HeadersURL
	if supplied {
		headersLine = "supplied"
	}
	// The owners are proven now, so a wrong proof shows at start. Headers
	// that are not ready do not stop the start: the first record tries
	// again.
	pctx, cancel := context.WithTimeout(context.Background(), ProveTimeout)
	ls.Prove(pctx)
	cancel()
	host.Log("bvpc module mounted", map[string]any{"topics": strings.Join(topicNames, ","), "lookup": vrec.LookupService, "headers": headersLine,
		"terms": terms, "priced": "none", "min_stamp_sat": c.MinStamp, "evidence": evName, "build": Build})
	return out, nil
}

// Close closes the journal and the record of stamps used (Start does when
// its context ends).
func (m *Mounted) Close() error {
	var errs []error
	for _, c := range m.close {
		errs = append(errs, c())
	}
	m.close = nil
	return errors.Join(errs...)
}

// Start serves the terms route (when configured) until ctx ends, then
// closes what Mount opened.
func (m *Mounted) Start(ctx context.Context) error {
	defer func() { _ = m.Close() }()
	done := make(chan struct{})
	defer func() { <-done }()
	go func() {
		defer close(done)
		t := time.NewTicker(SweepEvery)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if m.LS.Restored() {
					m.LS.Sweep(ctx)
				}
			}
		}
	}()
	if m.Front == nil {
		<-ctx.Done()
		return nil
	}
	return m.Front.Listen(ctx, m.Addr)
}

// New is the factory a host calls: the configuration from getenv, checked
// against OVERLAY_TOPICS.
func New(host bmodule.Host, getenv func(string) string) (*Mounted, error) {
	if getenv == nil {
		return nil, errors.New("bvpc: no environment")
	}
	var topics []string
	for _, t := range strings.Split(getenv("OVERLAY_TOPICS"), ",") {
		if t = strings.TrimSpace(t); t != "" {
			topics = append(topics, t)
		}
	}
	c, err := ParseConfig(getenv)
	if err != nil {
		return nil, err
	}
	return Mount(host, c, topics, nil, nil, nil, nil)
}

// byteArray writes bytes as a JSON array of numbers, as the TypeScript
// terms route writes a number[].
type byteArray []byte

func (b byteArray) MarshalJSON() ([]byte, error) {
	var sb strings.Builder
	sb.WriteByte('[')
	for i, c := range b {
		if i > 0 {
			sb.WriteByte(',')
		}
		sb.WriteString(strconv.Itoa(int(c)))
	}
	sb.WriteByte(']')
	return []byte(sb.String()), nil
}

// OutputJSON is one output of the terms route's answer.
type OutputJSON struct {
	Beef        byteArray `json:"beef"`
	OutputIndex uint32    `json:"outputIndex"`
	Context     byteArray `json:"context,omitempty"`
}

// OutputList is an output-list answer as JSON.
type OutputList struct {
	Type    string       `json:"type"`
	Outputs []OutputJSON `json:"outputs"`
}

// RouteAnswerer is ls_bvpc as the terms route asks its questions.
type RouteAnswerer struct{ LS *Service }

var _ termsroute.Answerer = RouteAnswerer{}

// Restored implements termsroute.Answerer.
func (r RouteAnswerer) Restored() bool { return r.LS.Restored() }

// Classify implements termsroute.Answerer: a question's class is the
// question it asks.
func (r RouteAnswerer) Classify(_ context.Context, q termsroute.Question) (string, error) {
	p, err := vlook.ParseQuestion(q.Query)
	if err != nil {
		return "", err
	}
	return p.Q, nil
}

// Answer implements termsroute.Answerer.
func (r RouteAnswerer) Answer(ctx context.Context, q termsroute.Question) (any, error) {
	outs, err := r.LS.Answer(ctx, q.Service, q.Query)
	if err != nil {
		return nil, err
	}
	list := OutputList{Type: "output-list", Outputs: make([]OutputJSON, 0, len(outs))}
	for _, o := range outs {
		list.Outputs = append(list.Outputs, OutputJSON{Beef: o.Beef, OutputIndex: o.OutputIndex, Context: o.Context})
	}
	return list, nil
}
