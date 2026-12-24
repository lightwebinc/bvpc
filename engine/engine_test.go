package engine_test

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lightwebinc/bcommon/headers"
	"github.com/lightwebinc/overlay-engine/pkg/hosttest"

	"github.com/lightwebinc/bvpc/engine"
	"github.com/lightwebinc/bvpc/internal/vtest"
	"github.com/lightwebinc/bvpc/vlook"
	"github.com/lightwebinc/bvpc/vrec"
)

type fixture struct {
	owner, gw, stranger *vtest.Party
	net                 *vtest.Net
	headers             *hosttest.Headers
	proof               string
	later               uint64
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{owner: vtest.NewParty(t, 0x11, 101), gw: vtest.NewParty(t, 0x21, 102), stranger: vtest.NewParty(t, 0x31, 103),
		later: uint64(time.Now().Add(time.Hour).Unix())}
	f.net = vtest.NewNet(t, f.owner, 1, 100)
	f.headers = hosttest.NewHeaders(t, 200, vtest.Roots(f.owner, f.gw, f.stranger, f.net))
	f.proof = filepath.Join(t.TempDir(), "net.proof")
	if err := os.WriteFile(f.proof, f.net.Proof, 0o600); err != nil {
		t.Fatal(err)
	}
	return f
}

// host is a whole overlay host that mounts the module for the network.
func (f *fixture) host(t *testing.T) *hosttest.Host {
	t.Helper()
	return hosttest.New(t, hosttest.Options{
		Modules: []string{engine.Name},
		Settings: map[string]string{
			"OVERLAY_TOPICS": vrec.CarryName(f.net.ID),
			"BVPC_NETWORKS":  f.net.Topic + "=" + f.proof,
			"BVPC_STATE_DIR": t.TempDir(),
		},
		Headers: f.headers,
	})
}

func (f *fixture) grant(prefix string, seq, expiry uint64) *vrec.Grant {
	return vtest.Grant(f.net.ID, f.gw.ID, prefix, 64, seq, expiry)
}

func (f *fixture) route(prefix string, seq, expiry uint64) *vrec.Route {
	return vtest.Route(f.net.ID, f.gw.ID, prefix, seq, expiry)
}

type output struct {
	rec vrec.Record
	ctx vlook.Context
}

// ask asks the host's /lookup a question and reads the carriers back.
func (f *fixture) ask(t *testing.T, h *hosttest.Host, q string, more string) []output {
	t.Helper()
	status, body := h.Lookup(vrec.LookupService, fmt.Sprintf(`{"q":%q,"network":%q%s}`, q, hex.EncodeToString(f.net.ID[:]), more))
	if status != 200 {
		t.Fatalf("lookup %s: %d %s", q, status, body)
	}
	c := &vlook.Client{}
	var qq vlook.Question
	if err := json.Unmarshal([]byte(fmt.Sprintf(`{"q":%q,"network":%q%s}`, q, hex.EncodeToString(f.net.ID[:]), more)), &qq); err != nil {
		t.Fatal(err)
	}
	items, err := c.Ask(context.Background(), h.URL(), qq)
	if err != nil {
		t.Fatal(err)
	}
	var out []output
	for _, it := range items {
		e, err := vrec.Peek(it.Proof)
		if err != nil {
			t.Fatal(err)
		}
		rec, err := e.Record()
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, output{rec, it.Context})
	}
	return out
}

func submit(t *testing.T, h *hosttest.Host, f *fixture, proof []byte) {
	t.Helper()
	if status, body := h.Submit(vrec.CarryName(f.net.ID), proof); status != 200 || !strings.Contains(body, `"outputsToAdmit":[0]`) {
		t.Fatalf("submit: %d %s", status, body)
	}
}

// refused submits and wants the host to refuse under one reason, counted
// in the host's metrics (once, or counts[0] times).
func refused(t *testing.T, h *hosttest.Host, f *fixture, name string, proof []byte, reason string, status int, counts ...int) {
	t.Helper()
	got, body := h.Submit(vrec.CarryName(f.net.ID), proof)
	if got != status || !strings.Contains(body, reason) {
		t.Fatalf("%s: %d %s, want %d by %s", name, got, body, status, reason)
	}
	count := 1
	if len(counts) > 0 {
		count = counts[0]
	}
	_, metrics := h.Get("/metrics")
	if want := fmt.Sprintf(`bvpc_refused_total{reason=%q} %d`, reason, count); !strings.Contains(metrics, want) {
		t.Fatalf("%s: the metrics lack %s", name, want)
	}
}

// TestHost runs the module in the whole overlay host: submit, look up,
// restart, look up again; each bad record refused under its own counter;
// a waiting route in force when its grant arrives.
func TestHost(t *testing.T) {
	f := newFixture(t)
	h := f.host(t)

	submit(t, h, f, f.owner.Carry(t, vtest.NetworkRecord(f.net, 1, f.later)))
	// The route arrives before its grant: not yet, and nothing is kept.
	route := f.gw.Carry(t, f.route("2001:db8:a:1::/64", 2, f.later))
	gq := fmt.Sprintf(`,"gateway":%q`, hex.EncodeToString(f.gw.ID[:]))
	refused(t, h, f, "a route before its grant", route, vrec.ReasonAuthority, 503)
	if got := f.ask(t, h, vlook.QGateway, gq); len(got) != 0 {
		t.Fatalf("a route with no grant was kept: %+v", got)
	}
	// With the grant on the host, the same carrier is admitted.
	submit(t, h, f, f.owner.Carry(t, f.grant("2001:db8:a::/48", 2, f.later)))
	submit(t, h, f, route)
	if got := f.ask(t, h, vlook.QGateway, gq); len(got) != 2 || got[0].rec.Kind() != vrec.KindGrant || got[0].ctx.Waiting || got[1].ctx.Waiting {
		t.Fatalf("with its grant held: %+v, want the grant and then the route, none waiting", got)
	}

	// Each bad record under its own counter.
	forged := f.gw.Envelope(t, f.route("2001:db8:a:1::/64", 3, f.later))
	forged[len(forged)-1] ^= 1
	refused(t, h, f, "a forged signature", f.gw.CarryEnvelope(t, forged), vrec.ReasonSignature, 400)
	refused(t, h, f, "a wrong signer", f.stranger.Carry(t, f.grant("2001:db8:a::/48", 3, f.later)), vrec.ReasonSigner, 400)
	refused(t, h, f, "a lower sequence", f.owner.Carry(t, f.grant("2001:db8:a::/48", 1, f.later)), vrec.ReasonSequence, 400)
	refused(t, h, f, "a different record under one sequence", f.owner.Carry(t, f.grant("2001:db8:a::/48", 2, f.later+1)), vrec.ReasonDifferent, 400)
	refused(t, h, f, "a route outside its grant", f.gw.Carry(t, f.route("2001:db8:b:1::/64", 3, f.later)), vrec.ReasonAuthority, 400, 2)

	before := f.ask(t, h, vlook.QRecords, "")
	if len(before) != 3 {
		t.Fatalf("%d records in force, want 3", len(before))
	}
	if n := f.ask(t, h, vlook.QNetwork, ""); len(n) != 1 || n[0].rec.Kind() != vrec.KindNetwork {
		t.Fatalf("the network question answers %d records", len(n))
	}

	h.Restart()
	after := f.ask(t, h, vlook.QRecords, "")
	if len(after) != len(before) {
		t.Fatalf("%d records in force after the restart, want %d", len(after), len(before))
	}
	for i := range before {
		if after[i].ctx != before[i].ctx || vrec.SequenceOf(after[i].rec) != vrec.SequenceOf(before[i].rec) {
			t.Fatalf("record %d came back as %+v, was %+v", i, after[i].ctx, before[i].ctx)
		}
	}
	// The sequences and the record of stamps used came back too.
	_, metrics := h.Get("/metrics")
	if strings.Contains(metrics, `bvpc_refused_total{reason="lower_sequence"} 1`) {
		t.Fatal("the restarted host kept its counters: the test below would prove nothing")
	}
	refused(t, h, f, "a lower sequence, after the restart", f.owner.Carry(t, f.grant("2001:db8:a::/48", 1, f.later)), vrec.ReasonSequence, 400)

	// A withdrawal: the route leaves the answers, and the changes after
	// the last mark hold it.
	last := after[len(after)-1].ctx
	submit(t, h, f, f.gw.Carry(t, f.route("2001:db8:a:1::/64", 4, 1)))
	if got := f.ask(t, h, vlook.QRecords, ""); len(got) != 2 {
		t.Fatalf("%d records in force after the withdrawal, want 2", len(got))
	}
	ch := f.ask(t, h, vlook.QChanges, fmt.Sprintf(`,"after":%d,"host":%q`, last.Mark, last.Host))
	if len(ch) != 1 || !ch[0].ctx.Withdrawn {
		t.Fatalf("the changes after the mark: %+v, want the withdrawal", ch)
	}
}

// TestTwoHosts: two overlay hosts given the same records answer the same,
// and a client that asks both is not held back by the one that was not
// given the newest record. Every carrier a host serves passes the client's
// own check against its own headers.
func TestTwoHosts(t *testing.T) {
	f := newFixture(t)
	a, b := f.host(t), f.host(t)
	for _, proof := range [][]byte{
		f.owner.Carry(t, vtest.NetworkRecord(f.net, 1, f.later)),
		f.owner.Carry(t, f.grant("2001:db8:a::/48", 1, f.later)),
		f.gw.Carry(t, f.route("2001:db8:a:1::/64", 1, f.later)),
	} {
		submit(t, a, f, proof)
		submit(t, b, f, proof)
	}
	ra, rb := f.ask(t, a, vlook.QRecords, ""), f.ask(t, b, vlook.QRecords, "")
	if len(ra) != 3 || len(rb) != 3 {
		t.Fatalf("the hosts answer %d and %d records", len(ra), len(rb))
	}
	for i := range ra {
		if ra[i].rec.Kind() != rb[i].rec.Kind() || vrec.SequenceOf(ra[i].rec) != vrec.SequenceOf(rb[i].rec) || ra[i].ctx.Mark != rb[i].ctx.Mark {
			t.Fatalf("record %d differs between the hosts", i)
		}
	}
	if ra[0].ctx.Host == rb[0].ctx.Host {
		t.Fatal("two hosts count their marks under one identifier")
	}
	// Host b alone is given the gateway's next route record.
	submit(t, b, f, f.gw.Carry(t, f.route("2001:db8:a:2::/64", 2, f.later)))

	c := &vlook.Client{Headers: headers.New(f.headers.URL()), MinValue: 1}
	for _, hosts := range [][]string{{a.URL(), b.URL()}, {b.URL(), a.URL()}} {
		v, err := c.Collect(context.Background(), vlook.Request{Network: f.net.ID, OwnerProof: f.net.Proof, Hosts: hosts})
		if err != nil {
			t.Fatal(err)
		}
		for _, rep := range v.Hosts {
			if rep.Err != nil || rep.Records != 3 {
				t.Fatalf("a host's report: %+v", rep)
			}
			for reason := range rep.Refused {
				if reason != vrec.ReasonSequence {
					t.Fatalf("a carrier a host served did not pass the client's check: %+v", rep)
				}
			}
		}
		rt := v.Routes()
		if v.NetworkRecord() == nil || len(v.Grants()) != 1 || len(rt) != 1 || rt[0].Sequence != 2 {
			t.Fatalf("the view holds %d grants and %d routes, want the route of sequence 2", len(v.Grants()), len(rt))
		}
	}
}
