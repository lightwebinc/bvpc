package evidence

import (
	"context"
	"crypto/sha256"
	"encoding/asn1"
	"errors"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/lightwebinc/bvpc/vrec"
)

// TestDigestAlgorithm: an RSC whose digest algorithm is not SHA-256 does
// not parse.
func TestDigestAlgorithm(t *testing.T) {
	f := newFixture(t)
	f.spec.alg = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 3} // SHA-512
	c := &Checker{Validators: []Validator{&Fake{}}}
	if err := c.Check(context.Background(), vrec.EvidenceAttestation, f.evidence(t), f.claim, t0); Reason(err) != ReasonForm {
		t.Fatalf("%v", err)
	}
}

// TestCacheKeyWholeEvidence: one RSC that lists two bindings; the verdict
// on one is not the verdict on the other.
func TestCacheKeyWholeEvidence(t *testing.T) {
	f := newFixture(t)
	bb1 := f.bb
	f.rebind(t, func(b *vrec.Binding) { b.NotAfter++ })
	bb2 := f.bb
	f.spec.entries = []Entry{{Digest: sha256.Sum256(bb1)}, {Digest: sha256.Sum256(bb2)}}
	rsc := makeRSC(t, f.spec)
	ev1, _ := Frame(bb1, rsc)
	ev2, _ := Frame(bb2, rsc)
	v := &Fake{}
	c := &Checker{Validators: []Validator{v}}
	if err := c.Check(context.Background(), vrec.EvidenceAttestation, ev1, f.claim, t0); err != nil {
		t.Fatal(err)
	}
	v.Err = &Refusal{Reason: ReasonInvalid, Err: errors.New("revoked")}
	if err := c.Check(context.Background(), vrec.EvidenceAttestation, ev2, f.claim, t0); Reason(err) != ReasonInvalid || v.Calls() != 2 {
		t.Fatalf("second binding served from the first one's verdict: %v, %d calls", err, v.Calls())
	}
}

// TestEviction: a full cache drops refusals before accepts, then the
// oldest.
func TestEviction(t *testing.T) {
	c := &Checker{Validators: []Validator{&Fake{}}, MaxEntries: 3}
	good := newFixture(t)
	gev := good.evidence(t)
	if err := c.Check(context.Background(), vrec.EvidenceAttestation, gev, good.claim, t0); err != nil {
		t.Fatal(err)
	}
	gkey := sha256.Sum256(gev)
	bad := &Fake{Err: &Refusal{Reason: ReasonInvalid, Err: errors.New("no")}}
	cb := &Checker{Validators: []Validator{bad}}
	for i := range 20 {
		f := newFixture(t)
		f.rebind(t, func(b *vrec.Binding) { b.NotAfter += uint64(i + 1) })
		cb.Validators = c.Validators
		c.Validators = []Validator{bad}
		_ = c.Check(context.Background(), vrec.EvidenceAttestation, f.evidence(t), f.claim, t0.Add(time.Duration(i)*time.Second))
		c.Validators = cb.Validators
		if len(c.cache) > 3 {
			t.Fatalf("%d entries", len(c.cache))
		}
		if _, ok := c.cache[gkey]; !ok {
			t.Fatalf("the accepted verdict was pushed out by refusal %d", i)
		}
	}
	// Accepts only: the oldest goes.
	c2 := &Checker{Validators: []Validator{&Fake{}}, MaxEntries: 2}
	var keys [][32]byte
	for i := range 3 {
		f := newFixture(t)
		f.rebind(t, func(b *vrec.Binding) { b.NotAfter += uint64(i + 1) })
		ev := f.evidence(t)
		keys = append(keys, sha256.Sum256(ev))
		if err := c2.Check(context.Background(), vrec.EvidenceAttestation, ev, f.claim, t0.Add(time.Duration(i)*time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	if _, ok := c2.cache[keys[0]]; ok || len(c2.cache) != 2 {
		t.Fatalf("the oldest was kept: %d entries", len(c2.cache))
	}
}

// TestSingleFlight: concurrent checks of one evidence run the validators
// once.
func TestSingleFlight(t *testing.T) {
	f := newFixture(t)
	ev := f.evidence(t)
	v := &Fake{Delay: 200 * time.Millisecond}
	c := &Checker{Validators: []Validator{v}}
	var wg sync.WaitGroup
	errs := make([]error, 8)
	for i := range errs {
		wg.Go(func() { errs[i] = c.Check(context.Background(), vrec.EvidenceAttestation, ev, f.claim, t0) })
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if v.Calls() != 1 {
		t.Fatalf("%d calls", v.Calls())
	}
}

// TestVerifyGrantContext: a context that ends refuses.
func TestVerifyGrantContext(t *testing.T) {
	f := newFixture(t)
	g := &vrec.Grant{Member: gwKey, Prefixes: f.claim.Prefixes, Evidence: vrec.EvidenceAttestation, EvidenceData: f.evidence(t), AS: 64500, HasAS: true}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	c := &Checker{Validators: []Validator{&Fake{Delay: time.Second}}}
	if err := c.VerifyGrantContext(ctx, g, t0); Reason(err) != ReasonValidatorDown {
		t.Fatalf("%v", err)
	}
	c.Context = ctx
	if err := c.VerifyGrant(g, t0); Reason(err) != ReasonValidatorDown {
		t.Fatalf("%v", err)
	}
}

// TestOriginEdges: a payload more specific than the grant's prefix does
// not cover it; AS 0 is never a claim.
func TestOriginEdges(t *testing.T) {
	c := &Checker{AcceptOrigin: true, Origin: StaticVRPs{
		{AS: 64500, Prefix: netip.MustParsePrefix("2001:db8:100::/48"), MaxLength: 64},
		{AS: 0, Prefix: netip.MustParsePrefix("2001:db8::/32"), MaxLength: 128},
	}}
	cl := Claim{Key: gwKey, AS: 64500, HasAS: true, Prefixes: []vrec.Prefix{gp("2001:db8:100::/40", 64)}}
	if err := c.Check(context.Background(), vrec.EvidenceOrigin, nil, cl, t0); Reason(err) != ReasonOriginInvalid {
		t.Fatalf("more specific payload: %v", err)
	}
	cl.AS = 0
	cl.Prefixes = []vrec.Prefix{gp("2001:db8:1::/48", 64)}
	if err := c.Check(context.Background(), vrec.EvidenceOrigin, nil, cl, t0); Reason(err) != ReasonAS {
		t.Fatalf("AS 0: %v", err)
	}
}
