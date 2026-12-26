package evidence

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"net/netip"
	"testing"
	"time"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"

	"github.com/lightwebinc/bvpc/vrec"
)

var (
	t0      = time.Unix(1800000000, 0)
	gwKey   = keyOf(0x21)
	elseKey = keyOf(0x22)
)

func keyOf(seed byte) [33]byte {
	var b [32]byte
	for i := range b {
		b[i] = seed
	}
	k, _ := ec.PrivateKeyFromBytes(b[:])
	return [33]byte(k.PubKey().Compressed())
}

func rp(s string) vrec.Prefix { return vrec.Prefix{Prefix: netip.MustParsePrefix(s)} }
func gp(s string, ml int) vrec.Prefix {
	return vrec.Prefix{Prefix: netip.MustParsePrefix(s), MaxLen: ml}
}

// rscSpec is what a test RSC holds.
type rscSpec struct {
	as        [][2]uint32 // ranges
	prefixes  []string
	entries   []Entry
	notBefore time.Time
	notAfter  time.Time
	alg       asn1.ObjectIdentifier // default SHA-256
}

func bitsOf(p netip.Prefix) asn1.BitString {
	n := (p.Bits() + 7) / 8
	return asn1.BitString{Bytes: p.Addr().AsSlice()[:n], BitLength: p.Bits()}
}

// makeRSC writes an RSC's structure as ParseRSC reads it: a real EE
// certificate (its key made here), the eContent of RFC 9323, and an empty
// signer info set. Only the validators check signatures, and here they are
// fakes.
func makeRSC(t testing.TB, s rscSpec) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "ee"}, NotBefore: s.notBefore, NotAfter: s.notAfter}
	cert, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	var c cryptobyte.Builder
	c.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) { // ResourceBlock
			if len(s.as) > 0 {
				b.AddASN1(tagCtx0Cons, func(b *cryptobyte.Builder) {
					b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
						b.AddASN1(tagCtx0Cons, func(b *cryptobyte.Builder) {
							b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
								for _, r := range s.as {
									if r[0] == r[1] {
										b.AddASN1Int64(int64(r[0]))
									} else {
										b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
											b.AddASN1Int64(int64(r[0]))
											b.AddASN1Int64(int64(r[1]))
										})
									}
								}
							})
						})
					})
				})
			}
			if len(s.prefixes) > 0 {
				b.AddASN1(tagCtx1Cons, func(b *cryptobyte.Builder) {
					b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
						for _, fam := range []byte{1, 2} {
							var ps []netip.Prefix
							for _, x := range s.prefixes {
								p := netip.MustParsePrefix(x)
								if (fam == 1) == p.Addr().Is4() {
									ps = append(ps, p)
								}
							}
							if len(ps) == 0 {
								continue
							}
							b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
								b.AddASN1OctetString([]byte{0, fam})
								b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
									for _, p := range ps {
										bs := bitsOf(p)
										b.AddASN1(cbasn1.BIT_STRING, func(b *cryptobyte.Builder) {
											b.AddUint8(uint8(len(bs.Bytes)*8 - bs.BitLength)) //nolint:gosec // 0 to 7
											b.AddBytes(bs.Bytes)
										})
									}
								})
							})
						}
					})
				})
			}
		})
		alg := oidSHA256
		if s.alg != nil {
			alg = s.alg
		}
		b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) { b.AddASN1ObjectIdentifier(alg) })
		b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
			for _, e := range s.entries {
				b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
					if e.HasName {
						b.AddASN1(cbasn1.IA5String, func(b *cryptobyte.Builder) { b.AddBytes([]byte(e.Name)) })
					}
					b.AddASN1OctetString(e.Digest[:])
				})
			}
		})
	})
	content := c.BytesOrPanic()
	var o cryptobyte.Builder
	o.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddASN1ObjectIdentifier(oidSignedData)
		b.AddASN1(tagCtx0Cons, func(b *cryptobyte.Builder) {
			b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
				b.AddASN1Int64(3)
				b.AddASN1(cbasn1.SET, func(b *cryptobyte.Builder) {
					b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) { b.AddASN1ObjectIdentifier(oidSHA256) })
				})
				b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
					b.AddASN1ObjectIdentifier(oidChecklist)
					b.AddASN1(tagCtx0Cons, func(b *cryptobyte.Builder) { b.AddASN1OctetString(content) })
				})
				b.AddASN1(tagCtx0Implicit, func(b *cryptobyte.Builder) { b.AddBytes(cert) })
				b.AddASN1(cbasn1.SET, func(*cryptobyte.Builder) {})
			})
		})
	})
	return o.BytesOrPanic()
}

// fixture is one grant's claim and evidence.
type fixture struct {
	binding *vrec.Binding
	bb      []byte
	spec    rscSpec
	claim   Claim
}

func newFixture(t testing.TB) *fixture {
	t.Helper()
	b := &vrec.Binding{Key: gwKey, AS: 64500, Prefixes: []vrec.Prefix{rp("2001:db8:100::/40")}, NotAfter: uint64(t0.Add(48 * time.Hour).Unix())}
	bb, err := b.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return &fixture{
		binding: b, bb: bb,
		spec: rscSpec{as: [][2]uint32{{64500, 64500}}, prefixes: []string{"2001:db8:100::/40"},
			entries: []Entry{{Digest: sha256.Sum256(bb)}}, notBefore: t0.Add(-time.Hour), notAfter: t0.Add(24 * time.Hour)},
		claim: Claim{Key: gwKey, AS: 64500, HasAS: true, Prefixes: []vrec.Prefix{gp("2001:db8:100::/48", 64)}},
	}
}

func (f *fixture) evidence(t testing.TB) []byte {
	t.Helper()
	ev, err := Frame(f.bb, makeRSC(t, f.spec))
	if err != nil {
		t.Fatal(err)
	}
	return ev
}

func (f *fixture) rebind(t testing.TB, mod func(b *vrec.Binding)) {
	t.Helper()
	mod(f.binding)
	bb, err := f.binding.Encode()
	if err != nil {
		t.Fatal(err)
	}
	f.bb = bb
	f.spec.entries = []Entry{{Digest: sha256.Sum256(bb)}}
}

func TestAccept(t *testing.T) {
	f := newFixture(t)
	a, b := &Fake{Label: "a"}, &Fake{Label: "b"}
	c := &Checker{Validators: []Validator{a, b}}
	if err := c.Check(context.Background(), vrec.EvidenceAttestation, f.evidence(t), f.claim, t0); err != nil {
		t.Fatal(err)
	}
	if a.Calls() != 1 || b.Calls() != 1 {
		t.Fatalf("calls %d %d", a.Calls(), b.Calls())
	}
}

// TestRefusals: each refusal of build item 6, and the others this package
// names. Nothing here is accepted.
func TestRefusals(t *testing.T) {
	revoked := &Refusal{Reason: ReasonInvalid, Err: errors.New("certificate has been revoked")}
	cases := []struct {
		name   string
		mod    func(t *testing.T, f *fixture)
		vals   func() []Validator
		at     time.Time
		reason string
	}{
		{"digest not listed", func(_ *testing.T, f *fixture) { f.spec.entries = []Entry{{Digest: sha256.Sum256([]byte("other"))}} }, nil, t0, ReasonDigest},
		{"digest listed with a file name", func(_ *testing.T, f *fixture) {
			f.spec.entries = []Entry{{Name: "binding.cbor", HasName: true, Digest: sha256.Sum256(f.bb)}}
		}, nil, t0, ReasonDigest},
		{"digest listed twice", func(_ *testing.T, f *fixture) { f.spec.entries = append(f.spec.entries, f.spec.entries[0]) }, nil, t0, ReasonDigest},
		{"key differs", func(_ *testing.T, f *fixture) { f.claim.Key = elseKey }, nil, t0, ReasonKey},
		{"AS differs", func(_ *testing.T, f *fixture) { f.claim.AS = 64501 }, nil, t0, ReasonAS},
		{"no AS in the grant", func(_ *testing.T, f *fixture) { f.claim.HasAS, f.claim.AS = false, 0 }, nil, t0, ReasonAS},
		{"AS outside", func(_ *testing.T, f *fixture) { f.spec.as = [][2]uint32{{64496, 64499}} }, nil, t0, ReasonASOutside},
		{"no AS resources", func(_ *testing.T, f *fixture) { f.spec.as = nil }, nil, t0, ReasonASOutside},
		{"prefix outside", func(_ *testing.T, f *fixture) { f.spec.prefixes = []string{"2001:db8:100::/41"} }, nil, t0, ReasonPrefixOutside},
		{"prefix of another family", func(_ *testing.T, f *fixture) { f.spec.prefixes = []string{"192.0.2.0/24"} }, nil, t0, ReasonPrefixOutside},
		{"grant prefix not bound", func(_ *testing.T, f *fixture) { f.claim.Prefixes = []vrec.Prefix{gp("2001:db8:200::/48", 64)} }, nil, t0, ReasonPrefixUnbound},
		{"grant prefix wider than bound", func(_ *testing.T, f *fixture) { f.claim.Prefixes = []vrec.Prefix{gp("2001:db8::/32", 64)} }, nil, t0, ReasonPrefixUnbound},
		{"expired: EE certificate", nil, nil, t0.Add(24 * time.Hour), ReasonExpired},
		{"expired: binding", func(t *testing.T, f *fixture) {
			f.rebind(t, func(b *vrec.Binding) { b.NotAfter = uint64(t0.Unix()) })
		}, nil, t0, ReasonExpired},
		{"not yet valid", nil, nil, t0.Add(-2 * time.Hour), ReasonNotYet},
		{"revoked", nil, func() []Validator { return []Validator{&Fake{Err: revoked}} }, t0, ReasonInvalid},
		{"revoked by the second", nil, func() []Validator { return []Validator{&Fake{}, &Fake{Err: revoked}} }, t0, ReasonInvalid},
		{"a refusal wins over the first's outage", nil, func() []Validator {
			return []Validator{&Fake{Err: &Refusal{Reason: ReasonValidatorDown, Err: errors.New("no cache")}}, &Fake{Err: revoked}}
		}, t0, ReasonInvalid},
		{"down only when none is definite", nil, func() []Validator {
			return []Validator{&Fake{}, &Fake{Err: errors.New("broken")}}
		}, t0, ReasonValidatorDown},
		{"validator down", nil, func() []Validator { return []Validator{&Fake{Err: errors.New("exec: not found")}} }, t0, ReasonValidatorDown},
		{"second validator down", nil, func() []Validator { return []Validator{&Fake{}, &Fake{Err: errors.New("killed")}} }, t0, ReasonValidatorDown},
		{"validator slow", nil, func() []Validator { return []Validator{&Fake{Delay: time.Second}} }, t0, ReasonValidatorDown},
		{"validator ends late with accept", nil, func() []Validator { return []Validator{lateAccept{}} }, t0, ReasonValidatorDown},
		{"nil validator", nil, func() []Validator { return []Validator{nil} }, t0, ReasonNoValidator},
		{"no validator", nil, func() []Validator { return nil }, t0, ReasonNoValidator},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			if tc.mod != nil {
				tc.mod(t, f)
			}
			vals := []Validator{&Fake{}}
			if tc.vals != nil {
				vals = tc.vals()
			}
			c := &Checker{Validators: vals, Timeout: 50 * time.Millisecond}
			err := c.Check(context.Background(), vrec.EvidenceAttestation, f.evidence(t), f.claim, tc.at)
			if Reason(err) != tc.reason {
				t.Fatalf("got %v, want %s", err, tc.reason)
			}
			var tmp interface{ Temporary() bool }
			if errors.As(err, &tmp) && tmp.Temporary() != (tc.reason == ReasonValidatorDown) {
				t.Fatalf("temporary %v for %s", tmp.Temporary(), tc.reason)
			}
		})
	}
}

// lateAccept accepts after its context has ended.
type lateAccept struct{}

func (lateAccept) Name() string { return "late" }
func (lateAccept) Validate(ctx context.Context, _, _ []byte) error {
	<-ctx.Done()
	return nil
}

func TestForm(t *testing.T) {
	f := newFixture(t)
	ev := f.evidence(t)
	c := &Checker{Validators: []Validator{&Fake{}}}
	for name, b := range map[string][]byte{
		"empty":          nil,
		"truncated":      ev[:len(ev)-1],
		"trailing":       append(append([]byte{}, ev...), 0),
		"binding only":   ev[:2+len(f.bb)],
		"zero binding":   append([]byte{0, 0}, ev...),
		"not a binding":  must(Frame([]byte{0xa0}, makeRSC(t, f.spec))),
		"not an RSC":     must(Frame(f.bb, []byte{0x30, 0x00})),
		"RSC is the TAL": must(Frame(f.bb, []byte("rsync://rpki.example/repo/ta.cer"))),
	} {
		if err := c.Check(context.Background(), vrec.EvidenceAttestation, b, f.claim, t0); Reason(err) != ReasonForm {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if err := c.Check(context.Background(), vrec.EvidenceGrant, ev, f.claim, t0); Reason(err) != ReasonKind {
		t.Fatalf("kind 1: %v", err)
	}
	if err := c.VerifyGrant(nil, t0); Reason(err) != ReasonForm {
		t.Fatalf("nil grant: %v", err)
	}
	var zero Checker
	if err := zero.Check(context.Background(), vrec.EvidenceAttestation, ev, f.claim, t0); Reason(err) != ReasonNoValidator {
		t.Fatalf("zero checker: %v", err)
	}
}

func must(b []byte, err error) []byte {
	if err != nil {
		return []byte{0xff}
	}
	return b
}

func TestParseRSC(t *testing.T) {
	f := newFixture(t)
	f.spec.as = [][2]uint32{{64496, 64511}, {65536, 65536}}
	f.spec.prefixes = []string{"2001:db8::/32", "192.0.2.0/24"}
	r, err := ParseRSC(makeRSC(t, f.spec))
	if err != nil {
		t.Fatal(err)
	}
	if !r.holdsAS(64500) || !r.holdsAS(65536) || r.holdsAS(65537) || r.holdsAS(64495) {
		t.Fatalf("AS %v", r.AS)
	}
	for p, want := range map[string]bool{"2001:db8::/32": true, "2001:db8:ffff::/48": true, "2001:db9::/32": false,
		"2001:db8::/31": false, "192.0.2.128/25": true, "192.0.3.0/24": false} {
		if r.holdsPrefix(netip.MustParsePrefix(p)) != want {
			t.Fatalf("%s: want %v", p, want)
		}
	}
	if !r.NotAfter.Equal(t0.Add(24 * time.Hour)) {
		t.Fatalf("not after %v", r.NotAfter)
	}
}

// TestCache: an accepted verdict is kept, no longer than TTL nor the
// evidence's expiry; a refusal is kept for RefusedTTL; a validator that is
// down is never kept.
func TestCache(t *testing.T) {
	f := newFixture(t)
	ev := f.evidence(t)
	v := &Fake{}
	c := &Checker{Validators: []Validator{v}, TTL: 10 * time.Minute, RefusedTTL: time.Minute}
	check := func(at time.Time) error {
		return c.Check(context.Background(), vrec.EvidenceAttestation, ev, f.claim, at)
	}
	for range 3 {
		if err := check(t0); err != nil {
			t.Fatal(err)
		}
	}
	if v.Calls() != 1 {
		t.Fatalf("calls %d, want 1", v.Calls())
	}
	// Matching runs every time: the kept verdict never covers another claim.
	other := f.claim
	other.Key = elseKey
	if err := c.Check(context.Background(), vrec.EvidenceAttestation, ev, other, t0); Reason(err) != ReasonKey {
		t.Fatalf("other claim: %v", err)
	}
	if err := check(t0.Add(10 * time.Minute)); err != nil || v.Calls() != 2 {
		t.Fatalf("after TTL: %v, %d calls", err, v.Calls())
	}
	// The verdict is never kept past the EE certificate's not-after.
	k, _ := ParseKind2(ev)
	c.mu.Lock()
	for _, e := range c.cache {
		if e.until.After(k.RSC.NotAfter) {
			t.Fatalf("kept until %v, past %v", e.until, k.RSC.NotAfter)
		}
	}
	c.mu.Unlock()
	near := k.RSC.NotAfter.Add(-time.Minute)
	c.Forget()
	if err := check(near); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	for _, e := range c.cache {
		if !e.until.Equal(k.RSC.NotAfter) {
			t.Fatalf("kept until %v, want the EE not-after %v", e.until, k.RSC.NotAfter)
		}
	}
	c.mu.Unlock()

	// A refusal is kept for RefusedTTL.
	c.Forget()
	v.Reset()
	v.Err = &Refusal{Reason: ReasonInvalid, Err: errors.New("revoked")}
	_ = check(t0)
	_ = check(t0.Add(30 * time.Second))
	if v.Calls() != 1 {
		t.Fatalf("refusal: %d calls", v.Calls())
	}
	v.Err = nil
	if err := check(t0.Add(time.Minute)); err != nil || v.Calls() != 2 {
		t.Fatalf("after RefusedTTL: %v, %d calls", err, v.Calls())
	}

	// Down is never kept.
	c.Forget()
	v.Reset()
	v.Err = errors.New("down")
	_ = check(t0)
	v.Err = nil
	if err := check(t0); err != nil || v.Calls() != 2 {
		t.Fatalf("down was kept: %v, %d calls", err, v.Calls())
	}

	// A full cache drops what has expired, then everything.
	c2 := &Checker{Validators: []Validator{&Fake{}}, MaxEntries: 2}
	for i := range 5 {
		g := newFixture(t)
		g.rebind(t, func(b *vrec.Binding) { b.NotAfter += uint64(i) })
		if err := c2.Check(context.Background(), vrec.EvidenceAttestation, g.evidence(t), g.claim, t0); err != nil {
			t.Fatal(err)
		}
		if len(c2.cache) > 2 {
			t.Fatalf("%d entries", len(c2.cache))
		}
	}
}

// TestDefaultTTLBoundsRevocation: with the default TTL, a grant revoked
// after it was accepted is refused once DefaultTTL has passed, and not
// before; DefaultTTL is no longer than the recommended validator cache
// refresh (5 minutes), so a holder adds at most one refresh period.
func TestDefaultTTLBoundsRevocation(t *testing.T) {
	if DefaultTTL > 5*time.Minute {
		t.Fatalf("DefaultTTL %v is longer than the 5 minute cache refresh", DefaultTTL)
	}
	f := newFixture(t)
	ev := f.evidence(t)
	v := &Fake{}
	c := &Checker{Validators: []Validator{v}}
	check := func(at time.Time) error {
		return c.Check(context.Background(), vrec.EvidenceAttestation, ev, f.claim, at)
	}
	if err := check(t0); err != nil {
		t.Fatal(err)
	}
	v.Err = &Refusal{Reason: ReasonInvalid, Err: errors.New("revoked")}
	if err := check(t0.Add(DefaultTTL - time.Second)); err != nil || v.Calls() != 1 {
		t.Fatalf("inside DefaultTTL: %v, %d calls", err, v.Calls())
	}
	if err := check(t0.Add(DefaultTTL)); Reason(err) != ReasonInvalid || v.Calls() != 2 {
		t.Fatalf("at DefaultTTL: %v, %d calls", err, v.Calls())
	}
	// The refusal is kept for DefaultRefusedTTL, then asked again.
	v.Err = nil
	if err := check(t0.Add(DefaultTTL + DefaultRefusedTTL - time.Second)); Reason(err) != ReasonInvalid || v.Calls() != 2 {
		t.Fatalf("inside DefaultRefusedTTL: %v, %d calls", err, v.Calls())
	}
	if err := check(t0.Add(DefaultTTL + DefaultRefusedTTL)); err != nil || v.Calls() != 3 {
		t.Fatalf("after DefaultRefusedTTL: %v, %d calls", err, v.Calls())
	}
	// validator_down is never kept: every check asks again.
	c.Forget()
	v.Reset()
	v.Err = errors.New("no cache")
	for i := range 3 {
		if err := check(t0); Reason(err) != ReasonValidatorDown || v.Calls() != i+1 {
			t.Fatalf("down %d: %v, %d calls", i, err, v.Calls())
		}
	}
}

func TestVerifyGrant(t *testing.T) {
	f := newFixture(t)
	g := &vrec.Grant{Member: gwKey, Prefixes: f.claim.Prefixes, Evidence: vrec.EvidenceAttestation, EvidenceData: f.evidence(t), AS: 64500, HasAS: true}
	c := &Checker{Validators: []Validator{&Fake{}}}
	if err := c.VerifyGrant(g, t0); err != nil {
		t.Fatal(err)
	}
	var _ vrec.GrantVerifier = c
}

func TestOrigin(t *testing.T) {
	vrps := StaticVRPs{{AS: 64500, Prefix: netip.MustParsePrefix("2001:db8:100::/40"), MaxLength: 64}}
	cl := Claim{Key: gwKey, AS: 64500, HasAS: true, Prefixes: []vrec.Prefix{gp("2001:db8:100::/48", 64)}}
	c := &Checker{AcceptOrigin: true, Origin: vrps}
	if err := c.Check(context.Background(), vrec.EvidenceOrigin, nil, cl, t0); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		c      *Checker
		cl     func(Claim) Claim
		reason string
	}{
		"policy does not list kind 3": {&Checker{Origin: vrps}, nil, ReasonKind},
		"no source":                   {&Checker{AcceptOrigin: true}, nil, ReasonOriginNoSource},
		"source down":                 {&Checker{AcceptOrigin: true, Origin: downVRPs{}}, nil, ReasonValidatorDown},
		"other AS":                    {c, func(x Claim) Claim { x.AS = 64501; return x }, ReasonOriginInvalid},
		"no AS":                       {c, func(x Claim) Claim { x.HasAS = false; return x }, ReasonAS},
		"longer than max length":      {c, func(x Claim) Claim { x.Prefixes = []vrec.Prefix{gp("2001:db8:100::/48", 80)}; return x }, ReasonOriginInvalid},
		"not covered":                 {c, func(x Claim) Claim { x.Prefixes = []vrec.Prefix{gp("2001:db8:200::/48", 64)}; return x }, ReasonOriginInvalid},
	} {
		x := cl
		if tc.cl != nil {
			x = tc.cl(x)
		}
		if err := tc.c.Check(context.Background(), vrec.EvidenceOrigin, nil, x, t0); Reason(err) != tc.reason {
			t.Fatalf("%s: %v, want %s", name, err, tc.reason)
		}
	}
}

type downVRPs struct{}

func (downVRPs) VRPs(context.Context) ([]VRP, error) { return nil, errors.New("down") }

func TestParseRoutinatorVRPs(t *testing.T) {
	v, err := parseRoutinatorVRPs([]byte(`{"roas":[{"asn":"AS64500","prefix":"2001:db8::/32","maxLength":48,"ta":"lab"}]}`))
	if err != nil || len(v) != 1 || v[0].AS != 64500 || v[0].MaxLength != 48 {
		t.Fatalf("%v %v", v, err)
	}
	for _, bad := range []string{`{"roas":[{"asn":"ASx","prefix":"2001:db8::/32","maxLength":48}]}`,
		`{"roas":[{"asn":"AS1","prefix":"2001:db8::1/32","maxLength":48}]}`,
		`{"roas":[{"asn":"AS1","prefix":"2001:db8::/32","maxLength":16}]}`, `not json`} {
		if _, err := parseRoutinatorVRPs([]byte(bad)); err == nil {
			t.Fatalf("read %s", bad)
		}
	}
}

func FuzzParseKind2(f *testing.F) {
	fx := newFixture(f)
	f.Add(fx.evidence(f))
	f.Add([]byte{0, 1, 0xa0, 0, 2, 0x30, 0})
	f.Fuzz(func(t *testing.T, b []byte) {
		k, err := ParseKind2(b)
		if err != nil {
			if Reason(err) != ReasonForm {
				t.Fatalf("a refusal by %q", Reason(err))
			}
			return
		}
		back, err := Frame(k.BindingBytes, k.RSCBytes)
		if err != nil || string(back) != string(b) {
			t.Fatalf("framing does not write back: %v", err)
		}
		_ = k.Match(fx.claim, t0)
	})
}

func FuzzParseRSC(f *testing.F) {
	fx := newFixture(f)
	f.Add(makeRSC(f, fx.spec))
	fx.spec.as = [][2]uint32{{64496, 64511}}
	fx.spec.prefixes = []string{"192.0.2.0/24", "2001:db8::/32"}
	f.Add(makeRSC(f, fx.spec))
	f.Fuzz(func(t *testing.T, b []byte) {
		r, err := ParseRSC(b)
		if err != nil {
			return
		}
		for _, a := range r.Addrs {
			if a.Min.BitLen() != a.Max.BitLen() || a.Min.Compare(a.Max) > 0 {
				t.Fatalf("a range %v", a)
			}
		}
		_ = r.holdsPrefix(netip.MustParsePrefix("2001:db8::/48"))
	})
}

// TestCheckGrantAge: a caller that keeps verdicts of its own is told when
// the verdict it gets was made, and a cached verdict maxAge old or more
// is not used for it: the validators are asked again.
func TestCheckGrantAge(t *testing.T) {
	f := newFixture(t)
	g := &vrec.Grant{Member: gwKey, Prefixes: f.claim.Prefixes, Evidence: vrec.EvidenceAttestation, EvidenceData: f.evidence(t), AS: 64500, HasAS: true}
	v := &Fake{}
	c := &Checker{Validators: []Validator{v}, TTL: 10 * time.Minute}
	ctx := context.Background()
	at, err := c.CheckGrant(ctx, g, t0, time.Minute)
	if err != nil || !at.Equal(t0) || v.Calls() != 1 {
		t.Fatalf("first: %v at %v, %d calls", err, at, v.Calls())
	}
	at, err = c.CheckGrant(ctx, g, t0.Add(59*time.Second), time.Minute)
	if err != nil || !at.Equal(t0) || v.Calls() != 1 {
		t.Fatalf("young cache: %v at %v, %d calls", err, at, v.Calls())
	}
	v.Err = &Refusal{Reason: ReasonInvalid, Err: errors.New("revoked")}
	later := t0.Add(time.Minute)
	at, err = c.CheckGrant(ctx, g, later, time.Minute)
	if Reason(err) != ReasonInvalid || !at.Equal(later) || v.Calls() != 2 {
		t.Fatalf("old cache: %v at %v, %d calls", err, at, v.Calls())
	}
	// Zero maxAge takes any cached verdict, as Check does.
	if at, err = c.CheckGrant(ctx, g, later.Add(30*time.Second), 0); Reason(err) != ReasonInvalid || !at.Equal(later) || v.Calls() != 2 {
		t.Fatalf("any age: %v at %v, %d calls", err, at, v.Calls())
	}
	if _, err := c.CheckGrant(ctx, nil, t0, 0); Reason(err) != ReasonForm {
		t.Fatalf("nil grant: %v", err)
	}
}

// TestCheckGrantJoined: a caller that joins a check under way is told
// when that check began.
func TestCheckGrantJoined(t *testing.T) {
	f := newFixture(t)
	g := &vrec.Grant{Member: gwKey, Prefixes: f.claim.Prefixes, Evidence: vrec.EvidenceAttestation, EvidenceData: f.evidence(t), AS: 64500, HasAS: true}
	v := &Fake{Delay: 300 * time.Millisecond}
	c := &Checker{Validators: []Validator{v}}
	ctx := context.Background()
	done := make(chan struct{})
	go func() { _, _ = c.CheckGrant(ctx, g, t0, 0); close(done) }()
	for {
		c.mu.Lock()
		n := len(c.inflight)
		c.mu.Unlock()
		if n == 1 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	at, err := c.CheckGrant(ctx, g, t0.Add(time.Second), 0)
	<-done
	if err != nil || !at.Equal(t0) || v.Calls() != 1 {
		t.Fatalf("joined: %v at %v, %d calls", err, at, v.Calls())
	}
}
