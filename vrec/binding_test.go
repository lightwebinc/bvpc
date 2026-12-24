package vrec

import (
	"bytes"
	"errors"
	"testing"
	"time"
)

func vecBinding() *Binding {
	return &Binding{Key: gwA, AS: 64500, Prefixes: []Prefix{rp("2001:db8:100::/40"), rp("192.0.2.0/24")}, NotAfter: vecExpiry}
}

// TestBindingVectors holds the binding to the generator's bytes: what the
// package writes, and what it reads and writes back.
func TestBindingVectors(t *testing.T) {
	for _, v := range []struct {
		name string
		b    *Binding
	}{
		{"binding", vecBinding()},
		{"binding-one", &Binding{Key: gwA, AS: 65551, Prefixes: []Prefix{rp("2001:db8::/32")}, NotAfter: vecExpiry}},
	} {
		want := readHex(t, v.name+".hex")
		got, err := v.b.Encode()
		if err != nil {
			t.Fatalf("%s: %v", v.name, err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("%s: encodes as\n%x\nwant\n%x", v.name, got, want)
		}
		d, err := DecodeBinding(want)
		if err != nil {
			t.Fatalf("%s: %v", v.name, err)
		}
		back, err := d.Encode()
		if err != nil || !bytes.Equal(back, want) {
			t.Fatalf("%s: does not write back: %v", v.name, err)
		}
	}
	for _, name := range []string{"refuse-binding-version", "refuse-binding-as-zero", "refuse-binding-key",
		"refuse-binding-maxlen", "refuse-binding-magic", "refuse-binding-order"} {
		if _, err := DecodeBinding(readHex(t, name+".hex")); err == nil {
			t.Fatalf("%s: read", name)
		}
	}
}

func TestBindingEncodeRefuses(t *testing.T) {
	for name, b := range map[string]*Binding{
		"no key":       {AS: 64500, Prefixes: []Prefix{rp("2001:db8::/32")}, NotAfter: 1},
		"AS 0":         {Key: gwA, Prefixes: []Prefix{rp("2001:db8::/32")}, NotAfter: 1},
		"no not-after": {Key: gwA, AS: 64500, Prefixes: []Prefix{rp("2001:db8::/32")}},
		"no prefix":    {Key: gwA, AS: 64500, NotAfter: 1},
		"max length":   {Key: gwA, AS: 64500, Prefixes: []Prefix{gp("2001:db8::/32", 48)}, NotAfter: 1},
		"twice":        {Key: gwA, AS: 64500, Prefixes: []Prefix{rp("2001:db8::/32"), rp("2001:db8::/32")}, NotAfter: 1},
	} {
		if _, err := b.Encode(); !errors.Is(err, ErrField) {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

// refuser is a GrantVerifier that answers err and counts its calls.
type refuser struct {
	err   error
	calls int
}

func (r *refuser) VerifyGrant(*Grant, time.Time) error { r.calls++; return r.err }

type tempErr struct{}

func (tempErr) Error() string   { return "validator down" }
func (tempErr) Temporary() bool { return true }

// TestAuthorizedEvidence: a grant by kind 2 or 3 gives authority only
// through a verifier that accepts it; with none it is refused, never taken.
func TestAuthorizedEvidence(t *testing.T) {
	for _, kind := range []uint8{EvidenceAttestation, EvidenceOrigin} {
		g := vecGrant()
		g.Evidence, g.EvidenceData = kind, []byte{1}
		r := vecRoute()
		st := &State{Network: netX, Owner: owner, Now: now, Grants: map[Name]*Grant{mustName(t, g): g}}
		err := Authorized(r, st)
		if !errors.Is(err, ErrEvidence) || refuseRecord(err, nil).Reason != ReasonEvidence || refuseRecord(err, nil).NotYet {
			t.Fatalf("kind %d, no verifier: %v", kind, err)
		}
		v := &refuser{}
		st.Evidence = v
		if err := Authorized(r, st); err != nil || v.calls != 1 {
			t.Fatalf("kind %d, verifier accepts: %v (%d calls)", kind, err, v.calls)
		}
		v.err = errors.New("no")
		if err := Authorized(r, st); !errors.Is(err, ErrEvidence) || refuseRecord(err, nil).NotYet {
			t.Fatalf("kind %d, verifier refuses: %v", kind, err)
		}
		v.err = tempErr{}
		if err := Authorized(r, st); !errors.Is(err, ErrEvidence) || !refuseRecord(err, nil).NotYet {
			t.Fatalf("kind %d, verifier down: %v", kind, err)
		}
		// The verifier never widens a grant: a prefix outside it is refused first.
		v.err = nil
		r2 := vecRoute()
		r2.Prefixes = []Prefix{rp("2001:db8:f::/48")}
		if err := Authorized(r2, st); !errors.Is(err, ErrAuthority) {
			t.Fatalf("kind %d, outside the grant: %v", kind, err)
		}
	}
	// A kind-1 grant never asks the verifier.
	g := vecGrant()
	v := &refuser{err: errors.New("no")}
	st := &State{Network: netX, Owner: owner, Now: now, Grants: map[Name]*Grant{mustName(t, g): g}, Evidence: v}
	if err := Authorized(vecRoute(), st); err != nil || v.calls != 0 {
		t.Fatalf("kind 1: %v (%d calls)", err, v.calls)
	}
}

func TestCoversKind(t *testing.T) {
	g := vecGrant()
	p := g.Prefixes[0].Prefix
	if !g.Covers(p) {
		t.Fatal("kind 1 does not cover its own prefix")
	}
	for _, k := range []uint8{EvidenceAttestation, EvidenceOrigin, EvidencePeering} {
		g.Evidence = k
		if g.Covers(p) {
			t.Fatalf("kind %d covers on its own word", k)
		}
	}
}

func mustName(t *testing.T, r Record) Name {
	t.Helper()
	n, err := NameOf(r)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func FuzzDecodeBinding(f *testing.F) {
	fuzzSeeds(f, "binding.hex", "binding-one.hex", "refuse-binding-key.hex", "refuse-binding-maxlen.hex")
	f.Fuzz(func(t *testing.T, b []byte) {
		d, err := DecodeBinding(b)
		if err != nil {
			return
		}
		back, err := d.Encode()
		if err != nil {
			t.Fatalf("read and not written: %v", err)
		}
		if !bytes.Equal(back, b) {
			t.Fatalf("a binding has two encodings:\n%x\n%x", b, back)
		}
	})
}
