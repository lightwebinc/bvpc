package evidence

import (
	"context"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"

	"github.com/lightwebinc/bvpc/vrec"
)

// lab is the lab trust anchor of test/rsc, made at run time, with both
// validators synced to it.
type lab struct {
	t          *testing.T
	dir, out   string
	mk, rsync  string
	routinator *Routinator
	rpki       *RPKIClient
}

func tool(t *testing.T, env, name string) string {
	t.Helper()
	p := os.Getenv(env)
	if p == "" {
		p = name
	}
	full, err := exec.LookPath(p)
	if err != nil {
		t.Skipf("%s not found: the live test needs Routinator, rpki-client, rsync and python3 with cryptography (make rsc)", name)
	}
	return full
}

func newLab(t *testing.T) *lab {
	t.Helper()
	rt := tool(t, "ROUTINATOR", "routinator")
	rc := tool(t, "RPKI_CLIENT", "rpki-client")
	tool(t, "", "rsync")
	py := tool(t, "", "python3")
	if exec.Command(py, "-I", "-c", "import cryptography").Run() != nil { //nolint:gosec // test tool
		t.Skip("python3 has no cryptography module")
	}
	here, err := filepath.Abs("../test/rsc")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	l := &lab{t: t, dir: dir, out: filepath.Join(dir, "out"), mk: filepath.Join(here, "mkrsc.py"), rsync: filepath.Join(here, "rsync-local")}
	t.Setenv("RSC_REPO", filepath.Join(l.out, "repo"))
	for _, d := range []string{"rt-cache", "rc-cache", "rc-out", "work"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	l.routinator = &Routinator{Path: rt, TALDir: filepath.Join(l.out, "tals"), RepositoryDir: filepath.Join(dir, "rt-cache"),
		Args: []string{"--disable-rrdp", "--rsync-command", l.rsync}, WorkDir: filepath.Join(dir, "work")}
	l.rpki = &RPKIClient{Path: rc, TALs: []string{filepath.Join(l.out, "tals", "bvpc-lab.tal")}, CacheDir: filepath.Join(dir, "rc-cache"),
		WorkDir: filepath.Join(dir, "work")}
	l.py("repo", l.out)
	return l
}

func (l *lab) py(args ...string) {
	l.t.Helper()
	cmd := exec.Command("python3", append([]string{"-I", l.mk}, args...)...) //nolint:gosec // test tool
	cmd.Dir = l.dir
	if out, err := cmd.CombinedOutput(); err != nil {
		l.t.Fatalf("mkrsc %v: %v\n%s", args, err, out)
	}
}

// sync brings both validators' caches up to the lab repository.
func (l *lab) sync() {
	l.t.Helper()
	r := l.routinator
	args := []string{"--no-rir-tals", "--extra-tals-dir", r.TALDir, "--repository-dir", r.RepositoryDir}
	args = append(append(args, r.Args...), "update")
	if out, err := exec.Command(r.Path, args...).CombinedOutput(); err != nil { //nolint:gosec // test tool
		l.t.Fatalf("routinator update: %v\n%s", err, out)
	}
	out, err := exec.Command(l.rpki.Path, "-R", "-e", l.rsync, "-t", l.rpki.TALs[0], "-d", l.rpki.CacheDir, //nolint:gosec // test tool
		filepath.Join(l.dir, "rc-out")).CombinedOutput()
	if err != nil {
		l.t.Fatalf("rpki-client sync: %v\n%s", err, out)
	}
}

// binding writes a binding by the package and returns its path and bytes.
func (l *lab) binding(name string, b *vrec.Binding) (string, []byte) {
	l.t.Helper()
	bb, err := b.Encode()
	if err != nil {
		l.t.Fatal(err)
	}
	p := filepath.Join(l.dir, name+".cbor")
	if err := os.WriteFile(p, bb, 0o600); err != nil {
		l.t.Fatal(err)
	}
	return p, bb
}

func (l *lab) rsc(name, binding string, args ...string) []byte {
	l.t.Helper()
	l.py(append([]string{"rsc", l.out, name, binding}, args...)...)
	b, err := os.ReadFile(filepath.Join(l.out, name+".sig"))
	if err != nil {
		l.t.Fatal(err)
	}
	return b
}

// TestLive proves each refusal end to end against a lab trust anchor with
// Routinator and rpki-client. It runs only where both are installed.
func TestLive(t *testing.T) {
	l := newLab(t)
	priv, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	key := [33]byte(priv.PubKey().Compressed())
	now := time.Now()
	bind := &vrec.Binding{Key: key, AS: 64500, Prefixes: []vrec.Prefix{rp("2001:db8:100::/40")}, NotAfter: uint64(now.Add(10 * 24 * time.Hour).Unix())}
	bpath, bb := l.binding("binding", bind)
	other := *bind
	other.AS = 64501
	_, obb := l.binding("other", &other)

	good := l.rsc("good", bpath, "--as", "64500", "--prefix", "2001:db8:100::/40")
	// An RSC whose resources are another AS number and prefix, valid in
	// themselves: the binding is listed, its resources are not held.
	wide := l.rsc("as-other", bpath, "--as", "64501", "--prefix", "2001:db8:100::/40")
	narrow := l.rsc("prefix-other", bpath, "--as", "64500", "--prefix", "2001:db8:100::/41")
	overclaim := l.rsc("overclaim", bpath, "--as", "64501", "--ee-as", "64500", "--prefix", "2001:db8:100::/40")
	expired := l.rsc("expired", bpath, "--as", "64500", "--prefix", "2001:db8:100::/40", "--ee-from", "-3", "--ee-days", "1")
	revoked := l.rsc("revoked", bpath, "--as", "64500", "--prefix", "2001:db8:100::/40")
	l.sync()

	claim := Claim{Key: key, AS: 64500, HasAS: true, Prefixes: []vrec.Prefix{gp("2001:db8:100::/48", 64)}}
	both := func() *Checker {
		return &Checker{Validators: []Validator{l.routinator, l.rpki}, Timeout: time.Minute}
	}
	frame := func(b, r []byte) []byte {
		ev, err := Frame(b, r)
		if err != nil {
			t.Fatal(err)
		}
		return ev
	}
	// Each validator on its own: what it says of the RSC and the document.
	direct := func(name string, rsc, doc []byte, want string) {
		t.Helper()
		for _, v := range []Validator{l.routinator, l.rpki} {
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			err := v.Validate(ctx, rsc, doc)
			cancel()
			w := want
			if w == ReasonInvalid && v == Validator(l.routinator) {
				w = ReasonValidatorDown // Routinator's exit 1 proves no reason
			}
			if got := Reason(err); got != w {
				t.Errorf("%s: %s says %q (%v), want %q", name, v.Name(), got, err, w)
			} else {
				t.Logf("%-22s %-12s %s", name, v.Name(), orAccept(got))
			}
		}
	}
	direct("good", good, bb, "")
	direct("digest not listed", good, obb, ReasonDigest)
	direct("AS overclaimed", overclaim, bb, ReasonInvalid)
	direct("expired", expired, bb, ReasonExpired)

	cases := []struct {
		name   string
		ev     []byte
		claim  func(Claim) Claim
		c      func() *Checker
		reason string
	}{
		{"good", frame(bb, good), nil, both, ""},
		{"digest not listed", frame(obb, good), func(c Claim) Claim { c.AS = 64501; return c }, both, ReasonDigest},
		{"key differs", frame(bb, good), func(c Claim) Claim { c.Key = gwKey; return c }, both, ReasonKey},
		{"AS outside", frame(bb, wide), nil, both, ReasonASOutside},
		{"AS overclaimed", frame(bb, overclaim), nil, both, ReasonASOutside},
		{"prefix outside", frame(bb, narrow), nil, both, ReasonPrefixOutside},
		{"expired", frame(bb, expired), nil, both, ReasonExpired},
		{"routinator down", frame(bb, good), nil, func() *Checker {
			r := *l.routinator
			r.Path = filepath.Join(l.dir, "no-such-routinator")
			return &Checker{Validators: []Validator{&r, l.rpki}}
		}, ReasonValidatorDown},
		{"rpki-client down", frame(bb, good), nil, func() *Checker {
			r := *l.rpki
			r.CacheDir = filepath.Join(l.dir, "no-such-cache")
			return &Checker{Validators: []Validator{l.routinator, &r}}
		}, ReasonValidatorDown},
		{"routinator slow", frame(bb, good), nil, func() *Checker {
			return &Checker{Validators: []Validator{l.routinator, l.rpki}, Timeout: time.Millisecond}
		}, ReasonValidatorDown},
	}
	for _, tc := range cases {
		cl := claim
		if tc.claim != nil {
			cl = tc.claim(cl)
		}
		err := tc.c().Check(context.Background(), vrec.EvidenceAttestation, tc.ev, cl, time.Now())
		if Reason(err) != tc.reason || (tc.reason == "") != (err == nil) {
			t.Errorf("%s: %v, want %q", tc.name, err, tc.reason)
			continue
		}
		t.Logf("%-22s checker      %s", tc.name, orAccept(tc.reason))
	}

	// Revocation: accepted, then the EE certificate is revoked and both
	// caches synced. A kept accept lasts at most TTL; a new check refuses.
	c := &Checker{Validators: []Validator{l.routinator, l.rpki}, Timeout: time.Minute, TTL: time.Second}
	ev := frame(bb, revoked)
	if err := c.Check(context.Background(), vrec.EvidenceAttestation, ev, claim, time.Now()); err != nil {
		t.Fatalf("before revocation: %v", err)
	}
	l.py("repo", l.out, "--revoke", "revoked")
	l.sync()
	// Neither tool says "revoked" in a machine-readable form: the
	// refusal is rsc_invalid from rpki-client and validator_down from
	// Routinator (asked first), the tools' words in the detail.
	direct("revoked", revoked, bb, ReasonInvalid)
	if err := c.Check(context.Background(), vrec.EvidenceAttestation, ev, claim, time.Now().Add(2*time.Second)); Reason(err) != ReasonValidatorDown {
		t.Fatalf("after revocation and TTL: %v", err)
	}
	t.Logf("%-22s checker      %s", "revoked", ReasonValidatorDown)

	// The same evidence in a grant, through vrec.
	g := &vrec.Grant{Member: key, Prefixes: claim.Prefixes, Role: vrec.RoleGateway, Evidence: vrec.EvidenceAttestation,
		EvidenceData: frame(bb, good), AS: 64500, HasAS: true}
	if err := both().VerifyGrant(g, time.Now()); err != nil {
		t.Fatalf("grant: %v", err)
	}
	t.Logf("sizes: binding %d bytes, RSC %d bytes, evidence %d bytes; key %s", len(bb), len(good), len(g.EvidenceData), hex.EncodeToString(key[:4]))
}

func orAccept(r string) string {
	if r == "" {
		return "accept"
	}
	return "refuse: " + r
}
