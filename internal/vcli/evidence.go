package vcli

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"strconv"
	"time"

	"github.com/lightwebinc/bvpc/evidence"
	"github.com/lightwebinc/bvpc/vrec"
)

// writeOut writes a file the operator names, refusing to replace one.
func writeOut(path string, b []byte) error {
	if path == "" {
		return usagef("-out is required")
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644) //nolint:gosec // the operator's file
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// evidenceBind writes a binding: the file a resource holder lists, by its
// SHA-256 and without a file name, in an RPKI Signed Checklist.
func evidenceBind(_ context.Context, c *cmd, args []string) error {
	member := c.fs.String("member", "", "the gateway's identity key, 66 hex characters (required)")
	as := c.fs.Uint64("as", 0, "the AS number the key may use (required)")
	var prefixes multi
	c.fs.Var(&prefixes, "prefix", "a prefix the key may use; give it once for each")
	notAfter := c.fs.String("not-after", "", "when the binding ends: unix seconds, or RFC 3339 (required)")
	out := c.fs.String("out", "", "where the binding is written (required; not replaced)")
	if err := c.parse(args); err != nil {
		return err
	}
	b := &vrec.Binding{}
	var err error
	if b.Key, err = parseKey(*member, "-member"); err != nil {
		return usagef("%v", err)
	}
	if *as == 0 || *as > 1<<32-1 {
		return usagef("-as is 1 to 4294967295")
	}
	b.AS = uint32(*as)
	if b.Prefixes, err = parsePrefixes(prefixes, false); err != nil {
		return usagef("%v", err)
	}
	if b.NotAfter, err = parseWhen(*notAfter); err != nil {
		return usagef("-not-after: %v", err)
	}
	bb, err := b.Encode()
	if err != nil {
		return usagef("%v", err)
	}
	if err := writeOut(*out, bb); err != nil {
		return err
	}
	d := sha256.Sum256(bb)
	say(c.stdout, "%s %d bytes sha256 %x\n", *out, len(bb), d)
	return nil
}

func parseWhen(s string) (uint64, error) {
	if s == "" {
		return 0, errors.New("required")
	}
	if n, err := strconv.ParseUint(s, 10, 64); err == nil && n > 0 {
		return n, nil
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil || t.Unix() <= 0 {
		return 0, errors.New("unix seconds or RFC 3339")
	}
	return uint64(t.Unix()), nil
}

// evidenceFrame writes kind 2 evidence bytes: a binding and its RSC.
func evidenceFrame(_ context.Context, c *cmd, args []string) error {
	bf := c.fs.String("binding", "", "the binding (bvpc evidence bind) (required)")
	rf := c.fs.String("rsc", "", "the RPKI Signed Checklist that lists it, DER (required)")
	out := c.fs.String("out", "", "where the evidence is written (required; not replaced)")
	if err := c.parse(args); err != nil {
		return err
	}
	if *bf == "" || *rf == "" {
		return usagef("-binding and -rsc are required")
	}
	b, err := readFile(*bf)
	if err != nil {
		return err
	}
	r, err := readFile(*rf)
	if err != nil {
		return err
	}
	ev, err := evidence.Frame(b, r)
	if err != nil {
		return usagef("%v", err)
	}
	if _, err := evidence.ParseKind2(ev); err != nil {
		return usagef("%v", err)
	}
	if err := writeOut(*out, ev); err != nil {
		return err
	}
	say(c.stdout, "%s %d bytes (binding %d, RSC %d)\n", *out, len(ev), len(b), len(r))
	return nil
}

// validatorFlags are the flags that name the local RPKI validators.
type validatorFlags struct {
	rt, rtTALs, rtCache string
	rtArgs              multi
	rtUpdate            bool
	rc, rcCache         string
	rcTALs, rcArgs      multi
	timeout             time.Duration
}

func (v *validatorFlags) register(c *cmd) {
	c.fs.StringVar(&v.rt, "routinator", "", "the routinator binary (none = not asked)")
	c.fs.StringVar(&v.rtTALs, "routinator-tals", "", "a directory of the TALs Routinator validates against; its bundled RIR TALs are left out")
	c.fs.StringVar(&v.rtCache, "routinator-cache", "", "Routinator's repository cache")
	c.fs.Var(&v.rtArgs, "routinator-arg", "one more global option for Routinator; give it once for each")
	c.fs.BoolVar(&v.rtUpdate, "routinator-update", false, "let Routinator update its cache (default: -n, the cache as it is)")
	c.fs.StringVar(&v.rc, "rpki-client", "", "the rpki-client binary (none = not asked)")
	c.fs.Var(&v.rcTALs, "rpki-client-tal", "a TAL file rpki-client validates against; give it once for each")
	c.fs.StringVar(&v.rcCache, "rpki-client-cache", "", "rpki-client's cache, filled by a sync with the same TALs")
	c.fs.Var(&v.rcArgs, "rpki-client-arg", "one more option for rpki-client; give it once for each")
	c.fs.DurationVar(&v.timeout, "timeout", evidence.DefaultTimeout, "how long one validator may take")
}

func (v *validatorFlags) checker(kind uint8) *evidence.Checker {
	c := &evidence.Checker{Timeout: v.timeout}
	var rt *evidence.Routinator
	if v.rt != "" {
		rt = &evidence.Routinator{Path: v.rt, TALDir: v.rtTALs, RepositoryDir: v.rtCache, Args: v.rtArgs, Update: v.rtUpdate}
		c.Validators = append(c.Validators, rt)
	}
	if v.rc != "" {
		c.Validators = append(c.Validators, &evidence.RPKIClient{Path: v.rc, TALs: v.rcTALs, CacheDir: v.rcCache, Args: v.rcArgs})
	}
	if kind == vrec.EvidenceOrigin {
		c.AcceptOrigin = true
		if rt != nil {
			c.Origin = rt
		}
	}
	return c
}

// errRefused is evidence a check refused.
var errRefused = errors.New("refused")

// evidenceCheck checks evidence against what a grant would say, with the
// validators named: the same check a holder makes of a grant.
func evidenceCheck(ctx context.Context, c *cmd, args []string) error {
	kind := c.fs.Uint64("kind", 2, "the evidence kind: 2 (a binding and its RSC) or 3 (origin validation, against Routinator's payloads)")
	ef := c.fs.String("evidence", "", "kind 2 evidence (bvpc evidence frame), a file of bytes or hex")
	member := c.fs.String("member", "", "the grant's member key, 66 hex characters (required)")
	as := c.fs.Uint64("as", 0, "the grant's AS number (required)")
	var prefixes multi
	c.fs.Var(&prefixes, "prefix", "a prefix of the grant, as PREFIX or PREFIX,MAX; give it once for each")
	var vf validatorFlags
	vf.register(c)
	if err := c.parse(args); err != nil {
		return err
	}
	if *kind != 2 && *kind != 3 {
		return usagef("-kind is 2 or 3")
	}
	if (*kind == 2) != (*ef != "") {
		return usagef("-evidence goes with -kind 2, and only with it")
	}
	cl := evidence.Claim{AS: uint32(min(*as, 1<<32-1)), HasAS: *as != 0} //nolint:gosec // bounded
	var err error
	if cl.Key, err = parseKey(*member, "-member"); err != nil {
		return usagef("%v", err)
	}
	ps, err := parsePrefixes(prefixes, true)
	if err != nil {
		return usagef("%v", err)
	}
	cl.Prefixes = ps
	ck := vf.checker(uint8(*kind)) //nolint:gosec // 2 or 3
	if *kind == 2 && len(ck.Validators) == 1 {
		say(c.stderr, "bvpc: warning: one validator configured; a production checker asks both Routinator and rpki-client, and every one must accept\n")
	}
	var ev []byte
	if *ef != "" {
		if ev, err = readBinary(*ef); err != nil {
			return err
		}
	}
	if err := ck.Check(ctx, uint8(*kind), ev, cl, time.Now()); err != nil { //nolint:gosec // 2 or 3
		say(c.stdout, "refuse %s\n", evidence.Reason(err))
		return fmt.Errorf("%w: %w", errRefused, err)
	}
	say(c.stdout, "accept\n")
	return nil
}
