// Package evidence checks the evidence of a grant by kind 2 or 3: the one
// place bvpc decides whether a registry vouches for a gateway key.
//
// Kind 2 is a binding and an RPKI Signed Checklist (RSC, RFC 9323) that
// lists the binding's SHA-256 without a file name. The binding
// (vrec.Binding) says that a gateway key may use an AS number and
// prefixes until a time; the RSC is signed with an end-entity certificate
// whose resources hold that AS number and those prefixes. The grant's
// evidence bytes are the two, each length framed (Frame). This package
// reads both, matches them to the grant, and asks RPKI validators that run
// beside it, on the same host, whether the RSC is valid against their
// trust anchors. It never validates an RSC's signature or certificate path
// itself, and accepts nothing a configured validator did not.
//
// Kind 3 is origin validation (RFC 6811): every prefix of the grant is
// Valid for the grant's AS number against the validated ROA payloads of the
// local validator. It is weaker than kind 2 (it shows the AS may originate
// the prefix, not that the key speaks for the AS) and is taken only where
// the network's policy lists it (Checker.AcceptOrigin).
//
// Every failure refuses: a validator that is missing, slow, or answers in a
// way this package does not read is a refusal (ReasonValidatorDown), never
// an acceptance.
package evidence

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"time"

	"github.com/lightwebinc/bvpc/vrec"
)

// The reasons a grant's evidence is refused.
const (
	ReasonForm           = "form"              // the evidence bytes, the binding or the RSC do not parse
	ReasonKind           = "kind_not_accepted" // not kind 2 or 3, or kind 3 where the policy does not list it
	ReasonKey            = "key_differs"       // the binding's key is not the grant's member
	ReasonAS             = "as_differs"        // the grant gives no AS number, or not the binding's
	ReasonPrefixUnbound  = "prefix_not_bound"  // a prefix of the grant lies outside the binding's
	ReasonDigest         = "digest_not_listed" // the binding's SHA-256 is not listed once without a file name
	ReasonASOutside      = "as_outside"        // the binding's AS number is outside the RSC's resources
	ReasonPrefixOutside  = "prefix_outside"    // a prefix of the binding is outside the RSC's resources
	ReasonNotYet         = "not_yet_valid"     // the EE certificate is not valid yet
	ReasonExpired        = "expired"           // the binding's not-after or the EE certificate's has passed
	ReasonInvalid        = "rsc_invalid"       // a validator refused the RSC for another reason
	ReasonValidatorDown  = "validator_down"    // a validator did not answer, or not as expected
	ReasonNoValidator    = "no_validator"      // the checker has no validator configured
	ReasonOriginInvalid  = "origin_invalid"    // kind 3: a prefix is not Valid for the AS number
	ReasonOriginNoSource = "no_vrp_source"     // kind 3: the checker has no source of ROA payloads
)

// Reasons are every reason this package refuses by.
var Reasons = []string{ReasonForm, ReasonKind, ReasonKey, ReasonAS, ReasonPrefixUnbound, ReasonDigest, ReasonASOutside,
	ReasonPrefixOutside, ReasonNotYet, ReasonExpired, ReasonInvalid, ReasonValidatorDown, ReasonNoValidator,
	ReasonOriginInvalid, ReasonOriginNoSource}

// Refusal is why evidence was refused.
type Refusal struct {
	Reason string
	Err    error
}

func (r *Refusal) Error() string { return "evidence: " + r.Reason + ": " + r.Err.Error() }

// Unwrap gives the error under the reason.
func (r *Refusal) Unwrap() error { return r.Err }

// Temporary reports whether the verdict may change with nothing but time:
// a validator that did not answer.
func (r *Refusal) Temporary() bool { return r.Reason == ReasonValidatorDown }

func refuse(reason, format string, args ...any) *Refusal {
	return &Refusal{Reason: reason, Err: fmt.Errorf(format, args...)}
}

// Reason is the reason of a refusal, or "" for an error that is not one.
func Reason(err error) string {
	var r *Refusal
	if errors.As(err, &r) {
		return r.Reason
	}
	return ""
}

// Frame writes kind 2 evidence bytes: the binding, then the RSC, each
// after its length as two bytes, big-endian.
func Frame(binding, rsc []byte) ([]byte, error) {
	if len(binding) == 0 || len(binding) > vrec.MaxBinding || len(rsc) == 0 || len(rsc) > MaxRSC {
		return nil, refuse(ReasonForm, "a binding of %d bytes and an RSC of %d", len(binding), len(rsc))
	}
	out := binary.BigEndian.AppendUint16(nil, uint16(len(binding))) //nolint:gosec // bounded above
	out = append(out, binding...)
	out = binary.BigEndian.AppendUint16(out, uint16(len(rsc))) //nolint:gosec // bounded above
	out = append(out, rsc...)
	if len(out) > vrec.MaxEvidence {
		return nil, refuse(ReasonForm, "evidence of %d bytes, at most %d", len(out), vrec.MaxEvidence)
	}
	return out, nil
}

// Unframe splits kind 2 evidence bytes into the binding and the RSC.
// Nothing may follow the RSC.
func Unframe(ev []byte) (binding, rsc []byte, err error) {
	if len(ev) > vrec.MaxEvidence {
		return nil, nil, refuse(ReasonForm, "evidence of %d bytes, at most %d", len(ev), vrec.MaxEvidence)
	}
	part := func() ([]byte, bool) {
		if len(ev) < 2 {
			return nil, false
		}
		n := int(binary.BigEndian.Uint16(ev))
		if n == 0 || len(ev)-2 < n {
			return nil, false
		}
		p := ev[2 : 2+n]
		ev = ev[2+n:]
		return p, true
	}
	b, ok1 := part()
	r, ok2 := part()
	if !ok1 || !ok2 || len(ev) != 0 {
		return nil, nil, refuse(ReasonForm, "the evidence is not a framed binding and RSC")
	}
	return b, r, nil
}

// Kind2 is kind 2 evidence, read and not yet checked.
type Kind2 struct {
	Raw          []byte
	BindingBytes []byte
	Binding      *vrec.Binding
	RSCBytes     []byte
	RSC          *RSC
}

// ParseKind2 reads kind 2 evidence bytes: the framing, the binding and the
// RSC. It checks forms only.
func ParseKind2(ev []byte) (*Kind2, error) {
	b, r, err := Unframe(ev)
	if err != nil {
		return nil, err
	}
	k := &Kind2{Raw: ev, BindingBytes: b, RSCBytes: r}
	if k.Binding, err = vrec.DecodeBinding(b); err != nil {
		return nil, refuse(ReasonForm, "the binding: %w", err)
	}
	if k.RSC, err = ParseRSC(r); err != nil {
		return nil, refuse(ReasonForm, "%w", err)
	}
	return k, nil
}

// Claim is what a grant says that evidence must bear out.
type Claim struct {
	Key   [33]byte
	AS    uint32
	HasAS bool
	// Prefixes are the grant's prefixes; MaxLen is read for kind 3.
	Prefixes []vrec.Prefix
}

// ClaimOf is the claim of a grant.
func ClaimOf(g *vrec.Grant) Claim {
	return Claim{Key: g.Member, AS: g.AS, HasAS: g.HasAS, Prefixes: g.Prefixes}
}

// Match checks kind 2 evidence against a claim at now, with no validator:
// the binding names the claim's key and AS number and holds its prefixes;
// the RSC lists the binding's digest exactly once without a file name
// (RFC 9323 section 6) and its resources hold the binding's AS number and
// prefixes; and now is inside the EE certificate's validity and before the
// binding's not-after. A grant needs this and the validators' verdict.
func (k *Kind2) Match(c Claim, now time.Time) error {
	b := k.Binding
	if b.Key != c.Key {
		return refuse(ReasonKey, "the binding names %x, the grant %x", b.Key[:8], c.Key[:8])
	}
	if !c.HasAS || c.AS != b.AS {
		return refuse(ReasonAS, "the binding names AS %d, the grant gives %s", b.AS, asText(c))
	}
	for _, p := range c.Prefixes {
		if !inBinding(b.Prefixes, p.Prefix) {
			return refuse(ReasonPrefixUnbound, "%v is not inside the binding's prefixes", p.Prefix)
		}
	}
	d := sha256.Sum256(k.BindingBytes)
	n := 0
	for _, e := range k.RSC.Checklist {
		if !e.HasName && bytes.Equal(e.Digest[:], d[:]) {
			n++
		}
	}
	if n != 1 {
		return refuse(ReasonDigest, "the binding's SHA-256 is listed %d times without a file name, not once", n)
	}
	if !k.RSC.holdsAS(b.AS) {
		return refuse(ReasonASOutside, "AS %d is outside the RSC's resources", b.AS)
	}
	for _, p := range b.Prefixes {
		if !k.RSC.holdsPrefix(p.Prefix) {
			return refuse(ReasonPrefixOutside, "%v is outside the RSC's resources", p.Prefix)
		}
	}
	if now.Before(k.RSC.NotBefore) {
		return refuse(ReasonNotYet, "the EE certificate is valid from %s", k.RSC.NotBefore.UTC().Format(time.RFC3339))
	}
	if !now.Before(k.Expiry()) {
		return refuse(ReasonExpired, "the evidence expired at %s", k.Expiry().UTC().Format(time.RFC3339))
	}
	return nil
}

// Expiry is the earlier of the binding's not-after and the EE
// certificate's.
func (k *Kind2) Expiry() time.Time {
	na := time.Unix(int64(min(k.Binding.NotAfter, 1<<62)), 0) //nolint:gosec // bounded
	if k.RSC.NotAfter.Before(na) {
		return k.RSC.NotAfter
	}
	return na
}

func asText(c Claim) string {
	if !c.HasAS {
		return "none"
	}
	return fmt.Sprintf("AS %d", c.AS)
}

// inBinding reports whether p lies inside one of the binding's prefixes.
func inBinding(ps []vrec.Prefix, p netip.Prefix) bool {
	for _, b := range ps {
		if b.Addr().BitLen() == p.Addr().BitLen() && b.Bits() <= p.Bits() && b.Contains(p.Addr()) {
			return true
		}
	}
	return false
}

// Validator is an RPKI relying party that checks an RSC: that it is a
// valid signed object under the validator's trust anchors (RFC 9323
// section 5) and that it lists the document's SHA-256 without a file name.
// nil is accept; a *Refusal, or any other error, is refuse.
type Validator interface {
	Name() string
	Validate(ctx context.Context, rsc, document []byte) error
}

// Defaults of a Checker.
const (
	DefaultTimeout    = 30 * time.Second
	DefaultTTL        = 5 * time.Minute
	DefaultRefusedTTL = time.Minute
	DefaultMaxEntries = 4096
)

// Checker checks a grant's evidence. Its zero value refuses every grant.
type Checker struct {
	// Validators check kind 2 evidence in order; every one must accept.
	// With none, kind 2 is refused (ReasonNoValidator).
	Validators []Validator
	// AcceptOrigin says the network's policy lists kind 3; Origin is its
	// source of validated ROA payloads.
	AcceptOrigin bool
	Origin       VRPSource
	// Timeout bounds one validator's answer (DefaultTimeout).
	Timeout time.Duration
	// TTL bounds how long an accepted verdict is kept, and the ROA
	// payloads (DefaultTTL, 5 minutes: the recommended validator cache
	// refresh). An accepted verdict is also kept no later than the
	// evidence's expiry, so a holder sees a revocation at most TTL after
	// the validators' caches hold the new CRL.
	TTL time.Duration
	// RefusedTTL bounds how long a validator's refusal is kept
	// (DefaultRefusedTTL). A validator that did not answer is not kept.
	RefusedTTL time.Duration
	// MaxEntries bounds the verdict cache (DefaultMaxEntries).
	MaxEntries int

	// Context is the context VerifyGrant runs under (none: background).
	Context context.Context

	mu       sync.Mutex
	cache    map[[32]byte]verdict
	inflight map[[32]byte]*flight
	vrps     []VRP
	vrpsAt   time.Time
	vrpsSet  bool
	vrpsRun  *vrpFlight // the source's run going now, if any
	vrpsGen  uint64     // counts Forget and Close: a run begun before one keeps nothing
	closed   bool       // Close was called: every later check is validator_down
}

// verdict is the validators' answer on one evidence, made at at and kept
// until until.
type verdict struct {
	err       error // nil: every validator accepted
	until, at time.Time
}

// flight is a check of one evidence under way.
type flight struct {
	done chan struct{}
	err  error
	at   time.Time
}

func orDur(d, def time.Duration) time.Duration {
	if d > 0 {
		return d
	}
	return def
}

// VerifyGrant checks a grant's evidence at now (vrec.GrantVerifier),
// under c.Context (none: a background context), bounded overall by
// Timeout for each validator plus one for the ROA payloads.
func (c *Checker) VerifyGrant(g *vrec.Grant, now time.Time) error {
	ctx := c.Context
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithTimeout(ctx, orDur(c.Timeout, DefaultTimeout)*time.Duration(len(c.Validators)+1))
	defer cancel()
	return c.VerifyGrantContext(ctx, g, now)
}

// VerifyGrantContext is VerifyGrant under the caller's context: a context
// that ends refuses (validator_down), never accepts.
func (c *Checker) VerifyGrantContext(ctx context.Context, g *vrec.Grant, now time.Time) error {
	if g == nil {
		return refuse(ReasonForm, "no grant")
	}
	return c.Check(ctx, g.Evidence, g.EvidenceData, ClaimOf(g), now)
}

// CheckGrant is VerifyGrantContext for a caller that keeps verdicts of
// its own: a cached verdict made maxAge or more before now is not used
// (zero: any cached verdict is used), and at says when the verdict
// returned was made. A caller that keeps a verdict until at plus maxAge
// never holds one older than maxAge, whatever other callers of the same
// Checker did.
func (c *Checker) CheckGrant(ctx context.Context, g *vrec.Grant, now time.Time, maxAge time.Duration) (at time.Time, err error) {
	if g == nil {
		return now, refuse(ReasonForm, "no grant")
	}
	return c.check(ctx, g.Evidence, g.EvidenceData, ClaimOf(g), now, maxAge)
}

// Check checks evidence of a kind against a claim at now.
func (c *Checker) Check(ctx context.Context, kind uint8, ev []byte, cl Claim, now time.Time) error {
	_, err := c.check(ctx, kind, ev, cl, now, 0)
	return err
}

func (c *Checker) check(ctx context.Context, kind uint8, ev []byte, cl Claim, now time.Time, maxAge time.Duration) (time.Time, error) {
	if c.isClosed() {
		return now, errClosed()
	}
	switch kind {
	case vrec.EvidenceAttestation:
		return c.checkRSC(ctx, ev, cl, now, maxAge)
	case vrec.EvidenceOrigin:
		if !c.AcceptOrigin {
			return now, refuse(ReasonKind, "this network's policy does not list evidence kind 3")
		}
		return now, c.checkOrigin(ctx, cl, now)
	}
	return now, refuse(ReasonKind, "evidence kind %d", kind)
}

func (c *Checker) checkRSC(ctx context.Context, ev []byte, cl Claim, now time.Time, maxAge time.Duration) (time.Time, error) {
	k, err := ParseKind2(ev)
	if err != nil {
		return now, err
	}
	if err := k.Match(cl, now); err != nil {
		return now, err
	}
	if len(c.Validators) == 0 {
		return now, refuse(ReasonNoValidator, "no RPKI validator is configured")
	}
	// The key is the whole evidence: binding and RSC.
	key := sha256.Sum256(ev)
	if v, at, ok := c.cached(key, now); ok && (maxAge <= 0 || now.Sub(at) < maxAge) {
		return at, v
	}
	// One check of one evidence at a time: a second caller waits for the
	// first one's verdict instead of running the validators again.
	c.mu.Lock()
	if f, ok := c.inflight[key]; ok {
		c.mu.Unlock()
		select {
		case <-f.done:
			return f.at, f.err
		case <-ctx.Done():
			return now, refuse(ReasonValidatorDown, "waiting for a check of the same evidence: %w", ctx.Err())
		}
	}
	if c.inflight == nil {
		c.inflight = map[[32]byte]*flight{}
	}
	f := &flight{done: make(chan struct{}), at: now}
	c.inflight[key] = f
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		delete(c.inflight, key)
		c.mu.Unlock()
		close(f.done)
	}()
	err = c.validate(ctx, k)
	f.err = err
	if Reason(err) == ReasonValidatorDown {
		return now, err
	}
	ttl := orDur(c.RefusedTTL, DefaultRefusedTTL)
	if err == nil {
		ttl = orDur(c.TTL, DefaultTTL)
	}
	until := now.Add(ttl)
	if exp := k.Expiry(); exp.Before(until) {
		until = exp
	}
	c.keep(key, verdict{err: err, until: until, at: now}, now)
	return now, err
}

// validate asks every validator in turn. The first definite refusal
// stands; validator_down is returned only when no validator gives a
// definite answer, so one validator's outage never hides another's
// refusal (Routinator proves no reason for a revocation, rpki-client does).
func (c *Checker) validate(ctx context.Context, k *Kind2) error {
	var down error
	for _, v := range c.Validators {
		if err := c.ask(ctx, v, k); err != nil {
			if Reason(err) != ReasonValidatorDown {
				return err
			}
			if down == nil {
				down = err
			}
		}
	}
	return down
}

// ask asks one validator.
func (c *Checker) ask(ctx context.Context, v Validator, k *Kind2) error {
	if v == nil {
		return refuse(ReasonNoValidator, "a nil validator")
	}
	vctx, cancel := context.WithTimeout(ctx, orDur(c.Timeout, DefaultTimeout))
	err := v.Validate(vctx, k.RSCBytes, k.BindingBytes)
	cerr := vctx.Err()
	cancel()
	switch {
	case err == nil && cerr == nil:
		return nil
	case cerr != nil:
		return refuse(ReasonValidatorDown, "%s: %w", v.Name(), cerr)
	case Reason(err) != "":
		var r *Refusal
		errors.As(err, &r)
		return &Refusal{Reason: r.Reason, Err: fmt.Errorf("%s: %w", v.Name(), r.Err)}
	default:
		return refuse(ReasonValidatorDown, "%s: %w", v.Name(), err)
	}
}

func (c *Checker) cached(key [32]byte, now time.Time) (error, time.Time, bool) { //nolint:revive,staticcheck // the error is the verdict
	c.mu.Lock()
	defer c.mu.Unlock()
	v, ok := c.cache[key]
	if !ok {
		return nil, time.Time{}, false
	}
	if !now.Before(v.until) {
		delete(c.cache, key)
		return nil, time.Time{}, false
	}
	return v.err, v.at, true
}

func (c *Checker) keep(key [32]byte, v verdict, now time.Time) {
	if !now.Before(v.until) {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cache == nil {
		c.cache = map[[32]byte]verdict{}
	}
	limit := c.MaxEntries
	if limit <= 0 {
		limit = DefaultMaxEntries
	}
	if len(c.cache) >= limit {
		for k, e := range c.cache {
			if !now.Before(e.until) {
				delete(c.cache, k)
			}
		}
		// Then refusals, so a flood of evidence that does not check
		// cannot push out what was accepted.
		for k, e := range c.cache {
			if len(c.cache) < limit {
				break
			}
			if e.err != nil {
				delete(c.cache, k)
			}
		}
		// Then the oldest.
		for len(c.cache) >= limit {
			var oldest [32]byte
			first := true
			for k, e := range c.cache {
				if first || e.at.Before(c.cache[oldest].at) {
					oldest, first = k, false
				}
			}
			delete(c.cache, oldest)
		}
	}
	c.cache[key] = v
}

// Close cancels the ROA payload run going now, if any (its waiters are
// refused validator_down), and makes every later check validator_down.
// Nothing a cancelled run returns is kept. Close is idempotent.
func (c *Checker) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	clear(c.cache)
	c.vrps, c.vrpsSet = nil, false
	c.vrpsGen++
	if f := c.vrpsRun; f != nil {
		c.vrpsRun = nil
		f.cancel()
	}
	return nil
}

func (c *Checker) isClosed() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.closed
}

func errClosed() *Refusal { return refuse(ReasonValidatorDown, "the checker is closed") }

// Forget drops every kept verdict and the ROA payloads: the next check
// asks the validators again.
func (c *Checker) Forget() {
	c.mu.Lock()
	defer c.mu.Unlock()
	clear(c.cache)
	c.vrps, c.vrpsSet = nil, false
	c.vrpsRun = nil
	c.vrpsGen++
}
