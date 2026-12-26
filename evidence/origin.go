package evidence

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// VRP is one validated ROA payload: an AS number may originate a prefix and
// any more specific one up to MaxLength.
type VRP struct {
	AS        uint32
	Prefix    netip.Prefix
	MaxLength int
}

// VRPSource gives the validated ROA payloads of a local validator.
type VRPSource interface {
	VRPs(ctx context.Context) ([]VRP, error)
}

// StaticVRPs is a fixed set of payloads, for tests.
type StaticVRPs []VRP

// VRPs gives the set.
func (s StaticVRPs) VRPs(context.Context) ([]VRP, error) { return s, nil }

// checkOrigin is kind 3: the claim gives an AS number, and every prefix,
// with every more specific one up to its maximum length, is Valid for it
// (RFC 6811): one payload of the same AS number covers the prefix and its
// MaxLength is at least the prefix's maximum length.
func (c *Checker) checkOrigin(ctx context.Context, cl Claim, now time.Time) error {
	if !cl.HasAS || cl.AS == 0 {
		return refuse(ReasonAS, "a grant by evidence kind 3 gives no AS number")
	}
	vrps, err := c.payloads(ctx, now)
	if err != nil {
		return err
	}
	for _, p := range cl.Prefixes {
		ml := max(p.MaxLen, p.Bits())
		ok := false
		for _, v := range vrps {
			if v.AS == cl.AS && v.Prefix.Addr().BitLen() == p.Addr().BitLen() && v.Prefix.Bits() <= p.Bits() &&
				v.Prefix.Contains(p.Addr()) && v.MaxLength >= ml {
				ok = true
				break
			}
		}
		if !ok {
			return refuse(ReasonOriginInvalid, "%v up to /%d is not Valid for AS %d", p.Prefix, ml, cl.AS)
		}
	}
	return nil
}

// vrpFlight is one run of the ROA payload source: done closes when it
// ends, and v and err are its result (set before done closes). cancel
// ends the run's context (Close).
type vrpFlight struct {
	done   chan struct{}
	v      []VRP
	err    error
	cancel context.CancelFunc
	// waiters counts the callers waiting on the run now, under Checker.mu.
	// Nothing decides on it; it is what the flight tests read to know every
	// caller is waiting before they release the source, without timing.
	waiters int
}

// payloads gives the kept payloads, or asks the source when they are older
// than TTL. Invariants:
//
//   - One run at a time: callers that find the payloads stale while a run
//     is going wait for that run instead of starting another.
//   - The run is not bound to any one caller's context: it runs under the
//     first caller's values without its cancellation, bounded by Timeout.
//     Each caller waits only as long as its own context allows, and one
//     that gives up is refused validator_down; the run goes on for the rest.
//   - Only a success is kept, for TTL from the time of the call that started
//     the run. A failure is given to the callers waiting on that run and
//     kept no longer: the next caller starts a new run (validator_down is
//     never cached).
//   - A run ends at Timeout whether or not the source has returned: its
//     waiters are refused validator_down and the flight is dropped, so the
//     next caller starts a new run. A source that ignores its context
//     cannot hold the flight.
//   - Forget drops the kept payloads; a run that was going when Forget was
//     called keeps nothing.
//   - Close cancels the run going now (its waiters are refused
//     validator_down) and every later call is refused validator_down.
func (c *Checker) payloads(ctx context.Context, now time.Time) ([]VRP, error) {
	if c.Origin == nil {
		return nil, refuse(ReasonOriginNoSource, "no source of validated ROA payloads is configured")
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, errClosed()
	}
	if c.vrpsSet && !now.Before(c.vrpsAt) && now.Before(c.vrpsAt.Add(orDur(c.TTL, DefaultTTL))) {
		v := c.vrps
		c.mu.Unlock()
		return v, nil
	}
	f := c.vrpsRun
	if f == nil {
		rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), orDur(c.Timeout, DefaultTimeout))
		f = &vrpFlight{done: make(chan struct{}), cancel: cancel}
		c.vrpsRun = f
		gen := c.vrpsGen
		go c.runVRPs(rctx, f, gen, now)
	}
	f.waiters++
	c.mu.Unlock()
	select {
	case <-f.done:
	case <-ctx.Done():
		c.mu.Lock()
		f.waiters--
		c.mu.Unlock()
		return nil, refuse(ReasonValidatorDown, "waiting for the ROA payloads: %w", ctx.Err())
	}
	if f.err != nil {
		return nil, refuse(ReasonValidatorDown, "the ROA payloads: %w", f.err)
	}
	return f.v, nil
}

// runVRPs runs the source once for f under ctx (bounded by Timeout,
// cancelled by Close), keeps a success unless Forget or Close was called
// since the run began (gen), and ends the flight. The flight ends when ctx
// does even if the source has not returned; the source's late answer is
// dropped.
func (c *Checker) runVRPs(ctx context.Context, f *vrpFlight, gen uint64, now time.Time) {
	defer f.cancel()
	type answer struct {
		v   []VRP
		err error
	}
	got := make(chan answer, 1) // buffered: a late source never blocks
	go func() {
		v, err := c.Origin.VRPs(ctx)
		got <- answer{v, err}
	}()
	var v []VRP
	var err error
	select {
	case a := <-got:
		v, err = a.v, a.err
		if err == nil && ctx.Err() != nil {
			err = ctx.Err()
		}
	case <-ctx.Done():
		err = ctx.Err()
	}
	f.v, f.err = v, err
	c.mu.Lock()
	if err == nil && c.vrpsGen == gen {
		c.vrps, c.vrpsAt, c.vrpsSet = v, now, true
	}
	if c.vrpsRun == f {
		c.vrpsRun = nil
	}
	c.mu.Unlock()
	close(f.done)
}

// VRPs runs `routinator vrps -n --complete -f json` with the Routinator's
// configuration and reads its route origins.
func (r *Routinator) VRPs(ctx context.Context) ([]VRP, error) {
	a := []string{}
	if !r.RIRTALs {
		a = append(a, "--no-rir-tals")
	}
	if r.TALDir != "" {
		a = append(a, "--extra-tals-dir", r.TALDir)
	}
	if r.RepositoryDir != "" {
		a = append(a, "--repository-dir", r.RepositoryDir)
	}
	a = append(a, r.Args...)
	a = append(a, "vrps", "--complete", "-f", "json", "--no-router-keys", "--no-aspas")
	if !r.Update {
		a = append(a, "-n")
	}
	out, errOut, err := run(ctx, r.Path, a)
	if err != nil {
		return nil, fmt.Errorf("routinator vrps: %w: %s", err, lastLines(errOut))
	}
	return parseRoutinatorVRPs(out)
}

func parseRoutinatorVRPs(out []byte) ([]VRP, error) {
	var doc struct {
		ROAs []struct {
			ASN       json.RawMessage `json:"asn"`
			Prefix    string          `json:"prefix"`
			MaxLength int             `json:"maxLength"`
		} `json:"roas"`
	}
	if err := json.Unmarshal(out, &doc); err != nil {
		return nil, fmt.Errorf("routinator vrps: %w", err)
	}
	vs := make([]VRP, 0, len(doc.ROAs))
	for _, r := range doc.ROAs {
		s := strings.TrimPrefix(strings.Trim(string(r.ASN), `"`), "AS")
		as, err := strconv.ParseUint(s, 10, 32)
		if err != nil {
			return nil, fmt.Errorf("routinator vrps: AS %s", r.ASN)
		}
		p, err := netip.ParsePrefix(r.Prefix)
		if err != nil || p.Masked() != p || r.MaxLength < p.Bits() || r.MaxLength > p.Addr().BitLen() {
			return nil, fmt.Errorf("routinator vrps: payload %s max %d", r.Prefix, r.MaxLength)
		}
		vs = append(vs, VRP{AS: uint32(as), Prefix: p, MaxLength: r.MaxLength})
	}
	return vs, nil
}
