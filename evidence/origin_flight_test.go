package evidence

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lightwebinc/bvpc/vrec"
)

// gatedVRPs counts its runs; each run waits for release, then gives vrps
// or err.
type gatedVRPs struct {
	runs    atomic.Int32
	started chan struct{}
	release chan struct{}
	vrps    []VRP
	err     error
}

func newGated(err error) *gatedVRPs {
	return &gatedVRPs{started: make(chan struct{}, 64), release: make(chan struct{}), err: err,
		vrps: []VRP{{AS: 64500, Prefix: netip.MustParsePrefix("2001:db8:100::/40"), MaxLength: 64}}}
}

func (g *gatedVRPs) VRPs(ctx context.Context) ([]VRP, error) {
	g.runs.Add(1)
	g.started <- struct{}{}
	select {
	case <-g.release:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if g.err != nil {
		return nil, g.err
	}
	return g.vrps, nil
}

// callers runs n concurrent payloads calls once the first run has started
// and every caller is waiting on it, then releases the source.
func callers(t *testing.T, c *Checker, g *gatedVRPs, n int) []error {
	t.Helper()
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, errs[i] = c.payloads(context.Background(), t0)
		}()
	}
	<-g.started
	// Every caller is in payloads: the run is held, so each either started
	// it or found it going. Wait until all n have looked (they block on
	// the flight), with no timing: a caller that started a second run
	// would show in runs.
	for {
		c.mu.Lock()
		going := c.vrpsRun != nil
		c.mu.Unlock()
		if !going {
			t.Fatal("the run ended before it was released")
		}
		if waiting(c) >= n {
			break
		}
		time.Sleep(time.Millisecond)
	}
	close(g.release)
	wg.Wait()
	return errs
}

// TestVRPsSingleFlight: callers that find the payloads stale at once share
// one run of the source, and all get its payloads; later calls within TTL
// run nothing.
func TestVRPsSingleFlight(t *testing.T) {
	g := newGated(nil)
	c := &Checker{AcceptOrigin: true, Origin: g}
	for i, err := range callers(t, c, g, 32) {
		if err != nil {
			t.Fatalf("caller %d: %v", i, err)
		}
	}
	if n := g.runs.Load(); n != 1 {
		t.Fatalf("32 callers ran the source %d times, want 1", n)
	}
	if _, err := c.payloads(context.Background(), t0.Add(time.Second)); err != nil || g.runs.Load() != 1 {
		t.Fatalf("within TTL: %v, %d runs", err, g.runs.Load())
	}
}

// TestVRPsFailureNotKept: a failed run is given to the callers that waited
// on it (validator_down) and kept no longer: the next call runs again.
func TestVRPsFailureNotKept(t *testing.T) {
	g := newGated(errors.New("down"))
	c := &Checker{AcceptOrigin: true, Origin: g}
	for i, err := range callers(t, c, g, 16) {
		if Reason(err) != ReasonValidatorDown {
			t.Fatalf("caller %d: %v, want %s", i, err, ReasonValidatorDown)
		}
	}
	if n := g.runs.Load(); n != 1 {
		t.Fatalf("16 callers ran the source %d times, want 1", n)
	}
	// Same instant: still asks again.
	go func() { <-g.started }()
	if _, err := c.payloads(context.Background(), t0); Reason(err) != ReasonValidatorDown || g.runs.Load() != 2 {
		t.Fatalf("after a failure: %v, %d runs, want validator_down and 2", err, g.runs.Load())
	}
}

// TestVRPsCallerGivesUp: a caller whose context ends stops waiting and is
// refused validator_down; the run goes on for the others, once.
func TestVRPsCallerGivesUp(t *testing.T) {
	g := newGated(nil)
	c := &Checker{AcceptOrigin: true, Origin: g}
	ctx, cancel := context.WithCancel(context.Background())
	gaveUp := make(chan error, 1)
	go func() { _, err := c.payloads(ctx, t0); gaveUp <- err }()
	<-g.started
	cancel()
	if err := <-gaveUp; Reason(err) != ReasonValidatorDown {
		t.Fatalf("cancelled caller: %v", err)
	}
	other := make(chan error, 1)
	go func() { _, err := c.payloads(context.Background(), t0); other <- err }()
	for waiting(c) < 1 {
		time.Sleep(time.Millisecond)
	}
	close(g.release)
	if err := <-other; err != nil {
		t.Fatal(err)
	}
	if n := g.runs.Load(); n != 1 {
		t.Fatalf("%d runs, want 1: the first caller's cancel ended the run", n)
	}
}

// TestVRPsForgetDuringRun: a run going when Forget is called keeps
// nothing; the next call asks again.
func TestVRPsForgetDuringRun(t *testing.T) {
	g := newGated(nil)
	c := &Checker{AcceptOrigin: true, Origin: g}
	done := make(chan error, 1)
	go func() { _, err := c.payloads(context.Background(), t0); done <- err }()
	<-g.started
	c.Forget()
	close(g.release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if _, err := c.payloads(context.Background(), t0); err != nil || g.runs.Load() != 2 {
		t.Fatalf("after Forget: %v, %d runs, want 2", err, g.runs.Load())
	}
}

// waiting is how many callers wait on the run going now.
func waiting(c *Checker) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.vrpsRun == nil {
		return 0
	}
	return c.vrpsRun.waiters
}

// stuckVRPs ignores its context and never returns until unstuck.
type stuckVRPs struct {
	runs    atomic.Int32
	started chan struct{}
	unstuck chan struct{}
}

func (s *stuckVRPs) VRPs(context.Context) ([]VRP, error) {
	s.runs.Add(1)
	s.started <- struct{}{}
	<-s.unstuck
	return []VRP{{AS: 64500, Prefix: netip.MustParsePrefix("2001:db8:100::/40"), MaxLength: 64}}, nil
}

// TestVRPsSourceIgnoresContext: a source that ignores its context and never
// returns does not hold the flight. Its waiters are refused validator_down
// at Timeout, the flight is dropped, a later call starts a new run, and the
// stuck run's late answer is not kept.
func TestVRPsSourceIgnoresContext(t *testing.T) {
	s := &stuckVRPs{started: make(chan struct{}, 8), unstuck: make(chan struct{})}
	defer close(s.unstuck)
	c := &Checker{AcceptOrigin: true, Origin: s, Timeout: 20 * time.Millisecond}
	var wg sync.WaitGroup
	errs := make([]error, 4)
	for i := range errs {
		wg.Add(1)
		go func() { defer wg.Done(); _, errs[i] = c.payloads(context.Background(), t0) }()
	}
	wg.Wait()
	for i, err := range errs {
		if Reason(err) != ReasonValidatorDown {
			t.Fatalf("caller %d: %v, want %s", i, err, ReasonValidatorDown)
		}
	}
	c.mu.Lock()
	going, set := c.vrpsRun != nil, c.vrpsSet
	c.mu.Unlock()
	if going || set {
		t.Fatalf("after Timeout: flight kept %v, payloads kept %v", going, set)
	}
	if n := s.runs.Load(); n != 1 {
		t.Fatalf("%d runs, want 1", n)
	}
	if _, err := c.payloads(context.Background(), t0); Reason(err) != ReasonValidatorDown || s.runs.Load() != 2 {
		t.Fatalf("later call: %v, %d runs, want validator_down and a new run", err, s.runs.Load())
	}
}

// TestCheckerClose: Close cancels the run going now (its waiter is refused
// validator_down, nothing is kept) and every later call is validator_down
// without asking the source.
func TestCheckerClose(t *testing.T) {
	g := newGated(nil)
	c := &Checker{AcceptOrigin: true, Origin: g, Timeout: time.Hour}
	done := make(chan error, 1)
	go func() { _, err := c.payloads(context.Background(), t0); done <- err }()
	<-g.started
	for waiting(c) < 1 {
		time.Sleep(time.Millisecond)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; Reason(err) != ReasonValidatorDown {
		t.Fatalf("in-flight caller after Close: %v, want %s", err, ReasonValidatorDown)
	}
	if _, err := c.payloads(context.Background(), t0); Reason(err) != ReasonValidatorDown {
		t.Fatalf("payloads after Close: %v", err)
	}
	cl := Claim{HasAS: true, AS: 64500}
	if err := c.Check(context.Background(), vrec.EvidenceOrigin, nil, cl, t0); Reason(err) != ReasonValidatorDown {
		t.Fatalf("Check after Close: %v", err)
	}
	if n := g.runs.Load(); n != 1 {
		t.Fatalf("%d runs, want 1: a call after Close asked the source", n)
	}
	c.mu.Lock()
	set := c.vrpsSet
	c.mu.Unlock()
	if set {
		t.Fatal("a cancelled run kept its payloads")
	}
	if err := c.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}
