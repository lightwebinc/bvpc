package evidence

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"
)

// clock is the time a refusal is named at; tests pin it.
var clock = time.Now

// maxOutput bounds what this package reads of a validator's output.
const maxOutput = 4 << 20

// run executes a validator with the context's deadline and returns its
// standard output and error. A context that ends kills the process.
func run(ctx context.Context, path string, args []string) (stdout, stderr []byte, err error) {
	if path == "" {
		return nil, nil, errors.New("no path to the validator")
	}
	cmd := exec.CommandContext(ctx, path, args...) //nolint:gosec // the operator's configured validator
	cmd.WaitDelay = 2 * time.Second
	var o, e limited
	cmd.Stdout, cmd.Stderr = &o, &e
	err = cmd.Run()
	if o.over || e.over {
		return nil, nil, errors.New("the validator wrote too much")
	}
	return o.b.Bytes(), e.b.Bytes(), err
}

type limited struct {
	b    bytes.Buffer
	over bool
}

func (l *limited) Write(p []byte) (int, error) {
	if l.b.Len()+len(p) > maxOutput {
		l.over = true
		return len(p), nil
	}
	return l.b.Write(p)
}

// files writes the RSC and the document to a new directory under dir ("" is
// the system's), and returns a function that removes it.
func files(dir string, rsc, doc []byte) (rscPath, docPath string, done func(), err error) {
	d, err := os.MkdirTemp(dir, "bvpc-evidence-")
	if err != nil {
		return "", "", nil, err
	}
	done = func() { _ = os.RemoveAll(d) }
	rscPath, docPath = filepath.Join(d, "evidence.sig"), filepath.Join(d, "binding.cbor")
	if err = os.WriteFile(rscPath, rsc, 0o600); err == nil {
		err = os.WriteFile(docPath, doc, 0o600)
	}
	if err != nil {
		done()
		return "", "", nil, err
	}
	return rscPath, docPath, done, nil
}

// refusedReason names a validator's refusal from facts this package reads
// itself, never from the validator's words: the RSC's EE certificate dates
// against now, and the checklist against the document's SHA-256. Neither
// Routinator nor rpki-client says in a machine-readable form why it refused
// (Routinator gives only its exit status, rpki-client a "Failed" without a
// code), so a refusal these facts do not explain, a revocation among them,
// is rsc_invalid. The validator's words stay in the detail, for the reader.
func refusedReason(rsc, doc []byte, now time.Time) string {
	r, err := ParseRSC(rsc)
	if err != nil {
		return ReasonInvalid
	}
	switch {
	case now.Before(r.NotBefore):
		return ReasonNotYet
	case !now.Before(r.NotAfter):
		return ReasonExpired
	}
	d := sha256.Sum256(doc)
	n := 0
	for _, e := range r.Checklist {
		if !e.HasName && e.Digest == d {
			n++
		}
	}
	if n != 1 {
		return ReasonDigest
	}
	return ReasonInvalid
}

// lastLines is the tail of a validator's output, for a refusal's detail.
func lastLines(b []byte) string {
	s := strings.TrimSpace(string(b))
	if i := strings.LastIndexByte(s, '\n'); i >= 0 && len(s) > 400 {
		s = s[len(s)-400:]
	}
	return strings.ReplaceAll(s, "\n", "; ")
}

// Routinator runs Routinator's `rsc` command (0.16 or later): a validation
// run that finds the RSC's certificate path, then a match of the
// document's digest against the checklist. Routinator accepts an entry with
// no file name for any document path.
type Routinator struct {
	// Path is the routinator binary.
	Path string
	// TALDir is a directory of TALs to validate against. Unless RIRTALs
	// is set, Routinator's bundled RIR TALs are left out, so only these
	// trust anchors count.
	TALDir  string
	RIRTALs bool
	// RepositoryDir is Routinator's cache.
	RepositoryDir string
	// Args are more global options, before the command (for example
	// --rsync-command, --disable-rrdp).
	Args []string
	// Update lets each check update the cache; by default it runs with -n
	// and something else keeps the cache current.
	Update bool
	// WorkDir holds the files of one check ("" is the system's).
	WorkDir string
}

// Name names the validator.
func (r *Routinator) Name() string { return "routinator" }

// args is the command line for one check.
func (r *Routinator) args(rscPath, docPath string) []string {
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
	a = append(a, "rsc")
	if !r.Update {
		a = append(a, "-n")
	}
	return append(a, "--document", docPath, rscPath)
}

// Validate runs `routinator rsc --document DOC RSC`. It accepts only an
// exit status of 0 with the line that says validation succeeded; anything
// else at exit 0 is validator_down. Another exit status is a refusal
// named by refusedReason when that proves a reason, else validator_down.
func (r *Routinator) Validate(ctx context.Context, rsc, doc []byte) error {
	rp, dp, done, err := files(r.WorkDir, rsc, doc)
	if err != nil {
		return refuse(ReasonValidatorDown, "routinator: %w", err)
	}
	defer done()
	out, errOut, err := run(ctx, r.Path, r.args(rp, dp))
	all := append(append([]byte{}, out...), errOut...)
	if ctx.Err() != nil {
		return refuse(ReasonValidatorDown, "routinator: %w", ctx.Err())
	}
	var exit *exec.ExitError
	switch {
	case err == nil && bytes.Contains(all, []byte("Validation of these documents succeeded")):
		return nil
	case err == nil:
		return refuse(ReasonValidatorDown, "routinator: exit 0 without success: %s", lastLines(all))
	case errors.As(err, &exit) && exit.ExitCode() > 0:
		// Exit 1 is any failure, an outage (no cache) too: only a reason
		// this package proves itself is definite; otherwise validator_down.
		r := refusedReason(rsc, doc, clock())
		if r == ReasonInvalid {
			r = ReasonValidatorDown
		}
		return refuse(r, "routinator: exit %d: %s", exit.ExitCode(), lastLines(all))
	}
	return refuse(ReasonValidatorDown, "routinator: %v: %s", err, lastLines(all))
}

// RPKIClient runs rpki-client in file mode (-f), which validates a signed
// object against a cache made by an earlier sync with the same TALs. It
// takes no document: the digest is looked for in its JSON output. Its exit
// status is 0 whether or not the object validates, so only the JSON's
// "validation" field is read.
type RPKIClient struct {
	// Path is the rpki-client binary.
	Path string
	// TALs are the TAL files to validate against (-t each).
	TALs []string
	// CacheDir is the cache (-d) an earlier sync filled.
	CacheDir string
	// Args are more options, before -f.
	Args []string
	// WorkDir holds the files of one check ("" is the system's).
	WorkDir string
}

// Name names the validator.
func (r *RPKIClient) Name() string { return "rpki-client" }

func (r *RPKIClient) args(rscPath string) []string {
	a := []string{"-j"}
	for _, t := range r.TALs {
		a = append(a, "-t", t)
	}
	if r.CacheDir != "" {
		a = append(a, "-d", r.CacheDir)
	}
	a = append(a, r.Args...)
	return append(a, "-f", rscPath)
}

// rcObject is what this package reads of rpki-client's JSON for one file.
type rcObject struct {
	Type       string `json:"type"`
	Validation string `json:"validation"`
	Error      string `json:"error"`
	Entries    []struct {
		Filename *string `json:"filename"`
		Digest   string  `json:"hash_digest"`
	} `json:"filenamesandhashes"`
}

// Validate runs `rpki-client -j -t TAL -d CACHE -f RSC`. It accepts only a
// JSON object of type "rsc" whose validation is "OK" and which lists the
// document's SHA-256 exactly once without a file name.
func (r *RPKIClient) Validate(ctx context.Context, rsc, doc []byte) error {
	if len(r.TALs) == 0 {
		return refuse(ReasonValidatorDown, "rpki-client: no TAL configured")
	}
	rp, _, done, err := files(r.WorkDir, rsc, doc)
	if err != nil {
		return refuse(ReasonValidatorDown, "rpki-client: %w", err)
	}
	defer done()
	out, errOut, err := run(ctx, r.Path, r.args(rp))
	if ctx.Err() != nil {
		return refuse(ReasonValidatorDown, "rpki-client: %w", ctx.Err())
	}
	if err != nil {
		return refuse(ReasonValidatorDown, "rpki-client: %v: %s", err, lastLines(errOut))
	}
	var o rcObject
	dec := json.NewDecoder(bytes.NewReader(out))
	if err := dec.Decode(&o); err != nil || dec.More() {
		return refuse(ReasonValidatorDown, "rpki-client: not one JSON object: %s", lastLines(append(out, errOut...)))
	}
	if o.Type != "rsc" {
		return refuse(ReasonValidatorDown, "rpki-client: an object of type %q", o.Type)
	}
	if o.Validation != "OK" {
		return refuse(refusedReason(rsc, doc, clock()), "rpki-client: %s %s %s", o.Validation, o.Error, lastLines(errOut))
	}
	d := sha256.Sum256(doc)
	want := base64.StdEncoding.EncodeToString(d[:])
	n := 0
	for _, e := range o.Entries {
		if e.Filename == nil && e.Digest == want {
			n++
		}
	}
	if n != 1 {
		return refuse(ReasonDigest, "rpki-client: the RSC is valid and lists the document's SHA-256 %d times without a file name", n)
	}
	return nil
}

// Fake is a validator for tests: it answers Err, or accepts.
type Fake struct {
	Label string
	Err   error
	calls atomic.Int64
	// Delay, if set, waits that long or until the context ends.
	Delay time.Duration
}

// Name names the validator.
func (f *Fake) Name() string {
	if f.Label == "" {
		return "fake"
	}
	return f.Label
}

// Calls counts the checks it was asked.
func (f *Fake) Calls() int { return int(f.calls.Load()) }

// Reset sets the count to zero.
func (f *Fake) Reset() { f.calls.Store(0) }

// Validate answers Err.
func (f *Fake) Validate(ctx context.Context, _, _ []byte) error {
	f.calls.Add(1)
	if f.Delay > 0 {
		select {
		case <-time.After(f.Delay):
		case <-ctx.Done():
			return fmt.Errorf("fake: %w", ctx.Err())
		}
	}
	return f.Err
}
