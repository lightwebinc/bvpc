// Package vcli is the bvpc command: it creates a network, grants and
// withdraws members, publishes and withdraws routes, peers two networks,
// shows and verifies what overlay hosts hold, and exports a static file
// and an assertion file. cmd/bvpc is its main function; docs/command.md
// describes every command.
//
// A record is signed by the identity of a home (the owner's, or a
// gateway's), carried on one stamp of a sheet of record stamps the home
// holds, and submitted to the overlay hosts the caller names. No private
// key is printed or logged.
package vcli

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/bsv-blockchain/go-sdk/transaction/chaintracker"
	"github.com/lightwebinc/bcommon/headers"
	"github.com/lightwebinc/bcommon/headerwork"
	"github.com/lightwebinc/bcommon/nodeapi"
	"github.com/lightwebinc/bcommon/postage"
	"github.com/lightwebinc/bcommon/publish"

	"github.com/lightwebinc/bvpc/evidence"
	"github.com/lightwebinc/bvpc/vlook"
	"github.com/lightwebinc/bvpc/vrec"
)

const usage = `bvpc: the records of a virtual network

  bvpc home init         -home DIR
  bvpc home show         -home DIR
  bvpc sheet mint        -home DIR -asset URL -settle SPEC [-stamps N] [-sat N]
  bvpc sheet add         -home DIR -in FILE -headers SOURCE
  bvpc network create    -home DIR NETWORK -group-hall H -group-origin HEX -group-id HEX
  bvpc grant             -home DIR NETWORK -member KEY -prefix PREFIX[,MAX] [-role member|border] [-as N] [-site NAME]
                         [-evidence-kind 2 -evidence FILE | -evidence-kind 3]
  bvpc grant withdraw    -home DIR NETWORK -member KEY
  bvpc route publish     -home DIR NETWORK -prefix PREFIX -locator ADDRESS:PORT[,PRIORITY,WEIGHT[,VIA]]
                         [-peer NETWORK -peer-topic-proof FILE [-peer-host URL]]
  bvpc route withdraw    -home DIR NETWORK
  bvpc peer              -home DIR NETWORK -peer NETWORK -import PREFIX[,MAX] [-export PREFIX[,MAX]] -border KEY
  bvpc peer withdraw     -home DIR NETWORK -peer NETWORK
  bvpc transit publish   -home DIR NETWORK -locator ADDRESS:PORT[,PRIORITY,WEIGHT] -endpoint URL
                         [-relation customer|peer] [-door HEX] [-as N -evidence-kind 2|3 -evidence FILE]
  bvpc transit withdraw  -home DIR NETWORK
  bvpc submit            -topic NAME -in FILE -host URL [-host URL]
  bvpc show              NETWORK
  bvpc verify            NETWORK [-in FILE]
  bvpc export static     -home DIR NETWORK -out FILE [-partial]
  bvpc export assertions NETWORK [-out FILE] [-partial]
  bvpc export bgp        NETWORK -as N -out FILE [-member KEY] [-list NAME] [-partial] VALIDATORS
  bvpc evidence bind     -member KEY -as N -prefix PREFIX -not-after UNIX -out FILE
  bvpc evidence frame    -binding FILE -rsc FILE -out FILE
  bvpc evidence check    -evidence FILE -member KEY -as N -prefix PREFIX[,MAX] VALIDATORS

NETWORK is: -topic NAME -topic-proof FILE -headers SOURCE -host URL [-host URL]
(for transit, -topic is the transit operator's topic)
Each command prints its flags with -h. docs/command.md describes them all.
`

// say prints a line of the command's output. A write that fails (a closed
// pipe) has nowhere to be reported.
func say(w io.Writer, format string, args ...any) { _, _ = fmt.Fprintf(w, format, args...) }

// maxFile bounds a file this command reads.
const maxFile = 4 << 20

func readFile(path string) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // the operator's file
	if err != nil {
		return nil, err
	}
	defer f.Close() //nolint:errcheck // read only
	b, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxFile {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, maxFile)
	}
	return b, nil
}

// readBinary reads a file that holds bytes, or their hex.
func readBinary(path string) ([]byte, error) {
	b, err := readFile(path)
	if err != nil {
		return nil, err
	}
	if h, err := hex.DecodeString(string(bytes.TrimSpace(b))); err == nil && len(h) > 0 {
		return h, nil
	}
	return b, nil
}

// openHeaders opens a header source: a headers file as bgw-site reads it
// ("HEIGHT ROOT" or "HEIGHT HEADER" lines), or a header service by its URL
// (bcommon headers).
func openHeaders(spec string) (chaintracker.ChainTracker, error) {
	if spec == "" {
		return nil, errors.New("-headers is required")
	}
	if fi, err := os.Stat(spec); err == nil && !fi.IsDir() {
		return headerwork.Load(spec)
	}
	return headers.NewSource(spec)
}

// cmd is one command's flags.
type cmd struct {
	fs     *flag.FlagSet
	stdout io.Writer
	stderr io.Writer

	topic, proof, headers string
	hosts                 multi

	home, out string
	life      time.Duration
	seq       uint64
	renew     bool
	// partial lets an export run on a view that is not whole.
	partial bool
	// unchecked is a command that asks no host anything, so needs no proof.
	unchecked bool
}

func newCmd(name string, stdout, stderr io.Writer) *cmd {
	c := &cmd{fs: flag.NewFlagSet("bvpc "+name, flag.ContinueOnError), stdout: stdout, stderr: stderr}
	c.fs.SetOutput(stderr)
	return c
}

// network registers the flags that name a network and the hosts to ask.
func (c *cmd) network() {
	c.fs.StringVar(&c.topic, "topic", "", "the network's data topic, a provable topic of the owner's (required)")
	c.fs.StringVar(&c.proof, "topic-proof", "", "the data topic's ownership proof, a file")
	c.fs.StringVar(&c.headers, "headers", "", "the header source: a headers file, or a header service's URL")
	c.fs.Var(&c.hosts, "host", "an overlay host's base URL; give it once for each host, at least two where there are two")
}

// signing registers the flags of a command that signs a record.
func (c *cmd) signing(life time.Duration) {
	c.fs.StringVar(&c.home, "home", "", "the signer's home (required)")
	c.fs.StringVar(&c.out, "out", "", "also write the record's carrier to this file")
	c.fs.DurationVar(&c.life, "lifetime", life, "how long the record lives")
	c.fs.Uint64Var(&c.seq, "sequence", 0, "the record's sequence (0 = one above the highest the home and the hosts hold)")
	c.fs.BoolVar(&c.renew, "renew", false, "issue the record again only when the one in force has passed half its life: for a timer")
}

func (c *cmd) parse(args []string) error {
	if err := c.fs.Parse(args); err != nil {
		return err
	}
	if c.fs.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q", c.fs.Arg(0))
	}
	return nil
}

// net is a network as a command knows it.
type net struct {
	topic string
	id    [32]byte
	// control is the default control topic: the next topic of the data
	// topic's sheet.
	control string
	proof   []byte
	headers chaintracker.ChainTracker
	// owner is the owner the ownership proof names, proven against headers;
	// nil when no proof was given.
	owner *[33]byte
	hosts []string
	now   time.Time
}

// open reads what the network flags name and proves the owner when the
// proof and the headers are given. Hosts are asked with every answer
// checked, which needs both.
// distinctHosts refuses a host named twice: two hosts are asked so that
// one that is behind does not decide, and the same host twice is one.
// Hosts are compared by scheme, host and path, case and trailing slashes
// aside.
func distinctHosts(hosts []string) error {
	seen := map[string]string{}
	for _, h := range hosts {
		k := strings.ToLower(strings.TrimRight(strings.TrimSpace(h), "/"))
		if u, err := url.Parse(strings.TrimSpace(h)); err == nil && u.Host != "" {
			k = strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host) + strings.TrimRight(u.Path, "/")
		}
		if first, ok := seen[k]; ok {
			return usagef("-host %s is the same host as -host %s: name each host once", h, first)
		}
		seen[k] = h
	}
	return nil
}

func (c *cmd) open(ctx context.Context, needHosts bool) (*net, error) {
	if c.topic == "" {
		return nil, errors.New("-topic is required")
	}
	sheet, n, err := postage.ParseTopicName(c.topic)
	if err != nil {
		return nil, err
	}
	if err := distinctHosts(c.hosts); err != nil {
		return nil, err
	}
	nw := &net{topic: c.topic, id: postage.TopicID(sheet, n), control: postage.TopicName(sheet, n+1), hosts: c.hosts, now: Clock()}
	if needHosts && len(c.hosts) == 0 {
		return nil, errors.New("at least one -host is required")
	}
	if c.unchecked {
		return nw, nil
	}
	if len(c.hosts) > 0 && (c.proof == "" || c.headers == "") {
		return nil, errors.New("-topic-proof and -headers are required with -host: every answer of a host is checked")
	}
	if (c.proof == "") != (c.headers == "") {
		return nil, errors.New("-topic-proof and -headers go together")
	}
	if c.proof == "" {
		return nw, nil
	}
	if nw.proof, err = readBinary(c.proof); err != nil {
		return nil, err
	}
	if nw.headers, err = openHeaders(c.headers); err != nil {
		return nil, fmt.Errorf("headers: %w", err)
	}
	t, err := vrec.ProveOwner(ctx, nw.headers, nw.proof, nw.id)
	if err != nil {
		return nil, fmt.Errorf("%s does not prove %s: %w", c.proof, c.topic, err)
	}
	nw.owner = &t.Owner
	return nw, nil
}

// view asks hosts for the network's records, each checked.
func (n *net) view(ctx context.Context, hosts []string) (*vlook.View, error) {
	cl := &vlook.Client{Headers: n.headers, MinValue: 1, Now: func() time.Time { return n.now }}
	return cl.Collect(ctx, vlook.Request{Network: n.id, OwnerProof: n.proof, Hosts: hosts})
}

// peerRecord asks hosts for the peering record a peer network's owner
// signed about this network, checked against the peer's own ownership
// proof, and returns it when it is in force. Nil is a record no host holds,
// or one that expired or was withdrawn. What each host gave is said on
// stderr.
func (n *net) peerRecord(ctx context.Context, peer [32]byte, proof []byte, hosts []string, stderr io.Writer) (*vrec.Peering, error) {
	cl := &vlook.Client{Headers: n.headers, MinValue: 1, Now: func() time.Time { return n.now }}
	k, reps, err := cl.PeerRecord(ctx, vlook.PeerRequest{Network: peer, OwnerProof: proof, About: n.id, Hosts: hosts})
	for _, rep := range reps {
		if rep.Err != nil {
			say(stderr, "bvpc: note: %s did not answer for the peer's peering record: %v\n", rep.Base, rep.Err)
		}
		for _, r := range refusals(rep.Refused) {
			say(stderr, "bvpc: note: %s: the peer's peering record: %s\n", rep.Base, r)
		}
	}
	if err != nil {
		return nil, fmt.Errorf("the peer's peering record: %w", err)
	}
	if k == nil || k.Withdrawn || !vrec.Live(k.Record, n.now) {
		return nil, nil //nolint:nilnil // no record in force
	}
	p, _ := k.Record.(*vrec.Peering)
	return p, nil
}

// maybeView is the hosts' view, or nil when no host is named.
func (n *net) maybeView(ctx context.Context) (*vlook.View, error) {
	if len(n.hosts) == 0 {
		return nil, nil //nolint:nilnil // no host, no view
	}
	return n.view(ctx, n.hosts)
}

// RetryWaits are the waits between tries of a route record a host defers
// because it does not hold the gateway's grant yet: a bounded backoff.
var RetryWaits = []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second}

// Clock is the command's clock.
var Clock = time.Now

// maxSequence is the highest sequence the command signs: above it too
// little room is left for the records that follow.
const maxSequence = 1 << 62

// hostError is a host's answer to a submission that is not a success.
type hostError struct {
	Status int
	Body   string
}

func (e *hostError) Error() string {
	return fmt.Sprintf("the host answered %d %s: %q", e.Status, http.StatusText(e.Status), e.Body)
}

// deferred reports whether a host's answer to a submission is its "not
// yet" for a route: status 503, naming the authority the route lacks.
func deferred(err error) bool {
	var he *hostError
	return errors.As(err, &he) && he.Status == http.StatusServiceUnavailable &&
		(strings.Contains(he.Body, vrec.ReasonAuthority) || strings.Contains(he.Body, vrec.ReasonPeering))
}

var submitClient = &http.Client{Timeout: 30 * time.Second}

// postCarrier submits one carrier to one host's topic (BRC-22, POST
// /submit) and reports whether the host admitted it; false is a carrier the
// host already holds.
func postCarrier(ctx context.Context, base, topic string, proof []byte) (bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(base, "/")+"/submit", bytes.NewReader(proof))
	if err != nil {
		return false, err
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("x-topics", topic)
	resp, err := submitClient.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close() //nolint:errcheck // read only
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return false, err
	}
	if resp.StatusCode != http.StatusOK {
		text := strings.TrimSpace(string(body))
		if len(text) > 512 {
			text = text[:512]
		}
		return false, &hostError{Status: resp.StatusCode, Body: text}
	}
	type entry struct {
		Admit []uint32 `json:"outputsToAdmit"`
	}
	var wrapped struct {
		STEAK map[string]entry `json:"STEAK"`
	}
	bare := map[string]entry{}
	if err := json.Unmarshal(body, &wrapped); err == nil && wrapped.STEAK != nil {
		bare = wrapped.STEAK
	} else if err := json.Unmarshal(body, &bare); err != nil {
		return false, fmt.Errorf("the host's answer does not parse: %w", err)
	}
	e, ok := bare[topic]
	if !ok {
		return false, fmt.Errorf("the host's answer does not name the topic %s", topic)
	}
	return len(e.Admit) > 0, nil
}

// submit sends a carrier to every host named, reports each answer, and
// returns the hosts that did not take it. A route record a host defers is
// sent to that host again, after each of RetryWaits, and the reason is
// said plainly.
func (n *net) submit(ctx context.Context, proof []byte, route bool, stdout io.Writer) ([]string, error) {
	var failed []string
	for _, base := range n.hosts {
		var admitted bool
		var err error
		for try := 0; ; try++ {
			admitted, err = postCarrier(ctx, base, vrec.CarryName(n.id), proof)
			if err == nil || !route || !deferred(err) || try >= len(RetryWaits) {
				break
			}
			say(stdout, "  %s: the grant is not on this host yet; trying again in %s (%d of %d)\n", base, RetryWaits[try], try+1, len(RetryWaits))
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(RetryWaits[try]):
			}
		}
		switch {
		case err != nil && route && deferred(err):
			say(stdout, "  %s: not taken: the grant is still not on this host\n", base)
			failed = append(failed, base)
		case err != nil:
			say(stdout, "  %s: refused: %v\n", base, err)
			failed = append(failed, base)
		case !admitted:
			say(stdout, "  %s: already held\n", base)
		default:
			say(stdout, "  %s: taken\n", base)
		}
	}
	return failed, nil
}

// resend says which hosts did not take a carrier and how to send it to
// them again without a new sequence or stamp.
func (n *net) resend(failed []string, file string) error {
	if len(failed) == 0 {
		return nil
	}
	return fmt.Errorf("%d of %d hosts did not take the record: %s. The carrier is in %s; send it again with: bvpc submit -topic %s -in %s -host %s",
		len(failed), len(n.hosts), strings.Join(failed, ", "), file, n.topic, file, strings.Join(failed, " -host "))
}

// issue signs one record under a name, carries it on a stamp of the home
// and submits it. build is given the record's sequence. Before a stamp is
// used the record is held to the checks a holder will make.
func (c *cmd) issue(ctx context.Context, n *net, h *home, view *vlook.View, name vrec.Name, build func(seq uint64) (vrec.Record, error)) error {
	if len(n.hosts) == 0 && c.out == "" {
		return errors.New("name a -host to submit to, or -out to write the carrier to a file")
	}
	if c.seq >= maxSequence {
		return usagef("-sequence is below %d (2^62): a higher one leaves no room for the records that follow", uint64(maxSequence))
	}
	if c.renew {
		if view == nil {
			return errors.New("-renew needs a -host: it reads the record in force")
		}
		switch k := view.Names[name]; {
		case k != nil && k.Withdrawn:
			return fmt.Errorf("%s was withdrawn at sequence %d: -renew never undoes a withdrawal, and nothing is issued. Run the command without -renew to issue it again",
				nameText(name), k.Held.Sequence)
		case k != nil && vrec.ExpiryOf(k.Record) > uint64(n.now.Add(c.life/2).Unix()): //nolint:gosec // after 1970
			say(c.stdout, "%s: in force until %s, not yet at half its life: nothing issued\n", nameText(name), when(vrec.ExpiryOf(k.Record)))
			return nil
		}
	}
	seq := c.seq
	if seq == 0 {
		seq = h.st.Sequences[seqKey(name)]
		if view != nil {
			if held := view.Held(name); held != nil {
				seq = max(seq, held.Sequence)
			}
		}
		if seq >= maxSequence {
			return fmt.Errorf("the home and the hosts hold sequence %d for the %s, which leaves no room above it (the most is 2^62)", seq, nameText(name))
		}
		seq++
	}
	rec, err := build(seq)
	if err != nil {
		return err
	}
	if got, err := vrec.NameOf(rec); err != nil || got != name {
		return fmt.Errorf("the record built is not %s: %v", nameText(name), err)
	}
	env, err := vrec.Sign(ctx, h.w, originator, rec)
	if err != nil {
		return err
	}
	switch {
	case view != nil:
		st := &vrec.State{Network: n.id, Owner: view.Owner, Stamp: h.id, Now: n.now, Held: view.Held, Peerings: peeringsOf(view)}
		if _, err := vrec.Check(env, st); err != nil {
			return fmt.Errorf("a holder would refuse this record (%s): %w", reasonOf(err), err)
		}
	case n.owner != nil && rec.Kind() != vrec.KindRoute && h.id != *n.owner:
		return fmt.Errorf("this home's identity %x is not the network's owner %x: only the owner signs a %s record", h.id, *n.owner, kindName(rec.Kind()))
	}
	sheet, vout, err := h.takeStamp()
	if err != nil {
		return err
	}
	proof, err := vrec.Mint(ctx, h.w, originator, env, sheet, vout)
	if err != nil {
		return err
	}
	if err := h.keepSequence(seqKey(name), seq); err != nil {
		return err
	}
	if c.out != "" {
		if err := writeAtomic(c.out, proof, 0o644); err != nil {
			return err
		}
	}
	what := "signed"
	if !vrec.Live(rec, n.now) {
		what = "withdrawn"
	}
	say(c.stdout, "%s: %s by %x, sequence %d, until %s, on stamp %s.%d (%d stamps left)\n",
		nameText(name), what, h.id, seq, when(vrec.ExpiryOf(rec)), sheet.TxID(), vout, h.stampsLeft())
	failed, err := n.submit(ctx, proof, rec.Kind() == vrec.KindRoute, c.stdout)
	if err != nil || len(failed) == 0 {
		return err
	}
	// The carrier is kept, so that the hosts that did not take it can be
	// sent it again: the record is signed and its stamp is used.
	file := c.out
	if file == "" {
		file = filepath.Join(h.dir, fmt.Sprintf("unsent-%s-%d-%s.%d.carrier", kindName(rec.Kind()), seq, sheet.TxID(), vout))
		if err := writeAtomic(file, proof, 0o600); err != nil {
			return err
		}
	}
	return n.resend(failed, file)
}

// reasonOf names the reason a holder refuses by, for an error of
// vrec.Check.
func reasonOf(err error) string {
	for _, m := range []struct {
		err    error
		reason string
	}{{vrec.ErrStamp, vrec.ReasonStamp}, {vrec.ErrSignature, vrec.ReasonSignature}, {vrec.ErrNetwork, vrec.ReasonNetwork},
		{vrec.ErrSigner, vrec.ReasonSigner}, {vrec.ErrNoOwner, vrec.ReasonOwner}, {vrec.ErrSequence, vrec.ReasonSequence},
		{vrec.ErrDifferent, vrec.ReasonDifferent}, {vrec.ErrPeering, vrec.ReasonPeering}} {
		if errors.Is(err, m.err) {
			return m.reason
		}
	}
	return vrec.ReasonField
}

// peeringsOf are a view's peering records, withdrawn ones included: a
// route by peering is named after a peer the owner has named.
func peeringsOf(v *vlook.View) map[vrec.Name]*vrec.Peering {
	out := map[vrec.Name]*vrec.Peering{}
	for n, k := range v.Names {
		if p, ok := k.Record.(*vrec.Peering); ok {
			out[n] = p
		}
	}
	return out
}

// withdraw issues the withdrawal of the record the hosts hold under a name.
func (c *cmd) withdraw(ctx context.Context, n *net, h *home, name vrec.Name) error {
	view, err := n.view(ctx, n.hosts)
	if err != nil {
		return err
	}
	k := view.Names[name]
	if k == nil {
		return fmt.Errorf("no host holds a %s: nothing to withdraw", nameText(name))
	}
	if k.Withdrawn {
		say(c.stdout, "%s: already withdrawn at sequence %d\n", nameText(name), k.Held.Sequence)
		return nil
	}
	c.renew = false
	return c.issue(ctx, n, h, view, name, func(seq uint64) (vrec.Record, error) { return withdrawal(k.Record, seq) })
}

// peerID reads a peer network: its TopicID as 64 hex characters, or its
// data topic's name.
func peerID(s string) ([32]byte, error) {
	if strings.HasPrefix(s, postage.TopicPrefix) {
		sheet, n, err := postage.ParseTopicName(s)
		if err != nil {
			return [32]byte{}, err
		}
		return postage.TopicID(sheet, n), nil
	}
	return parseID(s, "-peer")
}

// Run runs the command and returns its exit code: 0, 1 for a failure and
// 2 for a command line it does not read.
func Run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		say(stderr, "%s", usage)
		return 2
	}
	name, rest := args[0], args[1:]
	// A second word that is not a flag belongs to the command's name.
	if len(rest) > 0 && !strings.HasPrefix(rest[0], "-") {
		name, rest = name+" "+rest[0], rest[1:]
	}
	run, ok := commands[name]
	if !ok {
		say(stderr, "bvpc: unknown command %q\n\n%s", name, usage)
		return 2
	}
	c := newCmd(name, stdout, stderr)
	err := run(ctx, c, rest)
	switch {
	case err == nil:
		return 0
	case errors.Is(err, flag.ErrHelp):
		return 0
	case errors.Is(err, errUsage):
		say(stderr, "bvpc %s: %v\n", name, err)
		return 2
	}
	say(stderr, "bvpc %s: %v\n", name, err)
	return 1
}

// errUsage is a command line that names too little.
var errUsage = errors.New("usage")

func usagef(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{errUsage}, args...)...)
}

var commands map[string]func(context.Context, *cmd, []string) error

func init() {
	commands = map[string]func(context.Context, *cmd, []string) error{
		"home init":         homeInit,
		"home show":         homeShow,
		"sheet mint":        sheetMint,
		"sheet add":         sheetAdd,
		"network create":    networkCreate,
		"grant":             grantCmd,
		"grant withdraw":    grantWithdraw,
		"route publish":     routePublish,
		"route withdraw":    routeWithdraw,
		"peer":              peerCmd,
		"peer withdraw":     peerWithdraw,
		"transit publish":   transitPublish,
		"transit withdraw":  transitWithdraw,
		"submit":            submitCmd,
		"show":              showCmd,
		"verify":            verifyCmd,
		"export static":     exportStatic,
		"export assertions": exportAssertions,
		"export bgp":        exportBGP,
		"evidence bind":     evidenceBind,
		"evidence frame":    evidenceFrame,
		"evidence check":    evidenceCheck,
	}
}

func homeInit(_ context.Context, c *cmd, args []string) error {
	c.fs.StringVar(&c.home, "home", "", "the directory to create (required)")
	if err := c.parse(args); err != nil {
		return err
	}
	h, err := initHome(c.home)
	if err != nil {
		return err
	}
	defer h.Close()
	say(c.stdout, "home %s: identity %x\n", h.dir, h.id)
	return nil
}

func homeShow(ctx context.Context, c *cmd, args []string) error {
	c.fs.StringVar(&c.home, "home", "", "the home (required)")
	if err := c.parse(args); err != nil {
		return err
	}
	h, err := openHome(c.home, false)
	if err != nil {
		return err
	}
	defer h.Close()
	lock, err := h.stampLock(ctx)
	if err != nil {
		return err
	}
	say(c.stdout, "home %s: identity %x, %d record stamps left\n", h.dir, h.id, h.stampsLeft())
	say(c.stdout, "record stamp lock: %x\n", []byte(*lock))
	for i := range h.st.Sheets {
		r := &h.st.Sheets[i]
		state := fmt.Sprintf("mined at height %d", r.Height)
		if r.Pending {
			state = "sent, not mined yet"
		}
		say(c.stdout, "sheet %s: %d stamps of %d sat, %d used, %s\n", r.Txid, r.Outputs, r.Satoshis, r.Next, state)
	}
	return nil
}

// rpcAuth reads a node's RPC credentials: one line "user:password" in a
// file with no group or other permission bits. Nothing of the file's
// content is put in an error.
func rpcAuth(path string) (user, pass string, err error) {
	fi, err := os.Stat(path)
	if err != nil {
		return "", "", err
	}
	if !fi.Mode().IsRegular() || fi.Mode().Perm()&0o077 != 0 || fi.Size() > 4<<10 {
		return "", "", fmt.Errorf("%s must be a small regular file of mode 0600", path)
	}
	raw, err := os.ReadFile(path) //nolint:gosec // the operator's file
	if err != nil {
		return "", "", err
	}
	user, pass, ok := strings.Cut(strings.TrimRight(string(raw), "\r\n"), ":")
	if !ok || user == "" || strings.ContainsAny(pass, "\r\n") {
		return "", "", fmt.Errorf("%s must hold one line, user:password", path)
	}
	return user, pass, nil
}

func sheetMint(ctx context.Context, c *cmd, args []string) error {
	c.fs.StringVar(&c.home, "home", "", "the home whose coin pays and whose identity the stamps are locked to (required)")
	asset := c.fs.String("asset", "", "the node's asset API, a URL (required)")
	settle := c.fs.String("settle", "", "where the sheet is sent for mining: rpc:URL, arcade:URL or arc:URL (required)")
	auth := c.fs.String("rpc-auth", "", "a file of mode 0600 with one line user:password, for an rpc: settlement")
	stamps := c.fs.Int("stamps", 64, "how many stamps the sheet holds: one a record")
	sat := c.fs.Uint64("sat", 1, "each stamp's value in satoshis")
	c.fs.StringVar(&c.headers, "headers", "", "a header source to hold the sheet's proof to before it is used")
	if err := c.parse(args); err != nil {
		return err
	}
	if *asset == "" || *settle == "" {
		return usagef("-home, -asset and -settle are required")
	}
	n := node{asset: &nodeapi.Asset{Base: strings.TrimRight(*asset, "/")},
		note: func(format string, a ...any) { say(c.stderr, "bvpc: "+format+"\n", a...) }}
	opt := publish.SettleOptions{RPCID: "bvpc", Asset: n.asset, Note: n.note}
	var err error
	if *auth != "" {
		if opt.RPCUser, opt.RPCPass, err = rpcAuth(*auth); err != nil {
			return err
		}
	}
	if n.settler, _, err = publish.ParseSettler(*settle, opt); err != nil {
		return err
	}
	if c.headers != "" {
		if n.headers, err = openHeaders(c.headers); err != nil {
			return fmt.Errorf("headers: %w", err)
		}
	}
	h, err := openHome(c.home, true)
	if err != nil {
		return err
	}
	defer h.Close()
	r, err := h.mintSheet(ctx, n, *stamps, *sat)
	if err != nil {
		return err
	}
	say(c.stdout, "sheet %s: %d stamps of %d sat, mined at height %d; %d record stamps left\n", r.Txid, r.Outputs, r.Satoshis, r.Height, h.stampsLeft())
	return nil
}

func sheetAdd(ctx context.Context, c *cmd, args []string) error {
	c.fs.StringVar(&c.home, "home", "", "the home whose identity the sheet's stamps are locked to (required)")
	in := c.fs.String("in", "", "the mined sheet as BEEF with its Merkle path, bytes or hex (required)")
	c.fs.StringVar(&c.headers, "headers", "", "the header source the sheet's proof is held to (required)")
	if err := c.parse(args); err != nil {
		return err
	}
	if *in == "" {
		return usagef("-home, -in and -headers are required")
	}
	tracker, err := openHeaders(c.headers)
	if err != nil {
		return usagef("%v", err)
	}
	beef, err := readBinary(*in)
	if err != nil {
		return err
	}
	h, err := openHome(c.home, false)
	if err != nil {
		return err
	}
	defer h.Close()
	r, err := h.addSheet(ctx, beef, tracker)
	if err != nil {
		return err
	}
	say(c.stdout, "sheet %s: %d stamps of %d sat, mined at height %d; %d record stamps left\n", r.Txid, r.Outputs, r.Satoshis, r.Height, h.stampsLeft())
	return nil
}

// signer opens what a signing command needs: the network, the home and the
// hosts' view (nil with no host).
func (c *cmd) signer(ctx context.Context, needHosts bool) (*net, *home, *vlook.View, error) {
	n, err := c.open(ctx, needHosts)
	if err != nil {
		return nil, nil, nil, usagef("%v", err)
	}
	h, err := openHome(c.home, false)
	if err != nil {
		return nil, nil, nil, err
	}
	view, err := n.maybeView(ctx)
	if err != nil {
		h.Close()
		return nil, nil, nil, err
	}
	return n, h, view, nil
}

// spaceHolds reports whether a prefix lies inside one of a space's
// prefixes, at any length.
func spaceHolds(space []vrec.Prefix, p netip.Prefix) bool {
	for _, sp := range space {
		if sp.Bits() <= p.Bits() && sp.Contains(p.Addr()) {
			return true
		}
	}
	return false
}

func networkCreate(ctx context.Context, c *cmd, args []string) error {
	c.network()
	c.signing(ownerLife)
	control := c.fs.String("control-topic", "", "the control topic's provable name (default: the next topic of the data topic's sheet)")
	hall := c.fs.String("group-hall", "", "the borg hall of the network's group (required)")
	origin := c.fs.String("group-origin", "", "the group's organization origin: a txid and an output index, 72 hex characters (required)")
	gid := c.fs.String("group-id", "", "the group's identifier, 32 hex characters (required)")
	size := c.fs.Uint("size-limit", vrec.MinSizeLimit, "the inner size limit, 1280 to 9000")
	period := c.fs.Duration("period", time.Hour, "how often keys are offered and sending keys step, a second to 24 hours")
	clearTopic := c.fs.Bool("clear-topic", false, "allow topic traffic that is not sealed")
	derivation := c.fs.Uint("derivation", 0, "the version of the derived prefix, 0 for none")
	var space multi
	c.fs.Var(&space, "space", "a prefix of the network's address space; give it once for each (none: no Internet border)")
	if err := c.parse(args); err != nil {
		return err
	}
	rec := &vrec.Network{ClearTopic: *clearTopic, Group: vrec.Group{Hall: *hall}}
	if len(space) > 0 {
		ps, err := parsePrefixes(space, false)
		if err != nil {
			return usagef("-space: %v", err)
		}
		for _, p := range ps {
			if vrec.IsDefault(p.Prefix) {
				return usagef("-space %v: a default route is no address space", p.Prefix)
			}
		}
		rec.Space = ps
	}
	ob, oerr := hex.DecodeString(*origin)
	gb, gerr := hex.DecodeString(*gid)
	switch {
	case *hall == "" || oerr != nil || len(ob) != vrec.OriginLen || gerr != nil || len(gb) != vrec.GroupIDLen:
		return usagef("-group-hall, -group-origin (72 hex characters) and -group-id (32 hex characters) are required")
	case *size < vrec.MinSizeLimit || *size > vrec.MaxSizeLimit:
		return usagef("-size-limit is %d to %d", vrec.MinSizeLimit, vrec.MaxSizeLimit)
	case *period < time.Second || *period/time.Second > vrec.MaxPeriod:
		return usagef("-period is a second to 24 hours")
	case *derivation > 255:
		return usagef("-derivation is 0 to 255")
	}
	copy(rec.Group.Origin[:], ob)
	copy(rec.Group.ID[:], gb)
	rec.SizeLimit, rec.Period, rec.Derivation = uint16(*size), uint32(*period/time.Second), uint8(*derivation) //nolint:gosec // bounded above
	n, h, view, err := c.signer(ctx, false)
	if err != nil {
		return err
	}
	defer h.Close()
	rec.Network, rec.ControlTopic = n.id, *control
	if rec.ControlTopic == "" {
		rec.ControlTopic = n.control
	}
	if view != nil && len(rec.Space) > 0 {
		for _, g := range view.Grants() { // in force only
			for _, p := range g.Prefixes {
				if !spaceHolds(rec.Space, p.Prefix) {
					say(c.stderr, "bvpc: note: the grant to %x holds %v, outside the new space; its routes for it will be refused\n", g.Member, p.Prefix)
				}
			}
		}
	}
	exp, err := expiry(n.now, c.life)
	if err != nil {
		return usagef("%v", err)
	}
	return c.issue(ctx, n, h, view, vrec.Name{Network: n.id, Kind: vrec.KindNetwork}, func(seq uint64) (vrec.Record, error) {
		r := *rec
		r.Sequence, r.Expiry = seq, exp
		return &r, nil
	})
}

func grantCmd(ctx context.Context, c *cmd, args []string) error {
	c.network()
	c.signing(ownerLife)
	member := c.fs.String("member", "", "the member's identity key, 66 hex characters (required)")
	var prefixes multi
	c.fs.Var(&prefixes, "prefix", "a prefix the member may use, as PREFIX or PREFIX,MAX with the longest prefix a route may name; give it once for each")
	role := c.fs.String("role", "member", "member, or border for a gateway that also carries between two peered networks")
	as := c.fs.Uint64("as", 0, "the member's AS number (0 = none): a private one for origin validation at stock routers, or with -evidence-kind 2 or 3 the one the evidence binds")
	site := c.fs.String("site", "", "the site the member's gateway belongs to, 1 to 32 bytes: the one site its routes may name (none = its routes name no site)")
	evKind := c.fs.Uint64("evidence-kind", 1, "1, the owner's word; 2, a binding and its RPKI Signed Checklist (-evidence); 3, origin validation of -as and the prefixes")
	evFile := c.fs.String("evidence", "", "kind 2 evidence: the framed binding and RSC (bvpc evidence frame), a file of bytes or hex")
	internet := c.fs.Bool("internet", false, "mark the member's gateway as an Internet border of the network: a gateway whose route record may hold a default route (::/0); a network may mark more than one, for failover")
	if err := c.parse(args); err != nil {
		return err
	}
	if len(*site) > vrec.MaxSite {
		return usagef("-site is at most %d bytes", vrec.MaxSite)
	}
	if *evKind < 1 || *evKind > 3 {
		return usagef("-evidence-kind is 1, 2 or 3")
	}
	a := grantArgs{Role: *role, AS: *as, Site: *site, EvidenceKind: uint8(*evKind), Internet: *internet} //nolint:gosec // 1 to 3
	var err error
	if a.Member, err = parseKey(*member, "-member"); err != nil {
		return usagef("%v", err)
	}
	if a.Prefixes, err = parsePrefixes(prefixes, true); err != nil {
		return usagef("%v", err)
	}
	if (*evKind == 2) != (*evFile != "") {
		return usagef("-evidence goes with -evidence-kind 2, and only with it")
	}
	if *evFile != "" {
		if a.Evidence, err = readBinary(*evFile); err != nil {
			return err
		}
		// The form and the match to this grant, before anything is signed.
		// The validators' verdict is the holder's to ask.
		k, err := evidence.ParseKind2(a.Evidence)
		if err != nil {
			return usagef("-evidence: %v", err)
		}
		if err := k.Match(evidence.Claim{Key: a.Member, AS: uint32(min(*as, 1<<32-1)), HasAS: *as != 0, Prefixes: a.Prefixes}, time.Now()); err != nil { //nolint:gosec // bounded
			return usagef("-evidence: %v", err)
		}
	}
	n, h, view, err := c.signer(ctx, false)
	if err != nil {
		return err
	}
	defer h.Close()
	exp, err := expiry(n.now, c.life)
	if err != nil {
		return usagef("%v", err)
	}
	if view != nil && a.AS != 0 {
		for _, g := range view.Grants() {
			if g.HasAS && uint64(g.AS) == a.AS && g.Member != a.Member {
				say(c.stderr, "bvpc: note: AS number %d is also in the grant to %x; gateways of one site need different ones\n", a.AS, g.Member)
			}
		}
	}
	if view != nil && a.Internet {
		for _, g := range view.Grants() {
			if g.Internet && g.Member != a.Member && vrec.Live(g, n.now) {
				say(c.stderr, "bvpc: note: the grant to %x also marks an Internet border; members choose between the borders by route preference\n", g.Member)
			}
		}
		if nr := view.NetworkRecord(); nr == nil || len(nr.Space) == 0 {
			say(c.stderr, "bvpc: note: the network record declares no address space (network create -space); there is no Internet border until it does\n")
		}
	}
	if view != nil {
		if err := importClash(a.Prefixes, view.Peerings()); err != nil {
			return err
		}
	}
	return c.issue(ctx, n, h, view, vrec.Name{Network: n.id, Kind: vrec.KindGrant, Subject: a.Member}, func(seq uint64) (vrec.Record, error) {
		return buildGrant(n.id, a, seq, exp)
	})
}

func grantWithdraw(ctx context.Context, c *cmd, args []string) error {
	c.network()
	c.signing(ownerLife)
	member := c.fs.String("member", "", "the member's identity key, 66 hex characters (required)")
	if err := c.parse(args); err != nil {
		return err
	}
	m, err := parseKey(*member, "-member")
	if err != nil {
		return usagef("%v", err)
	}
	n, h, _, err := c.signer(ctx, true)
	if err != nil {
		return err
	}
	defer h.Close()
	return c.withdraw(ctx, n, h, vrec.Name{Network: n.id, Kind: vrec.KindGrant, Subject: m})
}

// routeName is the name of this home's route record, by its grant or for
// a peer.
func routeName(n *net, h *home, peer string) (vrec.Name, *[32]byte, error) {
	name := vrec.Name{Network: n.id, Kind: vrec.KindRoute, Subject: h.id, Authority: vrec.EvidenceGrant}
	if peer == "" {
		return name, nil, nil
	}
	id, err := peerID(peer)
	if err != nil {
		return name, nil, usagef("%v", err)
	}
	name.Authority, name.Peer = vrec.EvidencePeering, id
	return name, &id, nil
}

func routePublish(ctx context.Context, c *cmd, args []string) error {
	c.network()
	c.signing(routeLife)
	var prefixes, locators, tags multi
	c.fs.Var(&prefixes, "prefix", "a prefix this gateway reaches; give it once for each")
	c.fs.Var(&locators, "locator", "an outer address the gateway is reached at, as ADDRESS:PORT or ADDRESS:PORT,PRIORITY,WEIGHT, or a transit station's address and key as ADDRESS:PORT,PRIORITY,WEIGHT,VIA; give it once for each")
	c.fs.Var(&tags, "tag", "a tag; give it once for each")
	site := c.fs.String("site", "", "the site this gateway serves, which is the site its grant names (default: the site of the grant the hosts hold)")
	pref := c.fs.Uint("preference", vrec.DefaultPreference, "orders gateways for one prefix, highest first")
	originAS := c.fs.Uint64("origin-as", 0, "the AS the prefixes originate in (0 = none)")
	peer := c.fs.String("peer", "", "publish a peer network's imported prefixes, as a border gateway: the peer's TopicID or data topic")
	peerProof := c.fs.String("peer-topic-proof", "", "with -peer and -host: the peer's data topic's ownership proof, a file. The peer's peering record is asked of the hosts and checked against it")
	viaTopic := c.fs.String("via-topic", "", "with a via locator and -host: the transit station's topic, whose hosts are asked for its transit record")
	viaProof := c.fs.String("via-topic-proof", "", "with -via-topic: that topic's ownership proof, a file")
	var peerHosts multi
	c.fs.Var(&peerHosts, "peer-host", "with -peer: an overlay host that carries the peer network; give it once for each (default: the hosts of -host)")
	// The validators the holders ask about a grant by evidence kind 2 or 3: without them such a
	// grant gives this check nothing, and the route of its member is refused here.
	var vf validatorFlags
	vf.register(c)
	if err := c.parse(args); err != nil {
		return err
	}
	switch {
	case *peer == "" && (*peerProof != "" || len(peerHosts) > 0):
		return usagef("-peer-topic-proof and -peer-host go with -peer")
	case *peer != "" && len(c.hosts) > 0 && *peerProof == "":
		return usagef("-peer-topic-proof is required with -peer and -host: the peer's peering record is asked of the hosts and checked against it")
	case len(peerHosts) > 0 && len(c.hosts) == 0:
		return usagef("-peer-host goes with -host")
	}
	if err := distinctHosts(peerHosts); err != nil {
		return err
	}
	a := routeArgs{Site: *site, Preference: uint32(*pref), Tags: tags, OriginAS: *originAS} //nolint:gosec // refused by the encoder when too large
	var err error
	if a.Prefixes, err = parsePrefixes(prefixes, false); err != nil {
		return usagef("%v", err)
	}
	for _, s := range locators {
		l, err := parseLocator(s, true)
		if err != nil {
			return usagef("%v", err)
		}
		a.Locators = append(a.Locators, l)
	}
	n, h, view, err := c.signer(ctx, false)
	if err != nil {
		return err
	}
	defer h.Close()
	for _, l := range a.Locators {
		if l.Via == h.id {
			return usagef("locator %s: a gateway is not its own transit", l.Addr)
		}
	}
	if len(n.hosts) > 0 {
		n.warnVia(ctx, a.Locators, *viaTopic, *viaProof, c.stderr)
	}
	name, peerNet, err := routeName(n, h, *peer)
	if err != nil {
		return err
	}
	a.Peer = peerNet
	exp, err := expiry(n.now, c.life)
	if err != nil {
		return usagef("%v", err)
	}
	// The grant carries the site: a route with no -site takes its grant's.
	if view != nil && a.Site == "" {
		for _, g := range view.Grants() {
			if g.Member == h.id {
				a.Site = string(g.Site)
			}
		}
	}
	// A route by peering needs the peer's own record about this network
	// as well as this network's: it is asked of the hosts and checked
	// under the peer's owner.
	var theirs *vrec.Peering
	if view != nil && peerNet != nil {
		proof, err := readBinary(*peerProof)
		if err != nil {
			return err
		}
		hosts := []string(peerHosts)
		if len(hosts) == 0 {
			hosts = n.hosts
		}
		if theirs, err = n.peerRecord(ctx, *peerNet, proof, hosts, c.stderr); err != nil {
			return err
		}
	}
	return c.issue(ctx, n, h, view, name, func(seq uint64) (vrec.Record, error) {
		r, err := buildRoute(n.id, h.id, a, seq, exp)
		if err != nil || view == nil {
			return r, err
		}
		// The check a holder makes of a route's authority, against the
		// grants and peering records the hosts hold now.
		st := &vrec.State{Network: n.id, Owner: view.Owner, Now: n.now, Grants: map[vrec.Name]*vrec.Grant{}, Peerings: peeringsOf(view)}
		if vf.rt != "" || vf.rc != "" {
			st.Evidence = vf.checker(vrec.EvidenceAttestation)
		}
		for _, g := range view.Grants() {
			st.Grants[vrec.Name{Network: n.id, Kind: vrec.KindGrant, Subject: g.Member}] = g
		}
		if theirs != nil {
			st.Peerings[vrec.Name{Network: theirs.Network, Kind: vrec.KindPeering, Peer: n.id}] = theirs
		}
		if aerr := vrec.Authorized(r, st); aerr != nil {
			switch {
			case view.Held(vrec.Name{Network: n.id, Kind: vrec.KindGrant, Subject: h.id}) == nil:
				return nil, fmt.Errorf("no host named holds a grant to this gateway (%x), so none would keep the route: nothing is signed and no stamp is used. Publish it once the owner's grant is on a host", h.id)
			case !vrec.Pending(r, st):
				return nil, fmt.Errorf("a holder would refuse this route: %w", aerr)
			default:
				say(c.stderr, "bvpc: note: the hosts do not hold what gives this route its authority yet; it waits until they do (%v)\n", aerr)
			}
		}
		return r, nil
	})
}

func routeWithdraw(ctx context.Context, c *cmd, args []string) error {
	c.network()
	c.signing(routeLife)
	peer := c.fs.String("peer", "", "withdraw the route for a peer network: its TopicID or data topic")
	if err := c.parse(args); err != nil {
		return err
	}
	n, h, _, err := c.signer(ctx, true)
	if err != nil {
		return err
	}
	defer h.Close()
	name, _, err := routeName(n, h, *peer)
	if err != nil {
		return err
	}
	return c.withdraw(ctx, n, h, name)
}

func peerCmd(ctx context.Context, c *cmd, args []string) error {
	c.network()
	c.signing(ownerLife)
	peer := c.fs.String("peer", "", "the other network: its TopicID or data topic (required)")
	var imports, exports, borders multi
	c.fs.Var(&imports, "import", "a prefix of the peer this network accepts, as PREFIX or PREFIX,MAX; give it once for each")
	c.fs.Var(&exports, "export", "a prefix of this network the peer may reach, as PREFIX or PREFIX,MAX; give it once for each (none: the peer reaches nothing)")
	c.fs.Var(&borders, "border", "the identity key of a gateway that may carry between the two; give it once for each")
	if err := c.parse(args); err != nil {
		return err
	}
	id, err := peerID(*peer)
	if err != nil {
		return usagef("%v", err)
	}
	imp, err := parsePrefixes(imports, true)
	if err != nil {
		return usagef("%v", err)
	}
	var opened []vrec.Prefix
	if len(exports) > 0 {
		if opened, err = parsePrefixes(exports, true); err != nil {
			return usagef("%v", err)
		}
	}
	var keys [][33]byte
	for _, b := range borders {
		k, err := parseKey(b, "-border")
		if err != nil {
			return usagef("%v", err)
		}
		keys = append(keys, k)
	}
	// The grants in force are needed to refuse a clash, so a host is.
	n, h, view, err := c.signer(ctx, true)
	if err != nil {
		return err
	}
	defer h.Close()
	exp, err := expiry(n.now, c.life)
	if err != nil {
		return usagef("%v", err)
	}
	own := view.Grants()
	for _, k := range keys {
		border := false
		for _, g := range own {
			border = border || (g.Member == k && g.Role == vrec.RoleBorder)
		}
		if !border {
			say(c.stderr, "bvpc: note: %x holds no grant in force with the role border; its routes for the peer wait until it does\n", k)
		}
	}
	if len(opened) == 0 {
		say(c.stderr, "bvpc: note: no -export: the record opens nothing, and the peer reaches no prefix of this network\n")
	}
	for _, p := range ungranted(opened, own) {
		say(c.stderr, "bvpc: note: the exported prefix %s lies inside no grant in force; nothing answers there until a member is granted it\n", p)
	}
	return c.issue(ctx, n, h, view, vrec.Name{Network: n.id, Kind: vrec.KindPeering, Peer: id}, func(seq uint64) (vrec.Record, error) {
		return buildPeering(n.id, id, imp, opened, keys, own, seq, exp)
	})
}

func peerWithdraw(ctx context.Context, c *cmd, args []string) error {
	c.network()
	c.signing(ownerLife)
	peer := c.fs.String("peer", "", "the other network: its TopicID or data topic (required)")
	if err := c.parse(args); err != nil {
		return err
	}
	id, err := peerID(*peer)
	if err != nil {
		return usagef("%v", err)
	}
	n, h, _, err := c.signer(ctx, true)
	if err != nil {
		return err
	}
	defer h.Close()
	return c.withdraw(ctx, n, h, vrec.Name{Network: n.id, Kind: vrec.KindPeering, Peer: id})
}

// warnVia says, for each via locator, whether the hosts hold a transit
// record of its station in force under the station's topic. It refuses
// nothing: a station may publish its record later.
func (n *net) warnVia(ctx context.Context, ls []vrec.Locator, topic, proofFile string, stderr io.Writer) {
	for _, l := range ls {
		if !l.HasVia() {
			continue
		}
		if topic == "" || proofFile == "" {
			say(stderr, "bvpc: warning: no -via-topic and -via-topic-proof: the transit record of %x is not checked\n", l.Via)
			continue
		}
		var k *vlook.Kept
		sheet, i, err := postage.ParseTopicName(topic)
		var proof []byte
		if err == nil {
			proof, err = readBinary(proofFile)
		}
		if err == nil {
			cl := &vlook.Client{Headers: n.headers, MinValue: 1, Now: func() time.Time { return n.now }}
			k, _, err = cl.TransitRecord(ctx, vlook.TransitRequest{Topic: postage.TopicID(sheet, i), OwnerProof: proof, Station: l.Via, Hosts: n.hosts})
		}
		switch {
		case err != nil:
			say(stderr, "bvpc: warning: the transit record of %x could not be asked: %v\n", l.Via, err)
		case k == nil || k.Withdrawn || !vrec.Live(k.Record, n.now):
			say(stderr, "bvpc: warning: no host holds a transit record of %x in force; senders cannot reach this gateway through it yet\n", l.Via)
		}
	}
}

// transitPublish signs and submits a transit station's record under its
// operator's topic. The station is the home's identity, which owns that
// topic.
func transitPublish(ctx context.Context, c *cmd, args []string) error {
	c.network()
	c.signing(ownerLife)
	var locators, relations multi
	c.fs.Var(&locators, "locator", "an address the station is reached at, as ADDRESS:PORT or ADDRESS:PORT,PRIORITY,WEIGHT; give it once for each")
	c.fs.Var(&relations, "relation", "a relation the station offers, customer or peer; give it once for each (default: customer)")
	door := c.fs.String("door", "", "the station's door terms, hex (default: none)")
	endpoint := c.fs.String("endpoint", "", "the station's channel endpoint, a URL of at most 255 bytes")
	as := c.fs.Uint64("as", 0, "the station's AS number (0 = none); needs -evidence-kind and -evidence")
	evKind := c.fs.Uint64("evidence-kind", 0, "the kind of evidence that binds the AS number: 2, a registry attestation, or 3, a route origin authorization")
	evFile := c.fs.String("evidence", "", "the evidence that binds the AS number, a file of bytes or hex, 1 to 4096 bytes")
	if err := c.parse(args); err != nil {
		return err
	}
	a := transitArgs{Relations: relations, Endpoint: *endpoint, AS: *as, EvidenceKind: *evKind}
	for _, s := range locators {
		l, err := parseLocator(s, false)
		if err != nil {
			return usagef("%v", err)
		}
		a.Locators = append(a.Locators, l)
	}
	var err error
	if *door != "" {
		if a.Door, err = hex.DecodeString(*door); err != nil {
			return usagef("-door is hex")
		}
	}
	if len(a.Endpoint) > vrec.MaxEndpoint {
		return usagef("-endpoint is at most %d bytes", vrec.MaxEndpoint)
	}
	if (*as == 0) != (*evFile == "") {
		return usagef("-as and -evidence go together")
	}
	if *evFile != "" {
		if a.Evidence, err = readBinary(*evFile); err != nil {
			return err
		}
	}
	n, h, view, err := c.signer(ctx, false)
	if err != nil {
		return err
	}
	defer h.Close()
	exp, err := expiry(n.now, c.life)
	if err != nil {
		return usagef("%v", err)
	}
	if _, err := buildTransit(n.id, h.id, a, 1, exp); err != nil {
		return usagef("%v", err)
	}
	return c.issue(ctx, n, h, view, vrec.Name{Network: n.id, Kind: vrec.KindTransit, Subject: h.id}, func(seq uint64) (vrec.Record, error) {
		return buildTransit(n.id, h.id, a, seq, exp)
	})
}

func transitWithdraw(ctx context.Context, c *cmd, args []string) error {
	c.network()
	c.signing(ownerLife)
	if err := c.parse(args); err != nil {
		return err
	}
	n, h, _, err := c.signer(ctx, true)
	if err != nil {
		return err
	}
	defer h.Close()
	return c.withdraw(ctx, n, h, vrec.Name{Network: n.id, Kind: vrec.KindTransit, Subject: h.id})
}

// submitCmd sends a carrier a signing command wrote to hosts: the same
// record, sequence and stamp, for a host that did not take it the first
// time.
func submitCmd(ctx context.Context, c *cmd, args []string) error {
	c.fs.StringVar(&c.topic, "topic", "", "the network's data topic (required)")
	c.fs.Var(&c.hosts, "host", "an overlay host's base URL; give it once for each host (required)")
	in := c.fs.String("in", "", "the carrier a signing command wrote (-out), bytes or hex (required)")
	if err := c.parse(args); err != nil {
		return err
	}
	c.unchecked = true
	n, err := c.open(ctx, true)
	if err != nil || *in == "" {
		return usagef("-topic, -in and at least one -host are required (%v)", err)
	}
	proof, err := readBinary(*in)
	if err != nil {
		return err
	}
	e, err := vrec.Peek(proof)
	if err != nil {
		return fmt.Errorf("%s is not a record's carrier: %w", *in, err)
	}
	say(c.stdout, "%s record signed by %x:\n", kindName(e.Kind), e.Signer)
	failed, err := n.submit(ctx, proof, e.Kind == vrec.KindRoute, c.stdout)
	if err != nil {
		return err
	}
	return n.resend(failed, *in)
}
