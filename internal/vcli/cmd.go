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
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/bsv-blockchain/go-sdk/transaction/chaintracker"
	"github.com/lightwebinc/bcommon/headers"
	"github.com/lightwebinc/bcommon/headerwork"
	"github.com/lightwebinc/bcommon/nodeapi"
	"github.com/lightwebinc/bcommon/postage"
	"github.com/lightwebinc/bcommon/publish"

	"github.com/lightwebinc/bvpc/vlook"
	"github.com/lightwebinc/bvpc/vrec"
)

const usage = `bvpc: the records of a virtual network

  bvpc home init         -home DIR
  bvpc home show         -home DIR
  bvpc sheet mint        -home DIR -asset URL -settle SPEC [-stamps N] [-sat N]
  bvpc sheet add         -home DIR -in FILE -headers SOURCE
  bvpc network create    -home DIR NETWORK -group-hall H -group-origin HEX -group-id HEX
  bvpc grant             -home DIR NETWORK -member KEY -prefix PREFIX[,MAX] [-role member|border] [-as N]
  bvpc grant withdraw    -home DIR NETWORK -member KEY
  bvpc route publish     -home DIR NETWORK -prefix PREFIX -locator ADDRESS:PORT[,PRIORITY,WEIGHT]
  bvpc route withdraw    -home DIR NETWORK
  bvpc peer              -home DIR NETWORK -peer NETWORK -import PREFIX[,MAX] -border KEY
  bvpc peer withdraw     -home DIR NETWORK -peer NETWORK
  bvpc show              NETWORK
  bvpc verify            NETWORK [-in FILE]
  bvpc export static     -home DIR NETWORK -out FILE
  bvpc export assertions NETWORK [-out FILE]

NETWORK is: -topic NAME -topic-proof FILE -headers SOURCE -host URL [-host URL]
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
func (c *cmd) open(ctx context.Context, needHosts bool) (*net, error) {
	if c.topic == "" {
		return nil, errors.New("-topic is required")
	}
	sheet, n, err := postage.ParseTopicName(c.topic)
	if err != nil {
		return nil, err
	}
	nw := &net{topic: c.topic, id: postage.TopicID(sheet, n), control: postage.TopicName(sheet, n+1), hosts: c.hosts, now: time.Now()}
	if needHosts && len(c.hosts) == 0 {
		return nil, errors.New("at least one -host is required")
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

// deferred reports whether a host's answer to a submission is its "not
// yet" for a route: the authority the route needs has not reached it.
func deferred(err error) bool {
	s := err.Error()
	return strings.Contains(s, "503") && (strings.Contains(s, vrec.ReasonAuthority) || strings.Contains(s, vrec.ReasonPeering))
}

// submit sends a carrier to every host named and reports each answer. A
// route record a host defers is sent to that host again, after each of
// RetryWaits, and the reason is said plainly.
func (n *net) submit(ctx context.Context, proof []byte, route bool, stdout io.Writer) error {
	var failed []string
	for _, base := range n.hosts {
		var res publish.Result
		var err error
		for try := 0; ; try++ {
			res, err = (&publish.Facade{Base: base}).Submit(ctx, vrec.CarryName(n.id), proof)
			if err == nil || !route || !deferred(err) || try >= len(RetryWaits) {
				break
			}
			say(stdout, "  %s: the grant is not on this host yet; trying again in %s (%d of %d)\n", base, RetryWaits[try], try+1, len(RetryWaits))
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(RetryWaits[try]):
			}
		}
		switch {
		case err != nil && route && deferred(err):
			say(stdout, "  %s: not taken: the grant is still not on this host. Publish the route again once the owner's grant is there\n", base)
			failed = append(failed, base)
		case err != nil:
			say(stdout, "  %s: refused: %v\n", base, err)
			failed = append(failed, base)
		case res.Duplicate:
			say(stdout, "  %s: already held\n", base)
		default:
			say(stdout, "  %s: taken\n", base)
		}
	}
	if len(failed) > 0 {
		return fmt.Errorf("%d of %d hosts did not take the record: %s", len(failed), len(n.hosts), strings.Join(failed, ", "))
	}
	return nil
}

// issue signs one record under a name, carries it on a stamp of the home
// and submits it. build is given the record's sequence. Before a stamp is
// used the record is held to the checks a holder will make.
func (c *cmd) issue(ctx context.Context, n *net, h *home, view *vlook.View, name vrec.Name, build func(seq uint64) (vrec.Record, error)) error {
	if len(n.hosts) == 0 && c.out == "" {
		return errors.New("name a -host to submit to, or -out to write the carrier to a file")
	}
	if c.renew {
		if view == nil {
			return errors.New("-renew needs a -host: it reads the record in force")
		}
		if k := view.Names[name]; k != nil && !k.Withdrawn && vrec.ExpiryOf(k.Record) > uint64(n.now.Add(c.life/2).Unix()) { //nolint:gosec // after 1970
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
		if err := os.WriteFile(c.out, proof, 0o644); err != nil { //nolint:gosec // a public record
			return err
		}
	}
	what := "signed"
	if !vrec.Live(rec, n.now) {
		what = "withdrawn"
	}
	say(c.stdout, "%s: %s by %x, sequence %d, until %s, on stamp %s.%d (%d stamps left)\n",
		nameText(name), what, h.id, seq, when(vrec.ExpiryOf(rec)), sheet.TxID(), vout, h.stampsLeft())
	return n.submit(ctx, proof, rec.Kind() == vrec.KindRoute, c.stdout)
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
		"show":              showCmd,
		"verify":            verifyCmd,
		"export static":     exportStatic,
		"export assertions": exportAssertions,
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

func networkCreate(ctx context.Context, c *cmd, args []string) error {
	c.network()
	c.signing(ownerLife)
	control := c.fs.String("control-topic", "", "the control topic's provable name (default: the next topic of the data topic's sheet)")
	hall := c.fs.String("group-hall", "", "the borg hall of the network's group (required)")
	origin := c.fs.String("group-origin", "", "the group's organization origin: a txid and an output index, 72 hex characters (required)")
	gid := c.fs.String("group-id", "", "the group's identifier, 32 hex characters (required)")
	size := c.fs.Uint("size-limit", vrec.MinSizeLimit, "the inner size limit, 1280 to 9000")
	period := c.fs.Duration("period", time.Hour, "how often keys are offered and sending keys step")
	clearTopic := c.fs.Bool("clear-topic", false, "allow topic traffic that is not sealed")
	derivation := c.fs.Uint("derivation", 0, "the version of the derived prefix, 0 for none")
	if err := c.parse(args); err != nil {
		return err
	}
	rec := &vrec.Network{ClearTopic: *clearTopic, Group: vrec.Group{Hall: *hall}}
	ob, oerr := hex.DecodeString(*origin)
	gb, gerr := hex.DecodeString(*gid)
	switch {
	case *hall == "" || oerr != nil || len(ob) != vrec.OriginLen || gerr != nil || len(gb) != vrec.GroupIDLen:
		return usagef("-group-hall, -group-origin (72 hex characters) and -group-id (32 hex characters) are required")
	case *size < vrec.MinSizeLimit || *size > vrec.MaxSizeLimit:
		return usagef("-size-limit is %d to %d", vrec.MinSizeLimit, vrec.MaxSizeLimit)
	case *period < time.Second || *period/time.Second > vrec.MaxPeriod:
		return usagef("-period is a second or more")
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
	as := c.fs.Uint64("as", 0, "the member's private AS number, for origin validation at stock routers (0 = none)")
	if err := c.parse(args); err != nil {
		return err
	}
	a := grantArgs{Role: *role, AS: *as}
	var err error
	if a.Member, err = parseKey(*member, "-member"); err != nil {
		return usagef("%v", err)
	}
	if a.Prefixes, err = parsePrefixes(prefixes, true); err != nil {
		return usagef("%v", err)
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
	c.fs.Var(&locators, "locator", "an outer address the gateway is reached at, as ADDRESS:PORT or ADDRESS:PORT,PRIORITY,WEIGHT; give it once for each")
	c.fs.Var(&tags, "tag", "a tag; give it once for each")
	site := c.fs.String("site", "", "the site this gateway serves; gateways of one site share it")
	pref := c.fs.Uint("preference", vrec.DefaultPreference, "orders gateways for one prefix, highest first")
	originAS := c.fs.Uint64("origin-as", 0, "the AS the prefixes originate in (0 = none)")
	peer := c.fs.String("peer", "", "publish a peer network's imported prefixes, as a border gateway: the peer's TopicID or data topic")
	if err := c.parse(args); err != nil {
		return err
	}
	a := routeArgs{Site: *site, Preference: uint32(*pref), Tags: tags, OriginAS: *originAS} //nolint:gosec // refused by the encoder when too large
	var err error
	if a.Prefixes, err = parsePrefixes(prefixes, false); err != nil {
		return usagef("%v", err)
	}
	for _, s := range locators {
		l, err := parseLocator(s)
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
	name, peerNet, err := routeName(n, h, *peer)
	if err != nil {
		return err
	}
	a.Peer = peerNet
	exp, err := expiry(n.now, c.life)
	if err != nil {
		return usagef("%v", err)
	}
	return c.issue(ctx, n, h, view, name, func(seq uint64) (vrec.Record, error) {
		r, err := buildRoute(n.id, h.id, a, seq, exp)
		if err != nil || view == nil {
			return r, err
		}
		// The check a holder makes of a route's authority, against the
		// grants and peering records the hosts hold now.
		st := &vrec.State{Network: n.id, Owner: view.Owner, Now: n.now, Grants: map[vrec.Name]*vrec.Grant{}, Peerings: peeringsOf(view)}
		for _, g := range view.Grants() {
			st.Grants[vrec.Name{Network: n.id, Kind: vrec.KindGrant, Subject: g.Member}] = g
		}
		if aerr := vrec.Authorized(r, st); aerr != nil {
			switch {
			case view.Held(vrec.Name{Network: n.id, Kind: vrec.KindGrant, Subject: h.id}) == nil:
				say(c.stderr, "bvpc: note: no host holds a grant to this gateway yet; a host defers the route until the owner's grant reaches it\n")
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
	var imports, borders multi
	c.fs.Var(&imports, "import", "a prefix of the peer this network accepts, as PREFIX or PREFIX,MAX; give it once for each")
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
	return c.issue(ctx, n, h, view, vrec.Name{Network: n.id, Kind: vrec.KindPeering, Peer: id}, func(seq uint64) (vrec.Record, error) {
		return buildPeering(n.id, id, imp, keys, own, seq, exp)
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
