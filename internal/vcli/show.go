package vcli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/lightwebinc/bcommon/postage"

	"github.com/lightwebinc/bvpc/vlook"
	"github.com/lightwebinc/bvpc/vrec"
)

func prefixText(ps []vrec.Prefix, withMax bool) string {
	out := make([]string, len(ps))
	for i, p := range ps {
		out[i] = p.String()
		if withMax {
			out[i] += fmt.Sprintf(" (to /%d)", p.MaxLen)
		}
	}
	sort.Strings(out)
	return strings.Join(out, ", ")
}

func roleText(r uint8) string {
	switch r {
	case vrec.RoleGateway:
		return "member"
	case vrec.RoleBorder:
		return "border"
	}
	return fmt.Sprintf("role %d", r)
}

// sorted are a view's names in a fixed order.
func sorted(v *vlook.View) []vrec.Name {
	names := make([]vrec.Name, 0, len(v.Names))
	for n := range v.Names {
		names = append(names, n)
	}
	sort.Slice(names, func(i, j int) bool { return seqKey(names[i]) < seqKey(names[j]) })
	return names
}

// describe writes one record of a view.
func describe(w io.Writer, k *vlook.Kept) {
	head := fmt.Sprintf("sequence %d, until %s", k.Held.Sequence, when(vrec.ExpiryOf(k.Record)))
	switch r := k.Record.(type) {
	case *vrec.Network:
		clearTopic := "sealed topic only"
		if r.ClearTopic {
			clearTopic = "clear topic allowed"
		}
		say(w, "  network record: %s\n    control topic %s\n    group %s %x %x\n    inner size limit %d, period %ds, %s, prefix derivation %d\n",
			head, r.ControlTopic, r.Group.Hall, r.Group.Origin, r.Group.ID, r.SizeLimit, r.Period, clearTopic, r.Derivation)
		if len(r.Space) > 0 {
			say(w, "    space %s\n", prefixText(r.Space, false))
		} else {
			say(w, "    no declared space: no Internet border\n")
		}
	case *vrec.Grant:
		as := "no AS number"
		if r.HasAS {
			as = fmt.Sprintf("AS %d", r.AS)
		}
		site := "no site"
		if len(r.Site) > 0 {
			site = fmt.Sprintf("site %q", r.Site)
		}
		say(w, "  grant to %x: %s, %s, %s, %s\n    %s\n", r.Member, roleText(r.Role), as, site, head, prefixText(r.Prefixes, true))
	case *vrec.Route:
		at := locatorText(r.Locators)
		by := "by its grant"
		if k.Name.Authority == vrec.EvidencePeering {
			by = fmt.Sprintf("for peer %x", k.Name.Peer)
		}
		say(w, "  route of %x %s: site %q, preference %d, %s\n    %s at %s\n", r.Gateway, by, r.Site, r.Preference, head,
			prefixText(r.Prefixes, false), strings.Join(at, ", "))
	case *vrec.Peering:
		bs := make([]string, len(r.Borders))
		for i, b := range r.Borders {
			bs[i] = fmt.Sprintf("%x", b)
		}
		exports := "nothing: the peer reaches no prefix of this network"
		if len(r.Export) > 0 {
			exports = prefixText(r.Export, true)
		}
		say(w, "  peering with %x: %s\n    imports %s\n    exports %s\n    borders %s\n", r.Peer, head, prefixText(r.Import, true), exports, strings.Join(bs, ", "))
	case *vrec.Transit:
		rels := make([]string, len(r.Relations))
		for i, rel := range r.Relations {
			switch rel {
			case vrec.RelationCustomer:
				rels[i] = "customer"
			case vrec.RelationPeer:
				rels[i] = "peer"
			default:
				rels[i] = fmt.Sprintf("relation %d", rel)
			}
		}
		as := "no AS number"
		if r.HasAS {
			as = fmt.Sprintf("AS %d by evidence kind %d (%d bytes)", r.AS, r.Evidence, len(r.EvidenceData))
		}
		say(w, "  transit record of %x: %s\n    offers %s, %s\n    at %s\n    endpoint %q, door terms %d bytes\n", r.Station, head,
			strings.Join(rels, ", "), as, strings.Join(locatorText(r.Locators), ", "), r.Terms.Endpoint, len(r.Terms.Door))
	}
}

// locatorText is each locator as a person reads it.
func locatorText(ls []vrec.Locator) []string {
	at := make([]string, len(ls))
	for i, l := range ls {
		at[i] = fmt.Sprintf("%s (priority %d, weight %d)", l.Addr, l.Priority, l.Weight)
		if l.HasVia() {
			at[i] = fmt.Sprintf("%s (priority %d, weight %d, via %x)", l.Addr, l.Priority, l.Weight, l.Via)
		}
	}
	return at
}

// differences lists, for each host, the names it lacks or holds at a lower
// sequence than the highest any host gave.
func differences(all *vlook.View, each map[string]*vlook.View, hosts []string) []string {
	var out []string
	for _, base := range hosts {
		v := each[base]
		if v == nil {
			continue
		}
		for _, n := range sorted(all) {
			want := all.Names[n].Held.Sequence
			switch got := v.Names[n]; {
			case got == nil:
				out = append(out, fmt.Sprintf("%s lacks the %s (sequence %d)", base, nameText(n), want))
			case got.Held.Sequence < want:
				out = append(out, fmt.Sprintf("%s holds the %s at sequence %d, another host at %d", base, nameText(n), got.Held.Sequence, want))
			}
		}
	}
	return out
}

func showCmd(ctx context.Context, c *cmd, args []string) error {
	c.network()
	if err := c.parse(args); err != nil {
		return err
	}
	n, err := c.open(ctx, true)
	if err != nil {
		return usagef("%v", err)
	}
	all, err := n.view(ctx, n.hosts)
	if err != nil {
		return err
	}
	w := c.stdout
	say(w, "network %s\n  id %x, owner %x, carried as %s\n", n.topic, n.id, all.Owner, vrec.CarryName(n.id))
	sections := map[string][]*vlook.Kept{}
	for _, name := range sorted(all) {
		k := all.Names[name]
		switch {
		case k.Withdrawn && vrec.ExpiryOf(k.Record) <= 1:
			sections["withdrawn"] = append(sections["withdrawn"], k)
		case k.Withdrawn || !vrec.Live(k.Record, all.At):
			sections["expired"] = append(sections["expired"], k)
		case k.Waiting:
			sections["waiting"] = append(sections["waiting"], k)
		default:
			sections["force"] = append(sections["force"], k)
		}
	}
	say(w, "in force (%d):\n", len(sections["force"]))
	for _, k := range sections["force"] {
		describe(w, k)
	}
	say(w, "routes waiting for their authority (%d):\n", len(sections["waiting"]))
	for _, k := range sections["waiting"] {
		describe(w, k)
	}
	for _, s := range []string{"withdrawn", "expired"} {
		say(w, "%s (%d):\n", s, len(sections[s]))
		for _, k := range sections[s] {
			say(w, "  %s, sequence %d\n", nameText(k.Name), k.Held.Sequence)
		}
	}
	say(w, "hosts (%d):\n", len(n.hosts))
	each := map[string]*vlook.View{}
	for _, rep := range all.Hosts {
		if rep.Err != nil && !rep.Incomplete {
			say(w, "  %s: no answer: %v\n", rep.Base, rep.Err)
			continue
		}
		if rep.Incomplete {
			say(w, "  %s: INCOMPLETE, its answer stopped early (%v); what it gave before that counts\n", rep.Base, rep.Err)
		}
		say(w, "  %s: %d records", rep.Base, rep.Records)
		if v, err := n.view(ctx, []string{rep.Base}); err == nil {
			each[rep.Base] = v
			// Asked alone, a host's own refusals show: asked after
			// another, a record it is behind on is refused as lower.
			for _, r := range refusals(v.Hosts[0].Refused) {
				say(w, ", %s", r)
			}
		}
		say(w, "\n")
	}
	say(w, "conflicts (%d):\n", len(all.Conflicts))
	for _, cf := range all.Conflicts {
		say(w, "  %s, sequence %d: %s answers another record (%x) than the one kept (%x); only the signer can have signed both\n",
			nameText(cf.Name), cf.Sequence, cf.Host, cf.Other[:8], cf.Kept[:8])
	}
	diff := differences(all, each, n.hosts)
	say(w, "differences between hosts (%d):\n", len(diff))
	for _, d := range diff {
		say(w, "  %s\n", d)
	}
	return nil
}

func refusals(m map[string]int) []string {
	var out []string
	for reason, k := range m {
		out = append(out, fmt.Sprintf("%d refused as %s", k, reason))
	}
	sort.Strings(out)
	return out
}

// holder is what a gateway keeps as it takes records one after another.
type holder struct {
	held     map[vrec.Name]vrec.Held
	grants   map[vrec.Name]*vrec.Grant
	peerings map[vrec.Name]*vrec.Peering
}

func newHolder(v *vlook.View) *holder {
	h := &holder{held: map[vrec.Name]vrec.Held{}, grants: map[vrec.Name]*vrec.Grant{}, peerings: map[vrec.Name]*vrec.Peering{}}
	if v == nil {
		return h
	}
	for n, k := range v.Names {
		h.held[n] = k.Held
		if k.Withdrawn {
			continue
		}
		switch r := k.Record.(type) {
		case *vrec.Grant:
			h.grants[n] = r
		case *vrec.Peering:
			h.peerings[n] = r
		}
	}
	return h
}

func (h *holder) take(c *vrec.Carried) {
	h.held[c.Name] = c.Held
	if c.Decision == vrec.Withdraw {
		delete(h.grants, c.Name)
		delete(h.peerings, c.Name)
		return
	}
	switch r := c.Record.(type) {
	case *vrec.Grant:
		h.grants[c.Name] = r
	case *vrec.Peering:
		h.peerings[c.Name] = r
	}
}

func verifyCmd(ctx context.Context, c *cmd, args []string) error {
	c.network()
	var files multi
	c.fs.Var(&files, "in", "a record's carrier to check, a file of bytes or hex; give it once for each, in the order a holder would receive them")
	if err := c.parse(args); err != nil {
		return err
	}
	n, err := c.open(ctx, false)
	if err != nil {
		return usagef("%v", err)
	}
	if n.owner == nil {
		return usagef("-topic-proof and -headers are required: a record is checked against headers")
	}
	if len(files) == 0 && len(n.hosts) == 0 {
		return usagef("name a carrier with -in, or a -host whose answers to check")
	}
	bad := 0
	var view *vlook.View
	if len(n.hosts) > 0 {
		// Each host alone, so that a record one host is behind on is not
		// counted against it as a refusal.
		each := map[string]*vlook.View{}
		for _, base := range n.hosts {
			v, err := n.view(ctx, []string{base})
			if err != nil {
				say(c.stdout, "refused %s: no answer: %v\n", base, err)
				bad++
				continue
			}
			each[base] = v
			rep := v.Hosts[0]
			if rep.Incomplete {
				say(c.stdout, "refused %s: its answer stopped early: %v\n", base, rep.Err)
				bad++
				continue
			}
			k := 0
			for _, r := range rep.Refused {
				k += r
			}
			if k > 0 {
				say(c.stdout, "refused %s: %d of %d records: %s\n", base, k, rep.Records, strings.Join(refusals(rep.Refused), ", "))
				bad++
				continue
			}
			say(c.stdout, "good %s: %d records, each checked against headers and the owner %x\n", base, rep.Records, v.Owner)
		}
		if view, err = n.view(ctx, n.hosts); err != nil {
			return err
		}
		// Hosts against each other: two records under one sequence, and a
		// host that lacks what another holds.
		for _, cf := range view.Conflicts {
			say(c.stdout, "conflict %s: the %s at sequence %d is another record (%x) than the one another host answers (%x)\n",
				cf.Host, nameText(cf.Name), cf.Sequence, cf.Other[:8], cf.Kept[:8])
			bad++
		}
		for _, d := range differences(view, each, n.hosts) {
			say(c.stdout, "behind %s\n", d)
			bad++
		}
	}
	h := newHolder(view)
	ver := &postage.Verifier{Headers: n.headers, Policy: postage.Policy{MinValue: 1}, MaxBytes: vrec.MaxProof}
	for _, path := range files {
		proof, err := readBinary(path)
		if err != nil {
			return err
		}
		st := &vrec.State{Network: n.id, Owner: *n.owner, Now: n.now, Grants: h.grants, Peerings: h.peerings,
			Held: func(name vrec.Name) *vrec.Held {
				if held, ok := h.held[name]; ok {
					return &held
				}
				return nil
			}}
		got, err := vrec.CheckCarrier(ctx, ver, proof, st)
		if err != nil {
			reason := vrec.Reason(err)
			if reason == "" {
				reason = "error"
			}
			var r *vrec.Refusal
			if errors.As(err, &r) && r.NotYet {
				reason += " (not yet: time or another record may lift it)"
			}
			say(c.stdout, "refused %s: %s: %v\n", path, reason, err)
			bad++
			continue
		}
		h.take(got)
		note := ""
		if got.Waiting {
			note = ", waiting for its authority"
		}
		say(c.stdout, "good %s: %s, sequence %d, until %s: %s%s\n", path, nameText(got.Name), got.Held.Sequence,
			when(vrec.ExpiryOf(got.Record)), got.Decision, note)
	}
	if bad > 0 {
		return fmt.Errorf("%d refused", bad)
	}
	return nil
}

func exportStatic(ctx context.Context, c *cmd, args []string) error {
	c.network()
	c.fs.StringVar(&c.home, "home", "", "the owner's home: the owner signs the file (required)")
	c.fs.StringVar(&c.out, "out", "", "where the static file is written (required)")
	c.fs.DurationVar(&c.life, "lifetime", ownerLife, "how long the file lives")
	c.fs.Uint64Var(&c.seq, "sequence", 0, "the file's sequence (0 = one above the last this home signed)")
	c.fs.BoolVar(&c.partial, "partial", false, partialUsage)
	if err := c.parse(args); err != nil {
		return err
	}
	if c.out == "" {
		return usagef("-home and -out are required")
	}
	n, err := c.open(ctx, true)
	if err != nil {
		return usagef("%v", err)
	}
	h, err := openHome(c.home, false)
	if err != nil {
		return err
	}
	defer h.Close()
	if h.id != *n.owner {
		return fmt.Errorf("this home's identity %x is not the network's owner %x: a gateway takes a static file only from the owner", h.id, *n.owner)
	}
	view, err := c.exportView(ctx, n)
	if err != nil {
		return err
	}
	// The hosts are behind what this owner signed: a grant it issued or
	// withdrawn is not what they answer.
	shown := map[string]uint64{}
	for name, k := range view.Names {
		shown[seqKey(name)] = k.Held.Sequence
	}
	grants := fmt.Sprintf("%x/%d/", n.id[:], vrec.KindGrant)
	for key, seq := range h.st.Sequences {
		if strings.HasPrefix(key, grants) && seq > shown[key] {
			return fmt.Errorf("this home signed sequence %d for the grant to %s and the hosts hold %d: the hosts are behind what the owner signed, and a file from them would bring back older grants. Send the newer record to the hosts first",
				seq, strings.Split(key, "/")[2], shown[key])
		}
	}
	exp, err := expiry(n.now, c.life)
	if err != nil {
		return usagef("%v", err)
	}
	if c.seq >= maxSequence {
		return usagef("-sequence is below %d (2^62)", uint64(maxSequence))
	}
	seq := c.seq
	if seq == 0 {
		seq = h.st.Sequences[tableKey(n.id)] + 1
	}
	t, left := staticTable(n.id, view.Grants(), view.Routes(), seq, uint64(n.now.Unix()), exp) //nolint:gosec // after 1970
	for _, l := range left {
		say(c.stderr, "bvpc: left out: %s\n", l)
	}
	file, err := vrec.SignTable(ctx, h.w, originator, t)
	if err != nil {
		return err
	}
	// The file first, whole or not at all; the sequence only once it is in
	// place.
	if err := writeAtomic(c.out, file, 0o644); err != nil {
		return err
	}
	if err := h.keepSequence(tableKey(n.id), seq); err != nil {
		return err
	}
	say(c.stdout, "signed by the owner %x: sequence %d, %d grants, %d routes, %d bytes, until %s\n", h.id, seq, len(t.Grants), len(t.Routes), len(file), when(exp))
	return nil
}

func exportAssertions(ctx context.Context, c *cmd, args []string) error {
	c.network()
	c.fs.StringVar(&c.out, "out", "", "where the RFC 8416 file is written (default: standard output)")
	c.fs.BoolVar(&c.partial, "partial", false, partialUsage)
	if err := c.parse(args); err != nil {
		return err
	}
	n, err := c.open(ctx, true)
	if err != nil {
		return usagef("%v", err)
	}
	view, err := c.exportView(ctx, n)
	if err != nil {
		return err
	}
	file, skipped, err := assertions(n.id, view.Grants())
	if err != nil {
		return err
	}
	for _, s := range skipped {
		say(c.stderr, "bvpc: not exported: %s\n", s)
	}
	var check any
	if err := json.Unmarshal(file, &check); err != nil {
		return errors.New("the file written is not JSON")
	}
	if c.out == "" {
		_, err = c.stdout.Write(file)
		return err
	}
	return writeAtomic(c.out, file, 0o644)
}

const partialUsage = "export from a view that is not whole: one host only, a host with an error or an incomplete answer, or a conflict between hosts"

// unwhole lists what keeps a view from being every host's whole answer.
func unwhole(v *vlook.View) []string {
	var out []string
	for _, rep := range v.Hosts {
		switch {
		case rep.Incomplete:
			out = append(out, fmt.Sprintf("%s gave an incomplete answer: %v", rep.Base, rep.Err))
		case rep.Err != nil:
			out = append(out, fmt.Sprintf("%s did not answer: %v", rep.Base, rep.Err))
		}
	}
	for _, cf := range v.Conflicts {
		out = append(out, fmt.Sprintf("%s answers another record for the %s at sequence %d than another host", cf.Host, nameText(cf.Name), cf.Sequence))
	}
	return out
}

// exportView is the view an export is made from. A file made from part of
// the records, or from older ones, grants what the owner withdrew: so the
// view must be whole, from at least two hosts, unless -partial says
// otherwise.
func (c *cmd) exportView(ctx context.Context, n *net) (*vlook.View, error) {
	if len(n.hosts) < 2 && !c.partial {
		return nil, usagef("an export asks at least two hosts, so that one host that is behind does not decide the file: name a second -host, or -partial")
	}
	view, err := n.view(ctx, n.hosts)
	if err != nil {
		return nil, err
	}
	problems := unwhole(view)
	if len(n.hosts) < 2 {
		problems = append(problems, "only one host was asked")
	}
	if len(problems) > 0 && !c.partial {
		return nil, fmt.Errorf("nothing is exported, the view is not whole: %s (-partial exports anyway)", strings.Join(problems, "; "))
	}
	for _, p := range problems {
		say(c.stderr, "bvpc: WARNING: exporting from a partial view: %s\n", p)
	}
	return view, nil
}
