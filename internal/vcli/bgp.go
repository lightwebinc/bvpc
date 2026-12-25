package vcli

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/lightwebinc/bvpc/evidence"
	"github.com/lightwebinc/bvpc/vrec"
)

// neverExported is address space a border never announces, whatever a
// grant says: unique local space, which holds every network's derived
// prefix (RFC 4193 section 4.1: a border to an ISP "must filter out any
// Local IPv6 address prefixes"), link-local and multicast space.
var neverExported = []netip.Prefix{
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("ff00::/8"),
}

func neverSpace(p netip.Prefix) (netip.Prefix, bool) {
	for _, n := range neverExported {
		if n.Overlaps(p) {
			return n, true
		}
	}
	return netip.Prefix{}, false
}

// bgpPlan is what a border may announce: the prefixes, and why every
// other grant or prefix is left out.
type bgpPlan struct {
	Prefixes []netip.Prefix
	Left     []string
}

// planBGP picks the prefixes a border in AS as may export from a
// network's grants in force: each prefix of a grant by evidence kind 2
// whose AS number is the border's and whose evidence the checker
// accepts (verify), outside the space never exported. With members, only those
// members' grants are read. Kind 1 and kind 3 grants are never exported:
// the owner's word, or origin validation alone, does not show that the
// grant's key speaks for the AS number.
func planBGP(verify func(*vrec.Grant) error, grants []*vrec.Grant, as uint32, members map[[33]byte]bool) bgpPlan {
	var p bgpPlan
	seen := map[netip.Prefix]bool{}
	for _, g := range grants {
		id := fmt.Sprintf("grant to %x (sequence %d)", g.Member, g.Sequence)
		switch {
		case len(members) > 0 && !members[g.Member]:
			continue
		case g.Evidence != vrec.EvidenceAttestation:
			p.Left = append(p.Left, fmt.Sprintf("%s is by evidence kind %d: a border exports by kind 2 only", id, g.Evidence))
			continue
		case !g.HasAS || g.AS != as:
			p.Left = append(p.Left, fmt.Sprintf("%s binds AS %d, not the border's AS %d", id, g.AS, as))
			continue
		}
		if err := verify(g); err != nil {
			p.Left = append(p.Left, fmt.Sprintf("%s: evidence refused (%s): %v", id, evidence.Reason(err), err))
			continue
		}
		for _, x := range g.Prefixes {
			pf := x.Masked()
			if !pf.Addr().Is6() || pf.Addr().Is4In6() {
				p.Left = append(p.Left, fmt.Sprintf("%s: %s is not IPv6, never exported", id, pf))
				continue
			}
			if n, ok := neverSpace(pf); ok {
				p.Left = append(p.Left, fmt.Sprintf("%s: %s lies in %s, never exported", id, pf, n))
				continue
			}
			if !seen[pf] {
				seen[pf] = true
				p.Prefixes = append(p.Prefixes, pf)
			}
		}
	}
	sort.Slice(p.Prefixes, func(i, j int) bool {
		a, b := p.Prefixes[i], p.Prefixes[j]
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c < 0
		}
		return a.Bits() < b.Bits()
	})
	sort.Strings(p.Left)
	return p
}

// listName is an FRR prefix list name the export writes.
var listName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,62}$`)

// networkLine finds the networks an earlier export announced.
var networkLine = regexp.MustCompile(`^\s+network (\S+)\s*$`)

// frrExport writes the file vtysh applies (vtysh -f): the prefix list
// that gates what the border announces, rebuilt whole, and a network
// statement for each prefix. A network an earlier export announced and
// this one does not is removed. The list always exists and ends by
// denying everything, so a border whose export is empty announces
// nothing.
func frrExport(network [32]byte, as uint32, list string, p bgpPlan, previous []byte) []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "! bvpc export bgp: network %x, AS %d, %d prefix(es)\n", network, as, len(p.Prefixes))
	fmt.Fprintf(&b, "! apply with vtysh -f; the outbound route map of the upstream session matches prefix list %s\n", list)
	fmt.Fprintf(&b, "ipv6 prefix-list %s seq 4294967295 deny any\n", list)
	fmt.Fprintf(&b, "no ipv6 prefix-list %s\n", list)
	for i, x := range p.Prefixes {
		fmt.Fprintf(&b, "ipv6 prefix-list %s seq %d permit %s\n", list, (i+1)*10, x)
	}
	fmt.Fprintf(&b, "ipv6 prefix-list %s seq 4294967295 deny any\n", list)
	now := map[string]bool{}
	for _, x := range p.Prefixes {
		now[x.String()] = true
	}
	var gone []string
	sc := bufio.NewScanner(bytes.NewReader(previous))
	for sc.Scan() {
		if m := networkLine.FindStringSubmatch(sc.Text()); m != nil && !now[m[1]] {
			if _, err := netip.ParsePrefix(m[1]); err == nil {
				gone = append(gone, m[1])
			}
		}
	}
	fmt.Fprintf(&b, "router bgp %d\n address-family ipv6 unicast\n", as)
	for _, g := range gone {
		fmt.Fprintf(&b, "  no network %s\n", g)
	}
	for _, x := range p.Prefixes {
		fmt.Fprintf(&b, "  network %s\n", x)
	}
	b.WriteString(" exit-address-family\nexit\n")
	return b.Bytes()
}

// exportBGP writes a border's export: the prefixes its host's BGP daemon
// may announce, as an FRR configuration file.
func exportBGP(ctx context.Context, c *cmd, args []string) error {
	c.network()
	as := c.fs.Uint64("as", 0, "the border's AS number: only grants that bind it are exported (required)")
	var members multi
	c.fs.Var(&members, "member", "read only this member's grant; give it once for each (default: every grant)")
	list := c.fs.String("list", "bvpc-export", "the name of the FRR prefix list")
	c.fs.StringVar(&c.out, "out", "", "where the FRR file is written (required; an earlier file there names the networks to remove)")
	c.fs.BoolVar(&c.partial, "partial", false, partialUsage)
	var vf validatorFlags
	vf.register(c)
	if err := c.parse(args); err != nil {
		return err
	}
	if *as == 0 || *as > 1<<32-1 {
		return usagef("-as is 1 to 4294967295")
	}
	if !listName.MatchString(*list) {
		return usagef("-list is a letter, then letters, digits, '-' or '_', at most 63")
	}
	if c.out == "" {
		return usagef("-out is required")
	}
	ms := map[[33]byte]bool{}
	for _, m := range members {
		k, err := parseKey(m, "-member")
		if err != nil {
			return usagef("%v", err)
		}
		ms[k] = true
	}
	ck := vf.checker(vrec.EvidenceAttestation)
	if len(ck.Validators) == 0 {
		return usagef("name the validators (-routinator, -rpki-client): kind 2 evidence is checked before a prefix is exported")
	}
	if len(ck.Validators) == 1 {
		say(c.stderr, "bvpc: warning: one validator configured; a production checker asks both Routinator and rpki-client, and every one must accept\n")
	}
	n, err := c.open(ctx, true)
	if err != nil {
		return usagef("%v", err)
	}
	view, err := c.exportView(ctx, n)
	if err != nil {
		return err
	}
	verify := func(g *vrec.Grant) error { return ck.VerifyGrantContext(ctx, g, time.Now()) }
	p := planBGP(verify, view.Grants(), uint32(*as), ms) //nolint:gosec // bounded above
	for _, l := range p.Left {
		say(c.stderr, "bvpc: not exported: %s\n", l)
	}
	prev, err := os.ReadFile(c.out)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := writeAtomic(c.out, frrExport(n.id, uint32(*as), *list, p, prev), 0o644); err != nil { //nolint:gosec // bounded above
		return err
	}
	var ps []string
	for _, x := range p.Prefixes {
		ps = append(ps, x.String())
	}
	say(c.stdout, "%s: %d prefix(es) %s\n", c.out, len(ps), strings.Join(ps, " "))
	return nil
}
