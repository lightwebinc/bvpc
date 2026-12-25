package vcli

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/lightwebinc/bvpc/vrec"
)

// The lifetimes a record is given when its signer names none: a day for
// what the owner signs, an hour for a gateway's route record. A record is
// issued again at half its life.
const (
	ownerLife = 24 * time.Hour
	routeLife = time.Hour
)

// withdrawnAt is the expiry of a withdrawal: a time long past on every
// clock, so no holder takes the record as live.
const withdrawnAt = 1

// multi is a flag given more than once.
type multi []string

func (m *multi) String() string     { return strings.Join(*m, " ") }
func (m *multi) Set(s string) error { *m = append(*m, s); return nil }

func parseKey(s, what string) ([33]byte, error) {
	var k [33]byte
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != len(k) {
		return k, fmt.Errorf("%s is not a key of 66 hex characters", what)
	}
	copy(k[:], b)
	return k, nil
}

func parseID(s, what string) ([32]byte, error) {
	var id [32]byte
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != len(id) {
		return id, fmt.Errorf("%s is not 64 hex characters", what)
	}
	copy(id[:], b)
	return id, nil
}

// parsePrefix reads "PREFIX" or, where a maximum length is read,
// "PREFIX,MAX". A prefix given without one takes its own length.
func parsePrefix(s string, withMax bool) (vrec.Prefix, error) {
	text, maxText, has := strings.Cut(s, ",")
	p, err := netip.ParsePrefix(text)
	if err != nil {
		return vrec.Prefix{}, fmt.Errorf("prefix %q: %w", s, err)
	}
	if p.Masked() != p {
		return vrec.Prefix{}, fmt.Errorf("prefix %q has bits set beyond its length: write %v", s, p.Masked())
	}
	out := vrec.Prefix{Prefix: p}
	switch {
	case has && !withMax:
		return out, fmt.Errorf("prefix %q: a route's prefix takes no maximum length", s)
	case has:
		if out.MaxLen, err = strconv.Atoi(maxText); err != nil {
			return out, fmt.Errorf("prefix %q: the maximum length is not a number", s)
		}
	case withMax:
		out.MaxLen = p.Bits()
	}
	return out, nil
}

func parsePrefixes(in []string, withMax bool) ([]vrec.Prefix, error) {
	if len(in) == 0 {
		return nil, errors.New("at least one prefix is required")
	}
	out := make([]vrec.Prefix, 0, len(in))
	for _, s := range in {
		p, err := parsePrefix(s, withMax)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}

// parseLocator reads "ADDRESS:PORT", "ADDRESS:PORT,PRIORITY,WEIGHT" or,
// where via is read, "ADDRESS:PORT,PRIORITY,WEIGHT,VIA": a via locator, the
// gateway reached through the transit station of key VIA at the station's
// address. A locator given without them takes priority 1 and weight 1.
func parseLocator(s string, via bool) (vrec.Locator, error) {
	f := strings.Split(s, ",")
	l := vrec.Locator{Priority: 1, Weight: 1, Transport: vrec.TransportLink}
	var err error
	if l.Addr, err = netip.ParseAddrPort(f[0]); err != nil {
		return l, fmt.Errorf("locator %q: %w", s, err)
	}
	switch {
	case len(f) == 4 && !via:
		return l, fmt.Errorf("locator %q: a transit station's locator goes through no other station", s)
	case len(f) == 4:
		if l.Via, err = parseKey(f[3], "the via key"); err != nil {
			return l, fmt.Errorf("locator %q: %w", s, err)
		}
	case len(f) != 1 && len(f) != 3 && via:
		return l, fmt.Errorf("locator %q: ADDRESS:PORT, ADDRESS:PORT,PRIORITY,WEIGHT or ADDRESS:PORT,PRIORITY,WEIGHT,VIA", s)
	case len(f) != 1 && len(f) != 3:
		return l, fmt.Errorf("locator %q: ADDRESS:PORT or ADDRESS:PORT,PRIORITY,WEIGHT", s)
	}
	if len(f) >= 3 {
		p, perr := strconv.ParseUint(f[1], 10, 8)
		w, werr := strconv.ParseUint(f[2], 10, 8)
		if perr != nil || werr != nil {
			return l, fmt.Errorf("locator %q: priority and weight are 0 to 255", s)
		}
		l.Priority, l.Weight = uint8(p), uint8(w)
	}
	return l, nil
}

// expiry is the expiry of a record issued at now for life.
func expiry(now time.Time, life time.Duration) (uint64, error) {
	if life < time.Second {
		return 0, errors.New("a lifetime is at least a second")
	}
	return uint64(now.Add(life).Unix()), nil //nolint:gosec // after 1970
}

// privateAS reports whether an AS number is one a site may choose for
// itself (RFC 6996).
func privateAS(as uint32) bool {
	return (as >= 64512 && as <= 65534) || (as >= 4200000000 && as <= 4294967294)
}

// grantArgs is what the owner says of one member.
type grantArgs struct {
	Member   [33]byte
	Prefixes []vrec.Prefix
	// Role is "member" or "border".
	Role string
	// AS is the member's AS number; zero is none.
	AS uint64
	// Site is the site the member's gateway belongs to; empty is none.
	Site string
	// EvidenceKind is 1 (the owner's word, the default), 2 (a binding and
	// its RSC, in Evidence) or 3 (origin validation).
	EvidenceKind uint8
	Evidence     []byte
	// Internet marks the member's gateway as the network's Internet
	// border.
	Internet bool
}

// buildGrant is the owner's grant to one member.
func buildGrant(network [32]byte, a grantArgs, seq, exp uint64) (*vrec.Grant, error) {
	g := &vrec.Grant{Network: network, Member: a.Member, Prefixes: a.Prefixes, Evidence: vrec.EvidenceGrant, Site: []byte(a.Site), Internet: a.Internet, Expiry: exp, Sequence: seq}
	switch a.EvidenceKind {
	case 0, vrec.EvidenceGrant:
		if len(a.Evidence) != 0 {
			return nil, errors.New("evidence bytes go with evidence kind 2")
		}
	case vrec.EvidenceAttestation, vrec.EvidenceOrigin:
		if a.AS == 0 || a.AS > 1<<32-1 {
			return nil, fmt.Errorf("evidence kind %d needs an AS number", a.EvidenceKind)
		}
		if (a.EvidenceKind == vrec.EvidenceAttestation) != (len(a.Evidence) != 0) {
			return nil, errors.New("evidence kind 2 needs evidence bytes, kind 3 takes none")
		}
		g.Evidence, g.EvidenceData = a.EvidenceKind, a.Evidence
		g.AS, g.HasAS = uint32(a.AS), true
	default:
		return nil, fmt.Errorf("evidence kind %d: 1, 2 or 3", a.EvidenceKind)
	}
	switch a.Role {
	case "member", "":
		g.Role = vrec.RoleGateway
	case "border":
		g.Role = vrec.RoleBorder
	default:
		return nil, fmt.Errorf("role %q: member or border", a.Role)
	}
	if a.AS != 0 && !g.HasAS {
		if a.AS > 1<<32-1 || !privateAS(uint32(a.AS)) {
			return nil, fmt.Errorf("AS number %d is not a private one (64512 to 65534, 4200000000 to 4294967294)", a.AS)
		}
		g.AS, g.HasAS = uint32(a.AS), true
	}
	if _, err := g.Encode(); err != nil {
		return nil, err
	}
	return g, nil
}

// routeArgs is what a gateway says of its own prefixes.
type routeArgs struct {
	Prefixes   []vrec.Prefix
	Locators   []vrec.Locator
	Site       string
	Preference uint32
	Tags       []string
	// OriginAS is the AS the prefixes originate in; zero is none.
	OriginAS uint64
	// Peer, when set, makes the route one by peering: the prefixes are the
	// peer network's, and the gateway is a border gateway.
	Peer *[32]byte
}

// buildRoute is a gateway's route record, by its grant or by peering.
func buildRoute(network [32]byte, gateway [33]byte, a routeArgs, seq, exp uint64) (*vrec.Route, error) {
	r := &vrec.Route{Network: network, Gateway: gateway, Prefixes: a.Prefixes, Locators: a.Locators, Site: []byte(a.Site),
		Preference: a.Preference, Authority: []vrec.Authority{{Kind: vrec.EvidenceGrant}}, Expiry: exp, Sequence: seq}
	if len(a.Locators) == 0 {
		return nil, errors.New("at least one locator is required")
	}
	if a.Peer != nil {
		r.Authority = []vrec.Authority{{Kind: vrec.EvidencePeering, Evidence: a.Peer[:]}}
	}
	if a.OriginAS != 0 {
		if a.OriginAS > 1<<32-1 {
			return nil, fmt.Errorf("origin AS %d is out of range", a.OriginAS)
		}
		r.OriginAS, r.HasOriginAS = uint32(a.OriginAS), true
	}
	for _, t := range a.Tags {
		r.Tags = append(r.Tags, []byte(t))
	}
	if _, err := vrec.NameOf(r); err != nil {
		return nil, err
	}
	if _, err := r.Encode(); err != nil {
		return nil, err
	}
	return r, nil
}

// transitArgs is what a transit station says of itself.
type transitArgs struct {
	Locators []vrec.Locator
	// Relations are "customer" and "peer".
	Relations []string
	Door      []byte
	Endpoint  string
	// AS is the station's AS number; zero is none. EvidenceKind and
	// Evidence go with it.
	AS           uint64
	EvidenceKind uint64
	Evidence     []byte
}

// buildTransit is a transit station's record under its operator's topic.
func buildTransit(topic [32]byte, station [33]byte, a transitArgs, seq, exp uint64) (*vrec.Transit, error) {
	if len(a.Locators) == 0 {
		return nil, errors.New("at least one locator is required")
	}
	t := &vrec.Transit{Topic: topic, Station: station, Locators: a.Locators,
		Terms: vrec.Terms{Door: a.Door, Endpoint: a.Endpoint}, Expiry: exp, Sequence: seq}
	rels := a.Relations
	if len(rels) == 0 {
		rels = []string{"customer"}
	}
	for _, r := range rels {
		switch r {
		case "customer":
			t.Relations = append(t.Relations, vrec.RelationCustomer)
		case "peer":
			t.Relations = append(t.Relations, vrec.RelationPeer)
		default:
			return nil, fmt.Errorf("relation %q: customer or peer", r)
		}
	}
	switch {
	case a.AS == 0 && (a.EvidenceKind != 0 || len(a.Evidence) != 0):
		return nil, errors.New("evidence goes with an AS number")
	case a.AS > 1<<32-1:
		return nil, fmt.Errorf("AS number %d is out of range", a.AS)
	case a.AS != 0 && a.EvidenceKind != uint64(vrec.EvidenceAttestation) && a.EvidenceKind != uint64(vrec.EvidenceOrigin):
		return nil, fmt.Errorf("an AS number needs evidence of kind %d (a registry attestation) or %d (a route origin authorization)", vrec.EvidenceAttestation, vrec.EvidenceOrigin)
	case a.AS != 0:
		t.AS, t.HasAS, t.Evidence, t.EvidenceData = uint32(a.AS), true, uint8(a.EvidenceKind), a.Evidence
	}
	if _, err := t.Encode(); err != nil {
		return nil, err
	}
	return t, nil
}

// errClash is a peering refused because the prefixes clash.
var errClash = errors.New("peering refused: the prefixes clash")

// buildPeering is the owner's peering record with another network: the
// peer's prefixes this network accepts (imports) and its own prefixes it
// opens to the peer (exports; none opens nothing). It is refused when a
// prefix of the import list overlaps a prefix this network has granted to
// a member, or one it exports: two networks whose prefixes clash do not
// peer. own are this network's grants in force.
func buildPeering(network, peer [32]byte, imports, exports []vrec.Prefix, borders [][33]byte, own []*vrec.Grant, seq, exp uint64) (*vrec.Peering, error) {
	if peer == network {
		return nil, errors.New("a network does not peer with itself")
	}
	var clash []string
	for _, ep := range exports {
		for _, ip := range imports {
			if ep.Overlaps(ip.Prefix) {
				clash = append(clash, fmt.Sprintf("%v of the import list overlaps %v of the export list", ip.Prefix, ep.Prefix))
			}
		}
	}
	for _, g := range own {
		for _, gp := range g.Prefixes {
			for _, ip := range imports {
				if gp.Overlaps(ip.Prefix) {
					clash = append(clash, fmt.Sprintf("%v of the import list overlaps %v granted to %x", ip.Prefix, gp.Prefix, g.Member[:8]))
				}
			}
		}
	}
	if len(clash) > 0 {
		sort.Strings(clash)
		return nil, fmt.Errorf("%w: %s", errClash, strings.Join(clash, "; "))
	}
	p := &vrec.Peering{Network: network, Peer: peer, Import: imports, Export: exports, Borders: borders, Expiry: exp, Sequence: seq}
	if _, err := p.Encode(); err != nil {
		return nil, err
	}
	return p, nil
}

// withdrawal is the record that withdraws another's name: the same record
// under a higher sequence, with an expiry that has already passed.
func withdrawal(r vrec.Record, seq uint64) (vrec.Record, error) {
	switch v := r.(type) {
	case *vrec.Grant:
		c := *v
		c.Sequence, c.Expiry = seq, withdrawnAt
		return &c, nil
	case *vrec.Route:
		c := *v
		c.Sequence, c.Expiry = seq, withdrawnAt
		return &c, nil
	case *vrec.Peering:
		c := *v
		c.Sequence, c.Expiry = seq, withdrawnAt
		return &c, nil
	case *vrec.Network:
		c := *v
		c.Sequence, c.Expiry = seq, withdrawnAt
		return &c, nil
	case *vrec.Transit:
		c := *v
		c.Sequence, c.Expiry = seq, withdrawnAt
		return &c, nil
	}
	return nil, errors.New("no record to withdraw")
}

func kindName(k uint8) string {
	switch k {
	case vrec.KindGrant:
		return "grant"
	case vrec.KindRoute:
		return "route"
	case vrec.KindNetwork:
		return "network"
	case vrec.KindPeering:
		return "peering"
	case vrec.KindTransit:
		return "transit"
	}
	return fmt.Sprintf("kind %d", k)
}

// nameText is a name as a person reads it.
func nameText(n vrec.Name) string {
	switch n.Kind {
	case vrec.KindGrant:
		return fmt.Sprintf("grant to %x", n.Subject)
	case vrec.KindRoute:
		if n.Authority == vrec.EvidencePeering {
			return fmt.Sprintf("route of %x for peer %x", n.Subject, n.Peer)
		}
		return fmt.Sprintf("route of %x", n.Subject)
	case vrec.KindPeering:
		return fmt.Sprintf("peering with %x", n.Peer)
	case vrec.KindTransit:
		return fmt.Sprintf("transit record of %x", n.Subject)
	}
	return "network record"
}

func when(u uint64) string {
	return time.Unix(int64(min(u, 1<<62)), 0).UTC().Format(time.RFC3339) //nolint:gosec // bounded
}

// importClash refuses a grant of a prefix that overlaps a prefix this
// network imports from a peer: the clash a peering is refused for, met
// from the grant's side. peerings are this network's peering records in
// force.
func importClash(prefixes []vrec.Prefix, peerings []*vrec.Peering) error {
	var clash []string
	for _, p := range peerings {
		for _, ip := range p.Import {
			for _, gp := range prefixes {
				if gp.Overlaps(ip.Prefix) {
					clash = append(clash, fmt.Sprintf("%v overlaps %v imported from peer %x", gp.Prefix, ip.Prefix, p.Peer[:8]))
				}
			}
		}
	}
	if len(clash) == 0 {
		return nil
	}
	sort.Strings(clash)
	return fmt.Errorf("grant refused: the prefixes clash: %s", strings.Join(clash, "; "))
}

// ungranted lists the prefixes of an export list that lie inside no prefix
// this network has granted: the owner opens to a peer what no member of
// its own may publish. own are this network's grants in force.
func ungranted(exports []vrec.Prefix, own []*vrec.Grant) []string {
	var out []string
	for _, ep := range exports {
		inside := false
		for _, g := range own {
			for _, gp := range g.Prefixes {
				inside = inside || (gp.Addr().BitLen() == ep.Addr().BitLen() && gp.Bits() <= ep.Bits() && gp.Contains(ep.Addr()))
			}
		}
		if !inside {
			out = append(out, ep.String())
		}
	}
	sort.Strings(out)
	return out
}
