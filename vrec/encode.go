package vrec

import (
	"bytes"
	"fmt"
	"net/netip"
	"sort"

	"github.com/lightwebinc/bcommon/cbor"
	"github.com/lightwebinc/bcommon/guard"
	"github.com/lightwebinc/bcommon/postage"
	"github.com/lightwebinc/bcommon/record"
)

func kv(k uint64, v cbor.Value) cbor.Pair { return cbor.Pair{Key: k, Val: v} }

func famOf(a netip.Addr) uint8 {
	if a.Is4() {
		return FamilyIPv4
	}
	return FamilyIPv6
}

func nonNil(b []byte) []byte {
	if b == nil {
		return []byte{}
	}
	return b
}

// withExtra adds the kept pairs, which must sit above last and below 64.
func withExtra(m, extra cbor.Map, last uint64) (cbor.Map, error) {
	if err := record.CheckExtra(extra, last, len(m)); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrField, err)
	}
	for _, p := range extra {
		if k, _ := p.Key.(uint64); k > MaxIgnorableKey {
			return nil, fmt.Errorf("%w: key %d", ErrCritical, k)
		}
	}
	return append(m, extra...), nil
}

// list encodes n elements and returns them in ascending order of their
// encodings, refusing a duplicate.
func list(n, maxN int, what string, at func(i int) (cbor.Value, error)) ([]cbor.Value, error) {
	if n > maxN {
		return nil, fmt.Errorf("%w: %d %s, at most %d", ErrField, n, what, maxN)
	}
	type el struct {
		v cbor.Value
		b []byte
	}
	els := make([]el, n)
	for i := range els {
		v, err := at(i)
		if err != nil {
			return nil, err
		}
		b, err := cbor.Encode(v)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrField, err)
		}
		els[i] = el{v, b}
	}
	sort.Slice(els, func(i, j int) bool { return bytes.Compare(els[i].b, els[j].b) < 0 })
	out := make([]cbor.Value, n)
	for i := range els {
		if i > 0 && bytes.Equal(els[i-1].b, els[i].b) {
			return nil, fmt.Errorf("%w: the same %s twice", ErrField, what)
		}
		out[i] = els[i].v
	}
	return out, nil
}

// value writes a prefix; withMax says whether it carries a maximum length.
func (p Prefix) value(withMax bool) (cbor.Value, error) {
	if !p.IsValid() || p.Addr().Is4In6() || p.Addr().Zone() != "" || p.Masked() != p.Prefix {
		return nil, fmt.Errorf("%w: %v is not a masked prefix", ErrField, p.Prefix)
	}
	m := cbor.Map{kv(1, uint64(famOf(p.Addr()))), kv(2, p.Addr().AsSlice()[:(p.Bits()+7)/8]), kv(3, uint64(p.Bits()))} //nolint:gosec // 0 to 128
	if withMax {
		if p.MaxLen < p.Bits() || p.MaxLen > p.Addr().BitLen() {
			return nil, fmt.Errorf("%w: maximum length %d of %v", ErrField, p.MaxLen, p.Prefix)
		}
		m = append(m, kv(4, uint64(p.MaxLen))) //nolint:gosec // bounded above
	} else if p.MaxLen != 0 {
		return nil, fmt.Errorf("%w: a route's prefix has no maximum length", ErrField)
	}
	return withExtra(m, p.Extra, 4)
}

func prefixList(ps []Prefix, withMax bool) ([]cbor.Value, error) {
	if len(ps) == 0 {
		return nil, fmt.Errorf("%w: no prefix", ErrField)
	}
	return list(len(ps), MaxPrefixes, "prefixes", func(i int) (cbor.Value, error) { return ps[i].value(withMax) })
}

func checkKey(k [33]byte, what string) error {
	if _, err := guard.ParsePubKey(k[:]); err != nil {
		return fmt.Errorf("%w: %s: %w", ErrField, what, err)
	}
	return nil
}

func encode(m cbor.Map) ([]byte, error) {
	b, err := record.Encode(m, nil, MaxBody)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrField, err)
	}
	return b, nil
}

// MinGrantBits6 and MinGrantBits4 are the shortest prefixes a grant gives:
// a grant of anything wider is refused when it is written and when it is
// read. A default route is never granted; it passes only by the Internet mark.
const (
	MinGrantBits6 = 16
	MinGrantBits4 = 8
)

// checkGrantPrefixes refuses a grant's default route and any prefix shorter
// than its family's minimum.
func checkGrantPrefixes(ps []Prefix) error {
	for _, p := range ps {
		minBits := MinGrantBits6
		if p.Addr().Is4() {
			minBits = MinGrantBits4
		}
		switch {
		case IsDefault(p.Prefix):
			return fmt.Errorf("%w: a grant of %v: a default route is no prefix to grant", ErrField, p.Prefix)
		case p.Bits() < minBits:
			return fmt.Errorf("%w: a grant of %v: shorter than /%d", ErrField, p.Prefix, minBits)
		}
	}
	return nil
}

// Encode writes the grant.
func (g *Grant) Encode() ([]byte, error) {
	if err := checkKey(g.Member, "member"); err != nil {
		return nil, err
	}
	ps, err := prefixList(g.Prefixes, true)
	if err != nil {
		return nil, err
	}
	if err := checkGrantPrefixes(g.Prefixes); err != nil {
		return nil, err
	}
	switch {
	case g.Role == 0 || g.Role == 255, g.Evidence == 0 || g.Evidence == 255:
		return nil, fmt.Errorf("%w: a reserved role or evidence kind", ErrField)
	case len(g.EvidenceData) > MaxEvidence:
		return nil, fmt.Errorf("%w: evidence of %d bytes", ErrField, len(g.EvidenceData))
	case g.Expiry == 0 || g.Sequence == 0:
		return nil, fmt.Errorf("%w: a grant needs an expiry and a sequence", ErrField)
	case !g.HasAS && g.AS != 0:
		return nil, fmt.Errorf("%w: an AS number that is not marked as given", ErrField)
	case len(g.Site) > MaxSite:
		return nil, fmt.Errorf("%w: a site of %d bytes", ErrField, len(g.Site))
	}
	m := cbor.Map{kv(0, []byte(MagicGrant)), kv(1, g.Network[:]), kv(2, g.Member[:]), kv(3, ps),
		kv(4, uint64(g.Role)), kv(5, uint64(g.Evidence)), kv(6, bytes.Clone(nonNil(g.EvidenceData))),
		kv(8, g.Expiry), kv(9, g.Sequence)}
	if g.HasAS {
		m = append(m, kv(7, uint64(g.AS)))
	}
	if len(g.Site) > 0 {
		m = append(m, kv(10, bytes.Clone(g.Site)))
	}
	if g.Internet {
		m = append(m, kv(11, uint64(1)))
	}
	if m, err = withExtra(m, g.Extra, 11); err != nil {
		return nil, err
	}
	return encode(m)
}

// value writes a locator. A via locator is taken only in a route record,
// and never one through the route's own gateway: self is that gateway, and
// nil for a transit record's locators, which have none.
func (l Locator) value(self *[33]byte) (cbor.Value, error) {
	a := l.Addr.Addr()
	switch {
	case !l.Addr.IsValid() || a.Is4In6() || a.Zone() != "" || l.Addr.Port() == 0:
		return nil, fmt.Errorf("%w: locator %v", ErrField, l.Addr)
	case l.Transport == 0 || l.Transport == 255:
		return nil, fmt.Errorf("%w: a reserved transport", ErrField)
	}
	m := cbor.Map{kv(1, uint64(famOf(a))), kv(2, a.AsSlice()), kv(3, uint64(l.Addr.Port())),
		kv(4, uint64(l.Priority)), kv(5, uint64(l.Weight)), kv(6, uint64(l.Transport))}
	if l.HasVia() {
		if err := checkVia(l.Via, self); err != nil {
			return nil, err
		}
		m = append(m, kv(7, bytes.Clone(l.Via[:])))
	}
	return withExtra(m, l.Extra, 7)
}

// checkVia holds a via locator's key: a valid key, in a route record, not
// the route's own gateway.
func checkVia(via [33]byte, self *[33]byte) error {
	switch {
	case self == nil:
		return fmt.Errorf("%w: a transit record's locator names no station to go through", ErrField)
	case via == *self:
		return fmt.Errorf("%w: a gateway is not its own transit", ErrField)
	}
	return checkKey(via, "via")
}

func locatorList(ls []Locator, self *[33]byte) ([]cbor.Value, error) {
	if len(ls) == 0 {
		return nil, fmt.Errorf("%w: no locator", ErrField)
	}
	return list(len(ls), MaxLocators, "locators", func(i int) (cbor.Value, error) { return ls[i].value(self) })
}

func (t *Terms) value() (cbor.Value, error) {
	if len(t.Door) > MaxTerms || len(t.Endpoint) > MaxEndpoint {
		return nil, fmt.Errorf("%w: terms too long", ErrField)
	}
	return withExtra(cbor.Map{kv(1, bytes.Clone(nonNil(t.Door))), kv(2, t.Endpoint)}, t.Extra, 2)
}

// Encode writes the route record.
func (r *Route) Encode() ([]byte, error) {
	if err := checkKey(r.Gateway, "gateway"); err != nil {
		return nil, err
	}
	ps, err := prefixList(r.Prefixes, false)
	if err != nil {
		return nil, err
	}
	if len(r.Locators) == 0 || len(r.Authority) == 0 {
		return nil, fmt.Errorf("%w: a route needs a locator and an authority", ErrField)
	}
	ls, err := locatorList(r.Locators, &r.Gateway)
	if err != nil {
		return nil, err
	}
	ts, err := list(len(r.Tags), MaxTags, "tags", func(i int) (cbor.Value, error) {
		if n := len(r.Tags[i]); n == 0 || n > MaxTag {
			return nil, fmt.Errorf("%w: a tag of %d bytes", ErrField, n)
		}
		return bytes.Clone(r.Tags[i]), nil
	})
	if err != nil {
		return nil, err
	}
	as, err := list(len(r.Authority), MaxAuthority, "authorities", func(i int) (cbor.Value, error) {
		a := r.Authority[i]
		if a.Kind == 0 || a.Kind == 255 || len(a.Evidence) > MaxEvidence {
			return nil, fmt.Errorf("%w: authority kind %d with %d bytes", ErrField, a.Kind, len(a.Evidence))
		}
		return withExtra(cbor.Map{kv(1, uint64(a.Kind)), kv(2, bytes.Clone(nonNil(a.Evidence)))}, a.Extra, 2)
	})
	if err != nil {
		return nil, err
	}
	switch {
	case len(r.Site) > MaxSite:
		return nil, fmt.Errorf("%w: a site of %d bytes", ErrField, len(r.Site))
	case r.Expiry == 0 || r.Sequence == 0:
		return nil, fmt.Errorf("%w: a route needs an expiry and a sequence", ErrField)
	case !r.HasOriginAS && r.OriginAS != 0:
		return nil, fmt.Errorf("%w: an origin AS that is not marked as given", ErrField)
	}
	m := cbor.Map{kv(0, []byte(MagicRoute)), kv(1, r.Network[:]), kv(2, r.Gateway[:]), kv(3, ps), kv(4, ls),
		kv(7, uint64(r.Preference)), kv(8, ts), kv(9, as), kv(11, r.Expiry), kv(12, r.Sequence)}
	if r.HasOriginAS {
		m = append(m, kv(5, uint64(r.OriginAS)))
	}
	if len(r.Site) > 0 {
		m = append(m, kv(6, bytes.Clone(r.Site)))
	}
	if t := r.Terms; t != nil {
		tm, err := t.value()
		if err != nil {
			return nil, err
		}
		m = append(m, kv(10, tm))
	}
	if m, err = withExtra(m, r.Extra, 12); err != nil {
		return nil, err
	}
	return encode(m)
}

// checkControlTopic holds a control topic's name to a provable topic's.
func checkControlTopic(s string) error {
	if len(s) < MinControlTopic || len(s) > MaxControlTopic {
		return fmt.Errorf("%w: a control topic name of %d bytes", ErrField, len(s))
	}
	if _, _, err := postage.ParseTopicName(s); err != nil {
		return fmt.Errorf("%w: control topic: %w", ErrField, err)
	}
	return nil
}

// checkHall holds a hall identifier to its length and its alphabet.
func checkHall(s string) error {
	if len(s) < MinHall || len(s) > MaxHall {
		return fmt.Errorf("%w: a hall of %d bytes", ErrField, len(s))
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; (c < 'a' || c > 'z') && c != '_' {
			return fmt.Errorf("%w: a hall is lowercase letters and underscores", ErrField)
		}
	}
	return nil
}

func (g *Group) value() (cbor.Value, error) {
	if err := checkHall(g.Hall); err != nil {
		return nil, err
	}
	return withExtra(cbor.Map{kv(1, g.Hall), kv(2, bytes.Clone(g.Origin[:])), kv(3, bytes.Clone(g.ID[:]))}, g.Extra, 3)
}

// checkSpace refuses a default route in a declared space: the network
// cannot declare the whole Internet its own.
func checkSpace(ps []Prefix) error {
	for _, p := range ps {
		if IsDefault(p.Prefix) {
			return fmt.Errorf("%w: a space of %v: a default route is no address space", ErrField, p.Prefix)
		}
	}
	return nil
}

// Encode writes the network record.
func (n *Network) Encode() ([]byte, error) {
	if err := checkControlTopic(n.ControlTopic); err != nil {
		return nil, err
	}
	gv, err := n.Group.value()
	if err != nil {
		return nil, err
	}
	switch {
	case n.SizeLimit < MinSizeLimit || n.SizeLimit > MaxSizeLimit:
		return nil, fmt.Errorf("%w: a size limit of %d", ErrField, n.SizeLimit)
	case n.Period == 0 || n.Period > MaxPeriod:
		return nil, fmt.Errorf("%w: a period of %d seconds, 1 to %d", ErrField, n.Period, MaxPeriod)
	case n.Expiry == 0 || n.Sequence == 0:
		return nil, fmt.Errorf("%w: a network record needs an expiry and a sequence", ErrField)
	}
	clr := uint64(0)
	if n.ClearTopic {
		clr = 1
	}
	m := cbor.Map{kv(0, []byte(MagicNetwork)), kv(1, n.Network[:]), kv(2, n.ControlTopic), kv(3, gv),
		kv(4, uint64(n.SizeLimit)), kv(5, uint64(n.Period)), kv(6, clr), kv(7, uint64(n.Derivation)),
		kv(8, n.Expiry), kv(9, n.Sequence)}
	if len(n.Space) > 0 {
		if err := checkSpace(n.Space); err != nil {
			return nil, err
		}
		ps, err := prefixList(n.Space, false)
		if err != nil {
			return nil, err
		}
		m = append(m, kv(10, ps))
	}
	m, err = withExtra(m, n.Extra, 10)
	if err != nil {
		return nil, err
	}
	return encode(m)
}

// Encode writes the peering record.
func (p *Peering) Encode() ([]byte, error) {
	if p.Peer == p.Network {
		return nil, fmt.Errorf("%w: a network does not peer with itself", ErrField)
	}
	ps, err := prefixList(p.Import, true)
	if err != nil {
		return nil, err
	}
	if len(p.Borders) == 0 {
		return nil, fmt.Errorf("%w: no border gateway", ErrField)
	}
	bs, err := list(len(p.Borders), MaxBorders, "borders", func(i int) (cbor.Value, error) {
		if err := checkKey(p.Borders[i], "border"); err != nil {
			return nil, err
		}
		return bytes.Clone(p.Borders[i][:]), nil
	})
	if err != nil {
		return nil, err
	}
	if p.Expiry == 0 || p.Sequence == 0 {
		return nil, fmt.Errorf("%w: a peering record needs an expiry and a sequence", ErrField)
	}
	m := cbor.Map{kv(0, []byte(MagicPeering)), kv(1, p.Network[:]), kv(2, p.Peer[:]), kv(3, ps), kv(4, bs),
		kv(5, p.Expiry), kv(6, p.Sequence)}
	if len(p.Export) > 0 {
		es, err := prefixList(p.Export, true)
		if err != nil {
			return nil, err
		}
		m = append(m, kv(7, es))
	}
	if m, err = withExtra(m, p.Extra, 7); err != nil {
		return nil, err
	}
	return encode(m)
}

// Encode writes the transit record.
func (t *Transit) Encode() ([]byte, error) {
	if err := checkKey(t.Station, "station"); err != nil {
		return nil, err
	}
	ls, err := locatorList(t.Locators, nil)
	if err != nil {
		return nil, err
	}
	if len(t.Relations) == 0 {
		return nil, fmt.Errorf("%w: a transit record offers a relation", ErrField)
	}
	rs, err := list(len(t.Relations), MaxRelations, "relations", func(i int) (cbor.Value, error) {
		if r := t.Relations[i]; r == 0 || r == 255 {
			return nil, fmt.Errorf("%w: a reserved relation", ErrField)
		}
		return uint64(t.Relations[i]), nil
	})
	if err != nil {
		return nil, err
	}
	tm, err := t.Terms.value()
	if err != nil {
		return nil, err
	}
	if err := t.checkEvidence(); err != nil {
		return nil, err
	}
	if t.Expiry == 0 || t.Sequence == 0 {
		return nil, fmt.Errorf("%w: a transit record needs an expiry and a sequence", ErrField)
	}
	m := cbor.Map{kv(0, []byte(MagicTransit)), kv(1, t.Topic[:]), kv(2, t.Station[:]), kv(3, ls), kv(4, rs), kv(5, tm),
		kv(9, t.Expiry), kv(10, t.Sequence)}
	if t.HasAS {
		m = append(m, kv(6, uint64(t.AS)), kv(7, uint64(t.Evidence)), kv(8, bytes.Clone(t.EvidenceData)))
	}
	if m, err = withExtra(m, t.Extra, 10); err != nil {
		return nil, err
	}
	return encode(m)
}

// checkEvidence holds a transit record's AS number and its evidence
// together: both or neither, the evidence of a kind that binds an AS number
// (not a grant's, not peering) and 1 to MaxEvidence bytes.
func (t *Transit) checkEvidence() error {
	switch {
	case !t.HasAS:
		if t.AS != 0 || t.Evidence != 0 || len(t.EvidenceData) != 0 {
			return fmt.Errorf("%w: an AS number or evidence without the other", ErrField)
		}
	case t.Evidence == 0 || t.Evidence == 255 || t.Evidence == EvidenceGrant || t.Evidence == EvidencePeering:
		return fmt.Errorf("%w: an AS number by evidence kind %d", ErrField, t.Evidence)
	case len(t.EvidenceData) == 0 || len(t.EvidenceData) > MaxEvidence:
		return fmt.Errorf("%w: evidence of %d bytes, 1 to %d", ErrField, len(t.EvidenceData), MaxEvidence)
	}
	return nil
}
