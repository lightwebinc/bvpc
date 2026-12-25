package vrec

import (
	"bytes"
	"fmt"
	"math"
	"net/netip"

	"github.com/lightwebinc/bcommon/cbor"
	"github.com/lightwebinc/bcommon/record"
)

// critical refuses a kept key of 64 or above.
func critical(f *record.Fields) error {
	for _, p := range f.Extra {
		if k, _ := p.Key.(uint64); k > MaxIgnorableKey {
			return fmt.Errorf("%w: key %d", ErrCritical, k)
		}
	}
	return nil
}

// top reads a record: its bound, its form, its magic and its keys up to
// last.
func top(b []byte, last uint64, magic string) (*record.Fields, error) {
	f, err := record.Decode(b, MaxBody, last, []byte(magic))
	if err != nil {
		return nil, err
	}
	return f, critical(f)
}

// plain reads a nested map that has no magic, with keys up to last: key 0
// is not one of its keys.
func plain(v cbor.Value, last uint64) (*record.Fields, error) {
	m, ok := v.(cbor.Map)
	if !ok {
		return nil, fmt.Errorf("%w: not a map", record.ErrType)
	}
	if len(m) > record.MaxKeys {
		return nil, fmt.Errorf("%w: a map of %d entries", record.ErrTooLarge, len(m))
	}
	f, err := record.Split(m, last)
	if err != nil {
		return nil, err
	}
	if err := critical(f); err != nil {
		return nil, err
	}
	if f.Has(0) {
		return nil, fmt.Errorf("%w: key 0 in a map with no magic", ErrField)
	}
	return f, nil
}

// ascending holds a list to ascending order of its elements' encodings,
// with no duplicates.
func ascending(vs []cbor.Value) error {
	var prev []byte
	for i, v := range vs {
		b, err := cbor.Encode(v)
		if err != nil {
			return fmt.Errorf("%w: %w", record.ErrList, err)
		}
		if i > 0 && bytes.Compare(prev, b) >= 0 {
			return fmt.Errorf("%w: not distinct and ascending", record.ErrList)
		}
		prev = b
	}
	return nil
}

// array reads key k as a list of lo to hi elements in ascending order.
func array(f *record.Fields, k uint64, lo, hi int) ([]cbor.Value, error) {
	vs, err := f.Array(k, hi)
	if err != nil {
		return nil, err
	}
	if len(vs) < lo {
		return nil, fmt.Errorf("%w: key %d holds %d elements, at least %d", record.ErrList, k, len(vs), lo)
	}
	return vs, ascending(vs)
}

func decodePrefix(v cbor.Value, withMax bool) (Prefix, error) {
	var p Prefix
	f, err := plain(v, 4)
	if err != nil {
		return p, err
	}
	fam, err := f.Uint(1, uint64(FamilyIPv4), uint64(FamilyIPv6))
	if err != nil {
		return p, err
	}
	size := 4
	if fam == uint64(FamilyIPv6) {
		size = 16
	}
	n, err := f.Uint(3, 0, uint64(size*8)) //nolint:gosec // 32 or 128
	if err != nil {
		return p, err
	}
	raw, err := f.BytesN(2, (int(n)+7)/8) //nolint:gosec // at most 128
	if err != nil {
		return p, err
	}
	var full [16]byte
	copy(full[:], raw)
	a, _ := netip.AddrFromSlice(full[:size])
	if a.Is4In6() {
		// An IPv4 prefix has one form, family 1: the encoder writes no other.
		return p, fmt.Errorf("%w: an IPv4-mapped prefix under family 2", ErrField)
	}
	p.Prefix = netip.PrefixFrom(a, int(n)) //nolint:gosec // at most 128
	if p.Masked() != p.Prefix {
		return p, fmt.Errorf("%w: bits set past the prefix length", ErrField)
	}
	switch {
	case withMax:
		ml, err := f.Uint(4, n, uint64(size*8)) //nolint:gosec // 32 or 128
		if err != nil {
			return p, err
		}
		p.MaxLen = int(ml) //nolint:gosec // at most 128
	case f.Has(4):
		return p, fmt.Errorf("%w: a route's prefix has no maximum length", ErrField)
	}
	p.Extra = f.Extra
	return p, nil
}

func decodePrefixes(f *record.Fields, k uint64, withMax bool) ([]Prefix, error) {
	vs, err := array(f, k, 1, MaxPrefixes)
	if err != nil {
		return nil, err
	}
	out := make([]Prefix, len(vs))
	for i, v := range vs {
		if out[i], err = decodePrefix(v, withMax); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func key33(f *record.Fields, k uint64, what string) ([33]byte, error) {
	var out [33]byte
	b, err := f.BytesN(k, 33)
	if err != nil {
		return out, err
	}
	copy(out[:], b)
	return out, checkKey(out, what)
}

func id32(f *record.Fields, k uint64) ([32]byte, error) {
	var out [32]byte
	b, err := f.BytesN(k, 32)
	copy(out[:], b)
	return out, err
}

// optional reads an unsigned key that may be absent.
func optional(f *record.Fields, k, hi uint64) (uint64, bool, error) {
	if !f.Has(k) {
		return 0, false, nil
	}
	v, err := f.Uint(k, 0, hi)
	return v, true, err
}

// DecodeGrant reads a member grant and checks its form.
func DecodeGrant(body []byte) (*Grant, error) {
	f, err := top(body, 11, MagicGrant)
	if err != nil {
		return nil, err
	}
	g := &Grant{}
	if g.Network, err = id32(f, 1); err != nil {
		return nil, err
	}
	if g.Member, err = key33(f, 2, "member"); err != nil {
		return nil, err
	}
	if g.Prefixes, err = decodePrefixes(f, 3, true); err != nil {
		return nil, err
	}
	for _, p := range g.Prefixes {
		if IsDefault(p.Prefix) {
			return nil, fmt.Errorf("%w: a grant of %v: a default route is no prefix to grant", ErrField, p.Prefix)
		}
	}
	role, err := f.Uint(4, 1, 254)
	if err != nil {
		return nil, err
	}
	ev, err := f.Uint(5, 1, 254)
	if err != nil {
		return nil, err
	}
	if g.EvidenceData, err = f.BytesRange(6, 0, MaxEvidence); err != nil {
		return nil, err
	}
	as, has, err := optional(f, 7, math.MaxUint32)
	if err != nil {
		return nil, err
	}
	if g.Expiry, err = f.Uint(8, 1, math.MaxUint64); err != nil {
		return nil, err
	}
	if g.Sequence, err = f.Uint(9, 1, math.MaxUint64); err != nil {
		return nil, err
	}
	if f.Has(10) {
		if g.Site, err = f.BytesRange(10, 1, MaxSite); err != nil {
			return nil, err
		}
	}
	if f.Has(11) {
		if _, err = f.Uint(11, 1, 1); err != nil {
			return nil, err
		}
		g.Internet = true
	}
	g.Role, g.Evidence, g.AS, g.HasAS, g.Extra = uint8(role), uint8(ev), uint32(as), has, f.Extra //nolint:gosec // bounded above
	return g, nil
}

// decodeLocator reads a locator; self is the route's gateway, or nil for a
// transit record's locator, which takes no via key (checkVia).
func decodeLocator(v cbor.Value, self *[33]byte) (Locator, error) {
	var l Locator
	f, err := plain(v, 7)
	if err != nil {
		return l, err
	}
	fam, err := f.Uint(1, uint64(FamilyIPv4), uint64(FamilyIPv6))
	if err != nil {
		return l, err
	}
	size := 4
	if fam == uint64(FamilyIPv6) {
		size = 16
	}
	raw, err := f.BytesN(2, size)
	if err != nil {
		return l, err
	}
	a, _ := netip.AddrFromSlice(raw)
	if a.Is4In6() {
		return l, fmt.Errorf("%w: an IPv4 address written as IPv6", ErrField)
	}
	port, err := f.Uint(3, 1, math.MaxUint16)
	if err != nil {
		return l, err
	}
	pri, err := f.Uint(4, 0, 255)
	if err != nil {
		return l, err
	}
	w, err := f.Uint(5, 0, 255)
	if err != nil {
		return l, err
	}
	tr, err := f.Uint(6, 1, 254)
	if err != nil {
		return l, err
	}
	l = Locator{Addr: netip.AddrPortFrom(a, uint16(port)), Priority: uint8(pri), Weight: uint8(w), //nolint:gosec // bounded above
		Transport: uint8(tr), Extra: f.Extra} //nolint:gosec // bounded above
	if f.Has(7) {
		via, err := f.BytesN(7, 33)
		if err != nil {
			return l, err
		}
		copy(l.Via[:], via)
		if err := checkVia(l.Via, self); err != nil {
			return l, err
		}
	}
	return l, nil
}

func decodeLocators(f *record.Fields, k uint64, self *[33]byte) ([]Locator, error) {
	ls, err := array(f, k, 1, MaxLocators)
	if err != nil {
		return nil, err
	}
	out := make([]Locator, len(ls))
	for i, v := range ls {
		if out[i], err = decodeLocator(v, self); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func decodeTerms(v cbor.Value) (*Terms, error) {
	tf, err := plain(v, 2)
	if err != nil {
		return nil, err
	}
	t := &Terms{Extra: tf.Extra}
	if t.Door, err = tf.BytesRange(1, 0, MaxTerms); err != nil {
		return nil, err
	}
	if t.Endpoint, err = tf.Text(2); err != nil {
		return nil, err
	}
	if len(t.Endpoint) > MaxEndpoint {
		return nil, fmt.Errorf("%w: an endpoint of %d bytes", ErrField, len(t.Endpoint))
	}
	return t, nil
}

// DecodeRoute reads a route record and checks its form.
func DecodeRoute(body []byte) (*Route, error) {
	f, err := top(body, 12, MagicRoute)
	if err != nil {
		return nil, err
	}
	r := &Route{}
	if r.Network, err = id32(f, 1); err != nil {
		return nil, err
	}
	if r.Gateway, err = key33(f, 2, "gateway"); err != nil {
		return nil, err
	}
	if r.Prefixes, err = decodePrefixes(f, 3, false); err != nil {
		return nil, err
	}
	if r.Locators, err = decodeLocators(f, 4, &r.Gateway); err != nil {
		return nil, err
	}
	as, has, err := optional(f, 5, math.MaxUint32)
	if err != nil {
		return nil, err
	}
	r.OriginAS, r.HasOriginAS = uint32(as), has //nolint:gosec // bounded above
	if f.Has(6) {
		if r.Site, err = f.BytesRange(6, 1, MaxSite); err != nil {
			return nil, err
		}
	}
	pref, err := f.Uint(7, 0, math.MaxUint32)
	if err != nil {
		return nil, err
	}
	r.Preference = uint32(pref) //nolint:gosec // bounded above
	ts, err := array(f, 8, 0, MaxTags)
	if err != nil {
		return nil, err
	}
	for _, v := range ts {
		b, ok := v.([]byte)
		if !ok || len(b) == 0 || len(b) > MaxTag {
			return nil, fmt.Errorf("%w: a tag is 1 to %d bytes", ErrField, MaxTag)
		}
		r.Tags = append(r.Tags, b)
	}
	auth, err := array(f, 9, 1, MaxAuthority)
	if err != nil {
		return nil, err
	}
	for _, v := range auth {
		af, err := plain(v, 2)
		if err != nil {
			return nil, err
		}
		kind, err := af.Uint(1, 1, 254)
		if err != nil {
			return nil, err
		}
		ev, err := af.BytesRange(2, 0, MaxEvidence)
		if err != nil {
			return nil, err
		}
		r.Authority = append(r.Authority, Authority{Kind: uint8(kind), Evidence: ev, Extra: af.Extra}) //nolint:gosec // 1 to 254
	}
	if tv, ok := f.Get(10); ok {
		if r.Terms, err = decodeTerms(tv); err != nil {
			return nil, err
		}
	}
	if r.Expiry, err = f.Uint(11, 1, math.MaxUint64); err != nil {
		return nil, err
	}
	if r.Sequence, err = f.Uint(12, 1, math.MaxUint64); err != nil {
		return nil, err
	}
	r.Extra = f.Extra
	return r, nil
}

func decodeGroup(v cbor.Value) (Group, error) {
	var g Group
	f, err := plain(v, 3)
	if err != nil {
		return g, err
	}
	if g.Hall, err = f.Text(1); err != nil {
		return g, err
	}
	if err := checkHall(g.Hall); err != nil {
		return g, err
	}
	o, err := f.BytesN(2, OriginLen)
	if err != nil {
		return g, err
	}
	id, err := f.BytesN(3, GroupIDLen)
	if err != nil {
		return g, err
	}
	copy(g.Origin[:], o)
	copy(g.ID[:], id)
	g.Extra = f.Extra
	return g, nil
}

// DecodeNetwork reads a network record and checks its form.
func DecodeNetwork(body []byte) (*Network, error) {
	f, err := top(body, 10, MagicNetwork)
	if err != nil {
		return nil, err
	}
	n := &Network{}
	if n.Network, err = id32(f, 1); err != nil {
		return nil, err
	}
	if n.ControlTopic, err = f.Text(2); err != nil {
		return nil, err
	}
	if err := checkControlTopic(n.ControlTopic); err != nil {
		return nil, err
	}
	gv, err := f.Need(3)
	if err != nil {
		return nil, err
	}
	if n.Group, err = decodeGroup(gv); err != nil {
		return nil, err
	}
	size, err := f.Uint(4, MinSizeLimit, MaxSizeLimit)
	if err != nil {
		return nil, err
	}
	period, err := f.Uint(5, 1, MaxPeriod)
	if err != nil {
		return nil, err
	}
	clr, err := f.Uint(6, 0, 1)
	if err != nil {
		return nil, err
	}
	der, err := f.Uint(7, 0, 255)
	if err != nil {
		return nil, err
	}
	if n.Expiry, err = f.Uint(8, 1, math.MaxUint64); err != nil {
		return nil, err
	}
	if n.Sequence, err = f.Uint(9, 1, math.MaxUint64); err != nil {
		return nil, err
	}
	if f.Has(10) {
		if n.Space, err = decodePrefixes(f, 10, false); err != nil {
			return nil, err
		}
		if err := checkSpace(n.Space); err != nil {
			return nil, err
		}
	}
	n.SizeLimit, n.Period, n.ClearTopic, n.Derivation, n.Extra = uint16(size), uint32(period), clr == 1, uint8(der), f.Extra //nolint:gosec // bounded above
	return n, nil
}

// DecodePeering reads a peering record and checks its form.
func DecodePeering(body []byte) (*Peering, error) {
	f, err := top(body, 7, MagicPeering)
	if err != nil {
		return nil, err
	}
	p := &Peering{}
	if p.Network, err = id32(f, 1); err != nil {
		return nil, err
	}
	if p.Peer, err = id32(f, 2); err != nil {
		return nil, err
	}
	if p.Peer == p.Network {
		return nil, fmt.Errorf("%w: a network does not peer with itself", ErrField)
	}
	if p.Import, err = decodePrefixes(f, 3, true); err != nil {
		return nil, err
	}
	bs, err := array(f, 4, 1, MaxBorders)
	if err != nil {
		return nil, err
	}
	p.Borders = make([][33]byte, len(bs))
	for i, v := range bs {
		b, ok := v.([]byte)
		if !ok || len(b) != 33 {
			return nil, fmt.Errorf("%w: a border is a 33-byte key", ErrField)
		}
		copy(p.Borders[i][:], b)
		if err := checkKey(p.Borders[i], "border"); err != nil {
			return nil, err
		}
	}
	if p.Expiry, err = f.Uint(5, 1, math.MaxUint64); err != nil {
		return nil, err
	}
	if p.Sequence, err = f.Uint(6, 1, math.MaxUint64); err != nil {
		return nil, err
	}
	// An export list that is given holds a prefix: one that opens nothing
	// is left out, so a set has one encoding.
	if f.Has(7) {
		if p.Export, err = decodePrefixes(f, 7, true); err != nil {
			return nil, err
		}
	}
	p.Extra = f.Extra
	return p, nil
}

// DecodeTransit reads a transit record and checks its form.
func DecodeTransit(body []byte) (*Transit, error) {
	f, err := top(body, 10, MagicTransit)
	if err != nil {
		return nil, err
	}
	t := &Transit{}
	if t.Topic, err = id32(f, 1); err != nil {
		return nil, err
	}
	if t.Station, err = key33(f, 2, "station"); err != nil {
		return nil, err
	}
	if t.Locators, err = decodeLocators(f, 3, nil); err != nil {
		return nil, err
	}
	rs, err := array(f, 4, 1, MaxRelations)
	if err != nil {
		return nil, err
	}
	for _, v := range rs {
		r, ok := v.(uint64)
		if !ok || r == 0 || r > 254 {
			return nil, fmt.Errorf("%w: a relation is 1 to 254", ErrField)
		}
		t.Relations = append(t.Relations, uint8(r))
	}
	tv, err := f.Need(5)
	if err != nil {
		return nil, err
	}
	terms, err := decodeTerms(tv)
	if err != nil {
		return nil, err
	}
	t.Terms = *terms
	as, has, err := optional(f, 6, math.MaxUint32)
	if err != nil {
		return nil, err
	}
	t.AS, t.HasAS = uint32(as), has //nolint:gosec // bounded above
	if has || f.Has(7) || f.Has(8) {
		ev, err := f.Uint(7, 1, 254)
		if err != nil {
			return nil, err
		}
		t.Evidence = uint8(ev) //nolint:gosec // bounded above
		if t.EvidenceData, err = f.BytesRange(8, 1, MaxEvidence); err != nil {
			return nil, err
		}
	}
	if err := t.checkEvidence(); err != nil {
		return nil, err
	}
	if t.Expiry, err = f.Uint(9, 1, math.MaxUint64); err != nil {
		return nil, err
	}
	if t.Sequence, err = f.Uint(10, 1, math.MaxUint64); err != nil {
		return nil, err
	}
	t.Extra = f.Extra
	return t, nil
}

// Decode reads the record an envelope kind names.
func Decode(kind uint8, body []byte) (Record, error) {
	switch kind {
	case KindGrant:
		return asRecord(DecodeGrant(body))
	case KindRoute:
		return asRecord(DecodeRoute(body))
	case KindNetwork:
		return asRecord(DecodeNetwork(body))
	case KindPeering:
		return asRecord(DecodePeering(body))
	case KindTransit:
		return asRecord(DecodeTransit(body))
	}
	return nil, fmt.Errorf("%w: %d", ErrKind, kind)
}

func asRecord[T Record](r T, err error) (Record, error) {
	if err != nil {
		return nil, err
	}
	return r, nil
}
