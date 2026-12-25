// Package vrec holds the signed records of a virtual network: the network
// record, the member grant, the route record and the peering record; and
// the transit record of a station that carries between networks. Each
// travels in an envelope its signer signs.
//
// Every record is a deterministic CBOR map (bcommon cbor) with unsigned
// integer keys, read through bcommon record; docs/records.md gives each
// field with its number and its ranges.
//
//	envelope "gwf" 0x01: kind, body, signer, signature
//	grant    "gwg" 0x01: one member's authority over prefixes (kind 2)
//	route    "gwo" 0x01: where one gateway's prefixes live    (kind 3)
//	network  "gwn" 0x01: what every gateway of a network agrees on (kind 4)
//	peering  "gwp" 0x01: what a network accepts from another, and what it
//	                     opens to it                          (kind 5)
//	transit  "gws" 0x01: a transit station's locators, relations and
//	                     terms                                (kind 6)
//
// The envelope, the grant and the route record are the ones of bgateway's
// static file. A grant or a route record written here has the bytes it has
// inside that file's table.
//
// The signature is the signer's key under [1, "ip gateway"], key id "grants",
// counterparty anyone, over SHA-256 of the envelope magic, the kind as two
// bytes big-endian and the body. Anyone derives that key from the signer's
// identity key.
//
// Keys above a map's last defined key and below 64 are kept and ignored. A
// key of 64 or above that this reader does not know refuses the record. The
// envelope takes no key but its five. Every list is in ascending order of
// its elements' encodings, with no element twice: one set has one encoding.
//
// # Forms this package chose
//
// The control topic of a network record (key 2) is the provable topic's
// name as text, "tm_pt_", 64 lowercase hex characters, "_" and a decimal
// counter: 72 to 81 bytes, held to bcommon postage's grammar.
//
// The group of a network record (key 3) is a map with no magic: 1 the hall
// (text, 12 to 42 bytes of lowercase letters and underscores), 2 the origin
// (36 bytes: a txid and an output index), 3 the group id (16 bytes). These
// are the three values borg names a group by. The hall is held to its
// length and its alphabet only: its full grammar is borg's (borgrec), which
// this package does not build on, and bcommon exports no hall rule.
//
// Only a record's own maps are held to the rule on keys of 64 and above.
// The value kept under an unknown key is opaque: whatever it holds, it is
// written back as read.
//
// A route record that shows peering (authority kind 4) carries the peer
// network's TopicID, 32 bytes, as that authority's evidence. A route record
// that travels alone shows exactly one authority, a grant (kind 1) or
// peering (kind 4). A route record by peering is used only when its gateway
// holds a grant with the role border in the network: the grant makes it a
// member, the peering records give it the prefixes.
//
// A transit record names the topic it travels on (key 1) where the other
// records name their network: a transit operator's own provable topic, one
// topic per operator. It is signed by the station it names, which is the
// topic's owner. A route record names the transit stations it may be
// reached through by a via locator: a locator with key 7, the station's
// key, whose address is the station's.
//
// # Checks
//
// Check runs the record-level checks on one envelope, in a fixed order, and
// Authorized runs the two that a route record needs. Neither reads a
// carrier, a stamp or a topic proof: the caller gives the identity the
// carrier's stamp key derives from and the owner the topic proof names.
package vrec

import (
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/lightwebinc/bcommon/cbor"
	"github.com/lightwebinc/bcommon/pushdrop"
)

// Magics, key 0 of each record.
const (
	MagicEnvelope = "gwf\x01"
	MagicGrant    = "gwg\x01"
	MagicRoute    = "gwo\x01"
	MagicNetwork  = "gwn\x01"
	MagicPeering  = "gwp\x01"
	MagicTransit  = "gws\x01"
)

// ProtocolName and KeyID name the key that signs an envelope:
// [1, "ip gateway"], key id "grants".
const (
	ProtocolName = "ip gateway"
	KeyID        = "grants"
)

// Bounds. A record that exceeds any of them is refused, by the writer and
// by the reader alike.
const (
	// MaxBody bounds one record; MaxEnvelope the envelope around it.
	MaxBody     = 1 << 16
	MaxEnvelope = MaxBody + 256
	MaxPrefixes = 64
	MaxLocators = 16
	MaxTags     = 32
	MaxTag      = 32
	// MaxAuthority bounds a route record's authority list as the static
	// file reads it. A route record that travels alone shows one.
	MaxAuthority = 8
	MaxEvidence  = 4096
	MaxSite      = 32
	MaxTerms     = 1024
	MaxEndpoint  = 255
	MaxBorders   = 16
	// MaxRelations bounds a transit record's relations.
	MaxRelations = 8
	// MaxSignature bounds a DER signature.
	MaxSignature = 72
	// MaxIgnorableKey is the highest key a reader may ignore.
	MaxIgnorableKey = 63
	// MinSizeLimit and MaxSizeLimit bound a network's inner size limit.
	MinSizeLimit = 1280
	MaxSizeLimit = 9000
	// MaxPeriod bounds a network's period, in seconds: 24 hours.
	MaxPeriod = 86400
	// MinControlTopic and MaxControlTopic bound a control topic's name.
	MinControlTopic = 72
	MaxControlTopic = 81
	// MinHall and MaxHall bound a hall identifier; OriginLen and
	// GroupIDLen are the lengths of a group's origin and identifier.
	MinHall    = 12
	MaxHall    = 42
	OriginLen  = 36
	GroupIDLen = 16
)

// Numbered values. Each numbered field is one byte with the same ranges:
// 0 and 255 reserved, 1 to 127 assigned, 128 to 191 first come first
// served, 192 to 254 private or experimental use. A value in range that
// this reader does not know is not an error: the entry it marks grants or
// reaches nothing here.
const (
	// Envelope kinds. Kind 1 is the static file's table, which this
	// package does not read.
	KindGrant   uint8 = 2 // one grant, signed by the owner
	KindRoute   uint8 = 3 // one route record, signed by its gateway
	KindNetwork uint8 = 4 // the network record, signed by the owner
	KindPeering uint8 = 5 // one peering record, signed by the owner
	KindTransit uint8 = 6 // one transit record, signed by its station

	// Address families: the Internet's address family numbers.
	FamilyIPv4 uint8 = 1
	FamilyIPv6 uint8 = 2

	// Roles of a member.
	RoleGateway uint8 = 1 // signs batches from, and holds routes for, its prefixes
	RoleBorder  uint8 = 2 // a gateway that also carries between two peered networks

	// Evidence kinds of prefix authority.
	EvidenceGrant       uint8 = 1 // a member grant signed by the network's owner
	EvidenceAttestation uint8 = 2 // a binding listed by an RPKI Signed Checklist; gives authority only through a State's Evidence
	EvidenceOrigin      uint8 = 3 // origin validation against validated ROA payloads; likewise
	EvidencePeering     uint8 = 4 // the two peering records of two networks

	// Locator transports.
	TransportLink uint8 = 1 // the sealed unicast link, a TCP stream

	// Relations a transit station offers.
	RelationCustomer uint8 = 1 // carries a neighbor's traffic onward, for pay
	RelationPeer     uint8 = 2 // carries between the two parties' own customers
)

// DefaultHopLimit is the hop limit a sender sets on a batch it sends
// through transit when it has no reason to choose another. The hop carrier
// carries it; this package does not write one.
const DefaultHopLimit = 4

// DefaultPreference is a route's preference when its writer has no reason
// to choose another.
const DefaultPreference = 100

// Refusals. A record's form is also refused with bcommon record's own
// errors (ErrMissing, ErrType, ErrRange, ErrList and the rest), unwrapped.
var (
	// ErrField is a field outside its rule.
	ErrField = errors.New("vrec: invalid field")
	// ErrCritical is a key of 64 or above this reader does not know, or
	// any key of an envelope beyond its five.
	ErrCritical = errors.New("vrec: unknown key that must be understood")
	// ErrKind is an envelope of a kind this reader does not take.
	ErrKind = errors.New("vrec: unknown envelope kind")
	// ErrStamp is an envelope whose signer is not the identity its
	// carrier's stamp key derives from.
	ErrStamp = errors.New("vrec: the signer is not the stamp's identity")
	// ErrSignature is a signature that does not verify.
	ErrSignature = errors.New("vrec: bad signature")
	// ErrNetwork is a record for another network.
	ErrNetwork = errors.New("vrec: another network's record")
	// ErrSigner is a record signed by a key that may not sign its kind.
	ErrSigner = errors.New("vrec: wrong signer for this kind of record")
	// ErrNoClock is a check asked for with no clock: a zero time, or one at
	// or before 1970, would let nothing expire.
	ErrNoClock = errors.New("vrec: no clock given")
	// ErrNoOwner is a check asked for with no proven owner.
	ErrNoOwner = errors.New("vrec: no proven owner given")
	// ErrSequence is a record older than the one held under its name.
	ErrSequence = errors.New("vrec: a lower sequence than the one held")
	// ErrDifferent is a second record under a sequence already held.
	ErrDifferent = errors.New("vrec: a different record under the sequence held")
	// ErrAuthority is a route with a prefix no live grant covers.
	ErrAuthority = errors.New("vrec: a route without prefix authority")
	// ErrPeering is a route by peering that the peering records do not bear out.
	ErrPeering = errors.New("vrec: a route without peering")
	// ErrSite is a route record whose site is not the site its gateway's
	// grant names: another site, or any site under a grant that names none.
	ErrSite = errors.New("vrec: a route in a site its grant does not name")
	// ErrExport is a destination across a border that the far network's
	// export list does not open: outside the list, or the list is empty.
	ErrExport = errors.New("vrec: a destination the peer does not export")
	// ErrEvidence is a grant by evidence kind 2 or 3 that gives no
	// authority: no verifier is configured, or the verifier refused it.
	ErrEvidence = errors.New("vrec: grant evidence that does not check")
)

// Prefix is one prefix of either family. MaxLen is read in a grant and in
// an import list: the longest prefix inside it a route may name.
type Prefix struct {
	netip.Prefix
	MaxLen int
	Extra  cbor.Map
}

// Grant is a member grant: the owner's word that Member may use Prefixes.
type Grant struct {
	Network  [32]byte
	Member   [33]byte
	Prefixes []Prefix
	Role     uint8
	// Evidence names the kind of authority; EvidenceData is its bytes,
	// empty for an owner's grant.
	Evidence     uint8
	EvidenceData []byte
	// AS is the member's AS number; HasAS says whether it is given.
	AS    uint32
	HasAS bool
	// Site names the site the member's gateway belongs to: the one site
	// its route records may name. Empty is none, and then they name none.
	Site []byte
	// Internet marks the member's gateway as an Internet border of the
	// network: a gateway whose route record may hold the default route
	// ::/0, the way out to addresses outside the network. A network may
	// mark more than one, for failover. Only the owner sets it, in the
	// grant it signs.
	Internet bool
	Expiry   uint64 // unix seconds
	Sequence uint64
	Extra    cbor.Map
}

// Locator is one outer address a gateway is reached at.
type Locator struct {
	Addr netip.AddrPort
	// Priority orders locators, lowest first; Weight shares load among
	// those of one priority.
	Priority  uint8
	Weight    uint8
	Transport uint8
	// Via, when not zero, makes this a via locator of a route record: the
	// gateway is reached through the transit station of this key, at the
	// station's address Addr. A transit record's locators have none.
	Via   [33]byte
	Extra cbor.Map
}

// HasVia reports whether the locator is a via locator.
func (l *Locator) HasVia() bool { return l.Via != [33]byte{} }

// Authority is one piece of evidence a route shows for its prefixes.
type Authority struct {
	Kind     uint8
	Evidence []byte
	Extra    cbor.Map
}

// Terms are a gateway's door terms and channel endpoint.
type Terms struct {
	Door     []byte
	Endpoint string
	Extra    cbor.Map
}

// Route is a route record: Gateway reaches Prefixes at Locators.
type Route struct {
	Network  [32]byte
	Gateway  [33]byte
	Prefixes []Prefix
	Locators []Locator
	// OriginAS is the AS the prefixes originate in; HasOriginAS says
	// whether it is given.
	OriginAS    uint32
	HasOriginAS bool
	// Site names the site this gateway serves; gateways of one site share
	// it. Empty is none. It is used only when it is the site of the
	// gateway's grant (Authorized).
	Site []byte
	// Preference orders gateways for one prefix, highest first.
	Preference uint32
	Tags       [][]byte
	Authority  []Authority
	Terms      *Terms
	Expiry     uint64 // unix seconds
	Sequence   uint64
	Extra      cbor.Map
}

// Group names a borg group: the hall, the organization's origin and the
// group's identifier.
type Group struct {
	Hall   string
	Origin [OriginLen]byte
	ID     [GroupIDLen]byte
	Extra  cbor.Map
}

// Network is a network record: what every gateway of the network agrees on.
type Network struct {
	// Network is the data topic's TopicID.
	Network [32]byte
	// ControlTopic is the provable name of the topic the records travel on.
	ControlTopic string
	Group        Group
	// SizeLimit is the inner size limit, in bytes.
	SizeLimit uint16
	// Period is how often keys are offered and sending keys step, in seconds.
	Period uint32
	// ClearTopic says whether topic traffic may travel unsealed.
	ClearTopic bool
	// Derivation is the version of the derived prefix, 0 for none.
	Derivation uint8
	// Space is the network's address space, as the owner declares it: an
	// address inside it is the network's, held by a grant or not. Empty
	// declares none, and a network that declares none has no Internet
	// border: nothing in it is ever outside.
	Space    []Prefix
	Expiry   uint64 // unix seconds
	Sequence uint64
	Extra    cbor.Map
}

// Holds reports whether an address lies inside the network's declared
// space. An IPv4 address written as IPv6 is read as IPv4.
func (n *Network) Holds(a netip.Addr) bool { return holds(n.Space, a) }

// Peering is a peering record: what Network accepts from Peer, what it
// opens to Peer, and through which gateways.
type Peering struct {
	Network [32]byte
	Peer    [32]byte
	// Import lists the peer's prefixes this network accepts, each with a
	// maximum length.
	Import []Prefix
	// Export lists the prefixes of this network that Peer may reach, each
	// with a maximum length. Empty opens nothing: closed by default.
	Export []Prefix
	// Borders are the gateway keys that may carry between the two.
	Borders  [][33]byte
	Expiry   uint64 // unix seconds
	Sequence uint64
	Extra    cbor.Map
}

// Transit is a transit record: Station forwards batches of others'
// networks between its neighbors, is reached at Locators, and offers
// Relations on Terms. Topic is the transit operator's topic the record
// travels on; it stands where the other records name their network.
type Transit struct {
	Topic    [32]byte
	Station  [33]byte
	Locators []Locator
	// Relations are the relations offered: RelationCustomer,
	// RelationPeer, or a value this reader does not know.
	Relations []uint8
	Terms     Terms
	// AS is the station's AS number; HasAS says whether it is given. It is
	// given with evidence of kind 2 or 3 (or one this reader does not
	// know), and evidence is given only with it.
	AS           uint32
	HasAS        bool
	Evidence     uint8
	EvidenceData []byte
	Expiry       uint64 // unix seconds
	Sequence     uint64
	Extra        cbor.Map
}

// Offers reports whether the station offers a relation.
func (t *Transit) Offers(rel uint8) bool {
	for _, r := range t.Relations {
		if r == rel {
			return true
		}
	}
	return false
}

// Record is one of the five records: *Grant, *Route, *Network, *Peering
// or *Transit.
type Record interface {
	// Kind is the envelope kind the record travels under.
	Kind() uint8
	// Encode writes the record: an envelope's body.
	Encode() ([]byte, error)
	head() (network [32]byte, expiry, sequence uint64)
}

// Kind is KindGrant.
func (*Grant) Kind() uint8 { return KindGrant }

// Kind is KindRoute.
func (*Route) Kind() uint8 { return KindRoute }

// Kind is KindNetwork.
func (*Network) Kind() uint8 { return KindNetwork }

// Kind is KindPeering.
func (*Peering) Kind() uint8 { return KindPeering }

// Kind is KindTransit.
func (*Transit) Kind() uint8 { return KindTransit }

func (g *Grant) head() ([32]byte, uint64, uint64)   { return g.Network, g.Expiry, g.Sequence }
func (r *Route) head() ([32]byte, uint64, uint64)   { return r.Network, r.Expiry, r.Sequence }
func (n *Network) head() ([32]byte, uint64, uint64) { return n.Network, n.Expiry, n.Sequence }
func (p *Peering) head() ([32]byte, uint64, uint64) { return p.Network, p.Expiry, p.Sequence }
func (t *Transit) head() ([32]byte, uint64, uint64) { return t.Topic, t.Expiry, t.Sequence }

// NetworkOf is the network a record names: for a transit record, its topic.
func NetworkOf(r Record) [32]byte { n, _, _ := r.head(); return n }

// ExpiryOf is a record's expiry, in unix seconds.
func ExpiryOf(r Record) uint64 { _, e, _ := r.head(); return e }

// SequenceOf is a record's sequence.
func SequenceOf(r Record) uint64 { _, _, s := r.head(); return s }

// Derivation is the signing key's derivation: counterparty anyone, so
// anyone recomputes the key from the signer's identity key. The protocol
// is written out here because the value bgateway uses is in a package
// internal to bgateway, and bcommon exports none; TestDerivation pins it.
func Derivation() pushdrop.Derivation {
	return pushdrop.Derivation{
		Protocol: wallet.Protocol{SecurityLevel: wallet.SecurityLevelEveryApp, Protocol: ProtocolName},
		KeyID:    KeyID,
	}
}

// inside reports whether p lies inside one of the prefixes ps, no longer
// than that one's maximum length.
func inside(ps []Prefix, p netip.Prefix) bool {
	for _, gp := range ps {
		if gp.Addr().BitLen() == p.Addr().BitLen() && gp.Bits() <= p.Bits() && p.Bits() <= gp.MaxLen && gp.Contains(p.Addr()) {
			return true
		}
	}
	return false
}

// Covers reports whether the grant gives its member authority over a
// prefix on its own word: an owner's grant (evidence kind 1) to a gateway
// or a border gateway, with the prefix inside one of the grant's and no
// longer than that one's maximum length. A grant by evidence kind 2 or 3
// covers nothing here; Authorized takes it only through a State's
// Evidence.
func (g *Grant) Covers(p netip.Prefix) bool {
	return g.Evidence == EvidenceGrant && g.reaches(p)
}

// IsDefault reports whether a prefix is a default route: ::/0 or
// 0.0.0.0/0. Only ::/0 is ever authorized, by an Internet-marked grant.
func IsDefault(p netip.Prefix) bool { return p.Bits() == 0 }

// reaches is Covers without the evidence kind.
func (g *Grant) reaches(p netip.Prefix) bool {
	if g.Role != RoleGateway && g.Role != RoleBorder {
		return false
	}
	return inside(g.Prefixes, p)
}

// Accepts reports whether the peering record's import list takes a prefix
// of the peer: inside one of the list's and no longer than that one's
// maximum length.
func (p *Peering) Accepts(x netip.Prefix) bool { return inside(p.Import, x) }

// Exports reports whether the peering record's export list opens a prefix
// of its own network to the peer: inside one of the list's and no longer
// than that one's maximum length. An empty list opens nothing.
func (p *Peering) Exports(x netip.Prefix) bool { return inside(p.Export, x) }

// within reports whether a prefix lies inside one of the prefixes ps, at
// any length. Contains is false across address families.
func within(ps []Prefix, p netip.Prefix) bool {
	for _, sp := range ps {
		if sp.Bits() <= p.Bits() && sp.Contains(p.Addr()) {
			return true
		}
	}
	return false
}

// holds reports whether an address lies inside one of the prefixes ps. An
// IPv4 address written as IPv6 is read as IPv4.
func holds(ps []Prefix, a netip.Addr) bool {
	a = a.Unmap()
	for _, p := range ps {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// AcceptsAddr reports whether a source address of the peer lies inside the
// peering record's import list: the peer may send from it across the border.
func (p *Peering) AcceptsAddr(src netip.Addr) bool { return holds(p.Import, src) }

// ExportsAddr reports whether a destination address of the record's own
// network lies inside its export list: the peer may send to it. An empty
// list opens nothing.
func (p *Peering) ExportsAddr(dst netip.Addr) bool { return holds(p.Export, dst) }

// Crosses checks one packet at a border, from the network that signed from
// to the network that signed to: the two records are each other's pair and
// neither has expired at now, the source lies inside to's import list
// (ErrPeering otherwise), and the destination lies inside to's export list
// (ErrExport). The caller holds both records in force: each passed Check
// under its own network and owner. A border gateway asks it once for each
// direction, with the records swapped.
func Crosses(from, to *Peering, src, dst netip.Addr, now time.Time) error {
	switch {
	case from == nil || to == nil:
		return fmt.Errorf("%w: the two peering records are not both held", ErrPeering)
	case from.Network != to.Peer || from.Peer != to.Network || from.Network == to.Network:
		return fmt.Errorf("%w: the two peering records are not each other's pair", ErrPeering)
	case !Live(from, now) || !Live(to, now):
		return fmt.Errorf("%w: a peering record has expired", ErrPeering)
	case !to.AcceptsAddr(src):
		return fmt.Errorf("%w: the source %v is not in the import list of %x", ErrPeering, src, to.Network[:8])
	case !to.ExportsAddr(dst):
		return fmt.Errorf("%w: %v is not in the export list of %x", ErrExport, dst, to.Network[:8])
	}
	return nil
}

// Names reports whether the peering record names a gateway as a border.
func (p *Peering) Names(gateway [33]byte) bool {
	for _, b := range p.Borders {
		if b == gateway {
			return true
		}
	}
	return false
}
