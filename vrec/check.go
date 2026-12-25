package vrec

import (
	"bytes"
	"errors"
	"fmt"
	"time"
)

// State is what a holder knows when it checks a record. The carrier and
// the topic proof are checked elsewhere; their results come in as Stamp and
// Owner.
type State struct {
	// Network is the network the record must name: its data topic's TopicID.
	Network [32]byte
	// Owner is the identity the data topic's ownership proof names. The
	// caller has checked that proof against headers.
	Owner [33]byte
	// Stamp is the identity the record's carrier's stamp key derives
	// from. The caller has checked the carrier on its sheet.
	Stamp [33]byte
	// Now is the holder's clock.
	Now time.Time
	// Held returns what the holder keeps for a name, or nil. A nil
	// function holds nothing.
	Held func(Name) *Held
	// Grants holds the grant in force under each name: one grant a name,
	// keyed by the grant's NameOf. A holder puts a grant here when Check
	// says Take and removes it when Check says Withdraw, so a grant that
	// was replaced is never here, expired or not. Authorized looks a grant
	// up by name and reads no other.
	Grants map[Name]*Grant
	// Peerings holds the peering record in force under each name, keyed
	// by the record's NameOf, on the same rule: Network's own records, and
	// those of other networks that name Network, each checked under its
	// own network and owner.
	Peerings map[Name]*Peering
	// Evidence checks a grant by evidence kind 2 or 3 (package evidence).
	// With none, such a grant gives no authority: Authorized refuses it
	// by ErrEvidence, never accepts it.
	Evidence GrantVerifier
	// Space is the address space the network record declares (Network.Space).
	// When it is set, a route by a grant carries only prefixes inside it:
	// a grant outside it gives no authority. Empty checks nothing.
	Space []Prefix
}

// GrantVerifier checks the evidence of a grant by kind 2 or 3 at now: nil
// is accept, anything else refuse. An error that reports Temporary() true
// (a validator that did not answer) is refused for now.
type GrantVerifier interface {
	VerifyGrant(g *Grant, now time.Time) error
}

// grant is the grant held for a member of this network, or nil. A record
// filed under a name that is not its own is not read.
func (s *State) grant(member [33]byte) *Grant {
	g := s.Grants[Name{Network: s.Network, Kind: KindGrant, Subject: member}]
	if g == nil || g.Network != s.Network || g.Member != member {
		return nil
	}
	return g
}

// peering is the peering record held that network signed about peer, or nil.
func (s *State) peering(network, peer [32]byte) *Peering {
	p := s.Peerings[Name{Network: network, Kind: KindPeering, Peer: peer}]
	if p == nil || p.Network != network || p.Peer != peer {
		return nil
	}
	return p
}

// clock refuses a state with no clock.
func (s *State) clock() error {
	if s.Now.IsZero() || s.Now.Unix() <= 0 {
		return ErrNoClock
	}
	return nil
}

// Checked is a record that passed Check.
type Checked struct {
	Envelope *Envelope
	Record   Record
	Name     Name
	// Held is what the holder keeps for Name from now on.
	Held Held
	// Decision is Take, Same or Withdraw.
	Decision Decision
}

// Check runs the record-level checks on one envelope, in this order,
// stopping at the first failure:
//
//  0. the state has a clock (ErrNoClock);
//  1. the envelope's form, with no key but its five, and a known kind
//     (bcommon record's errors, ErrCritical, ErrField, ErrKind);
//  2. the signer is the identity the carrier's stamp key derives from
//     (ErrStamp);
//  3. the signature is the signer's (ErrSignature);
//  4. the record's form, and that of a record that travels alone (NameOf):
//     a grant by evidence kind 1 carries no evidence bytes, a route record
//     shows one authority, a grant or peering (bcommon record's errors,
//     ErrCritical, ErrField); it names this network (ErrNetwork);
//  5. the signer may sign this kind: the proven owner for a network
//     record, a grant and a peering record, the gateway it names for a
//     route record, and for a transit record the station it names, which
//     is the proven owner of the transit topic (ErrNoOwner, ErrSigner);
//  6. a route record by peering names a peer this network's owner has
//     named: the state holds this network's peering record for that peer,
//     expired or not (ErrPeering). A gateway cannot make a name for a peer
//     of its own choosing;
//  7. the sequence is not below the one held for the record's name, and
//     the record is the same if the sequence is (ErrSequence,
//     ErrDifferent).
//
// A route record that passes is kept; it is used only once Authorized also
// passes, which may be later, when its grant or the peer's record arrives.
func Check(env []byte, s *State) (*Checked, error) {
	if err := s.clock(); err != nil {
		return nil, err
	}
	e, err := Parse(env)
	if err != nil {
		return nil, err
	}
	if e.Signer != s.Stamp {
		return nil, fmt.Errorf("%w: signed by %x", ErrStamp, e.Signer[:8])
	}
	if err := e.Verify(); err != nil {
		return nil, err
	}
	r, err := e.Record()
	if err != nil {
		return nil, err
	}
	name, err := NameOf(r)
	if err != nil {
		return nil, err
	}
	if name.Network != s.Network {
		return nil, fmt.Errorf("%w: the record is for %x", ErrNetwork, name.Network[:8])
	}
	if rt, ok := r.(*Route); ok {
		if e.Signer != rt.Gateway {
			return nil, fmt.Errorf("%w: a route record is signed by its gateway", ErrSigner)
		}
		if name.Authority == EvidencePeering && s.peering(s.Network, name.Peer) == nil {
			return nil, fmt.Errorf("%w: this network has no peering record for %x", ErrPeering, name.Peer[:8])
		}
	} else {
		if checkKey(s.Owner, "owner") != nil {
			return nil, ErrNoOwner
		}
		if e.Signer != s.Owner {
			return nil, fmt.Errorf("%w: signed by %x, not the network's owner", ErrSigner, e.Signer[:8])
		}
		if t, ok := r.(*Transit); ok && e.Signer != t.Station {
			return nil, fmt.Errorf("%w: a transit record is signed by its station", ErrSigner)
		}
	}
	c := &Checked{Envelope: e, Record: r, Name: name, Held: Held{Sequence: SequenceOf(r), Hash: Hash(e.Body)}}
	var held *Held
	if s.Held != nil {
		held = s.Held(name)
	}
	if c.Decision, err = Supersedes(held, c.Held, ExpiryOf(r), s.Now); err != nil {
		return nil, err
	}
	return c, nil
}

// Authorized checks that a route record may be used, by the one authority
// it shows. The state needs a clock (ErrNoClock), the route record names
// this network (ErrNetwork) and has not expired (ErrAuthority).
//
// By a grant (kind 1): the one grant s.Grants holds for the route's
// gateway has not expired, is the owner's (evidence kind 1), to a gateway
// or a border gateway, and every prefix lies inside one of its prefixes, no
// longer than that prefix's maximum length. Otherwise ErrAuthority.
//
// By a grant by evidence kind 2 or 3: as by kind 1, and s.Evidence
// accepts the grant's evidence. No s.Evidence, or a refusal: ErrEvidence.
//
// By either: the route's site is the site that grant names, or neither
// names one. Otherwise ErrSite. A member whose prefixes overlap another's
// cannot name itself into the other's site.
//
// By either, when s.Space is set: every prefix lies inside the network's
// declared space. Otherwise ErrAuthority.
//
// By peering (kind 4): the one grant s.Grants holds for the route's
// gateway has not expired, is the owner's and has the role border;
// s.Peerings holds this network's record for the peer and the peer's
// record for this network, neither expired, both naming the gateway as a
// border; and every prefix lies inside the import list of this network's
// record. Otherwise ErrPeering. Every prefix also lies inside the export
// list of the peer's record, which is what the peer opens to this network;
// otherwise, and always when that list is empty, ErrExport.
func Authorized(r *Route, s *State) error {
	if err := s.clock(); err != nil {
		return err
	}
	name, err := NameOf(r)
	if err != nil {
		return err
	}
	if r.Network != s.Network {
		return fmt.Errorf("%w: the record is for %x", ErrNetwork, r.Network[:8])
	}
	if !Live(r, s.Now) {
		return fmt.Errorf("%w: the route record expired at %d", ErrAuthority, r.Expiry)
	}
	g := s.grant(r.Gateway)
	if g != nil && !Live(g, s.Now) {
		g = nil
	}
	if name.Authority == EvidenceGrant {
		for _, p := range r.Prefixes {
			if IsDefault(p.Prefix) {
				// A default route: the way out of the network, only ::/0
				// (IPv4 is never exported), and only from a gateway whose
				// grant the owner marked as an Internet border.
				if !p.Prefix.Addr().Is6() {
					return fmt.Errorf("%w: %v: only ::/0 is a default route a grant may carry", ErrAuthority, p.Prefix)
				}
				if g == nil || !g.Internet || (g.Role != RoleGateway && g.Role != RoleBorder) ||
					(g.Evidence != EvidenceGrant && g.Evidence != EvidenceAttestation && g.Evidence != EvidenceOrigin) {
					return fmt.Errorf("%w: no live grant makes %x the network's Internet border", ErrAuthority, r.Gateway[:8])
				}
				continue
			}
			if g == nil || !g.reaches(p.Prefix) || (g.Evidence != EvidenceGrant && g.Evidence != EvidenceAttestation && g.Evidence != EvidenceOrigin) {
				return fmt.Errorf("%w: no live grant gives %x the prefix %v", ErrAuthority, r.Gateway[:8], p.Prefix)
			}
			if len(s.Space) > 0 && !within(s.Space, p.Prefix) {
				return fmt.Errorf("%w: %v lies outside the network's declared space", ErrAuthority, p.Prefix)
			}
		}
		if err := s.evidence(g); err != nil {
			return err
		}
		return siteOf(r, g)
	}
	// NameOf takes no kind but a grant and peering.
	if g == nil || g.Role != RoleBorder || g.Evidence != EvidenceGrant {
		return fmt.Errorf("%w: %x holds no live grant as a border gateway", ErrPeering, r.Gateway[:8])
	}
	for _, p := range r.Prefixes {
		if IsDefault(p.Prefix) {
			// Only an Internet-marked grant carries a default route; a
			// peering never does, whatever its lists hold.
			return fmt.Errorf("%w: a default route %v by peering", ErrPeering, p.Prefix)
		}
	}
	ours, theirs := s.peering(s.Network, name.Peer), s.peering(name.Peer, s.Network)
	for _, p := range []*Peering{ours, theirs} {
		if p == nil || !Live(p, s.Now) || !p.Names(r.Gateway) {
			return fmt.Errorf("%w: the two peering records with %x are not both in force naming %x", ErrPeering, name.Peer[:8], r.Gateway[:8])
		}
	}
	for _, p := range r.Prefixes {
		if !ours.Accepts(p.Prefix) {
			return fmt.Errorf("%w: %v is not in the import list", ErrPeering, p.Prefix)
		}
	}
	for _, p := range r.Prefixes {
		if !theirs.Exports(p.Prefix) {
			return fmt.Errorf("%w: %v is not in the export list of %x", ErrExport, p.Prefix, name.Peer[:8])
		}
	}
	return siteOf(r, g)
}

// evidence checks the evidence of a grant by kind 2 or 3; kind 1 needs
// none.
func (s *State) evidence(g *Grant) error {
	if g.Evidence == EvidenceGrant {
		return nil
	}
	if s.Evidence == nil {
		return &evidenceError{err: fmt.Errorf("%w: the grant to %x is by evidence kind %d and no evidence verifier is configured", ErrEvidence, g.Member[:8], g.Evidence)}
	}
	if err := s.Evidence.VerifyGrant(g, s.Now); err != nil {
		return &evidenceError{err: fmt.Errorf("%w: the grant to %x, kind %d: %w", ErrEvidence, g.Member[:8], g.Evidence, err), temporary: temporary(err)}
	}
	return nil
}

// evidenceError carries whether a verifier's refusal may pass later.
type evidenceError struct {
	err       error
	temporary bool
}

func (e *evidenceError) Error() string   { return e.err.Error() }
func (e *evidenceError) Unwrap() error   { return e.err }
func (e *evidenceError) Temporary() bool { return e.temporary }

func temporary(err error) bool {
	var t interface{ Temporary() bool }
	return errors.As(err, &t) && t.Temporary()
}

// siteOf holds a route record to the site of the grant that authorizes it:
// the same bytes, or none in both.
func siteOf(r *Route, g *Grant) error {
	if bytes.Equal(r.Site, g.Site) {
		return nil
	}
	if len(g.Site) == 0 {
		return fmt.Errorf("%w: the route names the site %q and the grant to %x names none", ErrSite, r.Site, r.Gateway[:8])
	}
	return fmt.Errorf("%w: the route names the site %q and the grant to %x names %q", ErrSite, r.Site, r.Gateway[:8], g.Site)
}
