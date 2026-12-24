package vrec

import (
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
	// Grants are the grants the holder has taken for Network. Authorized
	// reads the ones that have not expired.
	Grants []*Grant
	// Peerings are the peering records the holder has taken: Network's
	// own, and those of other networks that name Network, each checked
	// under its own owner. Authorized reads the ones that have not expired.
	Peerings []*Peering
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
//  1. the envelope's form, with no key but its five, and a known kind
//     (bcommon record's errors, ErrCritical, ErrField, ErrKind);
//  2. the signer is the identity the carrier's stamp key derives from
//     (ErrStamp);
//  3. the signature is the signer's (ErrSignature);
//  4. the record's form, and that of a record that travels alone: a grant
//     by evidence kind 1 carries no evidence bytes, a route record shows
//     one authority (bcommon record's errors, ErrCritical, ErrField); it
//     names this network (ErrNetwork);
//  5. the signer may sign this kind: the proven owner for a network
//     record, a grant and a peering record, and the gateway it names for a
//     route record (ErrNoOwner, ErrSigner);
//  6. the sequence is not below the one held for the record's name, and
//     the record is the same if the sequence is (ErrSequence,
//     ErrDifferent).
//
// A route record that passes is kept; it is used only once Authorized also
// passes, which may be later, when its grant or its peering records arrive.
func Check(env []byte, s *State) (*Checked, error) {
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
	if g, ok := r.(*Grant); ok && g.Evidence == EvidenceGrant && len(g.EvidenceData) != 0 {
		return nil, fmt.Errorf("%w: a grant by evidence kind 1 carries no bytes: the owner's signature is the evidence", ErrField)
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
	} else {
		if checkKey(s.Owner, "owner") != nil {
			return nil, ErrNoOwner
		}
		if e.Signer != s.Owner {
			return nil, fmt.Errorf("%w: signed by %x, not the network's owner", ErrSigner, e.Signer[:8])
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
// it shows.
//
// By a grant (kind 1): every prefix lies inside a prefix that a grant of
// s.Grants gives the route's gateway, no longer than that grant's maximum
// length; the grant is the owner's (evidence kind 1), to a gateway or a
// border gateway, for this network, and has not expired. Otherwise
// ErrAuthority.
//
// By peering (kind 4): s.Peerings holds this network's record for the peer
// and the peer's record for this network, neither expired, both naming the
// route's gateway as a border, and every prefix lies inside the import list
// of this network's record. Otherwise ErrPeering.
//
// Any other authority kind gives nothing here: ErrAuthority.
func Authorized(r *Route, s *State) error {
	name, err := NameOf(r)
	if err != nil {
		return err
	}
	if r.Network != s.Network {
		return fmt.Errorf("%w: the record is for %x", ErrNetwork, r.Network[:8])
	}
	switch name.Authority {
	case EvidenceGrant:
		for _, p := range r.Prefixes {
			ok := false
			for _, g := range s.Grants {
				if g != nil && g.Network == s.Network && g.Member == r.Gateway && Live(g, s.Now) && g.Covers(p.Prefix) {
					ok = true
					break
				}
			}
			if !ok {
				return fmt.Errorf("%w: no live grant gives %x the prefix %v", ErrAuthority, r.Gateway[:8], p.Prefix)
			}
		}
		return nil
	case EvidencePeering:
		var ours, theirs *Peering
		for _, p := range s.Peerings {
			if p == nil || !Live(p, s.Now) || !p.Names(r.Gateway) {
				continue
			}
			switch {
			case p.Network == s.Network && p.Peer == name.Peer:
				ours = p
			case p.Network == name.Peer && p.Peer == s.Network:
				theirs = p
			}
		}
		if ours == nil || theirs == nil {
			return fmt.Errorf("%w: the two peering records with %x are not both in force naming %x", ErrPeering, name.Peer[:8], r.Gateway[:8])
		}
		for _, p := range r.Prefixes {
			if !ours.Accepts(p.Prefix) {
				return fmt.Errorf("%w: %v is not in the import list", ErrPeering, p.Prefix)
			}
		}
		return nil
	}
	return fmt.Errorf("%w: authority kind %d gives nothing", ErrAuthority, name.Authority)
}
