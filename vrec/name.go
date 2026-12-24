package vrec

import (
	"fmt"
	"time"
)

// Name is what one record is known by: one record is in force for a name.
// It is comparable, so it keys a map.
type Name struct {
	Network [32]byte
	Kind    uint8
	// Subject is the member of a grant, the gateway of a route record or
	// the station of a transit record; zero for a network record and a
	// peering record.
	Subject [33]byte
	// Authority is a route record's authority kind; zero otherwise.
	Authority uint8
	// Peer is the other network of a peering record, or of a route record
	// by peering; zero otherwise.
	Peer [32]byte
}

// NameOf is the name of a record, and the form check of a record that
// travels alone. A route record shows exactly one authority, which is part
// of its name: an owner's grant (kind 1), with no evidence bytes, or
// peering (kind 4), with the peer network's 32 bytes. No other kind names a
// route record, so a gateway has one name of its own and one a peer its
// network's owner has named. A grant by evidence kind 1 carries no evidence
// bytes. Anything else is ErrField.
func NameOf(r Record) (Name, error) {
	switch v := r.(type) {
	case *Grant:
		if v.Evidence == EvidenceGrant && len(v.EvidenceData) != 0 {
			return Name{}, fmt.Errorf("%w: a grant by evidence kind 1 carries no bytes: the owner's signature is the evidence", ErrField)
		}
		return Name{Network: v.Network, Kind: KindGrant, Subject: v.Member}, nil
	case *Network:
		return Name{Network: v.Network, Kind: KindNetwork}, nil
	case *Peering:
		return Name{Network: v.Network, Kind: KindPeering, Peer: v.Peer}, nil
	case *Transit:
		return Name{Network: v.Topic, Kind: KindTransit, Subject: v.Station}, nil
	case *Route:
		if len(v.Authority) != 1 {
			return Name{}, fmt.Errorf("%w: a route record shows one authority, not %d", ErrField, len(v.Authority))
		}
		a := v.Authority[0]
		n := Name{Network: v.Network, Kind: KindRoute, Subject: v.Gateway, Authority: a.Kind}
		switch a.Kind {
		case EvidenceGrant:
			if len(a.Evidence) != 0 {
				return Name{}, fmt.Errorf("%w: authority by a grant carries no bytes", ErrField)
			}
		case EvidencePeering:
			if len(a.Evidence) != len(n.Peer) {
				return Name{}, fmt.Errorf("%w: authority by peering carries the peer network's 32 bytes", ErrField)
			}
			copy(n.Peer[:], a.Evidence)
			if n.Peer == v.Network {
				return Name{}, fmt.Errorf("%w: a network does not peer with itself", ErrField)
			}
		default:
			return Name{}, fmt.Errorf("%w: a route record that travels alone shows a grant or peering, not authority kind %d", ErrField, a.Kind)
		}
		return n, nil
	}
	return Name{}, fmt.Errorf("%w: no record", ErrField)
}

// Held is what a holder keeps for a name: the highest sequence it took and
// the hash of that record (Hash).
type Held struct {
	Sequence uint64
	Hash     [32]byte
}

// Decision is what a holder does with a record that may be taken.
type Decision uint8

const (
	// Refuse is the decision beside an error.
	Refuse Decision = iota
	// Take puts the record in force under its name.
	Take
	// Same is the record already held: nothing changes.
	Same
	// Withdraw keeps the record's sequence and hash and leaves nothing in
	// force under its name: the record has already expired.
	Withdraw
)

// String names the decision.
func (d Decision) String() string {
	switch d {
	case Take:
		return "take"
	case Same:
		return "same"
	case Withdraw:
		return "withdraw"
	}
	return "refuse"
}

// Expired reports whether an expiry has passed at now. The expiry has no
// slack: a record is used up to, and not at, its expiry. A clock at or
// before 1970 expires nothing here, which is why Check and Authorized
// refuse one (ErrNoClock).
func Expired(expiry uint64, now time.Time) bool {
	return uint64(max(now.Unix(), 0)) >= expiry //nolint:gosec // not negative
}

// Live reports whether a record has not expired at now.
func Live(r Record, now time.Time) bool { return !Expired(ExpiryOf(r), now) }

// Supersedes decides whether an incoming record replaces what is held for
// its name. held is nil when nothing is. A lower sequence is ErrSequence;
// the held sequence with another hash is ErrDifferent, and with the same
// hash is Same. Otherwise the record is taken, or, when its expiry has
// already passed at now, it withdraws the name.
func Supersedes(held *Held, in Held, expiry uint64, now time.Time) (Decision, error) {
	if held != nil {
		switch {
		case in.Sequence < held.Sequence:
			return Refuse, fmt.Errorf("%w: %d, below %d", ErrSequence, in.Sequence, held.Sequence)
		case in.Sequence == held.Sequence && in.Hash != held.Hash:
			return Refuse, fmt.Errorf("%w: sequence %d", ErrDifferent, in.Sequence)
		case in.Sequence == held.Sequence:
			return Same, nil
		}
	}
	if Expired(expiry, now) {
		return Withdraw, nil
	}
	return Take, nil
}
