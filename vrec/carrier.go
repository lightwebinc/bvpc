package vrec

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/transaction/chaintracker"
	"github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/lightwebinc/bcommon/carrier"
	"github.com/lightwebinc/bcommon/guard"
	"github.com/lightwebinc/bcommon/postage"
	"github.com/lightwebinc/bcommon/pushdrop"
	"github.com/lightwebinc/bcommon/verify"
)

// A record travels as the payload of a carrier on one of its signer's
// stamps. These identifiers make a stamp a record stamp. They are
// provisional until bcommon's registry holds them.
const (
	// RecordKeyID is the key id of the carrier's record output.
	RecordKeyID = "record"
	// StampKeyID is the key id of a record stamp. The stamp is made out to
	// no door, so every holder checks it from the signer's identity alone.
	StampKeyID = "stamp"
	// StampTag is the one field of a record stamp.
	StampTag = "gw\x05"
	// MaxProof bounds a record's stamp proof: the carrier, its sheet and
	// the sheet's Merkle path.
	MaxProof = MaxEnvelope + 64<<10
	// TopicPrefix starts the name a control topic is carried under.
	TopicPrefix = "tm_bvpc_"
	// LookupService is the lookup service that answers for records.
	LookupService = "ls_bvpc"
)

// CarryName is the name a network's control topic is carried under:
// TopicPrefix and the first 56 hex characters of the network's TopicID,
// 64 bytes in all.
func CarryName(network [32]byte) string {
	return TopicPrefix + hex.EncodeToString(network[:28])
}

func protocol() wallet.Protocol {
	return wallet.Protocol{SecurityLevel: wallet.SecurityLevelEveryApp, Protocol: ProtocolName}
}

// Profile is the postage profile of a record's carrier: the payload is one
// envelope, and the identity it names is the envelope's signer. So a
// carrier passes only on a stamp of the signer's own.
func Profile() postage.Profile {
	return postage.Profile{
		Carrier: carrier.Params{
			Derivation: pushdrop.Derivation{Protocol: protocol(), KeyID: RecordKeyID},
			Funding:    &pushdrop.Derivation{Protocol: protocol(), KeyID: StampKeyID},
			FundingTag: []byte(StampTag),
			ValidatePayload: func(b []byte) error {
				_, err := Parse(b)
				return err
			},
		},
		Classify: func([]byte) (bool, error) { return true, nil },
		IdentityOf: func(b []byte) ([]byte, error) {
			e, err := Parse(b)
			if err != nil {
				return nil, err
			}
			return e.Signer[:], nil
		},
	}
}

// Params is what a signer mints record stamps and carriers with
// (carrier.FundingLock, Mint).
func Params() carrier.Params { return Profile().Carrier }

// Mint is the stamp proof of one signed envelope: a carrier on stamp vout
// of the wallet's sheet, as Atomic BEEF with the sheet and its Merkle path.
// The wallet is the envelope's signer.
func Mint(ctx context.Context, w wallet.Interface, originator string, env []byte, sheet *transaction.Transaction, vout uint32) ([]byte, error) {
	if w == nil || sheet == nil {
		return nil, fmt.Errorf("%w: no wallet or no sheet", ErrField)
	}
	if sheet.MerklePath == nil {
		return nil, fmt.Errorf("%w: the sheet has no Merkle path", ErrField)
	}
	if _, err := Parse(env); err != nil {
		return nil, err
	}
	tx, err := carrier.Mint(ctx, w, originator, Params(), env, sheet, vout)
	if err != nil {
		return nil, err
	}
	return tx.AtomicBEEF(false)
}

// The reasons a carrier is refused, as a holder counts them. A reason that
// starts with "stamp_" is one of the postage verifier's own.
const (
	ReasonUnavailable = "unavailable"
	ReasonForm        = "form"
	ReasonKind        = "unknown_kind"
	ReasonStamp       = "signer_mismatch"
	ReasonSignature   = "bad_signature"
	ReasonField       = "invalid_field"
	ReasonNetwork     = "other_network"
	ReasonSigner      = "wrong_signer"
	ReasonOwner       = "not_owner"
	ReasonSequence    = "lower_sequence"
	ReasonDifferent   = "different_record"
	ReasonAuthority   = "no_authority"
	ReasonPeering     = "no_peering"
	ReasonSite        = "wrong_site"
	ReasonExport      = "not_exported"
	ReasonEvidence    = "evidence_rsc"
)

var stampCodes = []verify.Code{verify.RefusedDecode, verify.RefusedMineable, verify.RefusedUnlocking, verify.RefusedSig,
	verify.RefusedUnbound, verify.RefusedValue, verify.RefusedReplay, verify.RefusedFork, verify.RefusedBump,
	verify.RefusedStale, verify.RefusedRetracted}

func stampReason(c verify.Code) string {
	return "stamp_" + strings.ReplaceAll(strings.ToLower(strings.TrimPrefix(string(c), "REFUSED-")), "-", "_")
}

// Reasons are every reason CheckCarrier refuses by.
var Reasons = func() []string {
	out := []string{ReasonUnavailable}
	for _, c := range stampCodes {
		out = append(out, stampReason(c))
	}
	return append(out, ReasonForm, ReasonKind, ReasonStamp, ReasonSignature, ReasonField, ReasonNetwork, ReasonSigner,
		ReasonOwner, ReasonSequence, ReasonDifferent, ReasonAuthority, ReasonPeering, ReasonSite, ReasonExport, ReasonEvidence)
}()

// Refusal is why a carrier was not taken. NotYet says the verdict could
// change with nothing but time or what else arrives: headers that have not
// reached the sheet's block, an owner not proven yet, a grant that may
// still come.
type Refusal struct {
	Reason string
	NotYet bool
	Err    error
}

func (r *Refusal) Error() string { return r.Reason + ": " + r.Err.Error() }

// Unwrap gives the error under the reason.
func (r *Refusal) Unwrap() error { return r.Err }

// Reason is the reason an error of CheckCarrier or ProveOwner refuses by,
// or "" for an error that is not a refusal.
func Reason(err error) string {
	var r *Refusal
	if errors.As(err, &r) {
		return r.Reason
	}
	return ""
}

func refuseStamp(code verify.Code, why string) *Refusal {
	err := fmt.Errorf("%s: %s", code, why)
	switch code {
	case verify.Error:
		return &Refusal{Reason: ReasonUnavailable, NotYet: true, Err: err}
	case verify.RefusedKeyDerive:
		// The record or the stamp is not locked to a key of the identity
		// the envelope names as its signer.
		return &Refusal{Reason: ReasonStamp, Err: fmt.Errorf("%w: %w", ErrStamp, err)}
	}
	return &Refusal{Reason: stampReason(code), NotYet: code == verify.RefusedBump || code == verify.RefusedStale, Err: err}
}

// refuseRecord names the reason of an error of Check or Authorized.
func refuseRecord(err error, env []byte) *Refusal {
	r := &Refusal{Err: err}
	switch {
	case errors.Is(err, ErrKind):
		r.Reason = ReasonKind
	case errors.Is(err, ErrStamp):
		r.Reason = ReasonStamp
	case errors.Is(err, ErrSignature):
		r.Reason = ReasonSignature
	case errors.Is(err, ErrNetwork):
		r.Reason = ReasonNetwork
	case errors.Is(err, ErrSigner):
		r.Reason = ReasonSigner
	case errors.Is(err, ErrNoOwner):
		r.Reason, r.NotYet = ReasonOwner, true
	case errors.Is(err, ErrSequence):
		r.Reason = ReasonSequence
	case errors.Is(err, ErrDifferent):
		r.Reason = ReasonDifferent
	case errors.Is(err, ErrAuthority):
		r.Reason = ReasonAuthority
	case errors.Is(err, ErrPeering):
		r.Reason = ReasonPeering
	case errors.Is(err, ErrSite):
		r.Reason = ReasonSite
	case errors.Is(err, ErrExport):
		r.Reason = ReasonExport
	case errors.Is(err, ErrEvidence):
		r.Reason, r.NotYet = ReasonEvidence, temporary(err)
	default:
		r.Reason = ReasonField
		if _, perr := Parse(env); perr != nil {
			r.Reason = ReasonForm
		}
	}
	return r
}

// ProveOwner checks a data topic's ownership proof against headers and
// returns the proven topic, whose Owner is the network's owner. It is the
// check bgateway makes of a network's topic proof. A proof that does not
// pass is a Refusal by ReasonOwner, or by ReasonUnavailable when the header
// source could not answer.
func ProveOwner(ctx context.Context, headers chaintracker.ChainTracker, proof []byte, network [32]byte) (*postage.Topic, error) {
	t, code, why := (&postage.Verifier{Headers: headers, MaxBytes: MaxProof}).ProveTopic(ctx, proof, &network)
	switch code {
	case verify.Verified:
		return t, nil
	case verify.Error:
		return nil, refuseStamp(code, why)
	}
	return nil, &Refusal{Reason: ReasonOwner, NotYet: code == verify.RefusedBump, Err: fmt.Errorf("%w: %s: %s", ErrNoOwner, code, why)}
}

// Carried is a record whose carrier passed CheckCarrier.
type Carried struct {
	*Checked
	// Stamp is the stamp the carrier used.
	Stamp *postage.Stamp
	// Waiting is a route record that is kept and not used yet: the grant,
	// or the peering records, that would give it authority are not held.
	Waiting bool
}

// Pending reports whether the records that would give a route its
// authority are not all held and live: the gateway's grant and, for a route
// by peering, the two peering records. A route that is pending is kept and
// waits; one that is not and fails Authorized is refused.
func Pending(r *Route, s *State) bool {
	name, err := NameOf(r)
	if err != nil {
		return false
	}
	if g := s.grant(r.Gateway); g == nil || !Live(g, s.Now) {
		return true
	}
	if name.Authority != EvidencePeering {
		return false
	}
	for _, p := range []*Peering{s.peering(s.Network, name.Peer), s.peering(name.Peer, s.Network)} {
		if p == nil || !Live(p, s.Now) {
			return true
		}
	}
	return false
}

// Carrier reads a stamp proof's carrier and the payload it holds, with
// nothing checked: enough to name or sort a record before CheckCarrier
// judges it, and to read one a holder stored after it passed.
func Carrier(proof []byte) (*transaction.Transaction, []byte, error) {
	if len(proof) > MaxProof {
		return nil, nil, fmt.Errorf("%w: the proof is over %d bytes", ErrField, MaxProof)
	}
	_, tx, _, err := guard.ParseBEEFWithin(proof, MaxProof, guard.DefaultLimits())
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrField, err)
	}
	if tx == nil {
		return nil, nil, fmt.Errorf("%w: the proof names no transaction", ErrField)
	}
	c, err := carrier.Decode(tx, func([]byte) (bool, error) { return true, nil })
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrField, err)
	}
	return tx, c.Payload, nil
}

// Peek reads the envelope a stamp proof's carrier holds, with nothing
// checked.
func Peek(proof []byte) (*Envelope, error) {
	_, env, err := Carrier(proof)
	if err != nil {
		return nil, err
	}
	return Parse(env)
}

// unheld refuses for now a route record whose authority the holder has
// never held: no grant from the owner to the route's gateway under s.Held
// and, for a route by peering, no peering record of this network for the
// peer. It reads nothing but s.Held.
func unheld(s *State, rt *Route) *Refusal {
	reason, sentinel := ReasonAuthority, ErrAuthority
	name, err := NameOf(rt)
	if err != nil {
		return nil // Check refuses it by its form.
	}
	if name.Authority == EvidencePeering {
		reason, sentinel = ReasonPeering, ErrPeering
	}
	if s.Held == nil || s.Held(Name{Network: s.Network, Kind: KindGrant, Subject: rt.Gateway}) == nil {
		return &Refusal{Reason: reason, NotYet: true, Err: fmt.Errorf("%w: no grant to %x has been held", sentinel, rt.Gateway[:8])}
	}
	if name.Authority == EvidencePeering && s.Held(Name{Network: s.Network, Kind: KindPeering, Peer: name.Peer}) == nil {
		return &Refusal{Reason: reason, NotYet: true, Err: fmt.Errorf("%w: no peering record for %x has been held", sentinel, name.Peer[:8])}
	}
	return nil
}

// CheckCarrier is the whole check of one record as it travels, the same
// at an overlay host and at a gateway, in this order:
//
//  1. a route record of this network whose authority the holder has never
//     held (s.Held has nothing under the grant's name or, for a route by
//     peering, the peering record's) is refused for now, before its stamp
//     or any header is looked at: a route of a key the owner never named
//     costs the holder one decode and one lookup, and the holder keeps
//     nothing of it, whatever its sequence or expiry;
//  2. the stamp proof parses within bounds and passes on its sheet, by v
//     (bcommon postage: mined, signed, and under v's policy);
//  3. the checks of Check on the envelope the carrier holds, with the
//     stamp's identity as s.Stamp: form, kind, signer, signature, the
//     record's form and network, who may sign it (s.Owner is the owner
//     ProveOwner proved), and the sequence against s.Held;
//  4. for a route record that is live, whatever the decision, its
//     authority (one that has expired is a withdrawal). Authorized
//     passes: the route is in force. The grant, or a peering record, is
//     held and not live, or the peer's record has not come (Pending): the
//     route is taken and marked Waiting. The records are held and live
//     and do not cover the route: refused.
//
// Every refusal is a *Refusal. s.Stamp is set by this function.
func CheckCarrier(ctx context.Context, v *postage.Verifier, proof []byte, s *State) (*Carried, error) {
	if v == nil || s == nil {
		return nil, fmt.Errorf("%w: no verifier or no state", ErrField)
	}
	if err := s.clock(); err != nil {
		return nil, err
	}
	if _, env, err := Carrier(proof); err == nil {
		if e, err := Parse(env); err == nil && e.Kind == KindRoute {
			if r, err := e.Record(); err == nil {
				if rt, ok := r.(*Route); ok && rt.Network == s.Network {
					if ref := unheld(s, rt); ref != nil {
						return nil, ref
					}
				}
			}
		}
	}
	stamp, code, why := v.Check(ctx, proof, Profile())
	if code != verify.Verified {
		if code == verify.RefusedDecode {
			// A carrier whose envelope does not parse names no identity,
			// so the verifier cannot go on: the refusal is the envelope's.
			if _, env, err := Carrier(proof); err == nil {
				if _, err := Parse(env); err != nil {
					return nil, refuseRecord(err, env)
				}
			}
		}
		return nil, refuseStamp(code, why)
	}
	st := *s
	st.Stamp = stamp.Minter
	c, err := Check(stamp.Payload, &st)
	if err != nil {
		r := refuseRecord(err, stamp.Payload)
		// The owner's peering record for the route's peer may still come.
		r.NotYet = r.NotYet || errors.Is(err, ErrPeering)
		return nil, r
	}
	out := &Carried{Checked: c, Stamp: stamp}
	if rt, ok := c.Record.(*Route); ok {
		// Step 1 found its grant held. A withdrawal has expired and claims no authority.
		if Live(rt, st.Now) {
			if err := Authorized(rt, &st); err != nil {
				if !Pending(rt, &st) {
					return nil, refuseRecord(err, stamp.Payload)
				}
				out.Waiting = true
			}
		}
	}
	return out, nil
}
