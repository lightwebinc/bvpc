package vrec

import (
	"context"
	"fmt"

	"github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/lightwebinc/bcommon/cbor"
	"github.com/lightwebinc/bcommon/record"
)

// The static file of bgateway: one envelope of kind 1 around a table of
// grants and route records, signed by the network's owner. This package
// writes it, so that a network kept as records can be handed to a gateway
// that reads a static file. It does not read one.
const (
	// KindTable is the envelope kind of a static file.
	KindTable uint8 = 1
	// MagicTable is key 0 of a table.
	MagicTable = "gwt\x01"
	// MaxFile bounds a static file; MaxGrants and MaxRoutes its lists.
	MaxFile   = 1 << 20
	MaxGrants = 1024
	MaxRoutes = 1024
)

// Table is the body of a static file. Its grants and route records have the
// bytes they have as single records.
type Table struct {
	Network  [32]byte
	Sequence uint64
	// Issued and Expiry are unix seconds.
	Issued uint64
	Expiry uint64
	Grants []*Grant
	Routes []*Route
}

// Encode writes the table: an envelope's body. Each list is in ascending
// order of its elements' encodings, with no element twice.
func (t *Table) Encode() ([]byte, error) {
	if t.Sequence == 0 || t.Expiry <= t.Issued {
		return nil, fmt.Errorf("%w: a table needs a sequence, and an expiry after its issue", ErrField)
	}
	inner := func(r Record) (cbor.Value, error) {
		if NetworkOf(r) != t.Network {
			return nil, ErrNetwork
		}
		b, err := r.Encode()
		if err != nil {
			return nil, err
		}
		return cbor.DecodeValue(b)
	}
	gs, err := list(len(t.Grants), MaxGrants, "grants", func(i int) (cbor.Value, error) { return inner(t.Grants[i]) })
	if err != nil {
		return nil, err
	}
	rs, err := list(len(t.Routes), MaxRoutes, "routes", func(i int) (cbor.Value, error) { return inner(t.Routes[i]) })
	if err != nil {
		return nil, err
	}
	b, err := record.Encode(cbor.Map{kv(0, []byte(MagicTable)), kv(1, t.Network[:]), kv(2, t.Sequence), kv(3, t.Issued),
		kv(4, t.Expiry), kv(5, gs), kv(6, rs)}, nil, MaxFile)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrField, err)
	}
	return b, nil
}

// SignTable writes the static file of t, signed by the wallet's identity,
// which must be the network's owner for a gateway to take the file. It
// checks the signature it wrote.
func SignTable(ctx context.Context, w wallet.Interface, originator string, t *Table) ([]byte, error) {
	if w == nil || t == nil {
		return nil, fmt.Errorf("%w: no wallet or no table", ErrField)
	}
	body, err := t.Encode()
	if err != nil {
		return nil, err
	}
	d := Derivation()
	res, err := w.CreateSignature(ctx, wallet.CreateSignatureArgs{
		EncryptionArgs: wallet.EncryptionArgs{ProtocolID: d.Protocol, KeyID: d.KeyID, Counterparty: d.Party()},
		Data:           message(KindTable, body),
	}, originator)
	if err != nil {
		return nil, err
	}
	if res == nil || res.Signature == nil {
		return nil, fmt.Errorf("%w: the wallet returned no signature", ErrSignature)
	}
	id, err := w.GetPublicKey(ctx, wallet.GetPublicKeyArgs{IdentityKey: true}, originator)
	if err != nil {
		return nil, err
	}
	if id == nil || id.PublicKey == nil {
		return nil, fmt.Errorf("%w: the wallet returned no identity key", ErrSignature)
	}
	e := &Envelope{Kind: KindTable, Body: body, Signature: res.Signature.Serialize()}
	copy(e.Signer[:], id.PublicKey.Compressed())
	if err := e.Verify(); err != nil {
		return nil, fmt.Errorf("vrec: the file just signed does not check: %w", err)
	}
	file, err := record.Encode(cbor.Map{kv(0, []byte(MagicEnvelope)), kv(1, uint64(KindTable)), kv(2, body),
		kv(3, e.Signer[:]), kv(4, e.Signature)}, nil, MaxFile)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrField, err)
	}
	return file, nil
}
