package vrec

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"

	"github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/lightwebinc/bcommon/cbor"
	"github.com/lightwebinc/bcommon/chaintoken"
	"github.com/lightwebinc/bcommon/guard"
	"github.com/lightwebinc/bcommon/record"
)

// Envelope is a record's outside: who signed which body.
type Envelope struct {
	Kind      uint8
	Body      []byte
	Signer    [33]byte
	Signature []byte
}

// message is what an envelope's signature covers.
func message(kind uint8, body []byte) []byte {
	m := make([]byte, 0, len(MagicEnvelope)+2+len(body))
	m = append(m, MagicEnvelope...)
	m = binary.BigEndian.AppendUint16(m, uint16(kind))
	return append(m, body...)
}

// Hash is what a holder keeps of a record beside its sequence: SHA-256 of
// the body. The signature is left out, so one record signed twice is one
// record.
func Hash(body []byte) [32]byte { return sha256.Sum256(body) }

// Sign writes the envelope of r, signed by the wallet's identity. It checks
// what it wrote as a reader would: the envelope's form, the signature, the
// record's form and the form of a record that travels alone (NameOf). Who
// may sign what is Check's to say.
func Sign(ctx context.Context, w wallet.Interface, originator string, r Record) ([]byte, error) {
	if w == nil || r == nil {
		return nil, fmt.Errorf("%w: no wallet or no record", ErrField)
	}
	if _, err := NameOf(r); err != nil {
		return nil, err
	}
	body, err := r.Encode()
	if err != nil {
		return nil, err
	}
	kind := r.Kind()
	d := Derivation()
	res, err := w.CreateSignature(ctx, wallet.CreateSignatureArgs{
		EncryptionArgs: wallet.EncryptionArgs{ProtocolID: d.Protocol, KeyID: d.KeyID, Counterparty: d.Party()},
		Data:           message(kind, body),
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
	env, err := record.Encode(cbor.Map{kv(0, []byte(MagicEnvelope)), kv(1, uint64(kind)), kv(2, body),
		kv(3, id.PublicKey.Compressed()), kv(4, res.Signature.Serialize())}, nil, MaxEnvelope)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrField, err)
	}
	e, err := Parse(env)
	if err == nil {
		err = e.Verify()
	}
	if err == nil {
		var back Record
		if back, err = e.Record(); err == nil {
			_, err = NameOf(back)
		}
	}
	if err != nil {
		return nil, fmt.Errorf("vrec: the envelope just signed does not check: %w", err)
	}
	return env, nil
}

// Parse reads an envelope's form: its five keys and no other, and a kind
// this package reads. It checks no signature: Verify does.
func Parse(env []byte) (*Envelope, error) {
	f, err := record.Decode(env, MaxEnvelope, 4, []byte(MagicEnvelope))
	if err != nil {
		return nil, err
	}
	// The signature covers the kind and the body, and nothing else of the
	// envelope: a key it does not know is one nobody signed.
	for _, e := range f.Extra {
		return nil, fmt.Errorf("%w: envelope key %v", ErrCritical, e.Key)
	}
	kind, err := f.Uint(1, 1, 254)
	if err != nil {
		return nil, err
	}
	body, err := f.BytesRange(2, 1, MaxBody)
	if err != nil {
		return nil, err
	}
	signer, err := f.BytesN(3, 33)
	if err != nil {
		return nil, err
	}
	sig, err := f.BytesRange(4, 8, MaxSignature)
	if err != nil {
		return nil, err
	}
	e := &Envelope{Kind: uint8(kind), Body: body, Signature: sig} //nolint:gosec // 1 to 254
	copy(e.Signer[:], signer)
	if err := checkKey(e.Signer, "signer"); err != nil {
		return nil, err
	}
	if e.Kind < KindGrant || e.Kind > KindTransit {
		return nil, fmt.Errorf("%w: %d", ErrKind, e.Kind)
	}
	return e, nil
}

// Verify checks the envelope's signature under its own signer. It does not
// say the signer may sign this kind of record: Check does.
func (e *Envelope) Verify() error {
	id, err := guard.ParsePubKey(e.Signer[:])
	if err != nil {
		return fmt.Errorf("%w: signer: %w", ErrField, err)
	}
	key, err := Derivation().ExpectedLockingKey(id)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrSignature, err)
	}
	if !chaintoken.VerifyField(key, message(e.Kind, e.Body), e.Signature) {
		return ErrSignature
	}
	return nil
}

// Record reads the envelope's body as the record its kind names.
func (e *Envelope) Record() (Record, error) { return Decode(e.Kind, e.Body) }
