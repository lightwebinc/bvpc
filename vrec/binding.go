package vrec

import (
	"fmt"
	"math"

	"github.com/lightwebinc/bcommon/cbor"
	"github.com/lightwebinc/bcommon/record"
)

// MagicBinding is the magic of a binding, the digital object an RPKI
// Signed Checklist lists for evidence kind 2.
const MagicBinding = "gwb\x01"

// BindingVersion is the one version of a binding this package reads.
const BindingVersion = 1

// MaxBinding bounds a binding's bytes.
const MaxBinding = 2048

// Binding is the network owner's statement that a gateway key may use an
// AS number and prefixes until NotAfter. It is signed by no one: an RPKI
// Signed Checklist (RFC 9323) lists its SHA-256 without a file name, and
// that checklist's signer is the holder of the resources.
//
// The bytes are one deterministic CBOR map with no other keys:
//
//	{0: "gwb\x01", 1: version (1), 2: gateway key (33 bytes),
//	 3: AS number (1 to 2^32-1), 4: prefixes (1 to MaxPrefixes, a route
//	 record's prefix form, ascending encodings, no maximum length),
//	 5: not-after (unix seconds, at least 1)}
type Binding struct {
	Key      [33]byte
	AS       uint32
	Prefixes []Prefix
	NotAfter uint64
}

// Encode writes the binding.
func (b *Binding) Encode() ([]byte, error) {
	if err := checkKey(b.Key, "binding key"); err != nil {
		return nil, err
	}
	if b.AS == 0 || b.NotAfter == 0 {
		return nil, fmt.Errorf("%w: a binding needs an AS number and a not-after", ErrField)
	}
	ps, err := prefixList(b.Prefixes, false)
	if err != nil {
		return nil, err
	}
	for _, p := range b.Prefixes {
		if len(p.Extra) != 0 {
			return nil, fmt.Errorf("%w: a binding's prefix takes no other key", ErrField)
		}
	}
	out, err := record.Encode(cbor.Map{kv(0, []byte(MagicBinding)), kv(1, uint64(BindingVersion)), kv(2, b.Key[:]),
		kv(3, uint64(b.AS)), kv(4, ps), kv(5, b.NotAfter)}, nil, MaxBinding)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrField, err)
	}
	return out, nil
}

// DecodeBinding reads a binding and checks its form. A key it does not
// define, in the binding or in a prefix, is refused: the version is the
// binding's only seam.
func DecodeBinding(body []byte) (*Binding, error) {
	f, err := record.Decode(body, MaxBinding, 5, []byte(MagicBinding))
	if err != nil {
		return nil, err
	}
	if len(f.Extra) != 0 {
		return nil, fmt.Errorf("%w: a binding takes no key above 5", ErrField)
	}
	if _, err := f.Uint(1, BindingVersion, BindingVersion); err != nil {
		return nil, err
	}
	b := &Binding{}
	if b.Key, err = key33(f, 2, "binding key"); err != nil {
		return nil, err
	}
	as, err := f.Uint(3, 1, math.MaxUint32)
	if err != nil {
		return nil, err
	}
	b.AS = uint32(as) //nolint:gosec // bounded above
	if b.Prefixes, err = decodePrefixes(f, 4, false); err != nil {
		return nil, err
	}
	for _, p := range b.Prefixes {
		if len(p.Extra) != 0 {
			return nil, fmt.Errorf("%w: a binding's prefix takes no other key", ErrField)
		}
	}
	if b.NotAfter, err = f.Uint(5, 1, math.MaxUint64); err != nil {
		return nil, err
	}
	return b, nil
}
