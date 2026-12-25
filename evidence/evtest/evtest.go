// Package evtest makes kind 2 evidence for tests of holders that wire an
// evidence checker: a binding and an RSC with the structure package
// evidence reads, with a real EE certificate and no signature. Only a
// validator checks a signature, and in such a test the validator is an
// evidence.Fake. Nothing made here validates under Routinator or
// rpki-client; the lab trial (test/rsc) makes evidence that does.
package evtest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"math/big"
	"time"

	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"

	"github.com/lightwebinc/bvpc/vrec"
)

var (
	oidSignedData = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
	oidChecklist  = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 1, 48}
	oidSHA256     = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	tagCtx0Cons   = cbasn1.Tag(0).ContextSpecific().Constructed()
	tagCtx1Cons   = cbasn1.Tag(1).ContextSpecific().Constructed()
)

// Kind2 is kind 2 evidence: the binding of key to as and the prefixes
// until notAfter, and an RSC over it whose resources are as and the
// prefixes and whose EE certificate is valid from notBefore to notAfter.
// The bytes are framed as a grant carries them (evidence.Frame).
func Kind2(key [33]byte, as uint32, prefixes []vrec.Prefix, notBefore, notAfter time.Time) ([]byte, error) {
	b := &vrec.Binding{Key: key, AS: as, Prefixes: prefixes, NotAfter: uint64(max(notAfter.Unix(), 0))} //nolint:gosec // not negative
	bb, err := b.Encode()
	if err != nil {
		return nil, err
	}
	rsc, err := RSC(as, prefixes, sha256.Sum256(bb), notBefore, notAfter)
	if err != nil {
		return nil, err
	}
	if len(bb) > 0xffff || len(rsc) > 0xffff {
		return nil, errors.New("evtest: too long")
	}
	out := binary.BigEndian.AppendUint16(nil, uint16(len(bb))) //nolint:gosec // bounded above
	out = append(out, bb...)
	out = binary.BigEndian.AppendUint16(out, uint16(len(rsc))) //nolint:gosec // bounded above
	return append(out, rsc...), nil
}

// RSC is an unsigned RSC whose resources are as and the prefixes and
// whose checklist lists digest once, without a file name.
func RSC(as uint32, prefixes []vrec.Prefix, digest [32]byte, notBefore, notAfter time.Time) ([]byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "ee"}, NotBefore: notBefore, NotAfter: notAfter}
	cert, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	var c cryptobyte.Builder
	c.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) { // ResourceBlock
			b.AddASN1(tagCtx0Cons, func(b *cryptobyte.Builder) {
				b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
					b.AddASN1(tagCtx0Cons, func(b *cryptobyte.Builder) {
						b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) { b.AddASN1Int64(int64(as)) })
					})
				})
			})
			b.AddASN1(tagCtx1Cons, func(b *cryptobyte.Builder) {
				b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
					for _, fam := range []byte{1, 2} {
						var ps []vrec.Prefix
						for _, p := range prefixes {
							if (fam == 1) == p.Addr().Is4() {
								ps = append(ps, p)
							}
						}
						if len(ps) == 0 {
							continue
						}
						b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
							b.AddASN1OctetString([]byte{0, fam})
							b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
								for _, p := range ps {
									n := (p.Bits() + 7) / 8
									b.AddASN1(cbasn1.BIT_STRING, func(b *cryptobyte.Builder) {
										b.AddUint8(uint8(n*8 - p.Bits())) //nolint:gosec // 0 to 7
										b.AddBytes(p.Addr().AsSlice()[:n])
									})
								}
							})
						})
					}
				})
			})
		})
		b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) { b.AddASN1ObjectIdentifier(oidSHA256) })
		b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
			b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) { b.AddASN1OctetString(digest[:]) })
		})
	})
	content, err := c.Bytes()
	if err != nil {
		return nil, err
	}
	var o cryptobyte.Builder
	o.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddASN1ObjectIdentifier(oidSignedData)
		b.AddASN1(tagCtx0Cons, func(b *cryptobyte.Builder) {
			b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
				b.AddASN1Int64(3)
				b.AddASN1(cbasn1.SET, func(b *cryptobyte.Builder) {
					b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) { b.AddASN1ObjectIdentifier(oidSHA256) })
				})
				b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
					b.AddASN1ObjectIdentifier(oidChecklist)
					b.AddASN1(tagCtx0Cons, func(b *cryptobyte.Builder) { b.AddASN1OctetString(content) })
				})
				b.AddASN1(tagCtx0Cons, func(b *cryptobyte.Builder) { b.AddBytes(cert) })
				b.AddASN1(cbasn1.SET, func(*cryptobyte.Builder) {})
			})
		})
	})
	return o.Bytes()
}
