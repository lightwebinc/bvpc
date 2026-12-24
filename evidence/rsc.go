package evidence

import (
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

// MaxRSC bounds an RSC's bytes.
const MaxRSC = 4096

var (
	oidSignedData   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
	oidChecklist    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 1, 48}
	oidSHA256       = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	errRSC          = errors.New("evidence: not an RSC this package reads")
	tagCtx0Cons     = cbasn1.Tag(0).ContextSpecific().Constructed()
	tagCtx1Cons     = cbasn1.Tag(1).ContextSpecific().Constructed()
	tagCtx0Implicit = cbasn1.Tag(0).ContextSpecific().Constructed()
)

// ASRange is an AS number or a range of them, inclusive.
type ASRange struct{ Min, Max uint32 }

// AddrRange is a range of addresses of one family, inclusive: a prefix or
// an RFC 3779 range.
type AddrRange struct{ Min, Max netip.Addr }

// Entry is one checklist entry: a SHA-256 digest, and a file name or none.
type Entry struct {
	Name    string
	HasName bool
	Digest  [32]byte
}

// RSC is what this package reads of an RPKI Signed Checklist (RFC 9323):
// the resources it is signed with, its checklist, and the validity of its
// end-entity certificate. Nothing here is trusted until a validator has
// checked the same bytes: this reading only says what the checklist claims.
type RSC struct {
	AS        []ASRange
	Addrs     []AddrRange
	Checklist []Entry
	NotBefore time.Time
	NotAfter  time.Time
}

// ParseRSC reads an RSC: a CMS ContentInfo of SignedData (RFC 6488) whose
// eContentType is id-ct-signedChecklist and which carries exactly one
// certificate and no CRL, and its eContent, RFC 9323 section 4, with
// SHA-256 as the digest algorithm. It checks no signature.
func ParseRSC(b []byte) (*RSC, error) {
	if len(b) == 0 || len(b) > MaxRSC {
		return nil, fmt.Errorf("%w: %d bytes, 1 to %d", errRSC, len(b), MaxRSC)
	}
	in := cryptobyte.String(b)
	var ci, sd, encap, eContent, certs cryptobyte.String
	var ct, ect asn1.ObjectIdentifier
	var version int64
	if !in.ReadASN1(&ci, cbasn1.SEQUENCE) || !in.Empty() ||
		!ci.ReadASN1ObjectIdentifier(&ct) || !ct.Equal(oidSignedData) ||
		!ci.ReadASN1(&sd, tagCtx0Cons) || !ci.Empty() {
		return nil, fmt.Errorf("%w: not a ContentInfo of SignedData", errRSC)
	}
	var sdBody cryptobyte.String
	if !sd.ReadASN1(&sdBody, cbasn1.SEQUENCE) || !sd.Empty() ||
		!sdBody.ReadASN1Integer(&version) || version != 3 ||
		!sdBody.SkipASN1(cbasn1.SET) ||
		!sdBody.ReadASN1(&encap, cbasn1.SEQUENCE) {
		return nil, fmt.Errorf("%w: not a SignedData version 3", errRSC)
	}
	var octs cryptobyte.String
	if !encap.ReadASN1ObjectIdentifier(&ect) || !ect.Equal(oidChecklist) ||
		!encap.ReadASN1(&octs, tagCtx0Cons) || !encap.Empty() ||
		!octs.ReadASN1(&eContent, cbasn1.OCTET_STRING) || !octs.Empty() {
		return nil, fmt.Errorf("%w: the eContentType is not id-ct-signedChecklist", errRSC)
	}
	if !sdBody.ReadASN1(&certs, tagCtx0Implicit) {
		return nil, fmt.Errorf("%w: no certificate", errRSC)
	}
	var certDER cryptobyte.String
	if !certs.ReadASN1Element(&certDER, cbasn1.SEQUENCE) || !certs.Empty() {
		return nil, fmt.Errorf("%w: not exactly one certificate", errRSC)
	}
	if sdBody.PeekASN1Tag(cbasn1.Tag(1).ContextSpecific().Constructed()) {
		return nil, fmt.Errorf("%w: a CRL in the signed object", errRSC)
	}
	if !sdBody.SkipASN1(cbasn1.SET) || !sdBody.Empty() {
		return nil, fmt.Errorf("%w: the signer infos", errRSC)
	}
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return nil, fmt.Errorf("%w: the EE certificate: %w", errRSC, err)
	}
	r := &RSC{NotBefore: cert.NotBefore, NotAfter: cert.NotAfter}
	if err := r.content(eContent); err != nil {
		return nil, err
	}
	return r, nil
}

// content reads RpkiSignedChecklist (RFC 9323 section 4, explicit tags).
func (r *RSC) content(b cryptobyte.String) error {
	var body, res, alg, list cryptobyte.String
	var algID asn1.ObjectIdentifier
	if !b.ReadASN1(&body, cbasn1.SEQUENCE) || !b.Empty() {
		return fmt.Errorf("%w: the checklist is not a SEQUENCE", errRSC)
	}
	if body.PeekASN1Tag(tagCtx0Cons) {
		// version [0] DEFAULT 0: DER leaves the default out.
		return fmt.Errorf("%w: a checklist version", errRSC)
	}
	if !body.ReadASN1(&res, cbasn1.SEQUENCE) ||
		!body.ReadASN1(&alg, cbasn1.SEQUENCE) || !alg.ReadASN1ObjectIdentifier(&algID) || !algID.Equal(oidSHA256) ||
		!body.ReadASN1(&list, cbasn1.SEQUENCE) || !body.Empty() {
		return fmt.Errorf("%w: the checklist's resources, algorithm (SHA-256 only) or list", errRSC)
	}
	if !alg.Empty() {
		var null cryptobyte.String
		if !alg.ReadASN1(&null, cbasn1.NULL) || !null.Empty() || !alg.Empty() {
			return fmt.Errorf("%w: the digest algorithm's parameters", errRSC)
		}
	}
	if err := r.resources(res); err != nil {
		return err
	}
	for !list.Empty() {
		var e, d cryptobyte.String
		var ent Entry
		if !list.ReadASN1(&e, cbasn1.SEQUENCE) {
			return fmt.Errorf("%w: a checklist entry", errRSC)
		}
		if e.PeekASN1Tag(cbasn1.IA5String) {
			var n cryptobyte.String
			if !e.ReadASN1(&n, cbasn1.IA5String) {
				return fmt.Errorf("%w: a file name", errRSC)
			}
			ent.Name, ent.HasName = string(n), true
		}
		if !e.ReadASN1(&d, cbasn1.OCTET_STRING) || len(d) != 32 || !e.Empty() {
			return fmt.Errorf("%w: a checklist digest", errRSC)
		}
		copy(ent.Digest[:], d)
		r.Checklist = append(r.Checklist, ent)
	}
	if len(r.Checklist) == 0 {
		return fmt.Errorf("%w: an empty checklist", errRSC)
	}
	return nil
}

// resources reads ResourceBlock: asID [0] and ipAddrBlocks [1], at least
// one.
func (r *RSC) resources(b cryptobyte.String) error {
	var asid, ip cryptobyte.String
	var hasAS, hasIP bool
	if !b.ReadOptionalASN1(&asid, &hasAS, tagCtx0Cons) || !b.ReadOptionalASN1(&ip, &hasIP, tagCtx1Cons) || !b.Empty() || (!hasAS && !hasIP) {
		return fmt.Errorf("%w: the resource block", errRSC)
	}
	if hasAS {
		var ids, asnum, list cryptobyte.String
		if !asid.ReadASN1(&ids, cbasn1.SEQUENCE) || !asid.Empty() ||
			!ids.ReadASN1(&asnum, tagCtx0Cons) || !ids.Empty() ||
			!asnum.ReadASN1(&list, cbasn1.SEQUENCE) || !asnum.Empty() || list.Empty() {
			return fmt.Errorf("%w: the AS resources", errRSC)
		}
		for !list.Empty() {
			var a ASRange
			if list.PeekASN1Tag(cbasn1.INTEGER) {
				if !readAS(&list, &a.Min) {
					return fmt.Errorf("%w: an AS number", errRSC)
				}
				a.Max = a.Min
			} else {
				var rg cryptobyte.String
				if !list.ReadASN1(&rg, cbasn1.SEQUENCE) || !readAS(&rg, &a.Min) || !readAS(&rg, &a.Max) || !rg.Empty() || a.Max < a.Min {
					return fmt.Errorf("%w: an AS range", errRSC)
				}
			}
			r.AS = append(r.AS, a)
		}
	}
	if hasIP {
		var fams cryptobyte.String
		if !ip.ReadASN1(&fams, cbasn1.SEQUENCE) || !ip.Empty() || fams.Empty() {
			return fmt.Errorf("%w: the address resources", errRSC)
		}
		for !fams.Empty() {
			var fam, afi, list cryptobyte.String
			if !fams.ReadASN1(&fam, cbasn1.SEQUENCE) || !fam.ReadASN1(&afi, cbasn1.OCTET_STRING) || len(afi) != 2 ||
				!fam.ReadASN1(&list, cbasn1.SEQUENCE) || !fam.Empty() || list.Empty() {
				return fmt.Errorf("%w: an address family", errRSC)
			}
			size := 0
			switch {
			case afi[0] == 0 && afi[1] == 1:
				size = 4
			case afi[0] == 0 && afi[1] == 2:
				size = 16
			default:
				return fmt.Errorf("%w: address family %x", errRSC, []byte(afi))
			}
			for !list.Empty() {
				var a AddrRange
				var ok bool
				if list.PeekASN1Tag(cbasn1.BIT_STRING) {
					var bs asn1.BitString
					if !list.ReadASN1BitString(&bs) {
						return fmt.Errorf("%w: a prefix", errRSC)
					}
					if a.Min, ok = fill(bs, size, false); ok {
						a.Max, ok = fill(bs, size, true)
					}
				} else {
					var rg cryptobyte.String
					var lo, hi asn1.BitString
					if !list.ReadASN1(&rg, cbasn1.SEQUENCE) || !rg.ReadASN1BitString(&lo) || !rg.ReadASN1BitString(&hi) || !rg.Empty() {
						return fmt.Errorf("%w: an address range", errRSC)
					}
					if a.Min, ok = fill(lo, size, false); ok {
						a.Max, ok = fill(hi, size, true)
					}
					ok = ok && a.Min.Compare(a.Max) <= 0
				}
				if !ok {
					return fmt.Errorf("%w: an address", errRSC)
				}
				r.Addrs = append(r.Addrs, a)
			}
		}
	}
	return nil
}

func readAS(s *cryptobyte.String, out *uint32) bool {
	var v int64
	if !s.ReadASN1Integer(&v) || v < 0 || v > 1<<32-1 {
		return false
	}
	*out = uint32(v)
	return true
}

// fill makes an address of size bytes from a BIT STRING's bits, the rest
// zero, or one for the top of a range (RFC 3779 section 2.1.2).
func fill(bs asn1.BitString, size int, ones bool) (netip.Addr, bool) {
	if bs.BitLength > size*8 {
		return netip.Addr{}, false
	}
	var full [16]byte
	for i := range size * 8 {
		bit := ones
		if i < bs.BitLength {
			bit = bs.At(i) == 1
		}
		if bit {
			full[i/8] |= 0x80 >> (i % 8)
		}
	}
	a, _ := netip.AddrFromSlice(full[:size])
	return a, true
}

// holdsAS reports whether the resources hold the AS number.
func (r *RSC) holdsAS(as uint32) bool {
	for _, a := range r.AS {
		if a.Min <= as && as <= a.Max {
			return true
		}
	}
	return false
}

// holdsPrefix reports whether one range of the resources holds all of a
// prefix. Adjacent ranges are not joined: a prefix split across two is
// refused.
func (r *RSC) holdsPrefix(p netip.Prefix) bool {
	lo, hi := p.Masked().Addr(), last(p)
	for _, a := range r.Addrs {
		if a.Min.BitLen() == lo.BitLen() && a.Min.Compare(lo) <= 0 && hi.Compare(a.Max) <= 0 {
			return true
		}
	}
	return false
}

// last is the highest address of a prefix.
func last(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 0x80 >> (i % 8)
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}
