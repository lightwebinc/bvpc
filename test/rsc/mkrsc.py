#!/usr/bin/env python3
"""Lab RPKI objects for RSC trials: a trust anchor, its publication point
(CRL and manifest), a TAL, and RSCs (RFC 9323) over a binding file.

Lab only. Every key is made at run time in the output directory and is
never meant to leave it. The trust anchor holds documentation resources
only: 2001:db8::/32 (RFC 3849), AS 64496-64511 (RFC 5398) and
AS 65536-65551 (RFC 5398).

Usage:
  mkrsc.py repo   OUT [--revoke NAME ...]   trust anchor, CRL, manifest, TAL
  mkrsc.py rsc    OUT NAME FILE --as A[-B] ... --prefix P ... [--ee-as ..]
                                           [--ee-prefix ..] [--named]
                                           [--ee-from DAYS] [--ee-days DAYS]
  mkrsc.py binding OUT/FILE --as N --prefix P ... [--key HEX] [--not-after UNIX]
                                           a binding (deterministic CBOR)
  mkrsc.py roa    OUT NAME --as N --prefix P[-MAX] ... [--remove]
                                           a ROA (RFC 9582) published in the
                                           trust anchor's publication point,
                                           or taken out of it; the manifest
                                           and CRL are made again

Revocations (--revoke) are kept in OUT/state.json: a later repo or roa
keeps every name revoked before.

Needs python3-cryptography. DER for CMS and the RPKI eContent is written
here by hand, so no patched OpenSSL is needed.
"""

import argparse
import datetime as dt
import hashlib
import ipaddress
import json
import os
import sys

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.x509.oid import NameOID

# rsync base the objects name. Nothing is ever fetched from it: the
# validators run with an rsync wrapper that maps it to a local directory.
BASE = "rsync://rpki.example/repo/"
TA_RES_V6 = ["2001:db8::/32"]
TA_RES_AS = [(64496, 64511), (65536, 65551)]

OID_SHA256 = "2.16.840.1.101.3.4.2.1"
OID_RSA = "1.2.840.113549.1.1.1"
OID_SIGNED_DATA = "1.2.840.113549.1.7.2"
OID_CT_ATTR = "1.2.840.113549.1.9.3"
OID_MD_ATTR = "1.2.840.113549.1.9.4"
OID_ST_ATTR = "1.2.840.113549.1.9.5"
OID_CT_MFT = "1.2.840.113549.1.9.16.1.26"
OID_CT_RSC = "1.2.840.113549.1.9.16.1.48"
OID_CT_ROA = "1.2.840.113549.1.9.16.1.24"
OID_IPADDR = x509.ObjectIdentifier("1.3.6.1.5.5.7.1.7")
OID_ASID = x509.ObjectIdentifier("1.3.6.1.5.5.7.1.8")
OID_POLICY = x509.ObjectIdentifier("1.3.6.1.5.5.7.14.2")
AD_CAREPO = x509.ObjectIdentifier("1.3.6.1.5.5.7.48.5")
AD_MFT = x509.ObjectIdentifier("1.3.6.1.5.5.7.48.10")
AD_SIGNEDOBJ = x509.ObjectIdentifier("1.3.6.1.5.5.7.48.11")


# ---- minimal DER ---------------------------------------------------------

def tlv(tag, body):
    n = len(body)
    if n < 0x80:
        ln = bytes([n])
    else:
        b = n.to_bytes((n.bit_length() + 7) // 8, "big")
        ln = bytes([0x80 | len(b)]) + b
    return bytes([tag]) + ln + body


def seq(*items):
    return tlv(0x30, b"".join(items))


def set_of(*items):
    return tlv(0x31, b"".join(sorted(items)))


def integer(v):
    b = v.to_bytes(max(1, (v.bit_length() + 8) // 8), "big", signed=True)
    return tlv(0x02, b)


def octets(b):
    return tlv(0x04, b)


def oid(s):
    p = [int(x) for x in s.split(".")]
    out = bytes([40 * p[0] + p[1]])
    for v in p[2:]:
        enc = [v & 0x7F]
        v >>= 7
        while v:
            enc.append(0x80 | (v & 0x7F))
            v >>= 7
        out += bytes(reversed(enc))
    return tlv(0x06, out)


def gentime(t):
    return tlv(0x18, t.strftime("%Y%m%d%H%M%SZ").encode())


def ctx(n, body, constructed=True):
    return tlv((0xA0 if constructed else 0x80) | n, body)


def bitstring(b, unused=0):
    return tlv(0x03, bytes([unused]) + b)


def ia5(s):
    return tlv(0x16, s.encode())


# ---- RFC 3779 resources ---------------------------------------------------

def _prefix_bits(net):
    """IPAddress as a BIT STRING: the prefix bits, trailing bytes dropped."""
    plen = net.prefixlen
    nbytes = (plen + 7) // 8
    raw = net.network_address.packed[:nbytes]
    unused = nbytes * 8 - plen
    return bitstring(raw, unused)


def ip_blocks(prefixes):
    """IPAddrBlocks / ConstrainedIPAddrBlocks for IPv6 prefixes (AFI 2, no
    SAFI). Prefixes are sorted; overlap is not merged (callers give
    canonical sets)."""
    nets = sorted(ipaddress.ip_network(p) for p in prefixes)
    v6 = [n for n in nets if n.version == 6]
    v4 = [n for n in nets if n.version == 4]
    fams = []
    if v4:
        fams.append(seq(octets(b"\x00\x01"), seq(*[_prefix_bits(n) for n in v4])))
    if v6:
        fams.append(seq(octets(b"\x00\x02"), seq(*[_prefix_bits(n) for n in v6])))
    return seq(*fams)


def as_ids(ranges):
    """ASIdentifiers / ConstrainedASIdentifiers: asnum [0] only."""
    items = []
    for lo, hi in sorted(ranges):
        items.append(integer(lo) if lo == hi else seq(integer(lo), integer(hi)))
    return seq(ctx(0, seq(*items)))


def inherit_ip():
    return seq(seq(octets(b"\x00\x02"), tlv(0x05, b"")))


def inherit_as():
    return seq(ctx(0, tlv(0x05, b"")))


def parse_as(vals):
    out = []
    for v in vals:
        lo, _, hi = v.partition("-")
        out.append((int(lo), int(hi or lo)))
    return out


# ---- keys, certificates, CRL ---------------------------------------------

def now():
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0)


def name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn,
                                         _type=x509.name._ASN1Type.PrintableString)])


def newkey():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def save_key(path, key):
    with open(path, "wb") as f:
        f.write(key.private_bytes(serialization.Encoding.DER,
                                  serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption()))
    os.chmod(path, 0o600)


def load_key(path):
    with open(path, "rb") as f:
        return serialization.load_der_private_key(f.read(), None)


def ski(pub):
    return x509.SubjectKeyIdentifier.from_public_key(pub)


def policies():
    return x509.CertificatePolicies([x509.PolicyInformation(OID_POLICY, None)])


def ta_cert(key, nb, na):
    pub = key.public_key()
    b = (x509.CertificateBuilder()
         .subject_name(name("bvpc-lab-ta"))
         .issuer_name(name("bvpc-lab-ta"))
         .public_key(pub)
         .serial_number(1)
         .not_valid_before(nb)
         .not_valid_after(na)
         .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
         .add_extension(ski(pub), critical=False)
         .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
         .add_extension(x509.SubjectInformationAccess([
             x509.AccessDescription(AD_CAREPO, x509.UniformResourceIdentifier(BASE + "ta/")),
             x509.AccessDescription(AD_MFT, x509.UniformResourceIdentifier(BASE + "ta/ta.mft")),
         ]), critical=False)
         .add_extension(policies(), critical=True)
         .add_extension(x509.UnrecognizedExtension(OID_IPADDR, ip_blocks(TA_RES_V6)), critical=True)
         .add_extension(x509.UnrecognizedExtension(OID_ASID, as_ids(TA_RES_AS)), critical=True))
    return b.sign(key, hashes.SHA256())


def ee_cert(ta_key, ta, serial, key, nb, na, ipext, asext, sia):
    pub = key.public_key()
    b = (x509.CertificateBuilder()
         .subject_name(name("ee-%d" % serial))
         .issuer_name(ta.subject)
         .public_key(pub)
         .serial_number(serial)
         .not_valid_before(nb)
         .not_valid_after(na)
         .add_extension(ski(pub), critical=False)
         .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ta_key.public_key()), critical=False)
         .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), critical=True)
         .add_extension(x509.CRLDistributionPoints([x509.DistributionPoint(
             [x509.UniformResourceIdentifier(BASE + "ta/ta.crl")], None, None, None)]), critical=False)
         .add_extension(x509.AuthorityInformationAccess([x509.AccessDescription(
             x509.oid.AuthorityInformationAccessOID.CA_ISSUERS,
             x509.UniformResourceIdentifier(BASE + "ta.cer"))]), critical=False)
         .add_extension(policies(), critical=True))
    if sia:
        b = b.add_extension(x509.SubjectInformationAccess([x509.AccessDescription(
            AD_SIGNEDOBJ, x509.UniformResourceIdentifier(sia))]), critical=False)
    if ipext is not None:
        b = b.add_extension(x509.UnrecognizedExtension(OID_IPADDR, ipext), critical=True)
    if asext is not None:
        b = b.add_extension(x509.UnrecognizedExtension(OID_ASID, asext), critical=True)
    return b.sign(ta_key, hashes.SHA256())


# ---- CMS signed object (RFC 6488) -----------------------------------------

def signed_object(ctype, econtent, ee, key, t):
    alg_sha = seq(oid(OID_SHA256))
    attrs = [
        seq(oid(OID_CT_ATTR), set_of(oid(ctype))),
        seq(oid(OID_MD_ATTR), set_of(octets(hashlib.sha256(econtent).digest()))),
        seq(oid(OID_ST_ATTR), set_of(tlv(0x17, t.strftime("%y%m%d%H%M%SZ").encode()))),
    ]
    signed_attrs_set = set_of(*attrs)
    sig = key.sign(signed_attrs_set, padding.PKCS1v15(), hashes.SHA256())
    skid = ee.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value.digest
    signer = seq(
        integer(3),
        ctx(0, skid, constructed=False),
        alg_sha,
        b"\xa0" + signed_attrs_set[1:],  # [0] IMPLICIT SET OF Attribute
        seq(oid(OID_RSA), tlv(0x05, b"")),
        octets(sig),
    )
    sd = seq(
        integer(3),
        set_of(alg_sha),
        seq(oid(ctype), ctx(0, octets(econtent))),
        ctx(0, ee.public_bytes(serialization.Encoding.DER)),
        set_of(signer),
    )
    return seq(oid(OID_SIGNED_DATA), ctx(0, sd))


def rsc_content(as_ranges, prefixes, digests, names):
    res = b""
    if as_ranges:
        res += ctx(0, as_ids(as_ranges))
    if prefixes:
        res += ctx(1, ip_blocks(prefixes))
    items = []
    for d, n in zip(digests, names):
        items.append(seq((ia5(n) if n else b"") + octets(d)))
    return seq(seq(res), seq(oid(OID_SHA256)), seq(*items))


def roa_content(asn, prefixes):
    """RouteOriginAttestation (RFC 9582 section 4): version 0 (the
    default, so absent), asID, one IPv6 family of addresses with an
    optional maxLength each."""
    addrs = []
    for p in sorted(prefixes, key=lambda x: ipaddress.ip_network(x[0])):
        net = ipaddress.ip_network(p[0])
        a = _prefix_bits(net)
        if p[1] is not None:
            a += integer(p[1])
        addrs.append(seq(a))
    return seq(integer(asn), seq(seq(octets(b"\x00\x02"), seq(*addrs))))


def manifest_content(number, tu, nu, files):
    fl = [seq(ia5(n), bitstring(hashlib.sha256(b).digest())) for n, b in sorted(files.items())]
    return seq(integer(number), gentime(tu), gentime(nu), oid(OID_SHA256), seq(*fl))


# ---- commands --------------------------------------------------------------

def cmd_repo(a):
    out = a.out
    os.makedirs(os.path.join(out, "keys"), exist_ok=True)
    os.makedirs(os.path.join(out, "repo", "ta"), exist_ok=True)
    os.makedirs(os.path.join(out, "tals"), exist_ok=True)
    state_p = os.path.join(out, "state.json")
    state = json.load(open(state_p)) if os.path.exists(state_p) else {"mft": 0, "serial": 100, "ee": {}}
    t = now()
    kp = os.path.join(out, "keys", "ta.der")
    if not os.path.exists(kp):
        save_key(kp, newkey())
        ta = ta_cert(load_key(kp), t - dt.timedelta(hours=1), t + dt.timedelta(days=365))
        open(os.path.join(out, "repo", "ta.cer"), "wb").write(ta.public_bytes(serialization.Encoding.DER))
    ta_key = load_key(kp)
    ta = x509.load_der_x509_certificate(open(os.path.join(out, "repo", "ta.cer"), "rb").read())

    # TAL (RFC 8630): URI, blank line, base64 SubjectPublicKeyInfo.
    import base64
    spki = ta.public_key().public_bytes(serialization.Encoding.DER,
                                        serialization.PublicFormat.SubjectPublicKeyInfo)
    b64 = base64.b64encode(spki).decode()
    tal = BASE + "ta.cer\n\n" + "\n".join(b64[i:i + 64] for i in range(0, len(b64), 64)) + "\n"
    open(os.path.join(out, "tals", "bvpc-lab.tal"), "w").write(tal)

    # CRL, revoking the EE certificates of the named RSCs.
    state["mft"] += 1
    crl = (x509.CertificateRevocationListBuilder()
           .issuer_name(ta.subject)
           .last_update(t - dt.timedelta(minutes=5))
           .next_update(t + dt.timedelta(days=1))
           .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ta_key.public_key()), critical=False)
           .add_extension(x509.CRLNumber(state["mft"]), critical=False))
    state.setdefault("revoked", [])
    for n in a.revoke or []:
        if n not in state["revoked"]:
            state["revoked"].append(n)
    for n in state["revoked"]:
        crl = crl.add_revoked_certificate(
            x509.RevokedCertificateBuilder().serial_number(state["ee"][n]).revocation_date(t - dt.timedelta(minutes=5)).build())
    crl_der = crl.sign(ta_key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)
    open(os.path.join(out, "repo", "ta", "ta.crl"), "wb").write(crl_der)

    # Manifest (RFC 9286) listing the CRL, signed by a one-time EE.
    state["serial"] += 1
    mk = newkey()
    tu, nu = t - dt.timedelta(minutes=5), t + dt.timedelta(days=1)
    ee = ee_cert(ta_key, ta, state["serial"], mk, tu, nu, inherit_ip(), inherit_as(), BASE + "ta/ta.mft")
    files = {"ta.crl": crl_der}
    tadir = os.path.join(out, "repo", "ta")
    for f in sorted(os.listdir(tadir)):
        if f.endswith(".roa"):
            files[f] = open(os.path.join(tadir, f), "rb").read()
    mft = signed_object(OID_CT_MFT, manifest_content(state["mft"], tu, nu, files), ee, mk, t)
    open(os.path.join(out, "repo", "ta", "ta.mft"), "wb").write(mft)
    json.dump(state, open(state_p, "w"))


def cmd_rsc(a):
    out = a.out
    state_p = os.path.join(out, "state.json")
    state = json.load(open(state_p))
    ta_key = load_key(os.path.join(out, "keys", "ta.der"))
    ta = x509.load_der_x509_certificate(open(os.path.join(out, "repo", "ta.cer"), "rb").read())
    as_r = parse_as(a.asn or [])
    pfx = a.prefix or []
    ee_as = parse_as(a.ee_as) if a.ee_as else as_r
    ee_pfx = a.ee_prefix if a.ee_prefix else pfx
    t = now()
    state["serial"] += 1
    k = newkey()  # one key pair per RSC (RFC 9323 section 2.1)
    nb = t + dt.timedelta(days=a.ee_from) - dt.timedelta(minutes=5)
    ee = ee_cert(ta_key, ta, state["serial"], k, nb, nb + dt.timedelta(days=a.ee_days),
                 ip_blocks(ee_pfx) if ee_pfx else None, as_ids(ee_as) if ee_as else None, None)
    digests, names = [], []
    for f in a.files:
        digests.append(hashlib.sha256(open(f, "rb").read()).digest())
        names.append(os.path.basename(f) if a.named else None)
    obj = signed_object(OID_CT_RSC, rsc_content(as_r, pfx, digests, names), ee, k, t)
    p = os.path.join(out, a.name + ".sig")
    open(p, "wb").write(obj)
    state["ee"][a.name] = state["serial"]
    json.dump(state, open(state_p, "w"))
    print("%s %d bytes, EE serial %d" % (p, len(obj), state["serial"]))


def cmd_roa(a):
    """A ROA signed by its own EE certificate (one key pair a ROA),
    published as ta/NAME.roa, or removed; then the CRL and manifest are
    made again so the manifest lists exactly the ROAs present."""
    out = a.out
    p = os.path.join(out, "repo", "ta", a.name + ".roa")
    if a.remove:
        if os.path.exists(p):
            os.remove(p)
    else:
        state_p = os.path.join(out, "state.json")
        state = json.load(open(state_p))
        ta_key = load_key(os.path.join(out, "keys", "ta.der"))
        ta = x509.load_der_x509_certificate(open(os.path.join(out, "repo", "ta.cer"), "rb").read())
        pfx = []
        for v in a.prefix:
            net, _, mx = v.partition("-")
            pfx.append((net, int(mx) if mx else None))
        t = now()
        state["serial"] += 1
        k = newkey()
        nb = t - dt.timedelta(minutes=5)
        ee = ee_cert(ta_key, ta, state["serial"], k, nb, nb + dt.timedelta(days=a.ee_days),
                     ip_blocks([n for n, _ in pfx]), None, BASE + "ta/" + a.name + ".roa")
        obj = signed_object(OID_CT_ROA, roa_content(int(a.asn), pfx), ee, k, t)
        open(p, "wb").write(obj)
        state["ee"][a.name] = state["serial"]
        json.dump(state, open(state_p, "w"))
        print("%s %d bytes, EE serial %d" % (p, len(obj), state["serial"]))
    cmd_repo(argparse.Namespace(out=out, revoke=None))


def cbor_head(major, n):
    if n < 24:
        return bytes([major << 5 | n])
    for ai, size in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if n < 1 << (8 * size):
            return bytes([major << 5 | ai]) + n.to_bytes(size, "big")
    raise ValueError(n)


def cbor_prefix(net):
    """A prefix as a route record writes it: {1: family, 2: the prefix's
    bytes, 3: its length}."""
    raw = net.network_address.packed[: (net.prefixlen + 7) // 8]
    return (cbor_head(5, 3)
            + cbor_head(0, 1) + cbor_head(0, 1 if net.version == 4 else 2)
            + cbor_head(0, 2) + cbor_head(2, len(raw)) + raw
            + cbor_head(0, 3) + cbor_head(0, net.prefixlen))


def cmd_binding(a):
    """A binding, deterministic CBOR (RFC 8949 section 4.2.1), as bvpc's
    vrec.Binding writes it (docs/evidence.md):
    {0: "gwb\x01", 1: version 1, 2: gateway key, 3: AS number,
     4: [prefixes, ascending encodings], 5: not-after}.
    With no --key, a key made here and thrown away."""
    if a.key:
        key = bytes.fromhex(a.key)
    else:
        key = ec.generate_private_key(ec.SECP256K1()).public_key().public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.CompressedPoint)
    pf = sorted(cbor_prefix(ipaddress.ip_network(p)) for p in a.prefix)
    na = a.not_after or int((now() + dt.timedelta(days=30)).timestamp())
    magic = b"gwb\x01"
    m = (cbor_head(5, 6)
         + cbor_head(0, 0) + cbor_head(2, len(magic)) + magic
         + cbor_head(0, 1) + cbor_head(0, 1)
         + cbor_head(0, 2) + cbor_head(2, len(key)) + key
         + cbor_head(0, 3) + cbor_head(0, int(a.asn))
         + cbor_head(0, 4) + cbor_head(4, len(pf)) + b"".join(pf)
         + cbor_head(0, 5) + cbor_head(0, na))
    open(a.path, "wb").write(m)
    print("%s %d bytes sha256 %s" % (a.path, len(m), hashlib.sha256(m).hexdigest()))


def main():
    p = argparse.ArgumentParser()
    sp = p.add_subparsers(dest="cmd", required=True)
    r = sp.add_parser("repo")
    r.add_argument("out")
    r.add_argument("--revoke", action="append")
    s = sp.add_parser("rsc")
    s.add_argument("out")
    s.add_argument("name")
    s.add_argument("files", nargs="+")
    s.add_argument("--as", dest="asn", action="append")
    s.add_argument("--prefix", action="append")
    s.add_argument("--ee-as", action="append")
    s.add_argument("--ee-prefix", action="append")
    s.add_argument("--named", action="store_true")
    s.add_argument("--ee-from", type=int, default=0, help="days from now the EE certificate starts")
    s.add_argument("--ee-days", type=int, default=30, help="days the EE certificate lasts")
    b = sp.add_parser("binding")
    b.add_argument("path")
    b.add_argument("--as", dest="asn", required=True)
    b.add_argument("--prefix", action="append", required=True)
    b.add_argument("--key", help="the gateway key, 66 hex characters")
    b.add_argument("--not-after", type=int, help="unix seconds (default: 30 days from now)")
    o = sp.add_parser("roa")
    o.add_argument("out")
    o.add_argument("name")
    o.add_argument("--as", dest="asn")
    o.add_argument("--prefix", action="append")
    o.add_argument("--remove", action="store_true")
    o.add_argument("--ee-days", type=int, default=30, help="days the EE certificate lasts")
    a = p.parse_args()
    if a.cmd == "roa" and not a.remove and (not a.asn or not a.prefix):
        p.error("roa: --as and --prefix are required unless --remove")
    {"repo": cmd_repo, "rsc": cmd_rsc, "binding": cmd_binding, "roa": cmd_roa}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
