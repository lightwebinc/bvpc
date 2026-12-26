#!/usr/bin/env python3
"""Writes the record vectors of bvpc's vrec package.

This is a second implementation: it shares no code with the Go package or
with the libraries that package builds on. The CBOR is written by hand, and
so are secp256k1, deterministic ECDSA (RFC 6979) and the signing key's
derivation (BRC-42). It uses the Python 3 standard library only.

    cd /var/tmp && python3 -I <repo>/tools/vectors/gen.py <repo>/vrec/testdata
    cd /var/tmp && python3 -I <repo>/tools/vectors/gen.py --check <repo>/vrec/testdata

Every key here is made up for the test (32 equal bytes). Every address is
from a documentation or local range (2001:db8::/32, fd00::/8).
"""

import hashlib
import hmac
import ipaddress
import os
import sys

# --- CBOR, deterministic, by hand ------------------------------------------


def head(major, n):
    if n < 24:
        return bytes([major << 5 | n])
    if n < 1 << 8:
        return bytes([major << 5 | 24, n])
    if n < 1 << 16:
        return bytes([major << 5 | 25]) + n.to_bytes(2, "big")
    if n < 1 << 32:
        return bytes([major << 5 | 26]) + n.to_bytes(4, "big")
    return bytes([major << 5 | 27]) + n.to_bytes(8, "big")


def u(n):
    return head(0, n)


def bs(b):
    return head(2, len(b)) + bytes(b)


def ts(s):
    b = s.encode("utf-8")
    return head(3, len(b)) + b


def arr(items):
    return head(4, len(items)) + b"".join(items)


def aset(items):
    """A list in the order the format asks: ascending encodings."""
    items = sorted(items)
    assert len(set(items)) == len(items)
    return arr(items)


def mp(m):
    """A map from unsigned keys, in ascending order of the keys' encodings."""
    out = head(5, len(m))
    for k, v in sorted((u(k), v) for k, v in m.items()):
        out += k + v
    return out


# --- secp256k1, RFC 6979, DER, BRC-42 --------------------------------------

P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)


def add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    if a[0] == b[0]:
        if (a[1] + b[1]) % P == 0:
            return None
        lam = 3 * a[0] * a[0] * pow(2 * a[1], -1, P) % P
    else:
        lam = (b[1] - a[1]) * pow(b[0] - a[0], -1, P) % P
    x = (lam * lam - a[0] - b[0]) % P
    return (x, (lam * (a[0] - x) - a[1]) % P)


def mul(k, pt):
    out = None
    while k:
        if k & 1:
            out = add(out, pt)
        pt = add(pt, pt)
        k >>= 1
    return out


def compressed(pt):
    return bytes([2 + (pt[1] & 1)]) + pt[0].to_bytes(32, "big")


def rfc6979(d, h1):
    """The nonce of RFC 6979 section 3.2, HMAC-SHA-256, for a 32-byte hash."""
    x = d.to_bytes(32, "big")
    h = (int.from_bytes(h1, "big") % N).to_bytes(32, "big")
    v = b"\x01" * 32
    k = b"\x00" * 32
    k = hmac.new(k, v + b"\x00" + x + h, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    k = hmac.new(k, v + b"\x01" + x + h, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    while True:
        v = hmac.new(k, v, hashlib.sha256).digest()
        cand = int.from_bytes(v, "big")
        if 1 <= cand < N:
            return cand
        k = hmac.new(k, v + b"\x00", hashlib.sha256).digest()
        v = hmac.new(k, v, hashlib.sha256).digest()


def der_int(n):
    b = n.to_bytes(33, "big").lstrip(b"\x00")
    if b[0] & 0x80:
        b = b"\x00" + b
    return b"\x02" + bytes([len(b)]) + b


def sign(d, msg):
    """ECDSA over SHA-256 of msg, deterministic, low S, DER."""
    h1 = hashlib.sha256(msg).digest()
    z = int.from_bytes(h1, "big")
    k = rfc6979(d, h1)
    r = mul(k, G)[0] % N
    s = pow(k, -1, N) * (z + r * d) % N
    assert r and s
    if s > N // 2:
        s = N - s
    body = der_int(r) + der_int(s)
    return b"\x30" + bytes([len(body)]) + body


def child(d, invoice):
    """BRC-42 with counterparty anyone (the key 1): the shared secret is
    d * G, and the child key is d + HMAC-SHA-256(shared, invoice)."""
    shared = compressed(mul(d, G))
    t = int.from_bytes(hmac.new(shared, invoice.encode(), hashlib.sha256).digest(), "big")
    return (d + t) % N


INVOICE = "1-ip gateway-grants"


def envelope(d, kind, body):
    magic = b"gwf\x01"
    sig = sign(child(d, INVOICE), magic + kind.to_bytes(2, "big") + body)
    return mp({0: bs(magic), 1: u(kind), 2: bs(body), 3: bs(compressed(mul(d, G))), 4: bs(sig)})


# --- the records ------------------------------------------------------------


def prefix(text, maxlen=None):
    net = ipaddress.ip_network(text)
    fam = 1 if net.version == 4 else 2
    m = {1: u(fam), 2: bs(net.network_address.packed[: (net.prefixlen + 7) // 8]), 3: u(net.prefixlen)}
    if maxlen is not None:
        m[4] = u(maxlen)
    return mp(m)


def locator(addr, port, priority, weight, via=None):
    """A locator; via, when given, is the key of the transit station the
    gateway is reached through (key 7), and addr is the station's."""
    a = ipaddress.ip_address(addr)
    m = {1: u(1 if a.version == 4 else 2), 2: bs(a.packed), 3: u(port), 4: u(priority), 5: u(weight), 6: u(1)}
    if via is not None:
        m[7] = bs(via)
    return mp(m)


def key(seed):
    return int.from_bytes(bytes([seed]) * 32, "big")


OWNER = key(0x11)
OWNER_Y = key(0x12)
GW_A = key(0x21)
GW_B = key(0x22)
PUB_A = compressed(mul(GW_A, G))
PUB_B = compressed(mul(GW_B, G))
STATION = key(0x31)
PUB_T = compressed(mul(STATION, G))

SHEET_X = hashlib.sha256(b"bvpc vector sheet x").hexdigest()
SHEET_Y = hashlib.sha256(b"bvpc vector sheet y").hexdigest()
DATA_X = "tm_pt_" + SHEET_X + "_1"
CONTROL_X = "tm_pt_" + SHEET_X + "_2"
NET_X = hashlib.sha256(DATA_X.encode()).digest()
NET_Y = hashlib.sha256(("tm_pt_" + SHEET_Y + "_1").encode()).digest()
SHEET_T = hashlib.sha256(b"bvpc vector sheet t").hexdigest()
TOPIC_T = hashlib.sha256(("tm_pt_" + SHEET_T + "_1").encode()).digest()
EXPIRY = 1900000000

HALL = "bvpc_abcdefghij"
ORIGIN = hashlib.sha256(b"bvpc vector origin").digest() + (0).to_bytes(4, "big")
GROUP = hashlib.sha256(b"bvpc vector group").digest()[:16]


def grant():
    """A grant that names its member's site (key 10)."""
    return mp({
        0: bs(b"gwg\x01"), 1: bs(NET_X), 2: bs(PUB_A),
        3: aset([prefix("2001:db8:a::/48", 64), prefix("fd00:a::/32", 48)]),
        4: u(1), 5: u(1), 6: bs(b""), 7: u(64512), 8: u(EXPIRY), 9: u(3),
        10: bs(b"a"),
    })


def grant_internet():
    """The grant above, marked as the network's Internet border (key 11),
    one sequence later."""
    return mp({
        0: bs(b"gwg\x01"), 1: bs(NET_X), 2: bs(PUB_A),
        3: aset([prefix("2001:db8:a::/48", 64), prefix("fd00:a::/32", 48)]),
        4: u(1), 5: u(1), 6: bs(b""), 7: u(64512), 8: u(EXPIRY), 9: u(4),
        10: bs(b"a"), 11: u(1),
    })


def route_default():
    """The route record of the gateway the grant names with a default route
    (::/0) beside its own prefix, one sequence later: used only when its
    grant marks it as the Internet border."""
    return mp({
        0: bs(b"gwo\x01"), 1: bs(NET_X), 2: bs(PUB_A),
        3: aset([prefix("2001:db8:a:1::/64"), prefix("::/0")]),
        4: aset([locator("2001:db8:ffff::a", 8750, 1, 1)]),
        6: bs(b"a"), 7: u(100), 8: aset([]),
        9: aset([mp({1: u(1), 2: bs(b"")})]),
        11: u(EXPIRY), 12: u(6),
    })


def grant_default():
    """A grant of ::/0: a default route is no prefix to grant."""
    return mp({
        0: bs(b"gwg\x01"), 1: bs(NET_X), 2: bs(PUB_A),
        3: aset([prefix("::/0", 64)]),
        4: u(1), 5: u(1), 6: bs(b""), 8: u(EXPIRY), 9: u(1),
    })


def grant_short(net, maxlen):
    """A grant of a prefix shorter than its family's minimum (/16 for IPv6,
    /8 for IPv4): refused like a default route."""
    return mp({
        0: bs(b"gwg\x01"), 1: bs(NET_X), 2: bs(PUB_A),
        3: aset([prefix(net, maxlen)]),
        4: u(1), 5: u(1), 6: bs(b""), 8: u(EXPIRY), 9: u(1),
    })


def grant_border():
    """A grant with no AS number and no site, an IPv4 prefix beside an IPv6
    one, the role border, and a key the format does not define (24, the
    first key whose head takes two bytes), which a reader keeps."""
    return mp({
        0: bs(b"gwg\x01"), 1: bs(NET_X), 2: bs(PUB_B),
        3: aset([prefix("192.0.2.0/24", 28), prefix("2001:db8:e::/48", 64)]),
        4: u(2), 5: u(1), 6: bs(b""), 8: u(EXPIRY), 9: u(1),
        24: bs(b"later"),
    })


def route(site=b"a"):
    """The route record of the gateway the grant names, in the grant's site."""
    return mp({
        0: bs(b"gwo\x01"), 1: bs(NET_X), 2: bs(PUB_A),
        3: aset([prefix("2001:db8:a:1::/64")]),
        4: aset([locator("2001:db8:ffff::a", 8750, 1, 3), locator("2001:db8:ffff::1a", 8750, 1, 1)]),
        5: u(64512), 6: bs(site), 7: u(100),
        8: aset([bs(b"blue"), bs(b"edge")]),
        9: aset([mp({1: u(1), 2: bs(b"")})]),
        10: mp({1: bs(b"\x01"), 2: ts("https://gateway.example/channel")}),
        11: u(EXPIRY), 12: u(5),
    })


def route_peering(net="2001:db8:b::/48"):
    return mp({
        0: bs(b"gwo\x01"), 1: bs(NET_X), 2: bs(PUB_B),
        3: aset([prefix(net)]),
        4: aset([locator("2001:db8:ffff::b", 8750, 0, 1)]),
        7: u(100), 8: aset([]),
        9: aset([mp({1: u(4), 2: bs(NET_Y)})]),
        11: u(EXPIRY), 12: u(1),
    })


def network(period=3600):
    return mp({
        0: bs(b"gwn\x01"), 1: bs(NET_X), 2: ts(CONTROL_X),
        3: mp({1: ts(HALL), 2: bs(ORIGIN), 3: bs(GROUP)}),
        4: u(1280), 5: u(period), 6: u(0), 7: u(0), 8: u(EXPIRY), 9: u(1),
    })


def network_space(space=("2001:db8:a::/48", "fd00:a::/32")):
    """The network record above, one sequence later, declaring the
    network's address space (key 10): inside it nothing is outside."""
    return mp({
        0: bs(b"gwn\x01"), 1: bs(NET_X), 2: ts(CONTROL_X),
        3: mp({1: ts(HALL), 2: bs(ORIGIN), 3: bs(GROUP)}),
        4: u(1280), 5: u(3600), 6: u(0), 7: u(0), 8: u(EXPIRY), 9: u(2),
        10: aset([prefix(x) for x in space]),
    })


def peering():
    """Network X about network Y: X accepts one prefix of Y (key 3) and
    opens one of its own to Y (key 7)."""
    return mp({
        0: bs(b"gwp\x01"), 1: bs(NET_X), 2: bs(NET_Y),
        3: aset([prefix("2001:db8:b::/48", 64)]),
        4: aset([bs(PUB_B)]),
        5: u(EXPIRY), 6: u(2),
        7: aset([prefix("2001:db8:a::/48", 64)]),
    })


def peering_far():
    """Network Y about network X, signed by Y's owner: the other record of
    the pair. It opens its prefix to X no longer than a /56."""
    return mp({
        0: bs(b"gwp\x01"), 1: bs(NET_Y), 2: bs(NET_X),
        3: aset([prefix("2001:db8:a::/48", 64)]),
        4: aset([bs(PUB_B)]),
        5: u(EXPIRY), 6: u(1),
        7: aset([prefix("2001:db8:b::/48", 56)]),
    })


def peering_closed():
    """A peering record with no export list: it opens nothing."""
    return mp({
        0: bs(b"gwp\x01"), 1: bs(NET_Y), 2: bs(NET_X),
        3: aset([prefix("2001:db8:a::/48", 64)]),
        4: aset([bs(PUB_B)]),
        5: u(EXPIRY), 6: u(2),
    })


def route_via(via=PUB_T):
    """The route record of the gateway the grant names, reached directly
    and through the transit station of the transit record (a via locator
    at the station's address)."""
    return mp({
        0: bs(b"gwo\x01"), 1: bs(NET_X), 2: bs(PUB_A),
        3: aset([prefix("2001:db8:a:1::/64")]),
        4: aset([locator("2001:db8:ffff::a", 8750, 1, 1), locator("2001:db8:fffe::1", 8750, 2, 1, via)]),
        6: bs(b"a"), 7: u(100), 8: aset([]),
        9: aset([mp({1: u(1), 2: bs(b"")})]),
        11: u(EXPIRY), 12: u(6),
    })


def transit(evidence=2):
    """A transit record that offers both relations and binds an AS number
    by a registry attestation (kind 2). The evidence bytes are a stand-in:
    this package holds their length only."""
    return mp({
        0: bs(b"gws\x01"), 1: bs(TOPIC_T), 2: bs(PUB_T),
        3: aset([locator("2001:db8:fffe::1", 8750, 1, 1), locator("192.0.2.31", 8750, 2, 1)]),
        4: aset([u(1), u(2)]),
        5: mp({1: bs(b"\x01"), 2: ts("https://transit.example/channel")}),
        6: u(64500), 7: u(evidence), 8: bs(b"rsc stand-in"),
        9: u(EXPIRY), 10: u(1),
    })


def transit_plain():
    """A transit record with no AS number, one relation, empty door terms
    and a key the format does not define (24), which a reader keeps."""
    return mp({
        0: bs(b"gws\x01"), 1: bs(TOPIC_T), 2: bs(PUB_T),
        3: aset([locator("2001:db8:fffe::1", 8750, 0, 1)]),
        4: aset([u(1)]),
        5: mp({1: bs(b""), 2: ts("")}),
        9: u(EXPIRY), 10: u(2),
        24: bs(b"later"),
    })


# --- records a reader refuses ------------------------------------------------


def transit_via():
    """A transit record whose locator names a station to go through."""
    return mp({
        0: bs(b"gws\x01"), 1: bs(TOPIC_T), 2: bs(PUB_T),
        3: aset([locator("2001:db8:fffe::1", 8750, 0, 1, PUB_B)]),
        4: aset([u(1)]),
        5: mp({1: bs(b""), 2: ts("")}),
        9: u(EXPIRY), 10: u(1),
    })


def transit_as_alone():
    """An AS number with no evidence."""
    return mp({
        0: bs(b"gws\x01"), 1: bs(TOPIC_T), 2: bs(PUB_T),
        3: aset([locator("2001:db8:fffe::1", 8750, 0, 1)]),
        4: aset([u(1)]),
        5: mp({1: bs(b""), 2: ts("")}),
        6: u(64500),
        9: u(EXPIRY), 10: u(1),
    })


def transit_no_relation():
    """A relation list that is given and empty."""
    return mp({
        0: bs(b"gws\x01"), 1: bs(TOPIC_T), 2: bs(PUB_T),
        3: aset([locator("2001:db8:fffe::1", 8750, 0, 1)]),
        4: arr([]),
        5: mp({1: bs(b""), 2: ts("")}),
        9: u(EXPIRY), 10: u(1),
    })



def route_border(site):
    """A route record of the border gateway by its grant, which names no
    site."""
    m = {
        0: bs(b"gwo\x01"), 1: bs(NET_X), 2: bs(PUB_B),
        3: aset([prefix("2001:db8:e:1::/64")]),
        4: aset([locator("2001:db8:ffff::b", 8750, 0, 1)]),
        7: u(100), 8: aset([]),
        9: aset([mp({1: u(1), 2: bs(b"")})]),
        11: u(EXPIRY), 12: u(1),
    }
    if site:
        m[6] = bs(site)
    return mp(m)


def peering_empty_export():
    """An export list that is given and holds nothing: not the one encoding
    of a record that opens nothing, which leaves key 7 out."""
    return mp({
        0: bs(b"gwp\x01"), 1: bs(NET_X), 2: bs(NET_Y),
        3: aset([prefix("2001:db8:b::/48", 64)]),
        4: aset([bs(PUB_B)]),
        5: u(EXPIRY), 6: u(2),
        7: arr([]),
    })


def table():
    """A static file's table (envelope kind 1): the two grants and the
    route record by a grant, as they are as single records."""
    return mp({
        0: bs(b"gwt\x01"), 1: bs(NET_X), 2: u(7), 3: u(1800000000), 4: u(EXPIRY),
        5: aset([grant(), grant_border()]),
        6: aset([route()]),
    })


# name, envelope kind, signer, body
VECTORS = [
    ("grant", 2, OWNER, grant()),
    ("grant-border", 2, OWNER, grant_border()),
    ("grant-internet", 2, OWNER, grant_internet()),
    ("route", 3, GW_A, route()),
    ("route-default", 3, GW_A, route_default()),
    ("route-peering", 3, GW_B, route_peering()),
    ("network", 4, OWNER, network()),
    ("network-space", 4, OWNER, network_space()),
    ("peering", 5, OWNER, peering()),
    ("peering-far", 5, OWNER_Y, peering_far()),
    ("peering-closed", 5, OWNER_Y, peering_closed()),
    ("table", 1, OWNER, table()),
    ("route-via", 3, GW_A, route_via()),
    ("transit", 6, STATION, transit()),
    ("transit-plain", 6, STATION, transit_plain()),
    # Refused by form: the record does not decode.
    ("refuse-network-period", 4, OWNER, network(86401)),
    ("refuse-grant-default", 2, OWNER, grant_default()),
    ("refuse-grant-short6", 2, OWNER, grant_short("2000::/15", 64)),
    ("refuse-grant-short4", 2, OWNER, grant_short("10.0.0.0/7", 24)),
    ("refuse-network-space-default", 4, OWNER, network_space(("2001:db8:a::/48", "::/0"))),
    ("refuse-peering-export-empty", 5, OWNER, peering_empty_export()),
    ("refuse-route-via-self", 3, GW_A, route_via(PUB_A)),
    ("refuse-transit-via", 6, STATION, transit_via()),
    ("refuse-transit-as-alone", 6, STATION, transit_as_alone()),
    ("refuse-transit-evidence-grant", 6, STATION, transit(1)),
    ("refuse-transit-no-relation", 6, STATION, transit_no_relation()),
    # Well formed and signed by the operator's owner key, not the station
    # the record names: refused by Check.
    ("refuse-transit-signer", 6, OWNER, transit()),
    # Well formed and signed, and refused by the checks, against the grants
    # and the peering records above.
    ("refuse-route-site", 3, GW_A, route(b"b")),
    ("refuse-route-site-none", 3, GW_B, route_border(b"a")),
    ("refuse-route-export", 3, GW_B, route_peering("2001:db8:b:1::/64")),
    ("refuse-route-closed", 3, GW_B, route_peering("2001:db8:b::/52")),
]


def binding(version=1, asn=64500, prefixes=None, extra=None, magic=b"gwb\x01"):
    """An evidence kind 2 binding: the gateway key may use the AS number and
    the prefixes until the not-after. An RSC lists its SHA-256 unnamed."""
    m = {0: bs(magic), 1: u(version), 2: bs(PUB_A), 3: u(asn),
         4: aset(prefixes or [prefix("2001:db8:100::/40"), prefix("192.0.2.0/24")]),
         5: u(EXPIRY)}
    m.update(extra or {})
    return mp(m)


# name, bytes: bindings, which travel in no envelope.
BINDINGS = [
    ("binding", binding()),
    ("binding-one", binding(asn=65551, prefixes=[prefix("2001:db8::/32")])),
    # Refused by form.
    ("refuse-binding-version", binding(version=2)),
    ("refuse-binding-as-zero", binding(asn=0)),
    ("refuse-binding-key", binding(extra={6: u(1)})),
    ("refuse-binding-maxlen", binding(prefixes=[prefix("2001:db8:100::/40", 48)])),
    ("refuse-binding-magic", binding(magic=b"gwg\x01")),
    ("refuse-binding-order", mp({0: bs(b"gwb\x01"), 1: u(1), 2: bs(PUB_A), 3: u(64500),
                                4: arr([prefix("2001:db8:100::/40"), prefix("192.0.2.0/24")]), 5: u(EXPIRY)})),
]


def selftest():
    # RFC 6979 has no secp256k1 vector; this one is widely published:
    # key 1, message "Satoshi Nakamoto".
    k = rfc6979(1, hashlib.sha256(b"Satoshi Nakamoto").digest())
    assert k == 0x8F8A276C19F4149656B280621E358CCE24F5F52542772691EE69063B74F15D15, hex(k)
    assert compressed(G).hex() == "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"


def main(argv):
    check = "--check" in argv
    args = [a for a in argv if a != "--check"]
    if len(args) != 1:
        sys.exit("usage: gen.py [--check] <directory>")
    selftest()
    bad = 0
    for name, kind, signer, body in VECTORS:
        for path, data in ((name + ".body.hex", body), (name + ".hex", envelope(signer, kind, body))):
            full = os.path.join(args[0], path)
            text = data.hex() + "\n"
            if check:
                with open(full, encoding="ascii") as f:
                    if f.read() != text:
                        print("differs:", path)
                        bad += 1
            else:
                with open(full, "w", encoding="ascii") as f:
                    f.write(text)
            print(f"{path}\t{len(data)} bytes")
    for name, data in BINDINGS:
        path = name + ".hex"
        full = os.path.join(args[0], path)
        text = data.hex() + "\n"
        if check:
            with open(full, encoding="ascii") as f:
                if f.read() != text:
                    print("differs:", path)
                    bad += 1
        else:
            with open(full, "w", encoding="ascii") as f:
                f.write(text)
        print(f"{path}\t{len(data)} bytes")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main(sys.argv[1:])
