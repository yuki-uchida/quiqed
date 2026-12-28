"""Certificate chains made at random, as questions `x509` and `x509-pinned`, for `check.py --random-x509`.

Each chain begins as one that both languages should accept: a root, up to three intermediates and a certificate of a
server, with a name, a time and constraints that fit. Then up to three things are changed and everything is signed
again, so that the signatures are right and the change decides. No answer is expected; the languages have to agree.
Chain N of a seed is always the same, whatever COUNT is, and its description says what was changed.
"""
import calendar
import copy
import hashlib
import random
import time
from functools import lru_cache
from pathlib import Path

# -- DER -------------------------------------------------------------------------------------------


def length(size):
    if size < 0x80:
        return bytes([size])
    body = size.to_bytes((size.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(body)]) + body


def tlv(tag, *parts):
    body = b"".join(parts)
    return bytes([tag]) + length(len(body)) + body


def seq(*parts):
    return tlv(0x30, *parts)


def oid(text):
    first, second, *rest = (int(part) for part in text.split("."))
    out = bytearray()
    for number in [40 * first + second, *rest]:
        digits = [number & 0x7F]
        while number >> 7:
            number >>= 7
            digits.append(0x80 | number & 0x7F)
        out += bytes(reversed(digits))
    return tlv(0x06, bytes(out))


def integer(number):
    return tlv(0x02, number.to_bytes(number.bit_length() // 8 + 1, "big", signed=True))


def octets(value):
    return tlv(0x04, value)


def bits(value, unused=0):
    return tlv(0x03, bytes([unused]), value)


NULL = tlv(0x05)
TRUE = tlv(0x01, b"\xff")
FALSE = tlv(0x01, b"\x00")

# -- Signatures ------------------------------------------------------------------------------------

SHA = {256: hashlib.sha256, 384: hashlib.sha384, 512: hashlib.sha512, 1: hashlib.sha1, 224: hashlib.sha224}


class Curve:
    def __init__(self, p, b, gx, gy, n):
        self.p, self.b, self.n, self.size = p, b, n, (p.bit_length() + 7) // 8
        # 16^i times 1 to 15 times the base point, so that signing needs no doubling.
        self.table = []
        base = (gx, gy, 1)
        for _ in range((n.bit_length() + 3) // 4):
            row = [base]
            for _ in range(14):
                row.append(self.add(row[-1], base))
            self.table.append([self.affine(point) for point in row])
            base = self.add(row[-1], base)

    def affine(self, point):
        x, y, z = point
        inverse = pow(z, -1, self.p)
        return x * inverse**2 % self.p, y * inverse**3 % self.p, 1

    def add(self, a, b):
        """Jacobian coordinates, a = -3; None is the point at infinity."""
        if a is None:
            return b
        p = self.p
        (x1, y1, z1), (x2, y2, z2) = a, b
        z12, z22 = z1 * z1 % p, z2 * z2 % p
        u1, u2 = x1 * z22 % p, x2 * z12 % p
        s1, s2 = y1 * z22 * z2 % p, y2 * z12 * z1 % p
        if u1 == u2:
            if s1 != s2:
                return None
            slope = 3 * (x1 - z12) * (x1 + z12) % p
            square = y1 * y1 % p
            s = 4 * x1 * square % p
            x = (slope * slope - 2 * s) % p
            return x, (slope * (s - x) - 8 * square * square) % p, 2 * y1 * z1 % p
        h, r = u2 - u1, s2 - s1
        h2 = h * h % p
        h3, v = h2 * h % p, u1 * h2 % p
        x = (r * r - h3 - 2 * v) % p
        return x, (r * (v - x) - s1 * h3) % p, h * z1 * z2 % p

    def times(self, number):
        point = None
        for row in self.table:
            if number & 15:
                point = self.add(point, row[(number & 15) - 1])
            number >>= 4
        return self.affine(point)[:2]


@lru_cache(None)
def curve(bits_):
    if bits_ == 256:
        return Curve(
            2**256 - 2**224 + 2**192 + 2**96 - 1,
            0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
            0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
            0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
            0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551)
    return Curve(
        2**384 - 2**128 - 2**96 + 2**32 - 1,
        0xB3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF,
        0xAA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7,
        0x3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F,
        0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973)


P25519 = 2**255 - 19
ORDER25519 = 2**252 + 27742317777372353535851937790883648493
D25519 = -121665 * pow(121666, -1, P25519) % P25519


def edwards_add(a, b):
    p = P25519
    e1 = (a[1] - a[0]) * (b[1] - b[0]) % p
    e2 = (a[1] + a[0]) * (b[1] + b[0]) % p
    c = 2 * a[3] * b[3] * D25519 % p
    d = 2 * a[2] * b[2] % p
    e, f, g, h = e2 - e1, d - c, d + c, e2 + e1
    return e * f % p, g * h % p, f * g % p, e * h % p


@lru_cache(None)
def edwards_table():
    y = 4 * pow(5, -1, P25519) % P25519
    square = (y * y - 1) * pow(D25519 * y * y + 1, -1, P25519) % P25519
    x = pow(square, (P25519 + 3) // 8, P25519)
    if (x * x - square) % P25519:
        x = x * pow(2, (P25519 - 1) // 4, P25519) % P25519
    if x & 1:
        x = P25519 - x
    table = [(x, y, 1, x * y % P25519)]
    for _ in range(255):
        table.append(edwards_add(table[-1], table[-1]))
    return table


def edwards_times(number):
    point = (0, 1, 1, 0)
    for bit, power in enumerate(edwards_table()):
        if number >> bit & 1:
            point = edwards_add(point, power)
    inverse = pow(point[2], -1, P25519)
    x, y = point[0] * inverse % P25519, point[1] * inverse % P25519
    return (y | (x & 1) << 255).to_bytes(32, "little")


class Ecdsa:
    def __init__(self, size, name):
        self.size = size
        group = curve(size)
        self.secret = int.from_bytes(hashlib.sha512(name.encode()).digest(), "big") % (group.n - 1) + 1
        x, y = group.times(self.secret)
        self.point = b"\x04" + x.to_bytes(group.size, "big") + y.to_bytes(group.size, "big")
        self.kind = f"p{size}"
        self.curve_id = oid("1.2.840.10045.3.1.7" if size == 256 else "1.3.132.0.34")
        self.spki = seq(seq(oid("1.2.840.10045.2.1"), self.curve_id), bits(self.point))

    def numbers(self, message, hash_bits):
        group = curve(self.size)
        digest = SHA[hash_bits](message).digest()
        z = int.from_bytes(digest, "big") >> max(0, 8 * len(digest) - group.n.bit_length())
        k = int.from_bytes(hashlib.sha512(str(self.secret).encode() + digest).digest(), "big") % (group.n - 1) + 1
        r = group.times(k)[0] % group.n
        return r, pow(k, -1, group.n) * (z + r * self.secret) % group.n


class Ed25519:
    kind = "ed25519"

    def __init__(self, name):
        expanded = hashlib.sha512(hashlib.sha256(name.encode()).digest()).digest()
        self.secret = int.from_bytes(expanded[:32], "little") & (1 << 254) - 8 | 1 << 254
        self.prefix = expanded[32:]
        self.point = edwards_times(self.secret)
        self.spki = seq(seq(oid("1.3.101.112")), bits(self.point))

    def sign(self, message):
        r = int.from_bytes(hashlib.sha512(self.prefix + message).digest(), "little") % ORDER25519
        first = edwards_times(r)
        k = int.from_bytes(hashlib.sha512(first + self.point + message).digest(), "little")
        return first + ((r + k * self.secret) % ORDER25519).to_bytes(32, "little")


def parse(data):
    """The elements of DER data as (tag, content)."""
    out, at = [], 0
    while at < len(data):
        tag, size = data[at], data[at + 1]
        at += 2
        if size >= 0x80:
            count = size - 0x80
            size = int.from_bytes(data[at:at + count], "big")
            at += count
        out.append((tag, data[at:at + size]))
        at += size
    return out


class Rsa:
    """The key of chains/random-rsa.der, made by openssl genpkey."""
    kind = "rsa"

    def __init__(self):
        fields = parse(parse((Path(__file__).parent / "chains" / "random-rsa.der").read_bytes())[0][1])
        self.n, self.e, _, self.p, self.q, self.dp, self.dq, self.inverse = (int.from_bytes(value, "big") for _, value in fields[1:9])
        self.spki = rsa_spki(self.n, self.e)

    def power(self, encoded):
        number = int.from_bytes(encoded, "big")
        low = pow(number, self.dq, self.q)
        high = (pow(number, self.dp, self.p) - low) * self.inverse % self.p
        return (low + high * self.q).to_bytes(256, "big")

    def pkcs1(self, message, hash_bits):
        number = {256: 1, 384: 2, 512: 3, 1: None, 224: 4}[hash_bits]
        algorithm = seq(oid("1.3.14.3.2.26") if number is None else oid(f"2.16.840.1.101.3.4.2.{number}"), NULL)
        info = seq(algorithm, octets(SHA[hash_bits](message).digest()))
        return self.power(b"\x00\x01" + b"\xff" * (253 - len(info)) + b"\x00" + info)

    def pss(self, message, hash_bits, salt_size):
        hash_ = SHA[hash_bits]
        salt = hashlib.sha512(message).digest()[:salt_size]
        digest = hash_(bytes(8) + hash_(message).digest() + salt).digest()
        size = 256 - len(digest) - 1
        data = bytes(size - len(salt) - 1) + b"\x01" + salt
        mask = b"".join(hash_(digest + i.to_bytes(4, "big")).digest() for i in range(size // len(digest) + 1))
        masked = bytearray(a ^ b for a, b in zip(data, mask))
        masked[0] &= 0x7F
        return self.power(bytes(masked) + digest + b"\xbc")


def rsa_spki(n, e, parameters=NULL):
    return seq(seq(oid("1.2.840.113549.1.1.1"), parameters), bits(seq(integer(n), integer(e))))


@lru_cache(None)
def key(kind, number=0):
    if kind == "rsa":
        return Rsa()
    if kind == "ed25519":
        return Ed25519(f"ed25519 {number}")
    return Ecdsa(int(kind[1:]), f"{kind} {number}")


def pss_parameters(hash_bits, salt, mgf_bits=None, null=NULL, mgf_null=NULL, trailer=b""):
    number = {256: 1, 384: 2, 512: 3}
    hash_id = lambda size, tail: seq(oid(f"2.16.840.1.101.3.4.2.{number[size]}"), tail)
    mask = seq(oid("1.2.840.113549.1.1.8"), hash_id(mgf_bits or hash_bits, mgf_null))
    return seq(tlv(0xA0, hash_id(hash_bits, null)), tlv(0xA1, mask), tlv(0xA2, integer(salt)), trailer)


ECDSA_OIDS = {1: "1.2.840.10045.4.1", 224: "1.2.840.10045.4.3.1", 256: "1.2.840.10045.4.3.2",
              384: "1.2.840.10045.4.3.3", 512: "1.2.840.10045.4.3.4"}
RSA_OIDS = {1: "1.2.840.113549.1.1.5", 224: "1.2.840.113549.1.1.14", 256: "1.2.840.113549.1.1.11",
            384: "1.2.840.113549.1.1.12", 512: "1.2.840.113549.1.1.13"}
PSS_OID = "1.2.840.113549.1.1.10"


def algorithm_of(name):
    """The AlgorithmIdentifier of a signature ("ecdsa", 256), ("rsa", 384), ("pss", 512) or ("ed25519", 0)."""
    kind, size = name
    if kind == "ecdsa":
        return seq(oid(ECDSA_OIDS[size]))
    if kind == "rsa":
        return seq(oid(RSA_OIDS[size]), NULL)
    if kind == "pss":
        return seq(oid(PSS_OID), pss_parameters(size, size // 8))
    return seq(oid("1.3.101.112"))


def signature(signer, name, message):
    kind, size = name
    if kind == "ecdsa" and signer.kind[0] == "p":
        r, s = signer.numbers(message, size)
        return seq(integer(r), integer(s))
    if kind == "rsa" and signer.kind == "rsa":
        return signer.pkcs1(message, size)
    if kind == "pss" and signer.kind == "rsa":
        return signer.pss(message, size, size // 8)
    if signer.kind == "ed25519":
        return signer.sign(message)
    # An algorithm that is not one of the signer's key: sign as the key does.
    return signature(signer, natural(random.Random(0), signer), message)


def natural(r, signer):
    if signer.kind == "ed25519":
        return "ed25519", 0
    if signer.kind == "rsa":
        return r.choice(["rsa", "rsa", "pss"]), r.choice([256, 384, 512])
    own = int(signer.kind[1:])
    return "ecdsa", r.choice([own, own, own, 256, 384])


# -- Certificates ----------------------------------------------------------------------------------

CN, ORGANIZATION, EMAIL = "2.5.4.3", "2.5.4.10", "1.2.840.113549.1.9.1"


def attribute(kind, text, tag=0x0C):
    return seq(oid(kind), tlv(tag, text if isinstance(text, bytes) else text.encode()))


def name_of(*attributes):
    return seq(*(tlv(0x31, one) for one in attributes))


SKI, KEY_USAGE, SAN, BASIC, CONSTRAINTS = "2.5.29.14", "2.5.29.15", "2.5.29.17", "2.5.29.19", "2.5.29.30"
POLICIES, AKI, EKU = "2.5.29.32", "2.5.29.35", "2.5.29.37"
KNOWN = {BASIC: "basicConstraints", KEY_USAGE: "keyUsage", EKU: "extendedKeyUsage", SAN: "subjectAltName",
         CONSTRAINTS: "nameConstraints", POLICIES: "certificatePolicies", SKI: "subjectKeyIdentifier", AKI: "authorityKeyIdentifier"}
SERVER_AUTH, CLIENT_AUTH, ANY_USE = "1.3.6.1.5.5.7.3.1", "1.3.6.1.5.5.7.3.2", "2.5.29.37.0"


def basic(ca, path_len=None):
    return seq(TRUE if ca else b"", b"" if path_len is None else integer(path_len))


def key_usage(*positions):
    if not positions:
        return bits(b"")
    value = bytearray(max(positions) // 8 + 1)
    for bit in positions:
        value[bit // 8] |= 0x80 >> bit % 8
    unused = (value[-1] & -value[-1]).bit_length() - 1
    return bits(bytes(value), unused)


DIGITAL_SIGNATURE, KEY_ENCIPHERMENT, CERT_SIGN, CRL_SIGN = 0, 2, 5, 6


def uses(*purposes):
    return seq(*(oid(purpose) for purpose in purposes))


# GeneralName: tags of the context, constructed where the type is.
def dns(text):
    return tlv(0x82, text if isinstance(text, bytes) else text.encode())


def ip(address):
    return tlv(0x87, address)


def directory(name):
    return tlv(0xA4, name)


def email(text):
    return tlv(0x81, text.encode())


def uri(text):
    return tlv(0x86, text.encode())


def other_name():
    return tlv(0xA0, oid("1.3.6.1.4.1.311.20.2.3"), tlv(0xA0, tlv(0x0C, b"a@example.com")))


def alternative(names):
    return seq(*names)


def constraints(permitted, excluded):
    part = lambda tag, names: tlv(tag, *(seq(one) for one in names)) if names else b""
    return seq(part(0xA0, permitted), part(0xA1, excluded))


class Extension:
    def __init__(self, identifier, value=None, critical=False):
        """`value` is None for subjectAltName and nameConstraints as long as the certificate's lists say them."""
        self.id, self.value = identifier, value
        self.oid = oid(identifier)
        self.critical = TRUE if critical else b""
        self.tail, self.wrap = b"", 4

    def content(self, cert):
        if self.value is not None:
            return self.value
        return alternative(cert.alternatives) if self.id == SAN else constraints(cert.permitted, cert.excluded)

    def der(self, cert):
        return seq(self.oid, self.critical, tlv(self.wrap, self.content(cert)), self.tail)


class Cert:
    def __init__(self, label, subject, key_):
        self.label, self.subject, self.key = label, subject, key_
        self.issuer = self.signer = self.algorithm = None
        self.serial = 1
        self.not_before = self.not_after = 0
        self.extensions = []
        self.alternatives = []  # The names of subjectAltName, kept to write the extension at the end.
        self.permitted, self.excluded = [], []
        self.fields = {}  # Bytes that stand for a field of tbsCertificate, or for a part of the certificate.
        self.tbs_change = self.whole_change = self.signature_change = None

    def find(self, identifier):
        return next((extension for extension in self.extensions if extension.id == identifier), None)

    def put(self, identifier, value=None, critical=False):
        found = self.find(identifier)
        if found:
            found.value = value
        else:
            self.extensions.append(Extension(identifier, value, critical))

    def der(self):
        algorithm = algorithm_of(self.algorithm)
        extensions = b"".join(extension.der(self) for extension in self.extensions)
        fields = {
            "version": tlv(0xA0, integer(2)),
            "serial": integer(self.serial),
            "algorithm": self.fields.get("outer", algorithm),
            "issuer": self.issuer,
            "validity": seq(moment(self.not_before), moment(self.not_after)),
            "subject": self.subject,
            "spki": self.key.spki,
            "ids": b"",
            "extensions": tlv(0xA3, seq(extensions)) if self.extensions else b"",
        }
        for name in fields:
            fields[name] = self.fields.get(name, fields[name])
        tbs = seq(*fields.values())
        if self.tbs_change:
            tbs = self.tbs_change(tbs)
        made = signature(self.signer, self.algorithm, tbs)
        if self.signature_change:
            made = self.signature_change(made)
        whole = seq(tbs, self.fields.get("outer", algorithm), self.fields.get("signature", bits(made)))
        return self.whole_change(whole) if self.whole_change else whole


def moment(seconds):
    if isinstance(seconds, bytes):
        return seconds
    text = time.strftime("%Y%m%d%H%M%SZ", time.gmtime(seconds))
    return tlv(0x17, text[2:].encode()) if 1950 <= int(text[:4]) < 2050 else tlv(0x18, text.encode())


def seconds_of(text):
    return calendar.timegm(time.strptime(text, "%Y%m%d%H%M%S"))


# -- A chain that both should accept ---------------------------------------------------------------

DOMAINS = ["example.com", "test.example", "a.b.example.org", "xn--nxasmq6b.example", "127.example"]
LABELS = ["a", "www", "b-2", "api", "x" * 63, "9", "xn--p1ai"]


class World:
    """One question: the chain from the certificate of the server up to the root, and what is asked about it."""

    def __init__(self, r, pinned):
        self.r, self.pinned = r, pinned
        self.changes = []
        self.domain = r.choice(DOMAINS)
        self.host = f"{r.choice(LABELS)}.{self.domain}"
        self.address = bytes([10, r.randrange(3), 0, r.randrange(1, 4)]) if r.random() < 0.7 else bytes.fromhex("20010db8") + bytes(11) + b"\x01"
        self.by_address = r.random() < 0.15
        self.wanted = self.address if self.by_address else self.host.encode()
        near_2050 = seconds_of("20491231235959")
        self.now = r.choice([r.randrange(seconds_of("20200101000000"), seconds_of("20450101000000"))] * 8
                            + [near_2050, near_2050 + 1])
        self.organization = attribute(ORGANIZATION, "Example")
        depth = 0 if pinned else r.choices([0, 1, 2, 3, 8, 9], [30, 35, 20, 12, 2, 1])[0]
        root = self.authority("root", "root")
        path = [root]
        for number in range(1, depth + 1):
            path.append(self.authority(f"ca{number}", f"ca{number}"))
        leaf = self.server()
        path.append(leaf)
        for issuer, subject in zip(path, path[1:]):
            self.below(issuer, subject)
        root.issuer, root.signer, root.algorithm = root.subject, root.key, natural(r, root.key)
        self.cas, self.leaf = path[:-1], leaf
        self.roots, self.chain = [root], [leaf, *reversed(path[1:-1])]
        if not pinned:
            self.constrain()
        self.hashes = None  # Of x509-pinned: the certificate of the server unless said otherwise.

    def random_key(self, number):
        kind = self.r.choices(["p256", "ed25519", "p384", "rsa"], [72, 16, 6, 6])[0]
        return key(kind, 0 if kind == "rsa" else number % 6)

    def validity(self, cert, short=False):
        r = self.r
        span = lambda: r.choice([0, 1, 3600, 86400, 6 * 86400, 30 * 86400, 3000 * 86400])
        before, after = span(), span()
        if short:
            total = r.choice([14 * 86400, 14 * 86400, 86400, 0, 7 * 86400])
            before = r.randrange(total + 1)
            after = total - before
        cert.not_before, cert.not_after = self.now - before, self.now + after
        cert.serial = r.randrange(1, 2**r.choice([7, 16, 64, 159]))

    def authority(self, label, common):
        r = self.r
        number = r.randrange(6)
        cert = Cert(label, name_of(self.organization, attribute(CN, common)), self.random_key(number + 6))
        self.validity(cert)
        cert.put(BASIC, basic(True), True)
        if r.random() < 0.8:
            cert.put(KEY_USAGE, key_usage(CERT_SIGN, *r.sample([CRL_SIGN, DIGITAL_SIGNATURE], r.randrange(2))), True)
        if r.random() < 0.15:
            cert.put(EKU, uses(*r.sample([SERVER_AUTH, CLIENT_AUTH], 2)))
        if r.random() < 0.3:
            cert.put(SKI, octets(hashlib.sha1(cert.key.spki).digest()))
        return cert

    def server(self):
        r = self.r
        common = self.host[:64] if r.random() < 0.8 else "server"
        cert = Cert("leaf", name_of(self.organization, attribute(CN, common)), self.random_key(12 + r.randrange(6)))
        if self.pinned:
            cert.key = key(r.choice(["p256", "p256", "p256", "p384", "ed25519"]), r.randrange(3))
        self.validity(cert, self.pinned)
        names = [dns(self.host), ip(self.address)] if self.by_address else [dns(self.host)]
        if not self.by_address and r.random() < 0.25:
            names = [dns("*." + self.domain)]
        for _ in range(r.choice([0, 0, 1, 2])):
            names.append(r.choice([dns("other." + self.domain), dns("*.w." + self.domain), ip(bytes([10, 9, 9, 9])),
                                   dns(self.domain)]))
        r.shuffle(names)
        cert.alternatives = names
        if r.random() < 0.1:
            cert.subject = name_of()
        if r.random() < 0.5:
            cert.put(BASIC, basic(False), r.random() < 0.5)
        if r.random() < 0.6:
            cert.put(KEY_USAGE, key_usage(DIGITAL_SIGNATURE, *r.sample([KEY_ENCIPHERMENT, 4], r.randrange(2))), True)
        if r.random() < 0.7:
            cert.put(EKU, uses(*r.choice([[SERVER_AUTH], [SERVER_AUTH], [SERVER_AUTH, CLIENT_AUTH], [CLIENT_AUTH, SERVER_AUTH]])))
        cert.put(SAN, None, not parse(cert.subject)[0][1])
        return cert

    def below(self, issuer, cert):
        cert.issuer, cert.signer = issuer.subject, issuer.key
        cert.algorithm = natural(self.r, issuer.key)

    def constrain(self):
        """Path lengths and name constraints that fit what is below."""
        r = self.r
        for position, ca in enumerate(self.cas):
            below = len(self.cas) - position - 1
            if r.random() < 0.25:
                ca.put(BASIC, basic(True, below + r.choice([0, 0, 0, 1, 5])), True)
            if r.random() < 0.2:
                permitted, excluded = [], []
                if r.random() < 0.7:
                    tail = self.domain.split(".", r.choice([0, 1]))[-1]
                    permitted.append(dns(r.choice([self.domain, self.domain, self.domain.upper(), tail, ""])))
                if r.random() < 0.3 or self.by_address:
                    address = self.address
                    mask = lambda size: ((1 << size) - 1 << 8 * len(address) - size).to_bytes(len(address), "big")
                    permitted.append(ip(address + mask(r.choice([0, 8, 8 * len(address)]))))
                    permitted.append(ip(bytes([10, 0, 0, 0, 255, 0, 0, 0])))
                if r.random() < 0.3:
                    permitted.append(directory(name_of(self.organization)))
                if r.random() < 0.5 or not permitted:
                    excluded.append(r.choice([dns("invalid"), dns("xample.com"), dns("other.test"),
                                              ip(bytes([192, 168, 0, 0, 255, 255, 0, 0])), email("example.net")]))
                ca.permitted, ca.excluded = permitted, excluded
                ca.put(CONSTRAINTS, None, r.random() < 0.8)

    def question(self):
        made = {}

        def der(item):
            if isinstance(item, bytes):
                return item
            if item not in made:
                made[item] = item.der()
            return made[item]

        chain = ",".join(der(item).hex() or "-" for item in self.chain)
        if self.pinned:
            hashes = self.hashes or [hashlib.sha256(der(self.leaf)).digest()]
            hashes = [hashlib.sha256(der(h)).digest() if isinstance(h, Cert) else h for h in hashes]
            return "x509-pinned", self.now, ",".join(h.hex() for h in hashes), chain
        kind = "ip" if self.by_address else "dns"
        roots = ",".join(der(item).hex() or "-" for item in self.roots)
        return "x509", self.now, kind, self.wanted.hex(), roots, chain

    def all(self):
        return [item for item in dict.fromkeys([*self.cas, self.leaf, *self.roots, *self.chain]) if isinstance(item, Cert)]

    def pick(self):
        """A certificate of the path, more often the one of the server."""
        return self.r.choice([self.leaf, self.leaf, *self.cas])

    def pick_ca(self):
        return self.r.choice(self.cas)

    def a_name_below(self, ca):
        """A certificate that the constraints of `ca` apply to."""
        return self.r.choice([self.leaf, self.leaf, *self.cas[self.cas.index(ca) + 1:]])


# -- What is changed -------------------------------------------------------------------------------

CHANGES = []


def change(weight):
    """A change of a world. It returns what it did, or None if it did nothing."""
    def add(function):
        CHANGES.append((weight, function))
        return function
    return add


@change(2)
def version(w):
    cert, r = w.pick(), w.r
    value, text = r.choice([(b"", "absent"), (tlv(0xA0, integer(0)), "v1"), (tlv(0xA0, integer(1)), "v2"),
                            (tlv(0xA0, integer(3)), "v4"), (tlv(0xA0, tlv(2, b"\x00\x02")), "not minimal"),
                            (integer(2), "not tagged"), (tlv(0xA0, integer(2), integer(2)), "twice")])
    cert.fields["version"] = value
    return f"{cert.label}: version {text}"


@change(2)
def serial(w):
    cert, r = w.pick(), w.r
    value, text = r.choice([(integer(-1), "negative"), (integer(-2**70), "very negative"), (integer(0), "zero"),
                            (integer(2**200), "26 bytes"), (integer(2**2000), "251 bytes"), (tlv(2, b"\x00\x01"), "not minimal"),
                            (tlv(2), "empty"), (tlv(2, b"\xff\x80"), "negative, not minimal"), (b"", "absent"),
                            (octets(b"\x01"), "an OCTET STRING"), (integer(1) + integer(1), "twice")])
    cert.fields["serial"] = value
    return f"{cert.label}: serial {text}"


def odd_algorithm(w, cert):
    """An AlgorithmIdentifier beside the usual ones, and the name to sign by."""
    r, kind = w.r, cert.signer.kind
    if kind == "ed25519":
        return r.choice([(seq(oid("1.3.101.112"), NULL), None, "Ed25519 with NULL"), (seq(oid("1.3.101.113")), None, "Ed448"),
                         (algorithm_of(("ecdsa", 256)), None, "ECDSA on an Ed25519 key")])
    if kind[0] == "p":
        size = r.choice([1, 224, 256, 384, 512])
        return r.choice([(seq(oid(ECDSA_OIDS[size])), ("ecdsa", size), f"ECDSA with SHA-{size}"),
                         (seq(oid(ECDSA_OIDS[256]), NULL), ("ecdsa", 256), "ECDSA with NULL"),
                         (seq(oid("1.3.101.112")), None, "Ed25519 on an EC key"),
                         (algorithm_of(("rsa", 256)), None, "RSA on an EC key")])
    size = r.choice([256, 384, 512])
    bare = r.choice([1, 224, 256, 384, 512])
    pss = lambda *args, **more: seq(oid(PSS_OID), pss_parameters(*args, **more))
    name = ("pss", size)
    return r.choice([
        (seq(oid(RSA_OIDS[bare])), ("rsa", bare), f"RSA SHA-{bare} without NULL"),
        (seq(oid(RSA_OIDS[bare]), NULL), ("rsa", bare), f"RSA SHA-{bare}"),
        (seq(oid(RSA_OIDS[size]), NULL, NULL), ("rsa", size), "RSA with two NULLs"),
        (seq(oid(RSA_OIDS[size]), octets(b"")), ("rsa", size), "RSA with an OCTET STRING as parameters"),
        (pss(size, size // 8, null=b""), name, "PSS, hash without NULL"),
        (pss(size, size // 8, mgf_null=b""), name, "PSS, MGF hash without NULL"),
        (pss(size, size // 8, null=b"", mgf_null=b""), name, "PSS, both hashes without NULL"),
        (pss(size, size // 8, trailer=tlv(0xA3, integer(1))), name, "PSS with trailerField"),
        (pss(size, 20), name, "PSS, salt 20"), (pss(size, 0), name, "PSS, salt 0"),
        (pss(size, size // 8, mgf_bits=256 if size != 256 else 384), name, "PSS, other hash in MGF"),
        (seq(oid(PSS_OID)), name, "PSS without parameters"), (seq(oid(PSS_OID), seq()), name, "PSS, empty parameters"),
    ])


@change(8)
def algorithm(w):
    cert = w.pick()
    identifier, name, text = odd_algorithm(w, cert)
    where = w.r.choice(["both", "both", "both", "inner", "outer"])
    if name:
        cert.algorithm = name
    if where != "outer":
        cert.fields["algorithm"] = identifier
    if where != "inner":
        cert.fields["outer"] = identifier
    if where == "inner":
        cert.fields["outer"] = algorithm_of(cert.algorithm)
    elif where == "outer":
        cert.fields["algorithm"] = algorithm_of(cert.algorithm)
    return f"{cert.label}: signature {text} ({where})"


@change(6)
def signed_otherwise(w):
    """Another right way to sign, or a signature that is not right."""
    cert, r = w.pick(), w.r
    signer = cert.signer
    how = r.choice(["another", "another", "wrong key", "bit", "unused bits", "trailing byte", "empty"])
    if how == "another":
        cert.algorithm = natural(r, signer)
        return f"{cert.label}: signed with {cert.algorithm}"
    if how == "wrong key":
        cert.signer = key("p256", 20) if signer.kind[0] == "p" else key("ed25519", 20)
        cert.algorithm = natural(r, cert.signer)
    elif how == "bit":
        at = r.randrange(512)
        cert.signature_change = lambda made: made[:at % len(made)] + bytes([made[at % len(made)] ^ 1]) + made[at % len(made) + 1:]
    elif how == "unused bits":
        if cert.whole_change:
            return None
        cert.signature_change = lambda made: made[:-1] + bytes([made[-1] & 0xFE])
        cert.whole_change = lambda whole: resize(whole, lambda nodes: nodes[0][1][2].__setitem__(1, b"\x01" + nodes[0][1][2][1][1:]))
    elif how == "trailing byte":
        cert.signature_change = lambda made: made + b"\x00"
    else:
        cert.signature_change = lambda made: b""
    return f"{cert.label}: signature {how}"


@change(3)
def ecdsa_numbers(w):
    cert, r = w.pick(), w.r
    if cert.signer.kind[0] != "p":
        return None
    order = curve(int(cert.signer.kind[1:])).n
    how = r.choice(["s negated", "r plus the order", "s plus the order", "r zero", "s zero", "r not minimal", "r negative",
                    "a third number", "trailing byte inside", "r of 49 bytes"])

    def edit(made):
        first, second = (int.from_bytes(value, "big", signed=True) for _, value in parse(parse(made)[0][1]))
        one, two = integer(first), integer(second)
        if how == "s negated":
            two = integer(order - second)
        elif how == "r plus the order":
            one = integer(first + order)
        elif how == "s plus the order":
            two = integer(second + order)
        elif how == "r zero":
            one = integer(0)
        elif how == "s zero":
            two = integer(0)
        elif how == "r not minimal":
            one = tlv(2, b"\x00" + one[2:])
        elif how == "r negative":
            one = tlv(2, one[2:].lstrip(b"\x00"))
        elif how == "r of 49 bytes":
            one = integer(2**390)
        return seq(one, two, integer(1) if how == "a third number" else b"", b"\x00" if how == "trailing byte inside" else b"")

    cert.signature_change = edit
    return f"{cert.label}: {how}"


def another_spelling(w, name):
    """A name of a certificate, changed; and what was changed."""
    r = w.r
    attributes = [value for _, value in parse(parse(name)[0][1])] if parse(name)[0][1] else []
    common = attributes[-1] if attributes else attribute(CN, "x")
    return r.choice([
        (name_of(), "empty"), (name_of(*attributes[::-1]), "attributes in another order"),
        (name_of(*attributes, attribute(CN, "more")), "one attribute more"), (name_of(*attributes[:-1]), "one attribute less"),
        (name_of(w.organization, attribute(CN, "root", 0x13)), "PrintableString"),
        (name_of(w.organization, attribute(CN, "ROOT")), "other case"),
        (seq(tlv(0x31, *attributes)), "one RDN of all attributes"),
        (name_of(*attributes, attribute(EMAIL, "a@example.com", 0x16)), "with emailAddress"),
        (seq(*attributes), "no SET"), (seq(tlv(0x30, common)), "SEQUENCE for SET"), (seq(tlv(0x31)), "an empty SET"),
        (seq(tlv(0x31, b"\x01")), "bytes that are no DER"), (seq(tlv(0x31, common), b"\x00\x00"), "zeros at the end"),
        (seq(tlv(0x31, seq(oid(CN)))), "attribute without value"), (seq(tlv(0x31, seq())), "empty attribute"),
        (name + b"\x00", "a byte after it"), (tlv(0x31, parse(name)[0][1]), "a SET"),
    ])


@change(4)
def names_of_path(w):
    r = w.r
    cert = w.pick()
    how = r.choice(["subject", "issuer", "both ends"])
    if how == "both ends":
        # The issuer and the certificates it issued change alike, so that they still chain.
        ca = w.pick_ca()
        changed, text = another_spelling(w, ca.subject)
        for other in w.all():
            if other.issuer == ca.subject:
                other.issuer = changed
        ca.subject = changed
        return f"{ca.label}: its name {text}, also where it is the issuer"
    old = cert.subject if how == "subject" else cert.issuer
    changed, text = another_spelling(w, old)
    cert.fields[how] = changed
    return f"{cert.label}: {how} {text}"


TIMES = ["20500101000000Z", "491231235959Z", "20491231235959Z", "19491231235959Z", "19500101000000Z", "500101000000Z",
         "99991231235959Z", "00000101000000Z", "20300101000000Z", "19700101000000Z", "19691231235959Z", "700101000000Z",
         "300101000000", "3001010000Z", "300101000000+0000", "20300101000000.5Z", "300101000060Z", "300101240000Z",
         "300101006000Z", "301301000000Z", "300001000000Z", "300100000000Z", "300132000000Z", "300229000000Z",
         "280229000000Z", "21000229000000Z", "20000229000000Z", "30010a000000Z", "300101000000z", "99999999999999Z", ""]


@change(8)
def validity(w):
    cert, r = w.pick(), w.r
    how = r.choice(["edge", "edge", "text", "tag", "count", "order"])
    if how == "edge":
        which = r.choice(["not_before", "not_after"])
        offset = r.choice([-1, 0, 1])
        setattr(cert, which, w.now + offset)
        return f"{cert.label}: {which} is now{offset:+}"
    if how == "text":
        text = r.choice(TIMES)
        which = r.choice(["not_before", "not_after"])
        tag = 0x17 if len(text) == 13 else 0x18
        if r.random() < 0.15:
            tag = 0x17 + 0x18 - tag
        setattr(cert, which, tlv(tag, text.encode()))
        return f"{cert.label}: {which} {tag:#x} '{text}'"
    if how == "tag":
        cert.fields["validity"] = seq(tlv(0x0C, moment(cert.not_before)[2:]), moment(cert.not_after))
        return f"{cert.label}: notBefore a UTF8String"
    if how == "count":
        times = [moment(cert.not_before), moment(cert.not_after)]
        count = r.choice([0, 1, 3])
        cert.fields["validity"] = seq(*(times * 2)[:count])
        return f"{cert.label}: {count} times in validity"
    cert.not_before, cert.not_after = cert.not_after, cert.not_before
    return f"{cert.label}: notBefore and notAfter swapped"


@change(1)
def time_of_question(w):
    cert = w.pick()
    edge = w.r.choice([cert.not_before, cert.not_after])
    if isinstance(edge, bytes):
        return None
    offset = w.r.choice([-1, 0, 1])
    w.now = max(0, edge + offset)
    return f"asked at a limit of {cert.label} {offset:+}"


def synthetic(spki, kind):
    """A key that is only ever read, never used to sign."""
    class Given:
        pass
    given = Given()
    given.spki, given.kind = spki, kind
    return given


def odd_key(w):
    r = w.r
    modulus = lambda size: (1 << size - 1) | int.from_bytes(hashlib.shake_256(f"{size}".encode()).digest(size // 8 + 1), "big") % (1 << size - 1) | 1
    point = key("p256", 1).point
    ec = lambda parameters, value: seq(seq(oid("1.2.840.10045.2.1"), parameters), bits(value))
    p256, p384 = oid("1.2.840.10045.3.1.7"), oid("1.3.132.0.34")
    ed = key("ed25519", 1).point
    choices = []
    for size in [512, 1024, 2047, 2048, 2049, 3072, 4096, 4097, 6144, 8192, 8193, 16384]:
        choices.append((rsa_spki(modulus(size), 65537), f"RSA of {size} bits"))
    for e in [1, 2, 3, 4, 65536, 2**32 + 1, 2**33 - 1, 2**33 + 1, 2**64 + 1, 2**200 + 1]:
        choices.append((rsa_spki(modulus(2048), e), f"RSA with e = {e}"))
    n = modulus(2048)
    choices += [
        (rsa_spki(n - 1, 65537), "RSA with an even modulus"), (rsa_spki(n, 65537, b""), "RSA without NULL"),
        (rsa_spki(n, 65537, seq()), "RSA with a SEQUENCE as parameters"),
        (seq(seq(oid(PSS_OID)), bits(seq(integer(n), integer(65537)))), "id-RSASSA-PSS key"),
        (seq(seq(oid("1.2.840.113549.1.1.1"), NULL), bits(seq(integer(n), integer(65537), integer(1)))), "RSA key of three numbers"),
        (seq(seq(oid("1.2.840.113549.1.1.1"), NULL), bits(seq(tlv(2, n.to_bytes(256, "big")), integer(65537)))), "RSA with a negative modulus"),
        (seq(seq(oid("1.2.840.113549.1.1.1"), NULL), bits(seq(tlv(2, b"\x00\x00" + n.to_bytes(256, "big")), integer(65537)))), "RSA modulus not minimal"),
        (ec(p256, point[:-1] + bytes([point[-1] ^ 1])), "point off the curve"),
        (ec(p256, b"\x04" + bytes(64)), "point (0, 0)"), (ec(p256, b"\x00"), "point at infinity"),
        (ec(p256, bytes([2 + (point[-1] & 1)]) + point[1:33]), "compressed point"),
        (ec(p256, bytes([6 + (point[-1] & 1)]) + point[1:]), "hybrid point"),
        (ec(p256, point[:-1]), "point a byte short"), (ec(p256, point + b"\x00"), "point a byte long"),
        (ec(p256, b"\x04" + b"\xff" * 64), "coordinates above the prime"), (ec(p384, point), "P-256 point named P-384"),
        (ec(oid("1.3.132.0.35"), point), "curve P-521"), (ec(b"", point), "EC without curve"), (ec(NULL, point), "curve NULL"),
        (ec(seq(p256), point), "curve in a SEQUENCE"),
        (seq(seq(oid("1.3.132.1.12"), p256), bits(point)), "id-ecDH key"),
        (seq(seq(oid("1.3.101.112"), NULL), bits(ed)), "Ed25519 with NULL"), (seq(seq(oid("1.3.101.112")), bits(ed[:31])), "Ed25519 of 31 bytes"),
        (seq(seq(oid("1.3.101.112")), bits(ed + b"\x00")), "Ed25519 of 33 bytes"),
        (seq(seq(oid("1.3.101.112")), bits(b"\xff" * 32)), "Ed25519 that is no point"),
        (seq(seq(oid("1.3.101.110")), bits(ed)), "X25519 key"), (seq(seq(oid("1.3.101.113")), bits(ed)), "Ed448 key"),
        (seq(seq(oid("1.3.101.112")), bits(ed[:-1] + bytes([ed[-1] & 0xFE]), 1)), "key with unused bits"),
        (seq(seq(oid("1.3.101.112")), bits(ed), NULL), "a value after the key"),
        (seq(seq(oid("1.3.101.112")), octets(b"\x00" + ed)), "key in an OCTET STRING"),
    ]
    return r.choice(choices)


@change(5)
def public_key(w):
    cert = w.pick()
    spki, text = odd_key(w)
    kind = cert.key.kind
    cert.fields["spki"] = spki
    cert.key = synthetic(spki, kind) if cert is w.leaf else cert.key
    return f"{cert.label}: {text}"


@change(1)
def unique_ids(w):
    cert, r = w.pick(), w.r
    issuer, subject = tlv(0x81, b"\x00\x01"), tlv(0x82, b"\x00\x02")
    value, text = r.choice([(issuer, "issuerUniqueID"), (subject, "subjectUniqueID"), (issuer + subject, "both unique IDs"),
                            (subject + issuer, "unique IDs out of order"), (tlv(0xA1, bits(b"\x01")), "constructed unique ID")])
    cert.fields["ids"] = value
    return f"{cert.label}: {text}"


@change(3)
def extensions_field(w):
    cert, r = w.pick(), w.r
    body = b"".join(extension.der(cert) for extension in cert.extensions)
    value, text = r.choice([
        (b"", "no extensions"), (tlv(0xA3, seq()), "empty list of extensions"), (tlv(0xA3), "empty wrapper"),
        (tlv(0xA3, seq(body), seq()), "two lists"), (tlv(0xA3, seq(body)) * 2, "the wrapper twice"),
        (tlv(0xA3, seq(body)) + NULL, "a value after the extensions"), (tlv(0x83, seq(body)), "primitive wrapper"),
        (seq(body), "no wrapper"),
    ])
    cert.fields["extensions"] = value
    return f"{cert.label}: {text}"


def some_extension(w):
    cert = w.pick()
    if not cert.extensions:
        return cert, None
    return cert, w.r.choice(cert.extensions)


@change(10)
def extension_shape(w):
    r = w.r
    cert, extension = some_extension(w)
    if not extension:
        return None
    label = f"{cert.label}: {KNOWN.get(extension.id, extension.id)}"
    how = r.choice(["absent", "twice", "twice, other value", "critical", "critical", "critical written false", "odd boolean",
                    "moved", "something after the value", "value not an OCTET STRING", "identifier not minimal", "empty value",
                    "byte after the value"])
    if how == "absent":
        cert.extensions.remove(extension)
    elif how == "twice":
        cert.extensions.append(extension)
    elif how == "twice, other value":
        other = copy.copy(extension)
        other.value = seq()
        cert.extensions.insert(r.randrange(len(cert.extensions) + 1), other)
    elif how == "critical":
        extension.critical = b"" if extension.critical else TRUE
        how = f"critical flipped to {bool(extension.critical)}"
    elif how == "critical written false":
        extension.critical = FALSE
    elif how == "odd boolean":
        extension.critical = r.choice([tlv(1, b"\x01"), tlv(1), tlv(1, b"\xff\xff"), TRUE + TRUE, integer(1)])
    elif how == "moved":
        r.shuffle(cert.extensions)
    elif how == "something after the value":
        extension.tail = NULL
    elif how == "value not an OCTET STRING":
        extension.wrap = r.choice([0x03, 0x30, 0x24])
    elif how == "identifier not minimal":
        body = extension.oid[2:]
        extension.oid = tlv(6, body[:-1] + b"\x80" + body[-1:])
    elif how == "empty value":
        extension.value = r.choice([b"\x30\x00", b"\x05\x00", b"\x00"])
    else:
        extension.value = extension.content(cert) + b"\x00"
    return f"{label} {how}"


@change(3)
def more_extensions(w):
    cert, r = w.pick(), w.r
    critical = r.random() < 0.4
    how = r.choice(["certificatePolicies", "unknown", "authorityKeyIdentifier", "many", "unknown twice", "policyConstraints",
                    "bad identifier", "empty identifier"])
    at = r.randrange(len(cert.extensions) + 1)
    if how == "certificatePolicies":
        cert.extensions.insert(at, Extension(POLICIES, r.choice([seq(seq(oid("2.23.140.1.2.1"))), seq(), NULL, b""]), critical))
    elif how == "unknown":
        cert.extensions.insert(at, Extension("1.3.6.1.4.1.11129.2.4.2", r.choice([octets(b"x"), b"", b"\xff\xff"]), critical))
    elif how == "authorityKeyIdentifier":
        cert.extensions.insert(at, Extension(AKI, r.choice([seq(tlv(0x80, b"1234")), seq(), b"nonsense"]), critical))
    elif how == "policyConstraints":
        cert.extensions.insert(at, Extension("2.5.29.36", seq(tlv(0x80, b"\x00")), critical))
    elif how in ("many", "unknown twice"):
        if how == "many":
            count = r.choice([60, 63, 64, 65, 70]) - len(cert.extensions)
            identifiers = [f"1.3.6.1.4.1.99999.{number}" for number in range(count)]
        else:
            identifiers = ["1.3.6.1.4.1.99999.1"] * 2
        cert.extensions += [Extension(identifier, NULL) for identifier in identifiers]
        how = f"{len(cert.extensions)} extensions, {how}"
    else:
        extension = Extension("1.3.6.1", NULL, critical)
        extension.oid = tlv(6) if how == "empty identifier" else r.choice([tlv(6, b"\x80\x01"), tlv(6, b"\x2b\x86")])
        cert.extensions.insert(at, extension)
    return f"{cert.label}: {how}{', critical' if critical else ''}"


@change(7)
def basic_constraints(w):
    cert, r = w.pick(), w.r
    value, text = r.choice([
        (seq(), "{}"), (seq(FALSE), "cA written false"), (seq(tlv(1, b"\x01")), "cA 0x01"), (seq(TRUE), "cA"),
        (basic(False, 0), "pathLen 0 without cA"), (basic(False, 3), "pathLen 3 without cA"), (basic(True, 0), "cA, pathLen 0"),
        (basic(True, 1), "cA, pathLen 1"), (basic(True, 2), "cA, pathLen 2"), (basic(True, 7), "cA, pathLen 7"),
        (basic(True, 8), "cA, pathLen 8"), (seq(TRUE, integer(-1)), "cA, pathLen -1"), (basic(True, 2**32), "cA, pathLen 2^32"),
        (basic(True, 2**64), "cA, pathLen 2^64"), (basic(True, 2**70), "cA, pathLen 2^70"),
        (seq(TRUE, tlv(2, b"\x00\x01")), "cA, pathLen not minimal"), (seq(TRUE, tlv(2)), "cA, pathLen empty"),
        (seq(integer(0), TRUE), "pathLen before cA"), (seq(TRUE, TRUE), "cA twice"), (seq(TRUE, integer(0), integer(0)), "two pathLens"),
        (seq(FALSE, integer(0)), "cA written false, pathLen 0"), (NULL, "NULL"), (seq(TRUE) + NULL, "a value after it"),
    ])
    cert.put(BASIC, value, r.random() < 0.8)
    return f"{cert.label}: basicConstraints {text}"


@change(6)
def usage(w):
    cert, r = w.pick(), w.r
    value, text = r.choice([
        (key_usage(DIGITAL_SIGNATURE), "digitalSignature"), (key_usage(CERT_SIGN), "keyCertSign"),
        (key_usage(DIGITAL_SIGNATURE, CERT_SIGN), "digitalSignature, keyCertSign"), (key_usage(CRL_SIGN), "cRLSign"),
        (key_usage(KEY_ENCIPHERMENT), "keyEncipherment"), (key_usage(1), "nonRepudiation"), (key_usage(4), "keyAgreement"),
        (key_usage(8), "decipherOnly"), (key_usage(DIGITAL_SIGNATURE, 8), "digitalSignature, decipherOnly"),
        (key_usage(DIGITAL_SIGNATURE, 9), "a tenth bit"), (key_usage(DIGITAL_SIGNATURE, CERT_SIGN, 15), "a sixteenth bit"),
        (key_usage(DIGITAL_SIGNATURE, CERT_SIGN, 16), "a seventeenth bit"), (key_usage(), "no bit"), (bits(b"\x00"), "zero byte"),
        (bits(b"\x80", 0), "trailing zero bits"), (bits(b"\x04", 0), "keyCertSign with trailing zeros"),
        (bits(b"\x84\x00", 0), "a zero byte at the end"), (bits(b"\x81", 7), "unused bits set"), (bits(b"\x80", 8), "8 unused bits"),
        (bits(b"", 1), "no byte but 1 unused bit"), (tlv(3), "empty BIT STRING"), (octets(b"\x00\x80"), "an OCTET STRING"),
        (bits(b"\x84", 2) + NULL, "a value after it"),
    ])
    cert.put(KEY_USAGE, value, r.random() < 0.8)
    return f"{cert.label}: keyUsage {text}"


@change(5)
def purposes(w):
    cert, r = w.pick(), w.r
    value, text = r.choice([
        (uses(SERVER_AUTH), "serverAuth"), (uses(CLIENT_AUTH), "clientAuth"), (uses(ANY_USE), "anyExtendedKeyUsage"),
        (uses(CLIENT_AUTH, ANY_USE), "clientAuth, any"), (uses(CLIENT_AUTH, SERVER_AUTH), "clientAuth, serverAuth"),
        (uses(SERVER_AUTH, SERVER_AUTH), "serverAuth twice"), (uses(SERVER_AUTH + ".1"), "one arc below serverAuth"), (seq(), "empty"),
        (seq(oid(SERVER_AUTH), NULL), "serverAuth and a NULL"), (seq(oid(SERVER_AUTH), tlv(6)), "serverAuth and an empty OID"),
        (seq(oid(SERVER_AUTH), tlv(6, b"\x80\x01")), "serverAuth and a bad OID"), (seq(tlv(6, b"\x2b\x80\x01"), oid(SERVER_AUTH)), "a bad OID and serverAuth"),
        (oid(SERVER_AUTH), "no SEQUENCE"), (uses(SERVER_AUTH) + NULL, "a value after it"),
    ])
    cert.put(EKU, value, r.random() < 0.3)
    return f"{cert.label}: extendedKeyUsage {text}"


def relatives(w, text):
    """Spellings of a DNS name and its neighbours."""
    labels = text.split(".")
    parent = ".".join(labels[1:])
    return [
        (text, "itself"), (text.upper(), "upper case"), (text + ".", "with a dot"), ("." + text, "after a dot"),
        (parent, "parent"), ("more." + text, "one label more"), ("sibling." + parent, "sibling"), (text[1:], "a suffix that is no label"),
        ("*." + text, "wildcard below"), ("*." + parent, "wildcard"), ("*." + ".".join(labels[-1:]), "wildcard over one label"),
        ("*", "star"), ("*.*." + ".".join(labels[2:]), "two wildcards"), (labels[0][:1] + "*." + parent, "partial wildcard"),
        ("www.*." + parent, "inner wildcard"), ("*" + text, "star without dot"), ("", "empty"), (".", "a dot"), ("..", "two dots"),
        (text + "..", "two dots behind"), ("_a." + text, "underscore"), ("-a." + text, "leading hyphen"), ("a-." + text, "trailing hyphen"),
        (text + "-", "hyphen at the end"), ("y" * 63 + "." + text, "a label of 63"), ("y" * 64 + "." + text, "a label of 64"),
        (".".join(["y" * 63] * 3 + ["y" * (60 - len(text))] + [text]), "253 bytes"),
        (".".join(["y" * 63] * 3 + ["y" * (61 - len(text))] + [text]), "254 bytes"),
        ("1.2.3.4", "an address"), (text + ".123", "digits at the end"), ("123." + text, "digits in front"), (text + " ", "a space"),
        (text + "\x00", "a NUL"), ("caf\u00e9." + text, "not ASCII"), ("a b." + text, "a space inside"), (text + "/", "a slash"),
    ]


@change(14)
def server_names(w):
    r = w.r
    base = w.r.choice([w.host, w.host, w.domain])
    text, what = r.choice(relatives(w, base))
    extra = dns(text)
    how = r.choice(["alone", "beside", "beside", "asked", "asked and alone"])
    if how in ("alone", "asked and alone"):
        w.leaf.alternatives[:] = [extra]
    elif how == "beside":
        w.leaf.alternatives.insert(r.randrange(len(w.leaf.alternatives) + 1), extra)
    if how.startswith("asked"):
        w.wanted, w.by_address = text.encode(), False
    return f"leaf: {how}: DNS name {base} {what}"


def odd_names(w):
    r = w.r
    a = w.address
    address = lambda data, text: (ip(data), f"IP {text}")
    choices = [
        address(a, "same"), address(a[:-1] + bytes([a[-1] ^ 1]), "other"), address(a[:3], "of 3 bytes"), address(a + b"\x00", "a byte long"),
        address(b"", "empty"), address(a * 2, "twice as long"), address(bytes(10) + b"\xff\xff" + a[:4], "IPv4 in IPv6"),
        address(bytes(16), "16 zeros"), address(bytes(8), "8 bytes"),
        (other_name(), "otherName"), (email("a@example.com"), "email"), (email(""), "empty email"), (uri("https://" + w.host), "URI"),
        (tlv(0xA3, seq()), "x400Address"), (tlv(0xA5, tlv(0xA1, tlv(0x0C, b"x"))), "ediPartyName"), (tlv(0x88, b"\x2a\x03"), "registeredID"),
        (directory(w.leaf.subject), "directoryName of the subject"), (directory(name_of(w.organization)), "directoryName O=Example"),
        (directory(name_of(attribute(ORGANIZATION, "Other"))), "directoryName O=Other"), (directory(name_of()), "empty directoryName"),
        (directory(b""), "directoryName without Name"), (directory(NULL), "directoryName that is NULL"),
        (directory(seq(b"\x01")), "directoryName that is no DER"), (directory(seq(attribute(CN, "x"))), "directoryName without SET"),
        (tlv(0x84, b"x"), "primitive directoryName"), (tlv(0x89, b"x"), "GeneralName [9]"), (tlv(0x80, b"x"), "primitive otherName"),
        (tlv(0xA2, tlv(4, w.host.encode())), "constructed dNSName"), (tlv(0xA7, octets(a)), "constructed iPAddress"),
        (tlv(0x0C, w.host.encode()), "a UTF8String"), (NULL, "a NULL"), (b"\x00\x00", "tag 0"), (tlv(0xC2, b"x.y"), "private tag"),
        (b"\x1f\x22\x01a", "a tag of two bytes"), (b"\x82\x81\x01a", "a length not minimal"), (b"\x82\x7f", "a length past the end"),
    ]
    return r.choice(choices)


@change(8)
def other_names(w):
    r = w.r
    cert = r.choice([w.leaf, w.leaf, w.leaf, *w.cas])
    name, text = odd_names(w)
    how = r.choice(["beside", "beside", "alone"])
    if how == "alone":
        cert.alternatives[:] = [name]
    else:
        cert.alternatives.insert(r.randrange(len(cert.alternatives) + 1), name)
    if not cert.find(SAN):
        cert.put(SAN)
    return f"{cert.label}: {how}: {text}"


@change(2)
def alternative_list(w):
    cert, r = w.pick(), w.r
    one = dns(w.host)
    value, text = r.choice([(seq(), "empty"), (one, "no SEQUENCE"), (seq(one) + NULL, "a value after it"), (seq(one, b"\x82"), "cut off"),
                            (tlv(0x31, one), "a SET"), (b"", "nothing")])
    cert.put(SAN, value or b"\x05\x00")
    return f"{cert.label}: subjectAltName {text}"


@change(1)
def empty_subject(w):
    cert, r = w.pick(), w.r
    critical = r.random() < 0.5
    cert.fields["subject"] = name_of()
    if cert.find(SAN):
        cert.find(SAN).critical = TRUE if critical else b""
    return f"{cert.label}: empty subject, subjectAltName critical={critical}"


@change(8)
def wanted(w):
    r = w.r
    if r.random() < 0.3:
        w.by_address = True
        value, text = r.choice([(w.address, "the address"), (w.address[:3], "3 bytes"), (w.address + b"\x00", "a byte long"),
                                (b"", "empty"), (bytes(10) + b"\xff\xff" + w.address[:4], "IPv4 in IPv6")])
        w.wanted = value
        return f"asked for IP {text}"
    text, what = r.choice(relatives(w, r.choice([w.host, w.host, w.domain])))
    w.wanted, w.by_address = text.encode(), False
    return f"asked for DNS: the {what}"


def address_base(w, address, r):
    size = 8 * len(address)
    ones = r.choice([0, 1, 7, 8, 9, 24, size - 1, size])
    mask = ((1 << ones) - 1 << size - ones).to_bytes(len(address), "big")
    how = r.choice(["holds", "holds", "misses", "gap in the mask", "other family", "short", "no mask", "host bits set"])
    base = bytes(a & m for a, m in zip(address, mask))
    if how == "misses":
        base = bytes([base[0] ^ 0x80]) + base[1:]
    elif how == "gap in the mask":
        mask = b"\xff\x00\xff\x00" + mask[4:]
    elif how == "other family":
        base, mask = (bytes(16), bytes(16)) if len(address) == 4 else (bytes(4), bytes(4))
    elif how == "short":
        base = base[:-1]
    elif how == "no mask":
        mask = b""
    elif how == "host bits set":
        base = address
    return ip(base + mask), f"network /{ones} {how}"


def subtree_for(w, target):
    """A base of a subtree, chosen beside one of the names of `target`."""
    r = w.r
    kind = r.choice(["dns"] * 5 + ["ip"] * 2 + ["directory"] * 3 + ["other"])
    if kind == "dns":
        found = [value.decode("latin-1") for name in target.alternatives for tag, value in parse(name)[:1] if tag == 0x82 and value]
        base = r.choice(found) if found else w.host
        if base.startswith("*."):
            base = r.choice([base[2:], "a." + base[2:]])
        text, what = r.choice(relatives(w, base))
        return dns(text), f"DNS {base} {what}"
    if kind == "ip":
        return address_base(w, w.address, r)
    if kind == "directory":
        subject = target.fields.get("subject", target.subject)
        outer = parse(subject)[0][1]
        attributes = [value for _, value in parse(outer)] if outer else []
        value, what = r.choice([
            (subject, "the subject"), (name_of(*attributes[:1]), "its first RDN"), (name_of(*attributes[:-1]), "all but the last RDN"),
            (name_of(*attributes, attribute(CN, "z")), "one RDN more"), (name_of(*attributes[1:]), "without the first RDN"),
            (name_of(attribute(ORGANIZATION, "example")), "other case"), (name_of(attribute(ORGANIZATION, "Example", 0x13)), "PrintableString"),
            (name_of(attribute(ORGANIZATION, "Other")), "other"), (name_of(), "empty"), (seq(attribute(ORGANIZATION, "Example")), "without SET"),
            (seq(tlv(0x31)), "an empty SET"), (seq(b"\x31\x7f"), "cut off"), (seq(b"\x31"), "one byte"), (NULL, "NULL"), (b"", "nothing"),
        ])
        return directory(value), f"directory {what}"
    name, what = r.choice([(email("example.com"), "email"), (email("a@example.com"), "mailbox"), (email(".example.com"), "email domain"),
                           (uri("example.com"), "URI"), (other_name(), "otherName"), (tlv(0x88, b"\x2a\x03"), "registeredID"),
                           (tlv(0x89, b"x"), "[9]"), (tlv(0x0C, b"x"), "UTF8String"), (NULL, "NULL"), (tlv(0xA5, seq()), "ediPartyName")])
    return name, what


@change(18)
def subtrees(w):
    r = w.r
    ca = w.pick_ca()
    target = w.a_name_below(ca)
    if r.random() < 0.4:
        name, text = r.choice([(email("a@example.com"), "email"), (uri("https://example.com"), "URI"), (other_name(), "otherName"),
                               (directory(name_of(w.organization, attribute(CN, "d"))), "directoryName"), (ip(w.address), "IP"),
                               (dns("*." + w.domain), "wildcard"), (dns("q.w." + w.domain), "DNS two below")])
        target.alternatives.append(name)
        if not target.find(SAN):
            target.put(SAN)
        also = f", {target.label} also named by {text}"
    else:
        also = ""
    texts = []
    lists = [[], []]
    for _ in range(r.choice([1, 1, 2, 3])):
        base, text = subtree_for(w, target)
        which = r.randrange(2)
        lists[which].append(base)
        texts.append(f"{['permits', 'excludes'][which]} {text}")
    if r.random() < 0.5:
        lists = [ca.permitted + lists[0], ca.excluded + lists[1]]
    ca.permitted, ca.excluded = lists
    ca.extensions = [extension for extension in ca.extensions if extension.id != CONSTRAINTS]
    ca.put(CONSTRAINTS, None, r.random() < 0.8)
    return f"{ca.label} {', '.join(texts)} (for {target.label}){also}"


@change(3)
def constraint_shape(w):
    r = w.r
    cert = r.choice([w.pick_ca(), w.pick_ca(), w.leaf])
    one = dns(w.domain)
    value, text = r.choice([
        (seq(), "empty"), (seq(tlv(0xA0)), "empty permitted"), (seq(tlv(0xA1)), "empty excluded"), (seq(tlv(0xA0, one)), "base without GeneralSubtree"),
        (seq(tlv(0xA0, seq())), "empty GeneralSubtree"), (seq(tlv(0xA0, seq(one, tlv(0x80, b"\x00")))), "minimum 0 written"),
        (seq(tlv(0xA0, seq(one, tlv(0x81, b"\x01")))), "maximum 1"), (seq(tlv(0xA1, seq(one)), tlv(0xA0, seq(one))), "excluded before permitted"),
        (seq(tlv(0xA0, seq(one)), tlv(0xA0, seq(one))), "permitted twice"), (seq(tlv(0xA2, seq(one))), "a third list"),
        (seq(tlv(0x80, seq(one))), "primitive list"), (seq(tlv(0xA0, seq(one)), NULL), "a value after the lists"),
        (constraints([one], []), "permits its own domain"), (constraints([], [one]), "excludes its own domain"),
        (constraints([dns("")], []), "permits all DNS"), (constraints([], [dns("")]), "excludes all DNS"),
        (NULL, "NULL"), (constraints([one], []) + NULL, "a value after it"),
    ])
    cert.extensions = [extension for extension in cert.extensions if extension.id != CONSTRAINTS]
    cert.put(CONSTRAINTS, value, r.random() < 0.8)
    return f"{cert.label}: nameConstraints {text}"


def reissue(w, cert, label, issuer_name, signer, subject=None, key_=None):
    """A certificate with the same extensions as `cert`, from another issuer."""
    other = Cert(label, subject or cert.subject, key_ or cert.key)
    other.not_before, other.not_after, other.serial = cert.not_before, cert.not_after, cert.serial + 1
    other.extensions = [copy.copy(extension) for extension in cert.extensions]
    other.alternatives, other.permitted, other.excluded = list(cert.alternatives), list(cert.permitted), list(cert.excluded)
    other.issuer, other.signer, other.algorithm = issuer_name, signer, natural(w.r, signer)
    return other


@change(5)
def self_issued(w):
    """A CA gives itself a new key, between it and what it issued."""
    r = w.r
    ca = w.pick_ca()
    new = key("p256", 30 + r.randrange(3))
    between = reissue(w, ca, f"{ca.label} to itself", ca.subject, ca.key, key_=new)
    if r.random() < 0.3:
        between.put(BASIC, basic(True, r.randrange(3)), True)
    below = [other for other in w.all() if other is not ca and other.issuer == ca.subject]
    if not below:
        return None
    for other in below:
        other.signer, other.algorithm = new, natural(r, new)
    w.chain.insert(r.randrange(1, len(w.chain) + 1), between)
    return f"{ca.label} gives itself a new key"


@change(5)
def cross_signed(w):
    r = w.r
    ca = w.pick_ca()
    other = Cert("other root", name_of(w.organization, attribute(CN, "other root")), key("p256", 40))
    w.validity(other)
    other.put(BASIC, basic(True), True)
    other.issuer, other.signer, other.algorithm = other.subject, other.key, ("ecdsa", 256)
    cross = reissue(w, ca, f"{ca.label} by the other root", other.subject, other.key)
    how = r.choice(["also sent", "also sent", "only the other root trusted", "both roots trusted", "the root by the other root"])
    if how == "only the other root trusted":
        w.roots = [other]
    elif how == "both roots trusted":
        w.roots.insert(r.randrange(2), other)
    w.chain.insert(r.randrange(1, len(w.chain) + 1), cross)
    if r.random() < 0.3:
        spoil = r.choice(["expired", "pathLen", "constraints", "no serverAuth"])
        if spoil == "expired":
            cross.not_after = w.now - 1
        elif spoil == "pathLen":
            cross.put(BASIC, basic(True, 0), True)
        elif spoil == "constraints":
            cross.permitted, cross.excluded = [], [dns(w.domain)]
            cross.extensions = [extension for extension in cross.extensions if extension.id != CONSTRAINTS]
            cross.put(CONSTRAINTS, None, True)
        else:
            cross.put(EKU, uses(CLIENT_AUTH))
        how += f", the cross-certificate {spoil}"
    return f"{ca.label} cross-signed: {how}"


@change(6)
def what_is_sent(w):
    r = w.r
    how = r.choice(["shuffled", "shuffled", "junk", "junk", "doubled", "root sent too", "one missing", "server not first", "crowd",
                    "loop", "roots"])
    at = r.randrange(1, len(w.chain) + 1)
    if how == "shuffled":
        rest = w.chain[1:]
        r.shuffle(rest)
        w.chain[1:] = rest
    elif how == "junk":
        value = r.choice([b"", b"\x30\x00", b"\x00", b"junk", seq(seq(), seq(), bits(b""))])
        w.chain.insert(at, value)
    elif how == "doubled":
        w.chain.insert(at, r.choice(w.chain))
    elif how == "root sent too":
        w.chain.insert(at, w.cas[0])
    elif how == "one missing":
        if len(w.chain) < 2:
            return None
        del w.chain[r.randrange(1, len(w.chain))]
    elif how == "server not first":
        if len(w.chain) < 2:
            return None
        w.chain[0], w.chain[1] = w.chain[1], w.chain[0]
    elif how == "crowd":
        ca = w.pick_ca()
        wrong = reissue(w, ca, "look-alike", ca.issuer, key("p256", 41))
        count = r.choice([5, 20, 62, 63, 64, 70])
        w.chain[at:at] = [wrong] * count
        how = f"{count} copies of a look-alike of {ca.label} with a signature that is wrong"
    elif how == "loop":
        ca = w.pick_ca()
        one = reissue(w, ca, "loop", name_of(attribute(CN, "loop")), key("p256", 42))
        two = reissue(w, ca, "loop", ca.subject, ca.key, subject=name_of(attribute(CN, "loop")), key_=key("p256", 42))
        w.chain[at:at] = [one, two]
        how = f"two CAs that sign each other above {ca.label}"
    else:
        root = w.cas[0]
        twin = reissue(w, root, "twin root", root.subject, key("p256", 43), key_=key("p256", 43))
        choice = r.choice(["twin first", "junk root", "no root", "leaf is a root", "expired twin first"])
        if choice == "twin first":
            w.roots.insert(0, twin)
        elif choice == "junk root":
            w.roots.insert(0, b"\x30\x00")
        elif choice == "no root":
            w.roots = [twin]
        elif choice == "leaf is a root":
            w.roots = [w.leaf]
        else:
            old = reissue(w, root, "expired root", root.subject, root.key)
            old.not_after = w.now - 1
            w.roots.insert(0, old)
        how = f"roots: {choice}"
    return f"sent: {how}"


@change(2)
def intermediate_as_server(w):
    """Names and keys that the certificate of the server and a CA share."""
    r = w.r
    ca = w.cas[-1]
    how = r.choice(["the server has the name and key of its issuer", "the server has the key of its issuer",
                    "the server is issued by itself"])
    if how == "the server has the key of its issuer":
        w.leaf.key = ca.key
    elif how == "the server has the name and key of its issuer":
        w.leaf.key, w.leaf.subject = ca.key, ca.subject
    else:
        w.leaf.signer, w.leaf.issuer = w.leaf.key, w.leaf.subject
        w.leaf.algorithm = natural(r, w.leaf.key)
    return how


# -- Changes of the bytes ---------------------------------------------------------------------------


def tree(data, wrapped=False):
    """[tag, content] of each element, the content a list again where it is DER."""
    nodes = []
    for tag, value in parse(data):
        inner = value
        if tag & 0x20:
            inner = tree(value)
        elif tag == 4 and value[:1] in (b"\x30", b"\x03", b"\x04"):
            try:
                inner = tree(value) if flat(tree(value)) == value else value
            except IndexError:
                pass
        nodes.append([tag, inner])
    return nodes


def flat(nodes):
    out = b""
    for node in nodes:
        content = node[1] if isinstance(node[1], bytes) else flat(node[1])
        head = node[2](len(content)) if len(node) > 2 else length(len(content))
        out += bytes([node[0]]) + head + content
    return out


def resize(data, edit):
    nodes = tree(data)
    edit(nodes)
    return flat(nodes)


def every(nodes):
    for position, node in enumerate(nodes):
        yield nodes, position, node
        if isinstance(node[1], list):
            yield from every(node[1])


BYTE_CHANGES = ["long length", "longer length", "indefinite length", "other tag", "primitive or constructed", "other class",
                "removed", "doubled", "swapped", "byte appended", "value appended", "last byte gone", "bit flipped",
                "emptied", "zero in front", "wrong length", "tag of two bytes"]


@change(18)
def bytes_of(w):
    """One element of one certificate, anywhere in it, written wrongly; signed as it then is."""
    r = w.r
    cert = w.pick()
    how = r.choice(BYTE_CHANGES)
    outside = r.random() < 0.08
    seed = r.getrandbits(32)
    if cert.tbs_change or cert.whole_change:
        return None
    later = Later()

    def edit(data):
        nodes = tree(data)
        pick = random.Random(seed)
        siblings, position, node = pick.choice(list(every(nodes)))
        content = node[1] if isinstance(node[1], bytes) else flat(node[1])
        later.text = (f"{cert.label}: {how} at {node[0]:#04x} {content[:12].hex()} "
                      f"of {'the certificate' if outside else 'tbsCertificate'}")
        if how == "long length":
            node.append(lambda size: bytes([0x81, size]) if size < 0x80 else bytes([0x80 | (size.bit_length() + 7) // 8 + 1, 0]) + size.to_bytes((size.bit_length() + 7) // 8, "big"))
        elif how == "longer length":
            node.append(lambda size: b"\x85" + size.to_bytes(5, "big"))
        elif how == "indefinite length":
            node[1] = content + b"\x00\x00"
            node.append(lambda size: b"\x80")
        elif how == "wrong length":
            delta = pick.choice([-1, 1, 1000])
            node.append(lambda size: length(max(0, size + delta)))
        elif how == "other tag":
            node[0] = pick.choice([1, 2, 3, 4, 5, 6, 0x0C, 0x13, 0x16, 0x17, 0x18, 0x30, 0x31, 0x80, 0x81, 0x82, 0x86, 0x87, 0xA0, 0xA1, 0xA3, 0xA4])
        elif how == "primitive or constructed":
            node[1] = content
            node[0] ^= 0x20
        elif how == "other class":
            node[0] ^= 0x80
        elif how == "removed":
            del siblings[position]
        elif how == "doubled":
            siblings.insert(position, node)
        elif how == "swapped":
            other = pick.randrange(len(siblings))
            siblings[position], siblings[other] = siblings[other], node
        elif how == "byte appended":
            node[1] = content + bytes([pick.choice([0, 1, 0xFF])])
        elif how == "value appended":
            node[1] = content + pick.choice([NULL, b"\x00\x00", integer(1)])
        elif how == "last byte gone":
            node[1] = content[:-1]
        elif how == "bit flipped":
            at = pick.randrange(len(content)) if content else 0
            node[1] = content[:at] + bytes([b ^ (1 << pick.randrange(8)) for b in content[at:at + 1]]) + content[at + 1:]
        elif how == "emptied":
            node[1] = b""
        elif how == "zero in front":
            node[1] = b"\x00" + content
        else:
            node[1] = content
            node[0] |= 0x1F
            node.append(lambda size: b"\x01" + length(size))
        return flat(nodes)

    if outside:
        cert.whole_change = edit
    else:
        cert.tbs_change = edit
    return later


class Later:
    """A description that is known only once the certificate has been written."""
    text = ""

    def __str__(self):
        return self.text


# -- Questions -------------------------------------------------------------------------------------


@change(10)
def pinned_only(w):
    r = w.r
    if not w.pinned:
        return None
    how = r.choice(["span", "span", "span", "hash", "order", "kind"])
    if how == "span":
        total = r.choice([14 * 86400, 14 * 86400 + 1, 14 * 86400 - 1, 15 * 86400, 0, 1, -1])
        w.leaf.not_after = w.leaf.not_before + total
        if not w.leaf.not_before <= w.now <= w.leaf.not_after:
            w.now = w.leaf.not_before + r.choice([0, max(0, total)])
        return f"pinned: valid for {total} seconds"
    if how == "hash":
        value, text = r.choice([([bytes(32)], "another fingerprint"), ([bytes(32), w.leaf], "another first"),
                                ([w.cas[0]], "that of the root"), ([w.leaf, w.leaf], "twice")])
        w.hashes = value
        if value == [w.cas[0]]:
            w.chain.append(w.cas[0])
        return f"pinned: {text}"
    if how == "order":
        w.hashes = [w.leaf]
        w.chain.insert(r.choice([0, 1]), r.choice([w.cas[0], b"junk"]))
        return "pinned: something before or behind it"
    w.leaf.key = key(r.choice(["rsa", "p384", "ed25519"]))
    return f"pinned: {w.leaf.key.kind} key"


def chain(seed, number):
    """Chain `number` of a seed: what was done to it, its question, and whether nothing was done."""
    r = random.Random(f"{seed} {number}")
    world = World(r, pinned=r.random() < 0.08)
    wanted_changes = r.choices([0, 1, 2, 3], [10, 60, 20, 10])[0]
    done = ["more intermediates than a path may have"] if len(world.cas) > 9 else []
    wanted_changes += len(done)
    weights = [weight for weight, _ in CHANGES]
    for _ in range(100):
        if len(done) == wanted_changes:
            break
        function = r.choices([function for _, function in CHANGES], weights)[0]
        if world.pinned and function is not pinned_only and r.random() < 0.3:
            function = pinned_only
        try:
            text = function(world)
        except (IndexError, ValueError, UnicodeError):
            text = None  # An earlier change left nothing for this one to change.
        if text:
            done.append(text)
    question = world.question()
    asked = "pinned" if world.pinned else f"{question[2]} {world.wanted[:60]!r}"

    def description():
        changed = "; ".join(str(part) for part in done) or "unchanged"
        return f"seed {seed} chain {number}: {len(world.cas) - 1} intermediates, {asked}; {changed}"

    return description, question, not done
