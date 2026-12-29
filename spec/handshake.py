"""The questions of the group `handshake`: what the two handshakes say to what arrives.

The other side is played here after RFC 8446. Its flights are signed and its Finished computed over
what is really sent, so a change is answered by the rule that forbids it and not by a signature that
no longer fits. An expected answer is the state at the end, with what was learned when it is done.
An alert is named only where a text names it; "refused" takes any, and "" means that no text
decides, so that the two languages are only compared with each other.

What our side writes is worked out here too, from the question alone, and compared with what it wrote:
RFC 8446, RFC 9001, docs/tls.md for what those leave open, and draft-ietf-tls-ecdhe-mlkem for the
hybrid group.
"""
import hashlib
import hmac
import random
from collections import Counter
from functools import lru_cache
from pathlib import Path

import fips203
import random_x509 as made

NOW = 1800000000
NAME = b"server.test"
ALPN = b"chat-1"
SUITES, GROUPS = "1301,1302,1303", "11ec,001d,0017,0018"
RETRY = hashlib.sha256(b"HelloRetryRequest").digest()  # RFC 8446, 4.1.3
INITIAL, HANDSHAKE, ONE_RTT = 0, 1, 2
HASHES = {0x1301: hashlib.sha256, 0x1302: hashlib.sha384, 0x1303: hashlib.sha256}  # RFC 8446, B.4

# How to ask a program one question; check.py sets it, for what depends on the bytes it writes.
ASK = None


def u8(n):
    return bytes([n])


def u16(n):
    return n.to_bytes(2, "big")


def u24(n):
    return n.to_bytes(3, "big")


def v8(data):
    return u8(len(data)) + data


def v16(data):
    return u16(len(data)) + data


def v24(data):
    return u24(len(data)) + data


def msg(kind, body):
    return u8(kind) + v24(body)


def u16list(numbers):
    return v16(b"".join(map(u16, numbers)))


def block(extensions):
    return v16(b"".join(u16(kind) + v16(data) for kind, data in extensions))


def protocols(*names):
    return v16(b"".join(map(v8, names)))


def server_name(host, kind=0):
    return v16(u8(kind) + v16(host))


def shares(*offered):
    return v16(b"".join(u16(group) + v16(key) for group, key in offered))


def replaced(extensions, kind, data):
    """With this data for the extension, which is added at the end if there is none."""
    if any(found == kind for found, _ in extensions):
        return [(found, data if found == kind else old) for found, old in extensions]
    return extensions + [(kind, data)]


def without(extensions, kind):
    return [(found, data) for found, data in extensions if found != kind]


def messages(data):
    out, at = [], 0
    while at < len(data):
        end = at + 4 + int.from_bytes(data[at + 1:at + 4], "big")
        out.append(data[at:end])
        at = end
    return out


def extensions_at(message):
    """Where the extensions block of a message starts, for those that are changed here."""
    body = message[4:]
    if message[0] == 1:
        at = 34 + 1 + body[34]
        at += 2 + int.from_bytes(body[at:at + 2], "big")
        return 4 + at + 1 + body[at]
    if message[0] == 2:
        return 4 + 34 + 1 + body[34] + 3
    if message[0] == 4:
        at = 8 + 1 + body[8]
        return 4 + at + 2 + int.from_bytes(body[at:at + 2], "big")
    return {8: 4, 13: 4 + 1 + body[0]}.get(message[0])


def extensions_of(message):
    at, end, out = extensions_at(message) + 2, len(message), []
    while at < end:
        size = int.from_bytes(message[at + 2:at + 4], "big")
        out.append((int.from_bytes(message[at:at + 2], "big"), message[at + 4:at + 4 + size]))
        at += 4 + size
    return out


def with_extensions(message, extensions):
    return msg(message[0], message[4:extensions_at(message)] + block(extensions))


# -- X25519 (RFC 7748, 5) --------------------------------------------------------------------------

@lru_cache(None)
def x25519(scalar, point):
    p = 2**255 - 19
    k = int.from_bytes(scalar, "little") & (1 << 254) - 8 | 1 << 254
    u = int.from_bytes(point, "little") & (1 << 255) - 1
    x2, z2, x3, z3, swap = 1, 0, u, 1, 0
    for bit in reversed(range(255)):
        if swap != k >> bit & 1:
            x2, z2, x3, z3 = x3, z3, x2, z2
        swap = k >> bit & 1
        a, b, c, d = x2 + z2, x2 - z2, x3 + z3, x3 - z3
        aa, bb, da, cb = a * a, b * b, d * a, c * b
        x3, z3 = (da + cb) ** 2 % p, u * (da - cb) ** 2 % p
        x2, z2 = aa * bb % p, (aa - bb) * (aa + 121665 * (aa - bb)) % p
    if swap:
        x2, z2 = x3, z3
    return (x2 * pow(z2, p - 2, p) % p).to_bytes(32, "little")


# -- Key exchange (RFC 8446, 4.2.8 and 7.4; draft-ietf-tls-ecdhe-mlkem, 4) ------------------------

X25519MLKEM768, X25519, SECP256R1, SECP384R1 = 0x11EC, 0x001D, 0x0017, 0x0018
NIST = {SECP256R1: 256, SECP384R1: 384}
BASE = u8(9) + bytes(31)


def drawn(seed):
    """The random bytes a program draws for this seed, as spec/README.md says."""
    counter = 0

    def draw(size):
        nonlocal counter
        numbers = range(counter, counter + (size + 31) // 32)
        counter = numbers.stop
        blocks = (hashlib.sha256(seed.to_bytes(8, "big") + n.to_bytes(8, "big")).digest() for n in numbers)
        return b"".join(blocks)[:size]

    return draw


@lru_cache(None)
def base_times(curve, number):
    return curve.times(number)


@lru_cache(None)
def multiply(curve, number, point):
    out = None
    for bit in bin(number)[2:]:
        out = out and curve.add(out, out)
        if bit == "1":
            out = curve.add(out, point)
    return curve.affine(out)


def uncompressed(curve, x, y):
    return b"\4" + x.to_bytes(curve.size, "big") + y.to_bytes(curve.size, "big")


def scalar(curve, draw):
    number = int.from_bytes(draw(curve.size), "big")
    assert 0 < number < curve.n, "a draw outside the range, which a program would repeat"
    return number


def client_share(group, draw):
    if group == X25519MLKEM768:
        return fips203.public_key(draw(32), draw(32)) + x25519(draw(32), BASE)
    if group == X25519:
        return x25519(draw(32), BASE)
    curve = made.curve(NIST[group])
    return uncompressed(curve, *base_times(curve, scalar(curve, draw)))


def server_share(group, draw, theirs):
    """(the server's share, the shared secret) for the client's share."""
    if group == X25519MLKEM768:
        # ML-KEM first, in both shares and in the secret (the draft, 4.1 to 4.3).
        secret, ciphertext = fips203.encapsulate(theirs[:1184], draw(32))
        private = draw(32)
        return ciphertext + x25519(private, BASE), secret + x25519(private, theirs[1184:])
    if group == X25519:
        private = draw(32)
        return x25519(private, BASE), x25519(private, theirs)
    curve = made.curve(NIST[group])
    number = scalar(curve, draw)
    x, y = (int.from_bytes(half, "big") for half in (theirs[1:1 + curve.size], theirs[1 + curve.size:]))
    return uncompressed(curve, *base_times(curve, number)), multiply(curve, number, (x, y, 1))[0].to_bytes(curve.size, "big")


# -- The key schedule (RFC 8446, 7.1) --------------------------------------------------------------

def mac(key, data, hash_=hashlib.sha256):
    return hmac.new(key, data, hash_).digest()


def expand(secret, label, context, hash_=hashlib.sha256):
    return mac(secret, u16(hash_().digest_size) + v8(b"tls13 " + label) + v8(context) + b"\1", hash_)


def handshake_secret(shared, hash_):
    zeros = bytes(hash_().digest_size)
    return mac(expand(mac(zeros, zeros, hash_), b"derived", hash_(b"").digest(), hash_), shared, hash_)


def handshake_secrets(shared, hellos, hash_=hashlib.sha256):
    """The client's and the server's, after the messages up to the ServerHello."""
    secret, transcript = handshake_secret(shared, hash_), hash_(hellos).digest()
    return expand(secret, b"c hs traffic", transcript, hash_), expand(secret, b"s hs traffic", transcript, hash_)


def application_secrets(shared, transcript, hash_=hashlib.sha256):
    """The client's and the server's, after the messages up to the server's Finished."""
    zeros, transcript = bytes(hash_().digest_size), hash_(transcript).digest()
    secret = mac(expand(handshake_secret(shared, hash_), b"derived", hash_(b"").digest(), hash_), zeros, hash_)
    return expand(secret, b"c ap traffic", transcript, hash_), expand(secret, b"s ap traffic", transcript, hash_)


def expand_label(secret, label, out_len, hash_=hashlib.sha256):
    """HKDF-Expand-Label for a length other than the hash's, for the QUIC key, IV and header key
    (one block is enough, each being no longer than the hash)."""
    info = u16(out_len) + v8(b"tls13 " + label) + v8(b"") + b"\1"
    return mac(secret, info, hash_)[:out_len]


def first_packet(suite, secret):
    """The packet that a finished handshake shows its keys with, built here from the traffic secret
    so it does not borrow another program's answer. The QUIC key, IV and header key come from the
    secret (RFC 9001, 5.1), and `seal` and `mask`, which Wycheproof, FIPS 197 and RFC 9001 have
    answers for, do the payload and the header protection (5.3 and 5.4)."""
    hash_ = HASHES[suite]
    aead, hp_cipher, key_len = {
        0x1301: ("aes128gcm", "aes128", 16),
        0x1302: ("aes256gcm", "aes256", 32),
        0x1303: ("chacha20poly1305", "chacha20", 32),
    }[suite]
    key = expand_label(secret, b"quic key", key_len, hash_)
    iv = expand_label(secret, b"quic iv", 12, hash_)
    hp = expand_label(secret, b"quic hp", key_len, hash_)
    first, dcid, number, payload = 0x43, b"\7" * 8, bytes([1, 2, 3, 4]), bytes(range(16))
    header = bytes([first]) + dcid + number
    nonce = bytes(a ^ b for a, b in zip(iv, bytes(12 - len(number)) + number))
    sealed = bytes.fromhex(asked_once(ASK, ("seal", aead, key.hex(), nonce.hex(), header.hex(), payload.hex())))
    # The sample starts four bytes into the packet number field, here the start of the payload (5.4.2).
    mask = bytes.fromhex(asked_once(ASK, ("mask", hp_cipher, hp.hex(), sealed[:16].hex())))
    first ^= mask[0] & 0x1f
    number = bytes(b ^ m for b, m in zip(number, mask[1 : 1 + len(number)]))
    return (bytes([first]) + dcid + number + sealed).hex()


def finished(secret, transcript, hash_=hashlib.sha256):
    key = expand(secret, b"finished", b"", hash_)
    return msg(20, mac(key, hash_(transcript).digest(), hash_))


def first_of_a_retry(hello, hash_=hashlib.sha256):
    """What stands for the first ClientHello after a HelloRetryRequest (4.4.1)."""
    return msg(254, hash_(hello).digest())


def signed_content(transcript, hash_=hashlib.sha256):
    """What the server's CertificateVerify signs (4.4.3)."""
    return b" " * 64 + b"TLS 1.3, server CertificateVerify\0" + hash_(transcript).digest()


# -- Certificates, keys and answers ----------------------------------------------------------------

def certificate_of(key, subject, issuer=None, authority=False):
    """For the server's name, or for an authority: the root has no issuer."""
    cert = made.Cert(subject, made.name_of(made.attribute(made.CN, subject)), key)
    cert.issuer = issuer.subject if issuer else cert.subject
    cert.signer, cert.algorithm = issuer.key if issuer else key, ("ed25519", 0)
    cert.not_before, cert.not_after = NOW - 86400, NOW + 86400
    if issuer and not authority:
        cert.alternatives = [made.dns(NAME.decode())]
        cert.put(made.SAN)
    else:
        cert.put(made.BASIC, made.basic(True), True)
    return cert


AUTHORITY = certificate_of(made.key("ed25519", 1), "root")
ROOT = AUTHORITY.der()
LEAF = certificate_of(made.key("ed25519", 2), "leaf", AUTHORITY).der()
# A chain of two: the same key under an authority that the root signed.
MIDDLE = certificate_of(made.key("ed25519", 3), "middle", AUTHORITY, True)
DEEP = (certificate_of(made.key("ed25519", 2), "leaf", MIDDLE).der(), MIDDLE.der())
# The same Ed25519 key as the leaf's, in PKCS #8 (RFC 8410, 7).
LEAF_KEY = bytes.fromhex("302e020100300506032b657004220420") + hashlib.sha256(b"ed25519 2").digest()


def arriving(*steps):
    return [f"{level}:{data.hex()}" for level, data in steps]


def client(*steps, groups=GROUPS, suites=SUITES, alpn=(ALPN,), host=NAME):
    return ("handshake-client", 1, ROOT.hex(), host.hex(), NOW, ",".join(map(bytes.hex, alpn)), b"client params".hex(),
            suites, groups, *arriving(*steps))


def server(*steps, chain=(LEAF,), key=LEAF_KEY, alpn=(ALPN,)):
    return ("handshake-server", 2, ",".join(map(bytes.hex, chain)), key.hex(), ",".join(map(bytes.hex, alpn)),
            b"server params".hex(), SUITES, GROUPS, *arriving(*steps))


def pkcs8(algorithm, private):
    return made.seq(made.integer(0), algorithm, made.octets(private))


def other_keys():
    """(name, certificate, private key) for the other kinds a server may have."""
    for size, curve in [(256, "1.2.840.10045.3.1.7"), (384, "1.3.132.0.34")]:
        key = made.key(f"p{size}", 3)
        private = made.seq(made.integer(1), made.octets(key.secret.to_bytes(size // 8, "big")))
        yield f"P-{size}", key, pkcs8(made.seq(made.oid("1.2.840.10045.2.1"), made.oid(curve)), private)
    rsa = (Path(__file__).parent / "chains" / "random-rsa.der").read_bytes()
    yield "RSA", made.key("rsa"), pkcs8(made.seq(made.oid("1.2.840.113549.1.1.1"), made.NULL), rsa)


def read(answer):
    """The writes before the first step and after each, then [state, ALPN, parameters, name, packet].

    Writes that follow one another at a level are one: how a stream is cut up means nothing.
    """
    groups = [[]]
    for word in answer.split():
        if word == "/":
            groups.append([])
        elif groups[-1] and word[1:2] == ":" and groups[-1][-1][:2] == word[:2]:
            groups[-1][-1] += word[2:]
        else:
            groups[-1].append(word)
    return groups[:-1], groups[-1]


def parsed(writes):
    return [(int(word[0]), bytes.fromhex(word[2:].strip("-"))) for word in writes]


@lru_cache(None)
def asked_once(ask, question):
    return ask(question)


def written(question, step):
    """What the program writes in this step, the first before anything arrives; nothing after a refusal."""
    writes = read(asked_once(ASK, question))[0]
    return parsed(writes[step]) if step < len(writes) else []


class Judged(str):
    """The expected state of a question, with the question, for meets() to judge the writes too."""

    def __new__(cls, state, name, question):
        self = super().__new__(cls, state)
        self.name, self.question = name, question
        return self


SAID = Counter()


def meets(answer, expected):
    writes, state = read(answer)
    if len(state) != 5:
        return False
    problem = None
    if isinstance(expected, Judged):
        problem = written_wrongly(expected.question, list(map(parsed, writes)), state[0], state[4])
    if problem:
        SAID[problem] += 1
        if SAID[problem] <= 4:
            print(f"  written: {expected.name}: {problem}")
        return False
    return right_state(state, expected)


def right_state(state, expected):
    if expected == "":
        return True
    if expected == "refused":
        return state[0] not in ("done", "waiting")
    if " " in expected:
        return " ".join(state[:4]) == expected
    return state[0] in expected.split("|")


def alike(one, other, expected):
    """"same", "alert" for two refusals that differ where no text names the alert, or "differ"."""
    (writes, state), (others, another) = read(one), read(other)
    if (writes, state) == (others, another):
        return "same"
    refusals = all(s and s[0] not in ("done", "waiting", "?") for s in (state, another))
    named = expected not in ("", "refused") and "|" not in expected
    if refusals and writes == others and state[1:] == another[1:] and not named:
        return "alert"
    return "differ"


def done(params, name, alpn=ALPN):
    return f"done {alpn.hex()} {params.hex()} {name.hex() if name else 'no'}"


CLIENT_DONE = done(b"server params", None)
SERVER_DONE = done(b"client params", NAME)


# -- The server, played to our client --------------------------------------------------------------

SERVER_PRIVATE = hashlib.sha256(b"server x25519").digest()
SHARE = x25519(SERVER_PRIVATE, u8(9) + bytes(31))


def p256_base():
    x, y = made.curve(256).times(1)
    return b"\4" + x.to_bytes(32, "big") + y.to_bytes(32, "big")


def server_hello(extensions=None, random_=None, session=b"", suite=0x1301, compression=0, version=0x0303):
    if extensions is None:
        extensions = [(43, u16(0x0304)), (51, u16(0x001D) + v16(SHARE))]
    body = u16(version) + (random_ or bytes(range(32))) + v8(session) + u16(suite) + u8(compression) + block(extensions)
    return msg(2, body)


def retry(*extensions, **fields):
    return server_hello([(43, u16(0x0304)), *extensions], random_=RETRY, **fields)


def encrypted(extensions=None):
    return msg(8, block([(16, protocols(ALPN)), (0x39, b"server params")] if extensions is None else extensions))


def certificate(entries=None, context=b""):
    entries = [(LEAF, block([]))] if entries is None else entries
    return msg(11, v8(context) + v24(b"".join(v24(der) + extensions for der, extensions in entries)))


def request(extensions=((13, u16list([0x0403])),), context=b""):
    return msg(13, v8(context) + block(extensions))


@lru_cache(None)
def ed25519_signature(key, content):
    return key.sign(content)


def certificate_verify(transcript, scheme=0x0807, damage=0, hash_=hashlib.sha256):
    signature = bytearray(ed25519_signature(made.key("ed25519", 2), signed_content(transcript, hash_)))
    signature[0] ^= damage
    return msg(15, u16(scheme) + v16(bytes(signature)))


# The kinds of signature behind the schemes of RFC 8446, 4.2.3, as random_x509 names them.
SIGNATURES = {0x0403: ("ecdsa", 256), 0x0503: ("ecdsa", 384), 0x0804: ("pss", 256), 0x0805: ("pss", 384),
              0x0806: ("pss", 512), 0x0401: ("rsa", 256)}


def signed_by(key, scheme):
    """The CertificateVerify of a server with this key, for `verify` of a flight."""
    return lambda transcript: msg(15, u16(scheme) + v16(made.signature(key, SIGNATURES[scheme], signed_content(transcript))))


# What the client has to write when a flight of the peer has arrived, by its ClientHello and the
# flight, and what its first packet is protected with then: the suite and the secret.
REPLIES = {}


def peer_draw(size):
    return (SERVER_PRIVATE * 2)[:size]


class Peer:
    """A server that has heard this ClientHello of the client, `after` the first one and the request."""

    def __init__(self, hello, after=None, group=X25519, suite=0x1301):
        self.first, self.request = after or (hello, b"")
        self.group, self.suite, self.hash = group, suite, HASHES[suite]
        self.before = (first_of_a_retry(self.first, self.hash) + self.request if self.request else b"") + hello
        theirs = key_shares(dict(extensions_of(hello))[51])[group]
        self.share, self.shared = server_share(group, peer_draw, theirs)

    def flight(self, hello=None, ee=None, cert=None, asked=None, verify=None, fin=None):
        """The ServerHello and the messages behind it; `verify` and `fin` change the two that prove it."""
        share = (51, u16(self.group) + v16(self.share))
        hello = hello or server_hello([(43, u16(0x0304)), share], suite=self.suite)
        client_secret, secret = handshake_secrets(self.shared, self.before + hello, self.hash)
        sent = [ee or encrypted(), *([asked] if asked else []), cert or certificate()]
        transcript = self.before + hello + b"".join(sent)
        sent.append(verify(transcript) if verify else certificate_verify(transcript, hash_=self.hash))
        proof = finished(secret, self.before + hello + b"".join(sent), self.hash)
        sent.append(fin(proof) if fin else proof)
        # Asked for a certificate, the client has none to give (4.4.2).
        empty = certificate([]) if asked else b""
        transcript = self.before + hello + b"".join(sent)
        REPLIES[self.first, self.request + hello + b"".join(sent)] = (
            empty + finished(client_secret, transcript + empty, self.hash),
            (self.suite, application_secrets(self.shared, transcript, self.hash)[0]))
        return hello, sent

    def arrives(self, **changes):
        hello, sent = self.flight(**changes)
        return [(INITIAL, hello), (HANDSHAKE, b"".join(sent))]


# -- What our side has to write --------------------------------------------------------------------

# docs/tls.md: what CertificateVerify may be signed with, and what certificates may be besides.
SCHEMES = [0x0403, 0x0503, 0x0807, 0x0804, 0x0805, 0x0806]
CERTIFICATE_SCHEMES = SCHEMES + [0x0401, 0x0501, 0x0601]


class Wrong(Exception):
    pass


def must(condition, what):
    if not condition:
        raise Wrong(what)


def numbers(data):
    """The numbers of a list of two-byte numbers behind its length."""
    return [int.from_bytes(data[at:at + 2], "big") for at in range(2, len(data), 2)]


def names(data):
    out, at = [], 2
    while at < len(data):
        out.append(data[at + 1:at + 1 + data[at]])
        at += 1 + data[at]
    return out


def key_shares(data):
    out, at = {}, 2
    while at < len(data):
        size = int.from_bytes(data[at + 2:at + 4], "big")
        out[int.from_bytes(data[at:at + 2], "big")] = data[at + 4:at + 4 + size]
        at += 4 + size
    return out


def only_message(data, kind):
    must(len(data) >= 4 and data == msg(kind, data[4:]), f"not one message of type {kind}")
    return data


def client_hello_fields(message):
    """(legacy_version, random, session id, suites, compression, extensions)."""
    body = only_message(message, 1)[4:]
    at = 35 + body[34]
    suites = body[at:at + 2 + int.from_bytes(body[at:at + 2], "big")]
    at += len(suites)
    compression = body[at + 1:at + 1 + body[at]]
    return body[:2], body[2:34], body[35:35 + body[34]], numbers(suites), compression, extensions_of(message)


def server_hello_fields(message):
    """(legacy_version, random, session id echo, suite, compression, extensions by number)."""
    body = only_message(message, 2)[4:]
    at = 35 + body[34]
    found = extensions_of(message)
    must(len(dict(found)) == len(found), "an extension twice in the ServerHello")
    return body[:2], body[2:34], body[35:at], body[at:at + 2], body[at + 2:at + 3], dict(found)


def check_client_hello(data, seed, name, alpn, params, suites, groups, draw):
    """The first ClientHello, field by field; the order of the extensions is free (4.2)."""
    version, random_, session, offered, compression, extensions = client_hello_fields(data)
    # docs/tls.md: shares for the first two groups.
    keys = [(group, client_share(group, draw)) for group in groups[:2]]
    must(version == u16(0x0303), "legacy_version of the ClientHello")
    must(random_ == draw(32), "random of the ClientHello")
    must(session == b"", "a session id in the ClientHello (RFC 9001, 8.4)")
    must(offered == suites, "cipher_suites")
    must(compression == b"\0", "legacy_compression_methods")
    found = dict(extensions)
    must(len(found) == len(extensions), "an extension twice in the ClientHello")
    # RFC 6066, 3: a name goes without the dot at its end.
    expected = {
        0: server_name(name.removesuffix(b".")), 10: u16list(groups), 16: protocols(*alpn), 43: v8(u16(0x0304)), 51: shares(*keys),
        0x39: params,
    }
    must(set(found) == set(expected) | {13, 50}, f"the extensions {sorted(found)} in the ClientHello")
    for kind, content in expected.items():
        must(found[kind] == content, f"extension {kind} of the ClientHello")
    for kind, schemes in [(13, SCHEMES), (50, CERTIFICATE_SCHEMES)]:
        listed = numbers(found[kind])
        must(found[kind] == u16list(listed) and sorted(listed) == sorted(schemes), f"extension {kind} of the ClientHello")


def check_second_hello(data, first, request, draw):
    """The first one again, changed only as the request asks (4.1.2)."""
    *same, extensions = client_hello_fields(data)
    *fields, expected = client_hello_fields(first)
    must(same == fields, "a field of the second ClientHello differs from the first")
    asked = server_hello_fields(request)[5]
    if 51 in asked:
        group = int.from_bytes(asked[51], "big")
        must(group in (X25519MLKEM768, X25519, *NIST), "a second ClientHello for an unknown group")
        expected = replaced(expected, 51, shares((group, client_share(group, draw))))
    if 44 in asked:
        must(dict(extensions).get(44) == asked[44], "the cookie of the second ClientHello")
        extensions = without(extensions, 44)
    must(extensions == expected, "the extensions of the second ClientHello")


def check_client(question, writes, refused):
    """Gives what the client's packets are protected with, once a whole flight has arrived."""
    _, seed, _, name, _, alpn, params, suites, groups, *steps = question
    suites, groups = ([int(code, 16) for code in listed.split(",")] for listed in (suites, groups))
    alpn = [bytes.fromhex(one) for one in alpn.split(",")]
    draw = drawn(seed)
    must([level for level, _ in writes[0]] == [INITIAL], "no ClientHello at the start")
    first = writes[0][0][1]
    check_client_hello(first, seed, bytes.fromhex(name), alpn, bytes.fromhex(params), suites, groups, draw)
    delivered, retried, keys = b"", False, None
    for number, (step, written_) in enumerate(zip(steps, writes[1:]), 1):
        if number == refused:
            must(not written_, "something written while refusing")
            break
        before = len(delivered)
        delivered += bytes.fromhex(step[2:])
        size = 4 + int.from_bytes(delivered[1:4], "big")
        if not retried and delivered[:1] == b"\2" and before < size <= len(delivered) and delivered[6:38] == RETRY:
            retried = True
            must([level for level, _ in written_] == [INITIAL], "no second ClientHello for the request")
            check_second_hello(written_[0][1], first, delivered[:size], draw)
            continue
        replies = [reply for (hello, flight), reply in REPLIES.items()
                   if hello == first and before < len(flight) <= len(delivered) and delivered.startswith(flight)]
        if replies:
            reply, keys = replies[0]
            must(written_ == [(HANDSHAKE, reply)], "not the client's Finished for this flight (4.4.4)")
        else:
            must(not written_, "something written without a reason to")
    return keys


def verifies(key, scheme, content, signature):
    """Whether the signature is by the private half of this key of random_x509 (4.2.3)."""
    if key.kind == "ed25519":
        # Ed25519 has one signature for a message (RFC 8032, 5.1.6).
        return scheme == 0x0807 and signature == ed25519_signature(key, content)
    if key.kind == "rsa":
        # RSASSA-PSS with a salt as long as the hash (RFC 8017, 9.1.2).
        if scheme not in (0x0804, 0x0805, 0x0806) or len(signature) != 256 or int.from_bytes(signature, "big") >= key.n:
            return False
        hash_ = made.SHA[{0x0804: 256, 0x0805: 384, 0x0806: 512}[scheme]]
        size = hash_().digest_size
        encoded = pow(int.from_bytes(signature, "big"), key.e, key.n).to_bytes(256, "big")
        masked, digest = encoded[:-size - 1], encoded[-size - 1:-1]
        if encoded[-1] != 0xBC or masked[0] & 0x80:
            return False
        mask = b"".join(hash_(digest + i.to_bytes(4, "big")).digest() for i in range(len(masked) // size + 1))
        data = bytearray(a ^ b for a, b in zip(masked, mask))
        data[0] &= 0x7F
        zeros, salt = bytes(data[:-size]), bytes(data[-size:])
        return zeros == bytes(len(zeros) - 1) + b"\1" and digest == hash_(bytes(8) + hash_(content).digest() + salt).digest()
    if scheme != {256: 0x0403, 384: 0x0503}[key.size]:
        return False
    curve = made.curve(key.size)
    parts = made.parse(made.parse(signature)[0][1])
    r, s = (int.from_bytes(value, "big") for _, value in parts)
    if signature != made.seq(made.integer(r), made.integer(s)) or not (0 < r < curve.n and 0 < s < curve.n):
        return False
    z = int.from_bytes(made.SHA[key.size](content).digest(), "big")
    public = tuple(int.from_bytes(half, "big") for half in (key.point[1:1 + curve.size], key.point[1 + curve.size:]))
    inverse = pow(s, -1, curve.n)
    point = curve.add((*curve.times(z * inverse % curve.n), 1), multiply(curve, r * inverse % curve.n, (*public, 1)))
    return point is not None and curve.affine(point)[0] % curve.n == r


@lru_cache(None)
def server_keys():
    """The key objects by the PKCS #8 a question gives the server."""
    return {LEAF_KEY: made.key("ed25519", 2), **{private: key for _, key, private in other_keys()}}


def check_answer_to(hello, before, writes, seed, chain, key, alpn, params, suites, groups):
    """What a server writes for a ClientHello it accepts. Gives the HelloRetryRequest, if it is one,
    and else what the server's packets are protected with."""
    _, _, _, offered, _, extensions = client_hello_fields(hello)
    extensions = dict(extensions)
    # docs/tls.md: the first suite of the client that the server takes.
    suite = next((code for code in offered if code in suites), None)
    must(suite is not None, "an answer without a common suite")
    hash_ = HASHES[suite]
    listed, keys = numbers(extensions[10]), key_shares(extensions[51])
    # docs/tls.md: the hybrid whenever both can, else a group whose share is here.
    mutual = [group for group in groups if group in listed]
    allowed = [X25519MLKEM768] if X25519MLKEM768 in mutual else [group for group in mutual if group in keys] or mutual
    must(writes and writes[0][0] == INITIAL, "no ServerHello")
    message = writes[0][1]
    version, random_, session, chosen, compression, answered = server_hello_fields(message)
    must(version == u16(0x0303), "legacy_version of the ServerHello")
    must(session == b"", "legacy_session_id_echo")
    must(chosen == u16(suite), "the suite of the ServerHello")
    must(compression == b"\0", "legacy_compression_method")
    must(set(answered) == {43, 51} and answered[43] == u16(0x0304), "the extensions of the ServerHello")
    group = int.from_bytes(answered[51][:2], "big")
    must(group in allowed, f"the group {group:#06x}")
    if group not in keys:
        # 4.1.4; no cookie, since the connection keeps the state (docs/tls.md).
        must(random_ == RETRY and answered[51] == u16(group) and len(writes) == 1, "the HelloRetryRequest")
        return message, None
    draw = drawn(seed)
    public, shared = server_share(group, draw, keys[group])
    must(answered[51] == u16(group) + v16(public), "the server's key_share")
    must(random_ == draw(32), "random of the ServerHello")
    must([level for level, _ in writes] == [INITIAL, HANDSHAKE], "no flight behind the ServerHello")
    sent = messages(writes[1][1])
    must([one[0] for one in sent] == [8, 11, 15, 20], f"the flight {[one[0] for one in sent]}")
    encrypted_, certificate_, verify, proof = sent
    # docs/tls.md: the first protocol of the server that the client offers.
    protocol = next((one for one in alpn if one in names(extensions[16])), None)
    found = extensions_of(only_message(encrypted_, 8))
    # RFC 9001, 8.1 and 8.2; neither server_name nor supported_groups has a use with one chain.
    must(sorted(found) == [(16, protocols(protocol)), (0x39, params)] and encrypted_ == msg(8, block(found)),
         "EncryptedExtensions")
    # 4.4.2: no context, the whole chain in its order, no extension that was not asked for.
    must(certificate_ == certificate([(der, block([])) for der in chain]), "Certificate")
    body = only_message(verify, 15)[4:]
    scheme, signature = int.from_bytes(body[:2], "big"), body[4:]
    must(body == u16(scheme) + v16(signature) and scheme in numbers(extensions[13]), "the form of CertificateVerify")
    transcript = before + hello + message + encrypted_ + certificate_
    must(verifies(key, scheme, signed_content(transcript, hash_), signature), "the signature of CertificateVerify (4.4.3)")
    secret = handshake_secrets(shared, before + hello + message, hash_)[1]
    must(proof == finished(secret, transcript + verify, hash_), "the server's Finished (4.4.4)")
    return None, (suite, application_secrets(shared, transcript + verify + proof, hash_)[1])


def check_server(question, writes, refused):
    _, seed, chain, key, alpn, params, suites, groups, *steps = question
    suites, groups = ([int(code, 16) for code in listed.split(",")] for listed in (suites, groups))
    chain, alpn = ([bytes.fromhex(one) for one in listed.split(",")] for listed in (chain, alpn))
    config = seed, chain, server_keys()[bytes.fromhex(key)], alpn, bytes.fromhex(params), suites, groups
    must(not writes[0], "something written before anything arrived")
    buffer, before, keys = b"", b"", None
    for number, (step, written_) in enumerate(zip(steps, writes[1:]), 1):
        if number == refused:
            must(not written_, "something written while refusing")
            break
        hello = None
        if step[0] == "0" and not keys:
            buffer += bytes.fromhex(step[2:])
            size = 4 + int.from_bytes(buffer[1:4], "big")
            if len(buffer) >= 4 and buffer[0] == 1 and size <= len(buffer):
                hello, buffer = buffer[:size], buffer[size:]
        if hello is None:
            must(not written_, "something written without a ClientHello")
            continue
        request, keys = check_answer_to(hello, before, written_, *config)
        if request:
            before = first_of_a_retry(hello, HASHES[int.from_bytes(server_hello_fields(request)[3], "big")]) + request
    return keys


def written_wrongly(question, writes, state, packet):
    """What is wrong with what our side wrote, or None."""
    refused = None if state in ("done", "waiting") else len(writes) - 1
    try:
        keys = (check_server if question[0] == "handshake-server" else check_client)(question, writes, refused)
        if state == "done":
            must(keys, "done without a whole flight of the peer")
            must(packet == first_packet(*keys), "the first 1-RTT packet (RFC 8446, 7.1, and RFC 9001, 5.1)")
    except Wrong as wrong:
        return str(wrong)
    except (IndexError, KeyError, ValueError):
        return "what was written cannot be read"
    return None


# -- The questions of the client -------------------------------------------------------------------

# Extensions of RFC 8446, 4.2 (and QUIC's own), each with data that is in order somewhere.
EXAMPLES = {
    0: server_name(NAME), 1: u8(1), 5: u8(1) + u16(0) + u16(0), 10: u16list([0x001D]), 13: u16list([0x0807]),
    14: u16list([1]) + v8(b""), 15: u8(1), 16: protocols(ALPN), 18: b"", 19: v8(b"\0"), 20: v8(b"\0"), 21: bytes(4),
    41: v16(v16(b"i") + bytes(4)) + v16(v8(bytes(32))), 42: b"", 43: v8(u16(0x0304)), 44: v16(b"c"), 45: v8(b"\1"),
    47: v16(v16(b"0\0")), 48: v16(b""), 49: b"", 50: u16list([0x0807]), 51: shares(), 0x39: b"params",
}
# The messages each may be in (the table of 4.2; RFC 9001, 8.2 for 0x39).
PLACES = {
    0: "CH EE", 1: "CH EE", 5: "CH CR CT", 10: "CH EE", 13: "CH CR", 14: "CH EE", 15: "CH EE", 16: "CH EE",
    18: "CH CR CT", 19: "CH EE", 20: "CH EE", 21: "CH", 41: "CH SH", 42: "CH EE NST", 43: "CH SH HRR",
    44: "CH HRR", 45: "CH", 47: "CH CR", 48: "CR", 49: "CH", 50: "CH CR", 51: "CH SH HRR", 0x39: "CH EE",
}
# Those a handshake here has reason to know, which it may not take for unknown where they do not belong.
KNOWN = {0, 10, 13, 16, 41, 42, 43, 44, 45, 50, 51}
UNKNOWN = 0x0A0A


def unasked(kind, place, offered):
    """The alert for an extension in an answer of the server (RFC 8446, 4.2); None if it may be there."""
    allowed = place in PLACES.get(kind, "").split()
    if kind in offered or kind == 44 and place == "HRR":
        return None if allowed else "12f"
    return "16e" if allowed or kind not in PLACES else "12f|16e"


def client_cases():
    hello = written(client(), 0)[0][1]
    peer = Peer(hello)
    offered = {kind for kind, _ in extensions_of(hello)}
    true = peer.arrives()

    def case(name, expected, *steps, **config):
        yield f"client, {name}", client(*steps, **config), expected

    def flight(name, expected, **changes):
        yield from case(name, expected, *peer.arrives(**changes))

    def hello_case(name, expected, **fields):
        yield from case(name, expected, (INITIAL, server_hello(**fields)))

    yield from case("the true flight", CLIENT_DONE, *true)
    yield from case("its bytes one at a time", CLIENT_DONE, true[0],
                    *[(HANDSHAKE, true[1][1][i:i + 1]) for i in range(len(true[1][1]))])
    yield from case("ServerHello at the Handshake level", "refused", (HANDSHAKE, true[0][1]))
    yield from case("flight at the Initial level", "refused", true[0], (INITIAL, true[1][1]))
    yield from case("flight at the 1-RTT level", "refused", true[0], (ONE_RTT, true[1][1]))
    # RFC 9001, 4.1.3: nothing may be left of a level when the next one's keys are there.
    yield from case("a byte behind the ServerHello", "a", (INITIAL, true[0][1] + b"\x08"))

    # -- other choices: what is written for them is compared
    for groups in OTHER_GROUPS:
        yield from case(f"groups {groups}", "waiting", groups=groups)
    for groups, asked_for in [("001d,0017,0018", 0x0018), ("001d,0017,11ec", 0x11EC), ("0018,001d,0017", 0x0017)]:
        yield from case(f"a retry for {asked_for:#06x} of groups {groups}", "waiting",
                        (INITIAL, retry((51, u16(asked_for)))), groups=groups)
    yield from case("one suite", "waiting", suites="1303")
    yield from case("a name with a dot at the end", "waiting", host=NAME + b".")

    # -- ServerHello
    version, share = (43, u16(0x0304)), (51, u16(0x001D) + v16(SHARE))
    yield from hello_case("legacy_version 0x0300", "146", version=0x0300)
    yield from hello_case("legacy_version 0x0304", "", version=0x0304)
    yield from hello_case("another session id", "12f", session=b"x")
    yield from hello_case("a suite not offered", "12f", suite=0x1304)
    yield from case("a known suite not offered", "12f", (INITIAL, server_hello(suite=0x1302)), suites="1301")
    yield from hello_case("compression", "refused", compression=1)
    yield from hello_case("no supported_versions", "146", extensions=[share])
    yield from hello_case("TLS 1.2 selected", "12f", extensions=[(43, u16(0x0303)), share])
    yield from hello_case("downgrade mark", "12f|146", extensions=[share], random_=bytes(24) + b"DOWNGRD\1")
    yield from hello_case("no key_share", "refused", extensions=[version])
    for name, expected, data in [
        ("of a group without a share", "12f", u16(0x0017) + v16(p256_base())),
        ("of a group not offered", "12f", u16(0x0100) + v16(b"k")),
        ("of one byte", "refused", u16(0x001D) + v16(b"k")),
        ("of zeros", "refused", u16(0x001D) + v16(bytes(32))),
        ("with a byte behind", "132", share[1] + b"\0"),
        ("empty", "132", b""),
    ]:
        yield from hello_case(f"a share {name}", expected, extensions=[version, (51, data)])
    yield from hello_case("supported_versions empty", "132", extensions=[(43, b""), share])
    yield from hello_case("supported_versions twice", "refused", extensions=[version, version, share])
    yield from hello_case("key_share twice", "refused", extensions=[version, share, share])
    for kind in [*EXAMPLES, UNKNOWN]:
        if kind not in (43, 51):
            yield from hello_case(f"extension {kind} in ServerHello", unasked(kind, "SH", offered),
                                  extensions=[version, share, (kind, EXAMPLES.get(kind, b""))])
    yield from case("ServerHello with a byte behind", "132", (INITIAL, msg(2, server_hello()[4:] + b"\0")))
    yield from case("ServerHello cut short", "132", (INITIAL, msg(2, b"\3\3")))

    # -- HelloRetryRequest
    def asked(name, expected, *extensions, **fields):
        yield from case(f"retry {name}", expected, (INITIAL, retry(*extensions, **fields)))

    p256 = (51, u16(0x0017))
    yield from asked("that changes nothing", "12f")
    yield from asked("for p256", "waiting", p256)
    for group in [0x001D, 0x11EC, 0x0100]:
        yield from asked(f"for group {group:#06x}", "12f", (51, u16(group)))
    yield from case("a retry for a known group not offered", "12f", (INITIAL, retry((51, u16(0x0018)))), groups="001d,0017")
    yield from case("a retry with a known suite not offered", "12f", (INITIAL, retry(p256, suite=0x1302)), suites="1301")
    yield from asked("with a cookie", "waiting", (44, v16(b"c")))
    for name, data in [("empty", v16(b"")), ("without data", b""), ("with a byte behind", v16(b"c") + b"\0")]:
        yield from asked(f"with a cookie {name}", "132", (44, data))
    # The second ClientHello is the first with the cookie, and a message here has 64 KiB at most
    # (docs/tls.md), so this is the longest that fits.
    most = 0x10000 - (len(hello) - 4) - 6
    for length in [16382, 16383, 60000, most]:
        yield from asked(f"with a cookie of {length} bytes", "waiting", (44, v16(bytes(length))))
    yield from asked("with a cookie too long to return", "12f", (44, v16(bytes(most + 1))))
    yield from asked("with two cookies", "refused", (44, v16(b"c")), (44, v16(b"c")))
    yield from asked("with a suite not offered", "12f", p256, suite=0x1304)
    yield from asked("with another session id", "12f", p256, session=b"x")
    yield from asked("with compression", "refused", p256, compression=1)
    yield from asked("of legacy_version 0x0300", "146", p256, version=0x0300)
    yield from case("retry without supported_versions", "146", (INITIAL, server_hello([p256], random_=RETRY)))
    yield from case("retry for TLS 1.2", "12f", (INITIAL, server_hello([(43, u16(0x0303)), p256], random_=RETRY)))
    yield from asked("with half a key_share", "132", (51, b"\0"))
    for kind in [*EXAMPLES, UNKNOWN]:
        if kind not in (43, 44, 51):
            yield from asked(f"with extension {kind}", unasked(kind, "HRR", offered), p256, (kind, EXAMPLES.get(kind, b"")))

    first = (INITIAL, retry(p256))
    good = [version, (51, u16(0x0017) + v16(p256_base()))]
    for name, expected, second in [
        ("a second retry", "10a", retry(p256)),
        ("the group asked for", "waiting", server_hello(good)),
        ("the group from before", "12f", server_hello()),
        ("another suite", "12f", server_hello(good, suite=0x1302)),
        ("another suite of the same hash", "12f", server_hello(good, suite=0x1303)),
        ("no share", "refused", server_hello([version])),
    ]:
        yield from case(f"after a retry, {name}", expected, first, (INITIAL, second))
    cookie = retry((44, v16(b"c")))
    second = written(client((INITIAL, cookie)), 1)[0][1]
    after = Peer(second, (hello, cookie))
    yield from case("after a retry with a cookie, the true flight", CLIENT_DONE, (INITIAL, cookie), *after.arrives())

    # -- true handshakes to the end
    def handshake(name, group=X25519, suite=0x1301, retried=False, cookie=False, chosen=ALPN, cert=None, **config):
        first = written(client(**config), 0)[0][1]
        asked = ([(51, u16(group))] if retried else []) + ([(44, v16(b"c"))] if cookie else [])
        if asked:
            request = retry(*asked, suite=suite)
            second = written(client((INITIAL, request), **config), 1)
            after = Peer(second[0][1] if second else first, (first, request), group, suite)
            before = [(INITIAL, request)]
        else:
            after, before = Peer(first, group=group, suite=suite), []
        flight = after.arrives(ee=encrypted([(16, protocols(chosen)), (0x39, b"server params")]), cert=cert)
        yield from case(f"a handshake {name}", done(b"server params", None, chosen), *before, *flight, **config)

    yield from handshake("with the hybrid group", group=X25519MLKEM768)
    yield from handshake("with p256 from the start", group=SECP256R1, groups="0017")
    yield from handshake("with p384 from the start", group=SECP384R1, groups="0018")
    yield from handshake("with the second of two shares", group=SECP256R1, groups="001d,0017")
    for group, groups in [(X25519MLKEM768, "001d,0017,11ec"), (X25519, "0017,0018,001d"), (SECP256R1, GROUPS),
                          (SECP384R1, GROUPS)]:
        yield from handshake(f"after a retry for {group:#06x}", group=group, retried=True, groups=groups)
    yield from handshake("after a retry for p384 with a cookie", group=SECP384R1, retried=True, cookie=True)
    for suite in [0x1302, 0x1303]:
        yield from handshake(f"with suite {suite:#06x}", suite=suite)
        yield from handshake(f"with suite {suite:#06x} after a retry", suite=suite, group=SECP256R1, retried=True)
    yield from handshake("with suite 0x1302 after a cookie", suite=0x1302, cookie=True)
    yield from handshake("with a chain of two", cert=certificate([(der, block([])) for der in DEEP]))
    for chosen in [ALPN, b"h3"]:
        yield from handshake(f"with two protocols, {chosen.decode()} chosen", chosen=chosen, alpn=(b"h3", ALPN))

    # -- EncryptedExtensions
    base = [(16, protocols(ALPN)), (0x39, b"server params")]
    for kind in [*EXAMPLES, UNKNOWN]:
        if kind not in (16, 0x39):
            data = b"" if kind == 0 else EXAMPLES.get(kind, b"")
            expected = unasked(kind, "EE", offered) or CLIENT_DONE
            yield from flight(f"extension {kind} in EncryptedExtensions", expected, ee=encrypted(base + [(kind, data)]))
    for name, expected, extensions in [
        ("no ALPN", "178", without(base, 16)),  # RFC 9001, 8.1
        ("no transport parameters", "16d", without(base, 0x39)),  # RFC 9001, 8.2
        ("empty transport parameters", "", replaced(base, 0x39, b"")),
        ("server_name with data", "refused", base + [(0, b"x")]),
        ("supported_groups empty", "132", base + [(10, b"")]),
        ("supported_groups of one byte", "132", base + [(10, b"\0")]),
        ("supported_groups without a group", "132", base + [(10, u16list([]))]),
        ("ALPN empty", "132", replaced(base, 16, b"")),
        ("ALPN without a name", "132", replaced(base, 16, protocols())),
        ("ALPN with an empty name", "132", replaced(base, 16, protocols(b""))),
        ("ALPN with a byte behind", "132", replaced(base, 16, protocols(ALPN) + b"\0")),
        ("ALPN with two names", "refused", replaced(base, 16, protocols(ALPN, b"h3"))),
        ("ALPN with a name not offered", "refused", replaced(base, 16, protocols(b"h3"))),
        ("ALPN twice", "refused", base + [base[0]]),
        ("transport parameters twice", "refused", base + [base[1]]),
        ("server_name twice", "refused", base + [(0, b""), (0, b"")]),
    ]:
        yield from flight(f"EncryptedExtensions, {name}", expected, ee=encrypted(extensions))
    yield from flight("EncryptedExtensions with a byte behind", "132", ee=msg(8, encrypted()[4:] + b"\0"))
    yield from flight("EncryptedExtensions without a body", "132", ee=msg(8, b""))

    # -- Certificate and CertificateRequest
    leaf = (LEAF, block([]))
    for kind in [*EXAMPLES, UNKNOWN]:
        entry = (LEAF, block([(kind, EXAMPLES.get(kind, b""))]))
        yield from flight(f"extension {kind} in Certificate", unasked(kind, "CT", offered), cert=certificate([entry]))
    for name, expected, message in [
        ("with a context", "refused", certificate(context=b"c")),
        ("without a certificate", "132", certificate([])),  # RFC 8446, 4.4.2.4
        ("with an empty certificate", "132", certificate([(b"", block([]))])),
        ("that is no certificate", "refused", certificate([(b"junk", block([]))])),
        ("with a byte behind", "132", msg(11, certificate()[4:] + b"\0")),
        ("with half an extension", "132", certificate([(LEAF, v16(b"\0"))])),
        ("with junk behind the leaf", "", certificate([leaf, (b"junk", block([]))])),
        ("of the root", "refused", certificate([(ROOT, block([]))])),
    ]:
        yield from flight(f"a Certificate {name}", expected, cert=message)
    # The alerts that RFC 8446, 6.2, has a meaning for. A signature that does not fit may be called a
    # bad certificate, or one that no known authority has signed.
    key = made.key("ed25519", 2)
    late, early, damaged = (certificate_of(key, "leaf", AUTHORITY) for _ in range(3))
    late.not_after, early.not_before = NOW - 1, NOW + 1
    damaged.signature_change = lambda signature: signature[:9] + u8(signature[9] ^ 1) + signature[10:]
    stranger = certificate_of(key, "leaf", certificate_of(made.key("ed25519", 9), "stranger"))
    for name, expected, cert in [
        ("of an unknown authority", "130", stranger), ("that has expired", "12d", late),
        ("that is not valid yet", "12d", early), ("with a signature that does not fit", "12a|130", damaged),
    ]:
        yield from flight(f"a Certificate {name}", expected, cert=certificate([(cert.der(), block([]))]))

    # -- servers with other keys
    for name, key, _ in other_keys():
        cert = certificate([(certificate_of(key, "leaf", AUTHORITY).der(), block([]))])
        own = {"P-256": [0x0403], "P-384": [0x0503], "RSA": [0x0804, 0x0805, 0x0806]}[name]
        for scheme in own:
            yield from flight(f"a server with a key of {name} and scheme {scheme:#06x}", CLIENT_DONE,
                              cert=cert, verify=signed_by(key, scheme))
        # 4.2.3: a scheme names its curve, and RSASSA-PKCS1-v1_5 is for certificates only.
        other = {"P-256": 0x0503, "P-384": 0x0403, "RSA": 0x0401}[name]
        yield from flight(f"a server with a key of {name} and scheme {other:#06x}", "refused",
                          cert=cert, verify=signed_by(key, other))

    algorithms = (13, u16list([0x0403]))
    yield from flight("a CertificateRequest", CLIENT_DONE, asked=request())
    for name, expected, message in [
        ("without signature_algorithms", "16d", request([])),
        ("with a context", "refused", request(context=b"c")),
        ("with an unknown extension", CLIENT_DONE, request([algorithms, (UNKNOWN, b"")])),
        ("with an empty signature_algorithms", "132", request([(13, b"")])),
        ("without a scheme", "132", request([(13, u16list([]))])),
        ("with signature_algorithms twice", "refused", request([algorithms, algorithms])),
        ("with a byte behind", "132", msg(13, request()[4:] + b"\0")),
    ]:
        yield from flight(f"a CertificateRequest {name}", expected, asked=message)
    for kind, data in EXAMPLES.items():
        if kind != 13:
            allowed = "CR" in PLACES[kind].split()
            expected = CLIENT_DONE if allowed else "12f" if kind in KNOWN else ""
            yield from flight(f"extension {kind} in CertificateRequest", expected, asked=request([algorithms, (kind, data)]))

    # -- CertificateVerify, Finished and their order
    body = certificate_verify(b"")[4:]
    for name, expected, verify in [
        ("that does not fit", "133", lambda t: certificate_verify(t, damage=1)),  # decrypt_error, 4.4.3
        ("of a scheme not offered", "refused", lambda t: certificate_verify(t, scheme=0x0201)),
        ("of another kind of key", "refused", lambda t: certificate_verify(t, scheme=0x0403)),
        ("empty", "132", lambda t: msg(15, b"")),
        ("with a byte behind", "132", lambda t: msg(15, body + b"\0")),
    ]:
        yield from flight(f"a CertificateVerify {name}", expected, verify=verify)
    for name, expected, fin in [
        ("with another last byte", "133", lambda f: f[:-1] + u8(f[-1] ^ 1)),
        ("with another first byte", "133", lambda f: f[:4] + u8(f[4] ^ 1) + f[5:]),
        ("a byte short", "132|133", lambda f: msg(20, f[4:-1])),
        ("a byte long", "132|133", lambda f: msg(20, f[4:] + b"\0")),
    ]:
        yield from flight(f"a Finished {name}", expected, fin=fin)
    ee, cert, cv, fin = peer.flight()[1]
    for name, sent in [
        ("without EncryptedExtensions", [cert, cv, fin]), ("EncryptedExtensions twice", [ee, ee, cert, cv, fin]),
        ("without Certificate", [ee, cv, fin]), ("without CertificateVerify", [ee, cert, fin]),
        ("Finished alone", [ee, fin]), ("Certificate twice", [ee, cert, cert, cv, fin]),
        ("a CertificateRequest behind Certificate", [ee, cert, request(), cv, fin]),
        ("two CertificateRequests", [ee, request(), request(), cert, cv, fin]),
        ("a ticket in the handshake", [ee, msg(4, bytes(13)), cert, cv, fin]),
        ("a ClientHello", [hello]), ("EndOfEarlyData", [msg(5, b"")]),
        ("KeyUpdate", [ee, msg(24, b"\0")]),  # RFC 9001, 6
    ]:
        yield from case(f"order, {name}", "10a", true[0], (HANDSHAKE, b"".join(sent)))

    # -- headers without their bodies
    for level, before in [(INITIAL, []), (HANDSHAKE, true[:1])]:
        where = "first" if level == INITIAL else "after ServerHello"
        yield from case(f"{where}, part of a header", "waiting", *before, (level, b"\x02"))
        yield from case(f"{where}, the header of a Finished", "10a", *before, (level, b"\x14\0\0\x20"))
        kind = u8(2 if level == INITIAL else 8)
        yield from case(f"{where}, a header of 64 KiB", "waiting", *before, (level, kind + u24(0x10000)))
        yield from case(f"{where}, a header above 64 KiB", "refused", *before, (level, kind + u24(0x10001)))

    # -- after the handshake
    def later(name, expected, data, level=ONE_RTT):
        yield from case(f"when done, {name}", expected, *true, (level, data))

    def ticket(extensions=(), label=b"t"):
        return msg(4, bytes(8) + v8(b"n") + v16(label) + block(extensions))

    yield from later("a ticket", CLIENT_DONE, ticket())
    yield from later("two tickets", CLIENT_DONE, ticket() * 2)
    yield from later("a ticket for early data", CLIENT_DONE, ticket([(42, b"\xff" * 4)]))
    yield from later("a ticket for less early data", "a", ticket([(42, u16(0) + u16(1))]))  # RFC 9001, 4.6.1
    yield from later("a ticket with half early_data", "132", ticket([(42, b"\xff")]))
    yield from later("an empty ticket", "132", ticket(label=b""))
    yield from later("a ticket with an unknown extension", CLIENT_DONE, ticket([(UNKNOWN, b"")]))
    yield from later("a ticket with an extension twice", "refused", ticket([(UNKNOWN, b""), (UNKNOWN, b"")]))
    yield from later("a ticket with a byte behind", "132", msg(4, ticket()[4:] + b"\0"))
    for kind in sorted(KNOWN - {42}):
        yield from later(f"a ticket with extension {kind}", "12f", ticket([(kind, EXAMPLES[kind])]))
    yield from later("KeyUpdate", "10a", msg(24, b"\0"))
    yield from later("CertificateRequest", "a", request(context=b"c"))  # RFC 9001, 4.4
    yield from later("Finished again", "10a", true[1][1][-36:])
    yield from later("EndOfEarlyData", "10a", msg(5, b""))
    yield from later("a ticket at the Handshake level", "refused", ticket(), HANDSHAKE)
    yield from later("the header of a KeyUpdate", "10a", b"\x18\0\0\x20")


# -- The questions of the server -------------------------------------------------------------------

OTHER_GROUPS = ["11ec", "001d", "0017,001d", "0017,0018", "0018,0017,11ec"]

PRIVATE = hashlib.sha256(b"client x25519").digest()
OFFERED = [
    (0, server_name(NAME)), (10, u16list([0x001D, 0x0017])), (13, u16list([0x0807, 0x0403, 0x0804])),
    (16, protocols(ALPN)), (43, v8(u16(0x0304))), (51, shares((0x001D, x25519(PRIVATE, u8(9) + bytes(31))))),
    (0x39, b"client params"),
]


def client_hello(extensions=OFFERED, version=0x0303, random_=bytes(range(32, 64)), session=b"",
                 suites=(0x1301, 0x1302, 0x1303), compression=b"\0"):
    body = u16(version) + random_ + v8(session) + u16list(suites) + v8(compression) + block(extensions)
    return msg(1, body)


def proof(answered, hellos):
    """The client's Finished for what the server wrote after these hellos, the last of them a ClientHello.

    One that fits nothing where the server wrote no flight to prove anything about.
    """
    nothing = msg(20, bytes(32))
    if len(answered) != 2:
        return nothing
    hello, flight = answered[0][1], answered[1][1]
    offered = key_shares(dict(extensions_of(messages(hellos)[-1]))[51])
    suite, answer = server_hello_fields(hello)[3], dict(extensions_of(hello))
    group, hash_ = int.from_bytes(answer[51][:2], "big"), HASHES[int.from_bytes(suite, "big")]
    if group not in offered:
        return nothing
    # The secret as the server has to have it, from its random bytes and the client's share.
    shared = server_share(group, drawn(2), offered[group])[1]
    return finished(handshake_secrets(shared, hellos + hello, hash_)[0], hellos + hello + flight, hash_)


def server_cases():
    hello = client_hello()

    def case(name, expected, *steps):
        yield f"server, {name}", server(*steps), expected

    def with_fields(name, expected, **fields):
        yield from case(name, expected, (INITIAL, client_hello(**fields)))

    def offering(name, expected, extensions):
        yield from with_fields(name, expected, extensions=extensions)

    last = proof(written(server((INITIAL, hello)), 1), hello)
    true = [(INITIAL, hello), (HANDSHAKE, last)]
    yield from case("a ClientHello", "waiting", true[0])
    yield from case("the true handshake", SERVER_DONE, *true)
    yield from case("the ClientHello in pieces", "waiting", *[(INITIAL, hello[i:i + 7]) for i in range(0, len(hello), 7)])

    # -- hellos with other shares, and the server's other kinds of keys
    for groups in [GROUPS, *OTHER_GROUPS]:
        theirs = written(client(groups=groups), 0)[0][1]
        yield from case(f"the ClientHello of a client with groups {groups}", "waiting", (INITIAL, theirs))
    schemes = replaced(OFFERED, 13, u16list([0x0403, 0x0503, 0x0804, 0x0805, 0x0806]))
    for name, key, private in other_keys():
        chain = (certificate_of(key, "leaf", AUTHORITY).der(),)
        theirs = client_hello(schemes)
        ours = server((INITIAL, theirs), chain=chain, key=private)
        yield f"server, with a key of {name}", ours, "waiting"
        proven = proof(written(ours, 1), theirs)
        yield f"server, the true handshake with a key of {name}", server(
            (INITIAL, theirs), (HANDSHAKE, proven), chain=chain, key=private), SERVER_DONE

    # -- true handshakes to the end
    def handshake(name, *hellos, chosen=ALPN, **config):
        steps = [(INITIAL, one) for one in hellos]
        before = b""
        if len(hellos) == 2:
            request = written(server(*steps, **config), 1)
            suite = int.from_bytes(server_hello_fields(request[0][1])[3], "big") if request else 0x1301
            before = first_of_a_retry(hellos[0], HASHES[suite]) + (request[0][1] if request else b"")
        proven = proof(written(server(*steps, **config), len(steps)), before + hellos[-1])
        yield from case_of(f"a handshake {name}", done(b"client params", NAME, chosen), *steps, (HANDSHAKE, proven), **config)

    def case_of(name, expected, *steps, **config):
        yield f"server, {name}", server(*steps, **config), expected

    def offers(listed, *shared, **fields):
        """A ClientHello that lists these groups and has shares of those named behind them."""
        keys = [(group, client_share(group, peer_draw)) for group in shared]
        return client_hello(replaced(replaced(OFFERED, 10, u16list(listed)), 51, shares(*keys)), **fields)

    for group in [X25519MLKEM768, X25519, SECP256R1, SECP384R1]:
        yield from handshake(f"with group {group:#06x}", offers([group], group))
    # The hybrid is asked for also where another share is there (docs/tls.md).
    yield from handshake("after a retry for the hybrid", offers([X25519MLKEM768, X25519], X25519),
                         offers([X25519MLKEM768, X25519], X25519MLKEM768))
    for group in [X25519, SECP256R1, SECP384R1]:
        yield from handshake(f"after a retry for {group:#06x}", offers([group]), offers([group], group))
    for suites in [(0x1302,), (0x1303,), (0x1303, 0x1302)]:
        listed = " and ".join(f"{suite:#06x}" for suite in suites)
        yield from handshake(f"with suites {listed}", offers([X25519], X25519, suites=suites))
        yield from handshake(f"with suites {listed} after a retry", offers([SECP256R1], suites=suites),
                             offers([SECP256R1], SECP256R1, suites=suites))
    yield from handshake("with a chain of two", hello, chain=DEEP)
    for mine, theirs in [((ALPN, b"h3"), (b"h3", ALPN)), ((b"h3", ALPN), (ALPN, b"h3"))]:
        yield from handshake(f"with two protocols, {mine[0].decode()} first here",
                             client_hello(replaced(OFFERED, 16, protocols(*theirs))), chosen=mine[0], alpn=mine)

    # -- the fields
    yield from with_fields("legacy_version 0x0300", "146", version=0x0300)
    yield from with_fields("legacy_version 0x0304", "", version=0x0304)
    yield from with_fields("a session id", "a", session=b"x")  # RFC 9001, 8.4
    yield from with_fields("a session id of 33 bytes", "refused", session=bytes(33))
    yield from with_fields("another compression", "12f", compression=b"\1")
    yield from with_fields("two compressions", "12f", compression=b"\0\1")
    yield from with_fields("no compression", "12f|132", compression=b"")
    yield from with_fields("no suite it knows", "128|147", suites=(0x1304,))
    yield from with_fields("no suite", "132", suites=())
    yield from with_fields("an unknown suite first", "waiting", suites=(0x0A0A, 0x1303))
    yield from case("no extensions", "146", (INITIAL, msg(1, hello[4:extensions_at(hello)])))
    yield from case("a byte behind", "132", (INITIAL, msg(1, hello[4:] + b"\0")))
    yield from case("a body of two bytes", "132", (INITIAL, msg(1, b"\3\3")))

    # -- what has to be there (RFC 8446, 9.2; RFC 9001, 8)
    for kind, expected in [(43, "146"), (10, "16d"), (51, "16d"), (13, "16d"), (16, "178"), (0x39, "16d"), (0, "waiting")]:
        yield from offering(f"without extension {kind}", expected, without(OFFERED, kind))

    # -- every extension
    parsed = {0, 10, 13, 16, 43, 44, 45, 50, 51}
    modes = (45, v8(b"\1"))
    for kind in [*EXAMPLES, UNKNOWN]:
        if kind in (41, 0x39):
            continue
        data = EXAMPLES.get(kind, b"")
        base = without(OFFERED, kind)
        if kind not in dict(OFFERED):
            expected = "12f" if kind == 48 else "" if kind in (44, 51) else "waiting"
            yield from offering(f"with extension {kind}", expected, OFFERED + [(kind, data)])
        empty = "12f" if kind == 48 else "waiting" if kind in (21, 42) else "132" if kind in parsed else ""
        yield from offering(f"extension {kind} empty", empty, replaced(OFFERED, kind, b""))
        full = dict(OFFERED).get(kind, data)
        wrong = "132" if kind in parsed | {42} else ""
        yield from offering(f"extension {kind} with a byte behind", wrong, replaced(OFFERED, kind, full + b"\0"))
        yield from offering(f"extension {kind} twice", "refused", base + [(kind, full), (kind, full)])
    psk = (41, EXAMPLES[41])
    for name, expected, extensions in [
        ("a pre_shared_key with its modes", "waiting", OFFERED + [modes, psk]),
        ("a pre_shared_key without modes", "16d", OFFERED + [psk]),
        ("a pre_shared_key that is not last", "12f", [modes, psk] + OFFERED),
        ("an empty pre_shared_key", "132", OFFERED + [modes, (41, b"")]),
        ("a pre_shared_key with a byte behind", "132", OFFERED + [modes, (41, EXAMPLES[41] + b"\0")]),
        ("a pre_shared_key twice", "refused", OFFERED + [modes, psk, psk]),
        ("transport parameters twice", "refused", OFFERED + [OFFERED[-1]]),
        ("empty transport parameters", "", replaced(OFFERED, 0x39, b"")),
    ]:
        yield from offering(name, expected, extensions)

    # -- groups, shares, schemes, protocols and names
    def groups(*listed):
        return lambda *keys: replaced(replaced(OFFERED, 10, u16list(listed)), 51, shares(*keys))

    key = dict(OFFERED)[51][6:]
    for name, expected, extensions in [
        ("no share", "waiting", replaced(OFFERED, 51, shares())),
        ("a share of a group not listed", "", groups(0x0017)((0x001D, key))),
        ("two shares of one group", "", groups(0x001D)((0x001D, key), (0x001D, key))),
        ("a share of 31 bytes", "refused", groups(0x001D)((0x001D, key[:-1]))),
        ("a share of zeros", "refused", groups(0x001D)((0x001D, bytes(32)))),
        ("a share of p256", "waiting", groups(0x0017)((0x0017, p256_base()))),
        ("a point off p256", "refused", groups(0x0017)((0x0017, b"\4" + bytes(64)))),
        ("a compressed point", "refused", groups(0x0017)((0x0017, b"\2" + p256_base()[1:33]))),
        ("a short hybrid share", "refused", groups(0x11EC)((0x11EC, bytes(1215)))),
        ("a hybrid share of ones", "refused", groups(0x11EC)((0x11EC, b"\xff" * 1216))),
        ("no group in common", "128|147", groups(0x0100)((0x0100, b"k"))),
        ("no scheme for the key", "128", replaced(OFFERED, 13, u16list([0x0401]))),
        ("another protocol", "178", replaced(OFFERED, 16, protocols(b"h3"))),
        ("an empty protocol name", "132", replaced(OFFERED, 16, protocols(b"", ALPN))),
        ("no protocol name", "132", replaced(OFFERED, 16, protocols())),
        ("two host names", "refused", replaced(OFFERED, 0, v16((u8(0) + v16(b"a")) * 2))),
        ("an empty host name", "132", replaced(OFFERED, 0, server_name(b""))),
        ("a name of another type", "", replaced(OFFERED, 0, server_name(b"a", 1))),
    ]:
        yield from offering(name, expected, extensions)
    for name, host in [("with a zero byte", b"a\0b"), ("with a space", b"a b"), ("that is not ASCII", b"\xff\xfe")]:
        yield from offering(f"a host name {name}", "refused", replaced(OFFERED, 0, server_name(host)))
    for name, host in [("with a dot at the end", b"server.test."), ("that is an address", b"127.0.0.1")]:
        yield from offering(f"a host name {name}", "", replaced(OFFERED, 0, server_name(host)))

    # -- headers, levels and other messages
    yield from case("part of a header", "waiting", (INITIAL, b"\x01"))
    yield from case("the header of a Finished first", "10a", (INITIAL, b"\x14\0\0\x20"))
    yield from case("a header of 64 KiB", "waiting", (INITIAL, b"\x01" + u24(0x10000)))
    yield from case("a header above 64 KiB", "refused", (INITIAL, b"\x01" + u24(0x10001)))
    for level in [HANDSHAKE, ONE_RTT]:
        yield from case(f"a ClientHello at level {level}", "refused", (level, hello))
    yield from case("a byte behind the ClientHello", "a", (INITIAL, hello + b"\x01"))
    yield from case("two ClientHellos at once", "a|10a", (INITIAL, hello + hello))
    yield from case("a second ClientHello unasked", "refused", (INITIAL, hello), (INITIAL, hello))
    for kind in [2, 4, 8, 11, 20, 24, 99, 254]:
        yield from case(f"message {kind} first", "10a", (INITIAL, msg(kind, bytes(32))))

    # -- the client's Finished, and after it
    for name, expected, level, data in [
        ("with another last byte", "133", HANDSHAKE, last[:-1] + u8(last[-1] ^ 1)),
        ("with another first byte", "133", HANDSHAKE, last[:4] + u8(last[4] ^ 1) + last[5:]),
        ("a byte short", "132|133", HANDSHAKE, msg(20, last[4:-1])),
        ("a byte long", "132|133", HANDSHAKE, msg(20, last[4:] + b"\0")),
        ("behind an empty Certificate", "10a", HANDSHAKE, certificate([]) + last),
        ("behind EndOfEarlyData", "10a", HANDSHAKE, msg(5, b"") + last),
        ("at the Initial level", "refused", INITIAL, last),
        ("at the 1-RTT level", "refused", ONE_RTT, last),
        ("with a byte behind", "a", HANDSHAKE, last + b"\0"),
        ("that is a header of another message", "10a", HANDSHAKE, b"\x0b\0\0\x20"),
    ]:
        yield from case(f"a Finished {name}", expected, true[0], (level, data))
    for name, data in [("a ticket", msg(4, bytes(13))), ("KeyUpdate", msg(24, b"\0")), ("Finished again", last)]:
        yield from case(f"when done, {name}", "10a", *true, (ONE_RTT, data))

    yield from second_cases()


def second_cases():
    """After a HelloRetryRequest for p256, which a client with that group alone and no share gets."""
    psk = lambda identity: (41, v16(v16(identity) + bytes(4)) + v16(v8(bytes(32))))
    kept = replaced(replaced(OFFERED, 10, u16list([0x0017])), 51, shares()) + [(UNKNOWN, b"u"), (45, v8(b"\1"))]
    first = client_hello(kept + [(42, b""), (21, bytes(2)), psk(b"a")])
    # A share of the base point: the private key is 1, and the shared secret the server's own x.
    good = replaced(kept, 51, shares((0x0017, p256_base()))) + [(21, bytes(2)), psk(b"a")]
    second = client_hello(good)
    steps = written(server((INITIAL, first), (INITIAL, second)), 2)
    request = written(server((INITIAL, first)), 1)
    hellos = first_of_a_retry(first) + (request[0][1] if request else b"") + second
    last = proof(steps, hellos)

    def case(name, expected, *after):
        yield f"server, after a retry, {name}", server((INITIAL, first), *after), expected

    def changed(name, expected, extensions=good, **fields):
        yield from case(name, expected, (INITIAL, client_hello(extensions, **fields)))

    yield from case("the true handshake", SERVER_DONE, (INITIAL, second), (HANDSHAKE, last))
    for name, extensions in [
        ("padding gone", without(good, 21)), ("padding longer", replaced(good, 21, bytes(9))),
        ("another key offered", replaced(good, 41, psk(b"b")[1])), ("no key offered", without(good, 41)),
    ]:
        yield from changed(name, "waiting", extensions)
    for name, fields in [
        ("another random", {"random_": bytes(32)}), ("other suites", {"suites": (0x1301,)}),
        ("another legacy_version", {"version": 0x0302}), ("another compression", {"compression": b"\1"}),
        ("a session id", {"session": b"x"}),
    ]:
        yield from changed(name, "refused", **fields)
    for kind, data in [
        (0, server_name(b"other.test")), (10, u16list([0x0017, 0x001D])), (13, u16list([0x0807])),
        (16, protocols(ALPN, b"h3")), (43, v8(u16(0x0304) + u16(0x0303))), (45, v8(b"\0\1")), (0x39, b"others"),
        (UNKNOWN, b"v"),
    ]:
        yield from changed(f"extension {kind} changed", "refused", replaced(good, kind, data))
        yield from changed(f"extension {kind} gone", "refused", without(good, kind))
    for kind, data in EXAMPLES.items():
        if kind not in (21, 41) and kind not in dict(good):
            yield from changed(f"extension {kind} added", "refused", good + [(kind, data)])
    yield from changed("an unknown extension added", "refused", good + [(0x1A1A, b"")])
    yield from changed("early_data kept", "refused", good + [(42, b"")])
    for name, data in [
        ("no share", shares()), ("a share of another group", shares((0x001D, dict(OFFERED)[51][6:]))),
        ("two shares", shares((0x0017, p256_base()), (0x001D, dict(OFFERED)[51][6:]))),
    ]:
        yield from changed(name, "refused", replaced(good, 51, data))
    yield from case("the first again", "refused", (INITIAL, first))
    yield from case("the second in pieces", "waiting", (INITIAL, second[:3]), (INITIAL, second[3:]))
    yield from case("Finished instead of the second", "10a", (INITIAL, last))
    yield from case("the second at the Handshake level", "refused", (HANDSHAKE, second))


def questions():
    for cases in (client_cases, server_cases):
        for name, question, expected in cases():
            yield name, question, Judged(expected, name, question)


# -- True flights with one change ------------------------------------------------------------------

def changed_bytes(r, data):
    """One change of a byte or of a length."""
    data = bytearray(data)
    at = r.randrange(len(data))
    kind = r.randrange(5)
    if kind == 0:
        data[at] ^= 1 << r.randrange(8)
    elif kind == 1:
        data[at] = r.choice([0, 1, 2, 4, 0x7F, 0xFF])
    elif kind == 2:
        del data[at:at + r.choice([1, 2, 4])]
    elif kind == 3:
        data[at:at] = bytes(r.randrange(256) for _ in range(r.choice([1, 2, 4])))
    else:
        number = int.from_bytes(data[at:at + 2], "big") + r.choice([-2, -1, 1, 2])
        data[at:at + 2] = u16(number & 0xFFFF)
    return bytes(data)


def changed_message(r, message):
    """The message with one change, mostly with its header telling the new length."""
    if extensions_at(message) is not None and r.random() < 0.4:
        found = extensions_of(message)
        if found:
            at = r.randrange(len(found))
            how = r.randrange(5)
            if how == 0:
                kind, data = found[at]
                found[at] = kind, data[:r.randrange(len(data) + 1)] if data else b"\0"
            elif how == 1:
                del found[at]
            elif how == 2:
                found.insert(r.randrange(len(found) + 1), found[at])
            elif how == 3:
                found.insert(r.randrange(len(found)), found.pop(at))
            else:
                found[at] = r.choice([*EXAMPLES, UNKNOWN]), found[at][1]
            return with_extensions(message, found)
    if r.random() < 0.8 and len(message) > 4:
        return msg(message[0], changed_bytes(r, message[4:]))
    return changed_bytes(r, message)


def changed_order(r, sent):
    sent = list(sent)
    at, other = r.randrange(len(sent)), r.randrange(len(sent))
    how = r.randrange(3)
    if how == 0 and at != other:
        sent[at], sent[other] = sent[other], sent[at]
    elif how == 1:
        del sent[at]
    else:
        sent.insert(other, sent[at])
    return sent


def random_questions(count, seed):
    """(description, question) for true flights with one change each."""
    hello = written(client(), 0)[0][1]
    peer = Peer(hello)
    cookie, ask_p256 = retry((44, v16(b"c"))), retry((51, u16(0x0017)))
    after = Peer(written(client((INITIAL, cookie)), 1)[0][1], (hello, cookie))
    offered = client_hello()
    last = proof(written(server((INITIAL, offered)), 1), offered)
    ticket = msg(4, bytes(8) + v8(b"n") + v16(b"t") + block([(42, b"\xff" * 4)]))
    kept = replaced(replaced(OFFERED, 10, u16list([0x0017])), 51, shares())
    first, second = client_hello(kept), client_hello(replaced(kept, 51, shares((0x0017, p256_base()))))

    for number in range(count):
        r = random.Random(f"{seed} {number}")
        base = r.choice(["flight", "flight", "flight", "request", "cookie", "retry", "ticket", "hello", "finished", "second"])
        if base in ("flight", "request", "cookie"):
            server_side = after if base == "cookie" else peer
            before = [cookie] if base == "cookie" else []
            asked = request() if base == "request" else None
            server_hello_, sent = server_side.flight(asked=asked)
            if base == "cookie" and r.random() < 0.3:
                before, what = [changed_message(r, cookie)], "the retry"
                steps = [(INITIAL, before[0]), (INITIAL, server_hello_), (HANDSHAKE, b"".join(sent))]
            else:
                which = r.randrange(len(sent) + 2)
                what = f"message {which}"
                if which == 0:
                    # Signed over the ServerHello as it is sent.
                    server_hello_, sent = server_side.flight(changed_message(r, server_hello_), asked=asked)
                elif which == len(sent) + 1:
                    what, sent = "the order", changed_order(r, sent)
                else:
                    at = which - 1
                    changed = changed_message(r, sent[at])
                    names = {8: "ee", 11: "cert", 13: "asked"}
                    if sent[at][0] in names:
                        arguments = {"asked": asked, names[sent[at][0]]: changed}
                        server_hello_, sent = server_side.flight(**arguments)
                    elif sent[at][0] == 15:
                        server_hello_, sent = server_side.flight(asked=asked, verify=lambda t: changed)
                    else:
                        sent[at] = changed
                steps = [*[(INITIAL, m) for m in before], (INITIAL, server_hello_), (HANDSHAKE, b"".join(sent))]
            question = client(*steps)
        elif base == "retry":
            what = "the retry"
            question = client((INITIAL, changed_message(r, ask_p256)))
        elif base == "ticket":
            what = "the ticket"
            question = client(*peer.arrives(), (ONE_RTT, changed_message(r, ticket)))
        elif base == "hello":
            what = "the ClientHello"
            question = server((INITIAL, changed_message(r, offered)))
        elif base == "finished":
            what = "the Finished"
            question = server((INITIAL, offered), (HANDSHAKE, changed_message(r, last)))
        else:
            what = "the second ClientHello"
            question = server((INITIAL, first), (INITIAL, changed_message(r, second)))
        yield f"{number}, {base}: {what} changed", question
