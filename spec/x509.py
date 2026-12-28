"""The questions of the group `x509`: whether to trust a certificate.

They are the server cases of x509-limbo (spec/limbo.py), chains under a constrained CA that openssl judged
(spec/make_chains.py), and certificates that are trusted by their fingerprint under the conditions of
https://www.w3.org/TR/webtransport/#custom-certificate-requirements.
"""
import base64
import calendar
import hashlib
import ipaddress
import json
import sys
import time
from collections import Counter
from pathlib import Path

import random_x509 as made
from limbo import load

# Cases that cannot be asked or answered here, by what they are about.
LEFT_OUT = [
    ("revocation, which the library does not check", lambda case: case["crls"] or "has-crl" in case["features"]),
    ("ML-DSA, which is no signature of docs/tls.md", lambda case: "has-mldsa" in case["features"]),
    ("policy constraints, as policies are not processed", lambda case: "has-policy-constraints" in case["features"]),
    ("a greatest depth that the caller sets, for which there is no setting", lambda case: case["max_chain_depth"] is not None),
]

# Where the library decides otherwise than the corpus, and why. All other cases must agree.
def cases(reason, *names):
    return dict.fromkeys(names, reason)


STRICTER = {
    **cases("a certificate of a CA is not one of a server, as CABF 7.1.2.7 and rustls-webpki have it; the corpus refuses it "
            "too in webpki::ca-as-leaf",
            "rfc5280::ca-as-leaf", "pathlen::validation-ignores-pathlen-in-leaf"),
    **cases("the certificate has no name of a server, so there is none to ask for", "rfc5280::nc::permitted-dn-match"),
}

LAXER = {
    **cases("authorityKeyIdentifier and subjectKeyIdentifier only help to find an issuer and are not read; that they are "
            "there and well formed is a duty of the CA (RFC 5280, 4.2.1.1 and 4.2.1.2), not a step of section 6",
            "rfc5280::aki::leaf-missing-aki", "rfc5280::aki::intermediate-missing-aki",
            "rfc5280::aki::cross-signed-root-missing-aki", "rfc5280::ski::root-missing-ski",
            "rfc5280::ski::intermediate-missing-ski", "webpki::aki::root-with-aki-missing-keyidentifier",
            "webpki::aki::root-with-aki-authoritycertissuer", "webpki::aki::root-with-aki-authoritycertserialnumber",
            "webpki::aki::root-with-aki-all-fields", "webpki::aki::root-with-aki-ski-mismatch"),
    **cases("the common name is never read (RFC 6125, names from subjectAltName only), so what it says cannot matter",
            *(f"webpki::cn::{name}" for name in [
                "ipv4-hex-mismatch", "ipv4-leading-zeros-mismatch", "ipv6-uppercase-mismatch", "ipv6-uncompressed-mismatch",
                "ipv6-non-rfc5952-mismatch", "punycode-not-in-san", "utf8-vs-punycode-mismatch", "not-in-san",
                "case-mismatch"])),
    **cases("name constraints are applied whether they are critical or not, so the mark changes nothing; the corpus wants "
            "this accepted in webpki::nc::permitted-dns-match-noncritical",
            "rfc5280::nc::permitted-dns-match-noncritical"),
    **cases("basicConstraints of a CA is required, but not that it is marked critical",
            "rfc5280::root-non-critical-basic-constraints"),
    **cases("a serial number identifies a certificate to revocation, which is not checked",
            "rfc5280::serial::too-long", "rfc5280::serial::zero"),
    **cases("serverAuth is among the uses, or no use is named (RFC 5280, 4.2.1.12); the further rules of CABF about "
            "extendedKeyUsage are for who issues",
            "webpki::eku::ee-anyeku", "webpki::eku::ee-critical-eku", "webpki::eku::ee-without-eku",
            "webpki::eku::root-has-eku"),
    **cases("there is no list of public suffixes; a wildcard needs two labels after it, which refuses *.com but not *.co.uk",
            "webpki::san::public-suffix-multi-label-wildcard-san"),
    **cases("a critical subjectAltName beside a subject is only a SHOULD NOT of RFC 5280, 4.2.1.6",
            "webpki::san::san-critical-with-nonempty-subject"),
    **cases("authorityInfoAccess is not read, as nothing is fetched", "webpki::malformed-aia"),
    **cases("RSA of 2052 bits is as strong as of 2048; the multiple of 8 is a rule for who issues",
            "webpki::forbidden-rsa-not-divisible-by-8-in-root", "webpki::forbidden-rsa-key-not-divisible-by-8-in-leaf"),
}

# For the cases without a time: inside the validity of their certificates, which were made to hold now.
NOW = "2027-01-01T00:00:00+00:00"


def seconds(text):
    """Seconds since 1970 of a time in RFC 3339, the fraction cut off."""
    assert text.endswith("+00:00") or text.endswith("Z"), text
    return calendar.timegm(time.strptime(text[:19], "%Y-%m-%dT%H:%M:%S"))


def der(pem):
    return base64.b64decode("".join(line for line in pem.split("\n") if not line.startswith("-"))).hex()


def question(case):
    peer = case["expected_peer_name"] or {"kind": "DNS", "value": "example.com"}
    name = peer["value"].encode() if peer["kind"] == "DNS" else ipaddress.ip_address(peer["value"]).packed
    certificates = lambda pems: ",".join(der(pem) for pem in pems)
    return ("x509", seconds(case["validation_time"] or NOW), {"DNS": "dns", "IP": "ip"}[peer["kind"]], name.hex(),
            certificates(case["trusted_certs"]), certificates([case["peer_certificate"], *case["untrusted_intermediates"]]))


def pinned():
    """spec/pinned/NAME.der were made by
    openssl req -x509 -newkey KIND -nodes -subj /CN=pinned -addext subjectAltName=DNS:localhost -days DAYS -outform DER
    with P-256 for 14 and 15 days, RSA for 10, P-384 and Ed25519 for 1."""
    read = lambda name: (Path(__file__).parent / "pinned" / f"{name}.der").read_bytes()
    hash_ = lambda data: hashlib.sha256(data).hexdigest()
    made = 1798466212  # When the last of them became valid.
    day = 86400
    good = read("days14")
    for name, time_, hashes, chain, answer in [
        ("fourteen days", made, [hash_(good)], [good], "ok"),
        ("another fingerprint first", made, ["00" * 32, hash_(good)], [good], "ok"),
        ("the last second", made - 2 + 14 * day, [hash_(good)], [good], "ok"),
        ("a second later", made - 1 + 14 * day, [hash_(good)], [good], "no"),
        ("a second too early", made - 3, [hash_(good)], [good], "no"),
        ("not this fingerprint", made, [hash_(good[:-1])], [good], "no"),
        ("only the second certificate has it", made, [hash_(good)], [read("p384"), good], "no"),
        ("something behind it", made, [hash_(good)], [good, read("p384")], "ok"),
        ("fifteen days", made, [hash_(read("days15"))], [read("days15")], "no"),
        ("RSA", made, [hash_(read("rsa"))], [read("rsa")], "no"),
        ("P-384", made, [hash_(read("p384"))], [read("p384")], "ok"),
        ("Ed25519", made, [hash_(read("ed"))], [read("ed")], "ok"),
    ]:
        yield f"pinned, {name}", ("x509-pinned", time_, ",".join(hashes), ",".join(der.hex() for der in chain)), answer


def constrained():
    """The chains of spec/make_chains.py with the verdicts of openssl 3.1.2."""
    read = lambda name: (Path(__file__).parent / "chains" / f"{name}.der").read_bytes().hex()
    for name, authority, server, answer in [
        ("inside", "ca-directory", "a.example.com", "ok"),
        ("outside", "ca-directory", "a.example.com", "no"),
        ("other-order", "ca-directory", "a.example.com", "no"),
        ("second-inside", "ca-directory", "a.example.com", "ok"),
        ("second-outside", "ca-directory", "a.example.com", "no"),
    ]:
        chain = f"{read(name)},{read(authority)}"
        yield f"constrained, {name}", ("x509", 1798488341, "dns", server.encode().hex(), read("root"), chain), answer


# Beside the certificates of the three below, unless a case says otherwise.
AT = 1800000000


def small(change):
    """A root, a CA and a server a.example.com that both languages accept, after `change`: the question."""
    certificate = lambda label: made.Cert(label, made.name_of(made.attribute(made.CN, label)), made.key("p256", len(label)))
    root, ca, server = certificate("root"), certificate("ca"), certificate("server")
    for cert, issuer in [(root, root), (ca, root), (server, ca)]:
        cert.issuer, cert.signer, cert.algorithm = issuer.subject, issuer.key, ("ecdsa", 256)
        cert.not_before, cert.not_after = AT - 86400, AT + 86400
    for cert in [root, ca]:
        cert.put(made.BASIC, made.basic(True), True)
    server.alternatives = [made.dns("a.example.com")]
    server.put(made.SAN)
    wanted = change(root, ca, server) or "a.example.com"
    return "x509", AT, "dns", wanted.encode().hex(), root.der().hex(), f"{server.der().hex()},{ca.der().hex()}"


def rsa_signed(kind, identifier):
    """A CA with an RSA key, and `identifier` as the algorithm of the signature it makes for the server."""
    def change(root, ca, server):
        ca.key = server.signer = made.key("rsa")
        server.algorithm = kind, 256
        server.fields.update(algorithm=identifier, outer=identifier)
    return change


def constrained_to(permitted, *names, excluded=()):
    """A root with these subtrees, and a server with these names beside its own."""
    def change(root, ca, server):
        root.permitted, root.excluded = permitted, list(excluded)
        root.put(made.CONSTRAINTS, None, True)
        server.alternatives += names
    return change


def named(name, wanted=None):
    """A server with this name only, asked for it unless another is wanted."""
    def change(root, ca, server):
        server.alternatives = [made.dns(name)]
        return wanted or name
    return change


def fingerprinted(question):
    """The same server, trusted by its fingerprint alone."""
    server = bytes.fromhex(question[5].split(",")[0])
    return "x509-pinned", question[1], hashlib.sha256(server).hexdigest(), server.hex()


def off_the_curve(root, ca, server):
    spki = server.key.spki
    server.fields["spki"] = spki[:-1] + bytes([spki[-1] ^ 1])


def rsa_of(bits):
    """A server with an RSA key of this size, which nothing signs with."""
    return lambda root, ca, server: server.fields.update(spki=made.rsa_spki((1 << bits - 1) + 1, 65537))


def like_its_issuer(root, ca, server):
    server.key, server.subject = ca.key, ca.subject


def addressed(root, ca, server):
    """A CA without subjectAltName and with an e-mail address in its subject, under a root that constrains addresses."""
    ca.subject = server.issuer = made.name_of(made.attribute(made.EMAIL, "a@example.com", 0x16))
    root.permitted = [made.tlv(0x81, b"example.com")]
    root.put(made.CONSTRAINTS, None, True)


def decided():
    """Cases that random_x509.py found the languages to differ on, or that they both had wrong, with the answer of the
    RFC or of docs/tls.md."""
    cases = [
        ("as it is", "ok", lambda root, ca, server: None),
        # docs/tls.md: serverAuth in every certificate that names its uses, the root too.
        ("a root for clients", "no", lambda root, ca, server: root.put(made.EKU, made.uses(made.CLIENT_AUTH))),
        # RFC 5280, 4.2: a critical extension that cannot be processed refuses; policies are not processed (4.2.1.4).
        ("critical certificatePolicies", "no",
         lambda root, ca, server: server.extensions.append(made.Extension(made.POLICIES, made.seq(), True))),
        # docs/tls.md: unique identifiers, which no CA of the web writes (RFC 5280, 4.1.2.8), refuse.
        ("subjectUniqueID", "no", lambda root, ca, server: server.fields.update(ids=made.tlv(0x82, b"\0"))),
        # docs/tls.md: only the signatures that the client offers (RFC 8446, 4.4.2.2 asks servers to keep to them).
        ("ECDSA with SHA-512", "no", lambda root, ca, server: setattr(server, "algorithm", ("ecdsa", 512))),
        # RFC 4055, 2.1 and 5: implementations must accept the parameters of the hashes and of sha*WithRSAEncryption
        # as NULL or absent.
        ("PSS with hashes without NULL", "ok", rsa_signed("pss", made.seq(made.oid(made.PSS_OID), made.pss_parameters(256, 32, null=b"", mgf_null=b"")))),
        ("sha256WithRSAEncryption without NULL", "ok", rsa_signed("rsa", made.seq(made.oid(made.RSA_OIDS[256])))),
        # docs/tls.md: a name that cannot be read matches nothing; a constraint on its kind refuses the certificate.
        ("an unreadable name beside a good one", "ok", lambda root, ca, server: server.alternatives.append(made.dns("a_b.example.com"))),
        ("an unreadable name under a constraint", "no", constrained_to([made.dns("example.com")], made.dns("a_b.example.com"))),
        # RFC 1034, 3.5 and RFC 1123, 2.1, the syntax of RFC 5280, 4.2.1.6: no hyphen first or last in a label.
        ("a label that ends with a hyphen", "no", named("a-.example.com")),
        # docs/tls.md: one dot at the end of the wanted name is passed over (RFC 6066, 3 sends none).
        ("the wanted name with a dot", "ok", named("a.example.com", "a.example.com.")),
        ("the wanted name with two dots", "no", named("a.example.com", "a.example.com..")),
        # X.690, 11.5, the DER of RFC 5280, 4.1: a value that is the default is left out.
        ("critical written as FALSE", "no", lambda root, ca, server: setattr(server.find(made.SAN), "critical", made.FALSE)),
        ("cA written as FALSE", "no", lambda root, ca, server: server.put(made.BASIC, made.seq(made.FALSE))),
        # X.690, 11.2.2: a BIT STRING of named bits is written without the zeros at its end.
        ("keyUsage with zeros at its end", "no", lambda root, ca, server: server.put(made.KEY_USAGE, made.bits(b"\x80"))),
        # RFC 5280, 4.2.1.9: no pathLenConstraint without cA and keyCertSign.
        ("a path length on a server", "no", lambda root, ca, server: server.put(made.BASIC, made.basic(False, 0), True)),
        # X.690, 8.19.2: a number of an object identifier begins with no byte 0x80.
        ("a use that is no object identifier", "no",
         lambda root, ca, server: server.put(made.EKU, made.seq(made.oid(made.SERVER_AUTH), made.tlv(6, b"\x80\x01")))),
        # RFC 5280, 4.2.1.6 and 4.2.1.10: a GeneralName is one of nine choices, and a directoryName a Name.
        ("a GeneralName of no choice", "no", lambda root, ca, server: server.alternatives.append(made.tlv(0x89, b"x"))),
        ("a subtree that is no Name", "no", constrained_to([], excluded=[made.directory(made.NULL)])),
        # RFC 5280, 4.1.2.2: users should handle serial numbers that are negative or zero.
        ("a negative serial number", "ok", lambda root, ca, server: setattr(server, "serial", -1)),
        # RFC 5280, 4.1.2.5: UTCTime begins in 1950, and GeneralizedTime is for the years from 2050.
        ("notBefore in 1949", "no",
         lambda root, ca, server: setattr(server, "not_before", made.tlv(0x18, b"19491231235959Z"))),
        # RFC 8446, 4.2.8.2 and RFC 5480, 2.2: a key is a point of its curve.
        ("a key that is no point of its curve", "no", off_the_curve),
        # docs/tls.md: RSA keys of 2048 to 4096 bits.
        ("an RSA key of 4096 bits", "ok", rsa_of(4096)),
        ("an RSA key of 4097 bits", "no", rsa_of(4097)),
        # RFC 5280, 6.1: a path holds no certificate twice; a server is not its issuer for having its name and key.
        ("a server with the name and key of its issuer", "ok", like_its_issuer),
        # RFC 5280, 4.1.2.4 and 4.1.2.6: issuer and subject are Names, sets of attributes with a type and a value.
        ("a subject that is no Name", "no", lambda root, ca, server: server.fields.update(subject=made.seq(made.NULL))),
        ("a subject with an empty relative name", "no",
         lambda root, ca, server: server.fields.update(subject=made.seq(made.tlv(0x31)))),
        # RFC 5280, 4.2.1.10: without subjectAltName, constraints on addresses apply to emailAddress in the subject.
        ("an e-mail address in a subject under a constraint", "no", addressed),
    ]
    for name, answer, change in cases:
        yield f"decided, {name}", small(change), answer
    pins = [
        # RFC 5280, 4.1: Extensions is a SEQUENCE SIZE (1..MAX).
        ("an empty list of extensions", "no", lambda root, ca, server: server.fields.update(extensions=made.tlv(0xA3, made.seq()))),
    ]
    for name, answer, change in pins:
        yield f"decided, pinned, {name}", fingerprinted(small(change)), answer


def questions():
    yield from pinned()
    yield from constrained()
    yield from decided()
    cases = [case for case in json.loads(load())["testcases"] if case["validation_kind"] == "SERVER"]
    expected = {case["id"]: "ok" if case["expected_result"] == "SUCCESS" else "no" for case in cases}
    for table, ours in [(STRICTER, "no"), (LAXER, "ok")]:
        for name in table:
            assert expected.get(name, ours) != ours, f"{name} is not a difference from the corpus"
            expected[name] = ours
    left_out = Counter()
    asked = []
    for case in cases:
        rule = next((rule for rule, applies in LEFT_OUT if applies(case)), None)
        if rule:
            left_out[rule] += 1
        else:
            asked.append(case)
    print(f"x509: {len(asked)} of {len(cases)} server cases of x509-limbo asked, {len(STRICTER)} decided more strictly and "
          f"{len(LAXER)} more laxly than there; left out:", file=sys.stderr)
    for rule, count in left_out.items():
        print(f"  {count:4} {rule}", file=sys.stderr)
    for case in asked:
        yield case["id"], question(case), expected[case["id"]]
