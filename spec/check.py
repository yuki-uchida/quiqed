"""Asks the programs of the languages the questions of spec/README.md.

python spec/check.py [rattle] [blood] [--only GROUP,...]     compare with the answers of the specifications
python spec/check.py rattle blood lyren --only numbers       the same with Lyren, which has only this group so far
python spec/check.py rattle blood --random COUNT [--seed N]  compare the languages with each other
python spec/check.py rattle blood --random-x509 COUNT [--seed N]  compare them on certificate chains
python spec/check.py rattle blood --random-handshake COUNT [--seed N]  compare them on changed handshakes
"""
import argparse
import json
import os
import random
import re
import subprocess
import sys
import tempfile
from collections import Counter
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
from pathlib import Path
from threading import Timer

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import handshake
import random_x509
import tls
import x509
from toolchain import RATTLE_BUILD, TOOLS, WORK, build_blood, lyren

HASHES = {"SHA-256": "sha256", "SHA-384": "sha384", "SHA-512": "sha512"}
GROUPS = {"tls": tls.questions, "x509": x509.questions, "handshake": handshake.questions}
TIMEOUT = 600  # A program that hangs must not hang the check.


def group(function):
    GROUPS[function.__name__] = function
    return function


def vectors(name):
    file = json.loads((TOOLS / "wycheproof" / f"{name}_test.json").read_text(encoding="utf-8"))
    for tests in file["testGroups"]:
        for test in tests["tests"]:
            yield tests, test, f"{name} {test['tcId']}"


def number(text):
    """A number in hex without the zeros in front."""
    text = text.lstrip("0")
    return "0" * (len(text) % 2) + text


def answer(value, good=True):
    return (value or "-") if good else "no"


def wrong_lengths(kind, *arguments):
    """Each argument in brackets a byte longer, a byte shorter and empty, which is refused."""
    for i, argument in enumerate(arguments):
        if isinstance(argument, list):
            for wrong in [argument[0] + "00", argument[0][2:], ""]:
                words = [word[0] if isinstance(word, list) else word for word in arguments]
                words[i] = wrong
                yield f"{kind}, argument {i + 1} of {len(wrong) // 2} bytes", (kind, *words), "no"


# Every group yields (name, question, answer).

@group
def hash():
    # FIPS 180-4, examples of NIST.
    for alg, empty, abc in [
        ("sha256", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
         "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
        ("sha384", "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b",
         "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"),
        ("sha512", "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e",
         "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"),
    ]:
        yield f"{alg} of nothing", ("hash", alg, "-"), empty
        yield f"{alg} of abc", ("hash", alg, "616263"), abc
    for alg in ["sha256", "sha384", "sha512"]:
        for _, test, name in vectors(f"hmac_{alg}"):
            if test["result"] == "valid" and len(test["tag"]) == 2 * int(alg[3:]) // 8:
                yield name, ("hmac", alg, test["key"], test["msg"]), test["tag"]
        for _, test, name in vectors(f"hkdf_{alg}"):
            yield name, ("hkdf", alg, test["ikm"], test["salt"], test["info"], test["size"]), answer(test["okm"], test["result"] == "valid")


@group
def aead():
    real = {}  # A vector that opens, for each cipher.
    for file in ["aes_gcm", "chacha20_poly1305"]:
        for tests, test, name in vectors(file):
            alg = "chacha20poly1305" if file[0] == "c" else f"aes{tests['keySize']}gcm"
            if (tests["ivSize"], tests["tagSize"]) != (96, 128) or alg == "aes192gcm":
                continue  # TLS has nothing else
            valid, common = test["result"] == "valid", (alg, test["key"], test["iv"], test["aad"])
            yield f"{name} open", ("open", *common, test["ct"] + test["tag"]), answer(test["msg"], valid)
            if valid:
                yield f"{name} seal", ("seal", *common, test["msg"]), test["ct"] + test["tag"]
                if test["msg"]:
                    real.setdefault(alg, ([test["key"]], [test["iv"]], test["aad"], test["ct"] + test["tag"]))
    # RFC 9001, A.2, A.3 and A.5.
    yield "client Initial", ("mask", "aes128", "9f50449e04a0e810283a1e9933adedd2", "d1b1c98dd7689fb8ec11d242b123dc9b"), "437b9aec36"
    yield "server Initial", ("mask", "aes128", "c206b8d9b9f0f37644430b490eeaa314", "2cd0991cd25b0aac406a5816b6394100"), "2ec0d8356a"
    yield "ChaCha20", ("mask", "chacha20", "25a282b9e82f06f21f488917a4fc8f1b73573685608597d0efcb076b0ab7a7a4", "5e5cd55c41f69080575d7999c25a5bfb"), "aefefe7d03"
    # FIPS 197, C.3.
    yield "AES-256", ("mask", "aes256", "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", "00112233445566778899aabbccddeeff"), "8ea2b7ca51"
    for cipher in ["aes128gcm", "aes256gcm", "chacha20poly1305"]:
        for kind in ["seal", "open"]:
            yield from wrong_lengths(kind, cipher, *real[cipher])
    for cipher, size in [("aes128", 16), ("aes256", 32), ("chacha20", 32)]:
        yield from wrong_lengths("mask", cipher, ["11" * size], ["22" * 16])


@group
def curve():
    for _, test, name in vectors("x25519"):
        # RFC 8446 forbids the secret zero, which the vectors call acceptable.
        yield name, ("x25519", test["private"], test["public"]), answer(test["shared"], test["shared"].strip("0"))
    # RFC 7748, 6.1.
    yield "RFC 7748", ("x25519-public", "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"), (
        "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
    for tests, test, name in vectors("ed25519"):
        if test["result"] != "acceptable":
            yield name, ("ed25519-verify", tests["publicKey"]["pk"], test["msg"], test["sig"]), answer("ok", test["result"] == "valid")
    # RFC 8032, 7.1.
    yield "RFC 8032", ("ed25519-sign", "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60", "-"), (
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
    for curve, name_ in [("p256", "secp256r1"), ("p384", "secp384r1")]:
        size = int(curve[1:]) // 4
        for _, test, name in vectors(f"ecdh_{name_}_ecpoint"):
            # Compressed keys are acceptable, but TLS 1.3 forbids them.
            private = test["private"].lstrip("0").rjust(size, "0")
            yield name, ("ecdh", curve, private, test["public"]), answer(test["shared"], test["result"] == "valid")
        for tests, test, name in vectors(f"ecdsa_{name_}_sha{curve[1:]}_p1363"):
            yield name, ("ecdsa-verify", curve, f"sha{curve[1:]}", tests["publicKey"]["uncompressed"], test["msg"], test["sig"]), (
                answer("ok", test["result"] == "valid"))
    key = "09" * 32
    yield from wrong_lengths("x25519-public", [key])
    yield from wrong_lengths("x25519", [key], [key])
    yield from wrong_lengths("ed25519-sign", [key], "00")
    # RFC 8032, 7.1, test 1.
    yield from wrong_lengths(
        "ed25519-verify", ["d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"], "",
        ["e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"])


@group
def rsa():
    pss = ["2048_sha256_mgf1_32", "2048_sha384_mgf1_48", "3072_sha256_mgf1_32", "4096_sha256_mgf1_32", "4096_sha384_mgf1_48", "4096_sha512_mgf1_64"]
    for kind, names in [("pkcs1", [f"rsa_signature_{size}_sha{bits}" for size in [2048, 3072, 4096] for bits in [256, 384, 512]]),
                        ("pss", [f"rsa_pss_{name}" for name in pss])]:
        for tests, test, name in (vector for file in names for vector in vectors(file)):
            key = [number(tests["publicKey"][part]) for part in ["modulus", "publicExponent"]]
            # Acceptable is a header without its NULL, which RFC 8017 does not allow.
            yield name, (f"rsa-{kind}-verify", HASHES[tests["sha"]], *key, test["msg"], test["sig"]), answer("ok", test["result"] == "valid")


@group
def mlkem():
    for _, test, name in vectors("mlkem_768_keygen_seed"):
        yield name, ("mlkem768-public", test["seed"]), test["ek"]
    for _, test, name in vectors("mlkem_768_encaps"):
        yield name, ("mlkem768-encaps", test["ek"], test["m"]), answer(test["c"] + test["K"], test["result"] == "valid")
    for _, test, name in vectors("mlkem_768"):
        if len(test["seed"]) == 128:
            yield name, ("mlkem768-decaps", test["seed"], test["c"]), answer(test["K"], test["result"] == "valid")
    yield from wrong_lengths("mlkem768-public", ["11" * 64])
    public = next(test["ek"] for _, test, _ in vectors("mlkem_768_encaps") if test["result"] == "valid")
    yield from wrong_lengths("mlkem768-encaps", [public], ["22" * 32])
    yield from wrong_lengths("mlkem768-decaps", ["11" * 64], ["33" * 1088])


@group
def numbers():
    """Variable-length integers and packet numbers. Here Python calculates the answers, in another way than the RFC does it."""
    limit = 2 ** 62
    r = random.Random(1)
    some = lambda: r.getrandbits(r.choice([6, 8, 14, 16, 24, 30, 32, 48, 62]))

    def varint(n, size):
        return (n + ({1: 0, 2: 1, 4: 2, 8: 3}[size] << 8 * size - 2)).to_bytes(size, "big").hex()

    edges = {n + d for bits in [0, 6, 14, 30, 62] for n in [2 ** bits] for d in [-1, 0, 1]}
    for n in sorted(edges) + [2 ** 64 - 1] + [some() for _ in range(1000)]:
        sizes = [size for size in [1, 2, 4, 8] if n < 2 ** (8 * size - 2)]
        yield f"write {n}", ("varint-write", n), varint(n, sizes[0]) if sizes else "no"
        for size in sizes:
            # The bytes behind the number are not part of it, and every byte of it has to be there.
            yield f"read {n} from {size} bytes", ("varint-read", varint(n, size) + "ff" * r.randrange(3)), f"{n} {size}"
            yield f"read {n} without its end", ("varint-read", varint(n, size)[:2 * r.randrange(size)]), "no"
    # RFC 9000, A.1.
    for data, n in [("c2197c5eff14e88c", 151288809941952652), ("9d7f3e7d", 494878333), ("7bbd", 15293), ("25", 37), ("4025", 37)]:
        yield "RFC 9000, A.1", ("varint-read", data), f"{n} {len(data) // 2}"

    def window(pn, acked):
        """17.1: the packet number has a window of more than twice the distance to the acknowledged one. A.2 is content
        with exactly twice, so these distances are left out."""
        distance = pn - acked if acked is not None else pn + 1
        return next((size for size in [1, 2, 3, 4] if 256 ** size > 2 * distance), None)

    ties = [256 ** size // 2 for size in [1, 2, 3, 4]]

    def write(pn, acked):
        size = window(pn, acked) if pn < limit else None
        question = ("pn-write", pn, "-" if acked is None else acked)
        return f"write {pn} after {acked}", question, (pn % 256 ** size).to_bytes(size, "big").hex() if size else "no"

    # RFC 9000, A.2.
    yield "RFC 9000, A.2, 16 bits", ("pn-write", 0xac5c02, 0xabe8b3), "5c02"
    yield "RFC 9000, A.2, 24 bits", ("pn-write", 0xace8fe, 0xabe8b3), "ace8fe"
    for distance in sorted(2 ** bits + d for bits in [0, 7, 8, 15, 16, 23, 24, 31, 32] for d in [-1, 0, 1]):
        if distance and distance not in ties:
            yield write(distance - 1, None)
            for acked in [0, some() % (limit - distance), limit - 1 - distance]:
                yield write(acked + distance, acked)
    yield write(limit, limit - 1)
    yield write(limit, None)
    for _ in range(1000):
        acked = some()
        pn = min(acked + 1 + r.getrandbits(r.choice([6, 8, 16, 24, 32])), limit)
        if pn - acked not in ties:
            yield write(pn, acked)

    def read(largest, data):
        """A.3: of the numbers with these low bytes the nearest to the expected one, and of two the higher one."""
        expected, size = 0 if largest is None else largest + 1, 256 ** len(data)
        low = expected - expected % size + int.from_bytes(data, "big")
        pn = min((pn for pn in [low - size, low, low + size] if 0 <= pn < limit), key=lambda pn: (abs(pn - expected), -pn))
        return f"read {data.hex()} after {largest}", ("pn-read", "-" if largest is None else largest, data.hex()), str(pn)

    # RFC 9000, A.3.
    yield "RFC 9000, A.3", ("pn-read", 0xa82f30ea, "9b32"), str(0xa82f9b32)
    for size in [1, 2, 3, 4]:
        half = 256 ** size // 2
        for largest in [None, 0, half - 2, half - 1, half, 2 * half - 1, 2 * half, some(), limit - 2 * half, limit - half - 1, limit - 2]:
            expected = 0 if largest is None else largest + 1
            for pn in [0, 2 * half - 1, limit - 1, *(expected + d for d in [-half - 1, -half, 1 - half, -1, 0, 1, half - 1, half, half + 1])]:
                yield read(largest, (pn % (2 * half)).to_bytes(size, "big"))
        for _ in range(500):
            yield read(some() % (limit - 1), r.randbytes(size))
    for data in ["-", "0000000000"]:
        yield "no packet number has these bytes", ("pn-read", 0, data), "no"


def random_questions(count, seed):
    """Questions without a published answer; most of them have an answer other than `no`."""
    r = random.Random(seed)
    data = lambda size: bytes(r.getrandbits(8) for _ in range(size)).hex()
    size = lambda: r.choice([0, 1, 15, 16, 17, 55, 56, 63, 64, 65, 111, 112, 127, 128, 129, r.randrange(2000)])
    alg = lambda: r.choice(["sha256", "sha384", "sha512"])
    aeads = {"aes128gcm": 16, "aes256gcm": 32, "chacha20poly1305": 32}
    masks = {"aes128": 16, "aes256": 32, "chacha20": 32}
    curves = {"p256": 32, "p384": 48}

    def sealing():
        name = r.choice(list(aeads))
        return ("seal", name, data(aeads[name]), data(12), data(size() % 64), data(size()))

    def mask():
        name = r.choice(list(masks))
        return ("mask", name, data(masks[name]), data(16))

    def on_curve(kind, *more):
        name = r.choice(list(curves))
        return (kind, name, *(data(curves[name]) if part is None else part() for part in more))

    kinds = [
        (4, lambda: ("hash", alg(), data(size()))),
        (4, lambda: ("hmac", alg(), data(size()), data(size()))),
        (2, lambda: ("hkdf", alg(), data(size()), data(size()), data(size() % 200), r.randrange(1, 300))),
        (8, sealing), (4, mask),
        (1, lambda: ("x25519", data(32), data(32))), (1, lambda: ("x25519-public", data(32))),
        (1, lambda: ("ed25519-sign", data(32), data(size()))),
        (1, lambda: on_curve("ecdh-public", None)),
        (1, lambda: on_curve("ecdsa-sign", alg, None, lambda: data(size()), None)),
        (1, lambda: ("mlkem768-public", data(64))), (1, lambda: ("mlkem768-decaps", data(64), data(1088))),
    ]
    # RFC 8032 leaves these to the implementation, but the languages have to agree.
    for tests, test, name in vectors("ed25519"):
        if test["result"] == "acceptable":
            yield name, ("ed25519-verify", tests["publicKey"]["pk"], test["msg"], test["sig"]), None
    for number_ in range(count):
        question = r.choices([make for _, make in kinds], [weight for weight, _ in kinds])[0]()
        yield f"random {number_}", question, None


class Rattle:
    def build(self, folder):
        exe = folder / "rattle.exe"
        return self.run([*RATTLE_BUILD, "rattle/answer.rt", exe, "-O3"], ROOT), exe

    def run(self, command, folder, **env):
        return subprocess.run([str(part) for part in command], cwd=folder, env=dict(os.environ, **env), capture_output=True,
                              encoding="utf-8", errors="replace")


class Blood(Rattle):
    def build(self, folder):
        exe = folder / "blood.exe"
        # Optimized: the arithmetic of the --dev build is many times slower.
        return build_blood("quiqed.answer.main", exe), exe


class Lyren(Rattle):
    def build(self, folder):
        exe = folder / "lyren.exe"
        return self.run([lyren(), "build", "answer.lyr", "--out", exe], ROOT / "lyren"), exe


LANGUAGES = {"rattle": Rattle(), "blood": Blood(), "lyren": Lyren()}


def line(question):
    return " ".join(str(word) or "-" for word in question)


def ask(exe, questions):
    """The answers, from a few processes at the same time."""
    lines = [line(question) for _, question, _ in questions]
    parts = 6

    def part(number_):
        try:
            done = subprocess.run([str(exe)], input="\n".join(lines[number_::parts]) + "\n", capture_output=True, encoding="utf-8",
                                  timeout=TIMEOUT)
        except subprocess.TimeoutExpired:
            sys.exit(f"{exe.name} gave no answers for {TIMEOUT} seconds")
        answers = done.stdout.split("\n")[:-1]
        if done.returncode or len(answers) != len(lines[number_::parts]):
            stopped = lines[number_::parts][len(answers)] if len(answers) < len(lines[number_::parts]) else ""
            sys.exit(f"{exe.name} stopped with {done.returncode} at: {stopped[:300]}\n{done.stderr[-2000:]}")
        return answers

    answers = [None] * len(lines)
    with ThreadPoolExecutor(parts) as pool:
        for number_, some in enumerate(pool.map(part, range(parts))):
            answers[number_::parts] = some
    return answers


def ask_one(exe, question):
    done = subprocess.run([str(exe)], input=line(question) + "\n", capture_output=True, encoding="utf-8", timeout=TIMEOUT)
    if done.returncode or not done.stdout:
        sys.exit(f"{exe.name} stopped with {done.returncode} at: {line(question)[:300]}\n{done.stderr[-2000:]}")
    return done.stdout.split("\n")[0]


@contextmanager
def asking(language, exe):
    """How to ask one question after the other. The program of Rattle answers each line at once, so that one process
    is enough; that of Blood reads all of them first."""
    if language != "rattle":
        yield lambda question: ask_one(exe, question)
        return
    with subprocess.Popen([str(exe)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, encoding="utf-8") as process:
        watch = Timer(TIMEOUT, process.kill)
        watch.start()

        def ask_next(question):
            try:
                process.stdin.write(line(question) + "\n")
                process.stdin.flush()
                if answer := process.stdout.readline():
                    return answer.rstrip("\n")
            except OSError:
                pass
            sys.exit(f"{exe.name} stopped at: {line(question)[:300]}")

        try:
            yield ask_next
        finally:
            watch.cancel()
            process.kill()


def compare_answers(languages, questions, answers):
    """The handshake questions have to be answered alike, whatever is expected; says whether any was not."""
    first, second = languages
    found = Counter()
    for (name, question, expected), one, other in zip(questions, answers[first], answers[second]):
        if question[0].startswith(("handshake-", "resume-", "early-")):
            found[how := handshake.alike(one, other, expected)] += 1
            if how == "differ" and found[how] <= 8:
                print(f"{name}\n  {first} {' '.join(one.split()[-5:])[:80]}, {second} {' '.join(other.split()[-5:])[:80]}")
    if found:
        print(f"handshake: {found['differ']} answered differently, {found['alert']} refused with another alert where none is named")
    return bool(found["differ"])


def compare_handshakes(programs, count, seed):
    """Asks both languages about changed handshakes and prints where they differ; says whether they did."""
    first, second = programs
    questions = [(description, question, "") for description, question in handshake.random_questions(count, seed)]
    with ThreadPoolExecutor(2) as askers:
        answers = list(askers.map(lambda language: ask(programs[language], questions), programs))
    differences, alerts, states = [], Counter(), Counter()
    for (description, question, _), one, other in zip(questions, *answers):
        states[one.split()[-5] if one != "?" else "?"] += 1
        found = handshake.alike(one, other, "") if one != "?" else "differ"
        if found == "alert":
            alerts[one.split()[-5], other.split()[-5]] += 1
        elif found == "differ":
            differences.append((description, question, one, other))
    kinds = {}
    for case in differences:
        kinds.setdefault((case[0].partition(", ")[2], case[2].split()[-5], case[3].split()[-5]), case)
    for description, question, one, other in list(kinds.values())[:20]:
        print(f"{description}\n  {first} {' '.join(one.split()[-5:])[:60]}, {second} {' '.join(other.split()[-5:])[:60]}")
    if differences:
        path = WORK / f"random-handshake-{seed}.txt"
        path.write_text("".join(f"# {description}\n# {first} {one}\n# {second} {other}\n{line(question)}\n"
                                for description, question, one, other in differences), encoding="utf-8")
        print(f"all {len(differences)}, with their questions: {path}")
    pairs = ", ".join(f"{one}/{other} {times}" for (one, other), times in alerts.most_common())
    print(f"{sum(alerts.values())} refused by both with different alerts ({first}/{second}): {pairs or '-'}")
    print(f"{count} changed handshakes of seed {seed}: {len(differences)} differences, "
          f"{states['done']} done, {states['waiting']} waiting by {first}")
    return bool(differences)


def x509_chain(seed, number):
    description, question, unchanged = random_x509.chain(seed, number)
    return description(), question, unchanged


def compare_chains(programs, count, seed):
    """Asks all languages about random certificate chains and prints where they differ; says whether they did."""
    size = 3000  # Chains in memory at a time.
    accepted, differences, refused = 0, [], []
    first, second = programs
    with ProcessPoolExecutor(min(6, os.cpu_count())) as makers, ThreadPoolExecutor(2) as askers:
        for start in range(0, count, size):
            numbers = range(start, min(start + size, count))
            chains = list(makers.map(x509_chain, [seed] * len(numbers), numbers, chunksize=50))
            questions = [(description, question, None) for description, question, _ in chains]
            answers = list(askers.map(lambda language: ask(programs[language], questions), programs))
            for (description, question, unchanged), one, other in zip(chains, *answers):
                accepted += one == "ok"
                if one != other or one not in ("ok", "no"):
                    differences.append((description, question, one, other))
                elif unchanged and one != "ok":
                    refused.append((description, question, one, other))
    for title, found in [("differ", differences), ("are refused by both though nothing was changed", refused)]:
        # One of each kind: what was changed, whatever the certificate and the numbers.
        kinds = {}
        for case in found:
            kinds.setdefault(re.sub(r"leaf|root|ca\d|\d+", "", case[0].partition("; ")[2]), case)
        for description, question, one, other in list(kinds.values())[:20]:
            print(f"{description}\n  {first} {one}, {second} {other}: {line(question)[:100]}...")
        if found:
            print(f"{len(found)} chains {title}, {len(kinds)} kinds")
    if differences or refused:
        path = WORK / f"random-x509-{seed}.txt"
        path.write_text("".join(f"# {description}\n# {first} {one}, {second} {other}\n{line(question)}\n"
                                for description, question, one, other in differences + refused), encoding="utf-8")
        print(f"all of them, with their questions: {path}")
    print(f"{count} chains of seed {seed}: {len(differences)} differences, {accepted / count:.0%} accepted by {first}")
    return bool(differences or refused)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("languages", nargs="*", choices=[[], *LANGUAGES], default=[])
    parser.add_argument("--only", default=",".join(GROUPS), help="groups: " + ", ".join(GROUPS))
    parser.add_argument("--random", type=int, default=0)
    parser.add_argument("--random-x509", type=int, default=0)
    parser.add_argument("--random-handshake", type=int, default=0)
    parser.add_argument("--seed", type=int, default=1)
    options = parser.parse_args()
    languages = options.languages or ["rattle", "blood"]
    compares = options.random or options.random_x509 or options.random_handshake
    if compares and len(languages) != 2:
        sys.exit("--random, --random-x509 and --random-handshake compare two languages")
    if "lyren" in languages and (compares or options.only != "numbers"):
        sys.exit("lyren has only the questions of --only numbers")
    WORK.mkdir(exist_ok=True)
    failed = False
    with tempfile.TemporaryDirectory(dir=WORK) as folder, ThreadPoolExecutor(2) as pool, ExitStack() as running:
        built = list(pool.map(lambda language: LANGUAGES[language].build(Path(folder)), languages))
        for language, (result, _) in zip(languages, built):
            if result.returncode:
                sys.exit(f"{language} does not build\n{result.stdout[-3000:]}{result.stderr[-3000:]}")
        programs = {language: exe for language, (_, exe) in zip(languages, built)}
        # Some questions of the handshake, and answers to them, are made from what a program writes.
        handshake.ASK = running.enter_context(asking(languages[0], programs[languages[0]]))
        if options.random_x509:
            sys.exit(compare_chains(programs, options.random_x509, options.seed))
        if options.random_handshake:
            sys.exit(compare_handshakes(programs, options.random_handshake, options.seed))
        if options.random:
            questions = list(random_questions(options.random, options.seed))
        else:
            questions = []
            for name in options.only.split(","):
                some = [(f"{name}: {case}", question, expected) for case, question, expected in GROUPS[name]()]
                if not some:
                    sys.exit(f"the group {name} has no questions")
                questions += some
        answers = {language: ask(exe, questions) for language, exe in programs.items()}
        for language in languages:
            wrong = Counter()
            for number_, (name, question, expected) in enumerate(questions):
                expected = answers[languages[0]][number_] if options.random else expected
                got = answers[language][number_]
                if question[0].startswith(("handshake-", "resume-", "early-")) and not options.random:
                    right = handshake.meets(got, expected)
                else:
                    right = got == expected and got != "?"
                if not right:
                    wrong[question[0]] += 1
                    if wrong[question[0]] <= 3:
                        print(f"{language}: {name}\n  {line(question)[:300]}\n  expected {expected[:200]}\n  got      {got[:200]}")
            print(f"{language}: {len(questions) - sum(wrong.values())} of {len(questions)} right" + "".join(f", {kind} {count} wrong" for kind, count in wrong.items()))
            failed |= bool(wrong)
        if len(languages) == 2 and not options.random:
            failed |= compare_answers(languages, questions, answers)
    sys.exit(failed)


if __name__ == "__main__":
    main()
