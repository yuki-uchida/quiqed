"""ML-KEM-768 after FIPS 203, as far as the peer of handshake.py needs it: keys and encapsulation.

It works out both sides from their random bytes, so nothing is ever decapsulated.
`python spec/fips203.py` compares it with the vectors that the group `mlkem` asks about.
"""
import hashlib
import json
from functools import lru_cache

Q, K = 3329, 3
# 17 to the power of the seven bits of i in reverse order (FIPS 203, 4.3).
ZETAS = [pow(17, int(f"{i:07b}"[::-1], 2), Q) for i in range(128)]


def ntt(f):
    """Algorithm 9."""
    f, i, length = list(f), 1, 128
    while length >= 2:
        for start in range(0, 256, 2 * length):
            zeta, i = ZETAS[i], i + 1
            for j in range(start, start + length):
                t = zeta * f[j + length] % Q
                f[j], f[j + length] = (f[j] + t) % Q, (f[j] - t) % Q
        length //= 2
    return f


def inverse_ntt(f):
    """Algorithm 10."""
    f, i, length = list(f), 127, 2
    while length <= 128:
        for start in range(0, 256, 2 * length):
            zeta, i = ZETAS[i], i - 1
            for j in range(start, start + length):
                t = f[j]
                f[j], f[j + length] = (t + f[j + length]) % Q, zeta * (f[j + length] - t) % Q
        length *= 2
    return [x * 3303 % Q for x in f]


def product(rows, columns):
    """The sum of the products of two vectors of NTT polynomials (algorithms 11 and 12)."""
    out = [0] * 256
    for a, b in zip(rows, columns):
        for i in range(128):
            gamma = ZETAS[i] * ZETAS[i] % Q * 17 % Q
            x, y, z, w = a[2 * i], a[2 * i + 1], b[2 * i], b[2 * i + 1]
            out[2 * i] = (out[2 * i] + x * z + y * w % Q * gamma) % Q
            out[2 * i + 1] = (out[2 * i + 1] + x * w + y * z) % Q
    return out


def uniform(seed):
    """Algorithm 7; 1008 bytes are more than the rejection ever needs in practice."""
    stream, out = hashlib.shake_128(seed).digest(1008), []
    for at in range(0, len(stream), 3):
        a, b, c = stream[at:at + 3]
        out += [d for d in (a + 256 * (b % 16), b // 16 + 16 * c) if d < Q]
    return out[:256]


def small(seed, number):
    """Algorithm 8 with eta 2, which is both eta_1 and eta_2 of ML-KEM-768."""
    stream = int.from_bytes(hashlib.shake_256(seed + bytes([number])).digest(128), "little")
    bit = lambda i: stream >> i & 1
    return [(bit(4 * i) + bit(4 * i + 1) - bit(4 * i + 2) - bit(4 * i + 3)) % Q for i in range(256)]


def encode(f, d):
    return sum(x << d * i for i, x in enumerate(f)).to_bytes(32 * d, "little")


def decode(data, d):
    number = int.from_bytes(data, "little")
    return [(number >> d * i & (1 << d) - 1) % Q for i in range(256)]


def compress(f, d):
    return [((x << d) + Q // 2) // Q % (1 << d) for x in f]


def plus(*polynomials):
    return [sum(column) % Q for column in zip(*polynomials)]


def matrix(rho):
    """A[i][j] of the NTT of the public matrix."""
    return [[uniform(rho + bytes([j, i])) for j in range(K)] for i in range(K)]


@lru_cache(None)
def public_key(d, z):
    """The encapsulation key of the seed (algorithms 13 and 16); z is only for decapsulation."""
    seed = hashlib.sha3_512(d + bytes([K])).digest()
    rho, sigma = seed[:32], seed[32:]
    s = [ntt(small(sigma, i)) for i in range(K)]
    e = [ntt(small(sigma, K + i)) for i in range(K)]
    t = [plus(product(row, s), e[i]) for i, row in enumerate(matrix(rho))]
    return b"".join(encode(f, 12) for f in t) + rho


@lru_cache(None)
def encapsulate(key, message):
    """(shared secret, ciphertext) from the 32 random bytes (algorithms 14 and 17)."""
    both = hashlib.sha3_512(message + hashlib.sha3_256(key).digest()).digest()
    t = [decode(key[384 * i:384 * (i + 1)], 12) for i in range(K)]
    a = matrix(key[384 * K:])
    y = [ntt(small(both[32:], i)) for i in range(K)]
    u = [plus(inverse_ntt(product([a[j][i] for j in range(K)], y)), small(both[32:], K + i)) for i in range(K)]
    mu = [bit * ((Q + 1) // 2) for bit in decode(message, 1)]
    v = plus(inverse_ntt(product(t, y)), small(both[32:], 2 * K), mu)
    return both[:32], b"".join(encode(compress(f, 10), 10) for f in u) + encode(compress(v, 4), 4)


if __name__ == "__main__":
    import sys
    from pathlib import Path

    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from toolchain import TOOLS

    def vectors(name):
        file = json.loads((TOOLS / "wycheproof" / f"{name}_test.json").read_text(encoding="utf-8"))
        return [test for group in file["testGroups"] for test in group["tests"]]

    keys = vectors("mlkem_768_keygen_seed")
    for test in keys:
        seed = bytes.fromhex(test["seed"])
        assert public_key(seed[:32], seed[32:]).hex() == test["ek"], f"keygen {test['tcId']}"
    encapsulations = [test for test in vectors("mlkem_768_encaps") if test["result"] == "valid"]
    for test in encapsulations:
        secret, ciphertext = encapsulate(bytes.fromhex(test["ek"]), bytes.fromhex(test["m"]))
        assert (ciphertext.hex(), secret.hex()) == (test["c"], test["K"]), f"encaps {test['tcId']}"
    print(f"ML-KEM-768: {len(keys)} keys and {len(encapsulations)} encapsulations as in the vectors")
