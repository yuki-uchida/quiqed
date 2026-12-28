"""Downloads the Wycheproof test vectors that the tests read into .tools/wycheproof."""
import concurrent.futures
import hashlib
import sys
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from toolchain import TOOLS

REVISION = "cb2308fa39a7451e03405ef4796d62dc9924d82d"
SHA256 = "bc5c41bdd5c7ba38853ba6ca9f2b49be1f800cb061b1d0bb0d6daa5d1e804b8d"
NAMES = """
aes_cbc_pkcs5 aes_gcm chacha20_poly1305
hmac_sha256 hmac_sha384 hmac_sha512 hkdf_sha256 hkdf_sha384 hkdf_sha512
x25519 ed25519 ecdh_secp256r1_ecpoint ecdh_secp384r1_ecpoint ecdh_secp521r1_ecpoint
ecdsa_secp256r1_sha256 ecdsa_secp256r1_sha256_p1363 ecdsa_secp256r1_sha512
ecdsa_secp384r1_sha256 ecdsa_secp384r1_sha384 ecdsa_secp384r1_sha384_p1363 ecdsa_secp384r1_sha512
ecdsa_secp521r1_sha512 ecdsa_secp521r1_sha512_p1363
mlkem_768 mlkem_768_encaps mlkem_768_keygen_seed
mlkem_1024 mlkem_1024_encaps mlkem_1024_keygen_seed
mldsa_44_verify mldsa_65_verify mldsa_87_verify
rsa_signature_2048_sha256 rsa_signature_2048_sha384 rsa_signature_2048_sha512
rsa_signature_3072_sha256 rsa_signature_3072_sha384 rsa_signature_3072_sha512
rsa_signature_4096_sha256 rsa_signature_4096_sha384 rsa_signature_4096_sha512
rsa_pss_2048_sha256_mgf1_32 rsa_pss_2048_sha384_mgf1_48 rsa_pss_3072_sha256_mgf1_32
rsa_pss_4096_sha256_mgf1_32 rsa_pss_4096_sha384_mgf1_48 rsa_pss_4096_sha512_mgf1_64
rsa_pkcs1_2048_sig_gen rsa_pkcs1_3072_sig_gen rsa_pkcs1_4096_sig_gen
""".split()


def get(name):
    path = TOOLS / "wycheproof" / f"{name}_test.json"
    if not path.exists():
        url = f"https://raw.githubusercontent.com/C2SP/wycheproof/{REVISION}/testvectors_v1/{path.name}"
        with urllib.request.urlopen(url, timeout=60) as answer:
            path.write_bytes(answer.read())
    return path.read_bytes()


(TOOLS / "wycheproof").mkdir(parents=True, exist_ok=True)
with concurrent.futures.ThreadPoolExecutor(8) as pool:
    files = pool.map(get, sorted(NAMES))
if hashlib.sha256(b"".join(files)).hexdigest() != SHA256:
    sys.exit("the files in .tools/wycheproof are not the expected ones")
