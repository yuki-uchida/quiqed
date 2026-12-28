"""Made spec/chains/*.der: chains under a CA that is constrained as the CA/Browser Forum asks.

python spec/make_chains.py makes new ones with openssl (in PATH) and prints what `openssl verify` says about each, for
the table in spec/x509.py. The time to ask at is printed as well.
"""
import subprocess
import tempfile
import time
from pathlib import Path

OUT = Path(__file__).parent / "chains"
CA = "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\n"
LEAF = "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n"
ALL_IP = "permitted;IP:0.0.0.0/0.0.0.0,permitted;IP:0:0:0:0:0:0:0:0/0:0:0:0:0:0:0:0"
AUTHORITIES = {
    # Baseline Requirements, 7.1.2.5.2. x509-limbo has no such chain that is valid.
    "directory": f"permitted;DNS:example.com,{ALL_IP},permitted;dirName:tree\n[tree]\nO=Example",
}
# File, CA, subject, name, more names
LEAVES = [
    ("inside", "directory", "/O=Example/CN=server", "a.example.com", ""),
    ("outside", "directory", "/O=Other/CN=server", "a.example.com", ""),
    ("other-order", "directory", "/CN=server/O=Example", "a.example.com", ""),
    ("second-inside", "directory", "/O=Example/CN=server", "a.example.com", ",dirName:more\n[more]\nO=Example\nCN=more"),
    ("second-outside", "directory", "/O=Example/CN=server", "a.example.com", ",dirName:more\n[more]\nO=Other"),
]


def main():
    OUT.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory() as folder:
        folder = Path(folder)

        def openssl(*arguments, check=True):
            done = subprocess.run(["openssl", *arguments], cwd=folder, capture_output=True, text=True)
            if check and done.returncode:
                raise SystemExit(done.stderr)
            return done.returncode

        def certificate(name, subject, issuer, extensions):
            openssl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", f"{name}.key")
            (folder / "request").write_text("[req]\ndistinguished_name=d\n[d]\n")
            openssl("req", "-config", "request", "-new", "-key", f"{name}.key", "-subj", subject, "-out", f"{name}.csr")
            (folder / "extensions").write_text(extensions)
            signer = ["-signkey", f"{name}.key"] if issuer is None else ["-CA", f"{issuer}.pem", "-CAkey", f"{issuer}.key"]
            openssl("x509", "-req", "-in", f"{name}.csr", *signer, "-days", "30", "-extfile", "extensions", "-out", f"{name}.pem")
            openssl("x509", "-in", f"{name}.pem", "-outform", "DER", "-out", str(OUT / f"{name}.der"))

        certificate("root", "/CN=root", None, CA)
        for name, constraints in AUTHORITIES.items():
            certificate(f"ca-{name}", f"/O=Example/CN=ca-{name}", "root", f"{CA}nameConstraints=critical,{constraints}")
        for name, issuer, subject, dns, more in LEAVES:
            certificate(name, subject, f"ca-{issuer}", f"{LEAF}subjectAltName=DNS:{dns}{more}")
        now = int(time.time()) + 3600
        print("time", now)
        for name, issuer, _, dns, _ in LEAVES:
            failed = openssl("verify", "-attime", str(now), "-purpose", "sslserver", "-verify_hostname", dns, "-CAfile",
                             "root.pem", "-untrusted", f"ca-{issuer}.pem", f"{name}.pem", check=False)
            print(f'("{name}", "ca-{issuer}", "{dns}", "{"no" if failed else "ok"}"),')


if __name__ == "__main__":
    main()
