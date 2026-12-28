"""Downloads the certificate chains of x509-limbo (C2SP) into .tools/x509-limbo."""
import hashlib
import sys
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from toolchain import TOOLS

REVISION = "815c1fbd1e84768bfb7d4b830f358a3e234a0901"
SHA256 = "5251fb2c621b3d3e46fb2ed618ee4a93097751479eb2d234306d487d99fac540"
PATH = TOOLS / "x509-limbo" / "limbo.json"


def load():
    """The bytes of the file, which must be the expected ones."""
    data = PATH.read_bytes()
    if hashlib.sha256(data).hexdigest() != SHA256:
        sys.exit(f"{PATH} is not the expected file")
    return data


if __name__ == "__main__":
    if not PATH.exists():
        url = f"https://raw.githubusercontent.com/C2SP/x509-limbo/{REVISION}/limbo.json"
        with urllib.request.urlopen(url, timeout=120) as answer:
            data = answer.read()
        PATH.parent.mkdir(parents=True, exist_ok=True)
        PATH.write_bytes(data)
    load()
