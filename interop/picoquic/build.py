"""Builds the program `peer` of docs/endpoint.md on picoquic, on Windows and Linux.

python interop/picoquic/build.py

The first run fetches picoquic and picotls into .tools/picoquic, and on Windows builds OpenSSL with vcpkg,
which takes about 10 minutes. Windows needs the C++ build tools of Visual Studio, Linux a C compiler and
libssl-dev. The versions are fixed here.
"""
import hashlib
import os
import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent.parent))
from toolchain import EXE, MACOS, TOOLS, WINDOWS, alone

SOURCES = {"picoquic": ("https://github.com/private-octopus/picoquic", "216d1e52b379958dc116eb6e7ccca7bbb14a7847"),
           "picotls": ("https://github.com/h2o/picotls", "599baf2fed416f9d2acad15eb99b5489c96492ce")}
VCPKG = ("https://github.com/microsoft/vcpkg", "a602f2aac26f11ab0dad19d1f0e506d6fdfcaaa1")
# OpenSSL does not build below a long path, so this is not in .tools.
VCPKG_HOME = Path(os.environ.get("QUIQED_VCPKG", Path.home() / ".cache/quiqed"))
HOME = TOOLS / "picoquic"
PEER = HOME / f"quiqed-peer-picoquic{EXE}"
# What picotls needs besides OpenSSL, because picoquic always registers its minimal provider too.
PICOTLS = ["lib/picotls.c", "lib/hpke.c", "lib/pembase64.c", "lib/openssl.c", "lib/asn1.c", "lib/ffx.c",
           "lib/minicrypto-pem.c", "lib/uecc.c", "lib/cifra.c", "lib/cifra/x25519.c", "lib/cifra/chacha20.c",
           "lib/cifra/aes128.c", "lib/cifra/aes256.c", "lib/cifra/random.c", "deps/micro-ecc/uECC.c",
           *(f"deps/cifra/src/{name}.c" for name in ["aes", "blockwise", "chacha20", "chash", "curve25519", "drbg",
                                                     "gcm", "gf128", "hmac", "modes", "poly1305", "sha256", "sha512"])]
INCLUDES = ["picoquic/picoquic", "picotls/include", "picotls/deps/cifra/src/ext", "picotls/deps/cifra/src",
            "picotls/deps/micro-ecc"]


def run(*command, cwd=None):
    done = subprocess.run([str(c) for c in command], cwd=cwd, capture_output=True, encoding="utf-8", errors="replace")
    if done.returncode:
        raise RuntimeError(f"{command[0]} failed\n{done.stdout[-3000:]}{done.stderr[-3000:]}")
    return done.stdout


def fetch(folder, address, commit):
    """The sources at exactly this commit."""
    # Again each time, which does no harm, and with no remote to add: whatever was interrupted is made up for.
    run("git", "init", "--quiet", folder)
    if subprocess.run(["git", "rev-parse", "--verify", "--quiet", "HEAD"], cwd=folder,
                      capture_output=True, text=True).stdout.strip() != commit:
        run("git", "fetch", "--quiet", "--depth", "1", address, commit, cwd=folder)
        run("git", "checkout", "--quiet", commit, cwd=folder)


def openssl():
    """The folder with include/ and lib/ of OpenSSL, built with vcpkg."""
    vcpkg = VCPKG_HOME / "vcpkg"
    installed = vcpkg / "installed/x64-windows-static-md"
    with alone("openssl", VCPKG_HOME):
        # The commit of vcpkg whose OpenSSL was installed to the end.
        stamp = VCPKG_HOME / "openssl-installed"
        if not (installed / "lib/libcrypto.lib").exists() or not stamp.exists() or stamp.read_text() != VCPKG[1]:
            stamp.unlink(missing_ok=True)
            fetch(vcpkg, *VCPKG)
            run("cmd", "/c", vcpkg / "bootstrap-vcpkg.bat", "-disableMetrics")
            buildtrees = f"--x-buildtrees-root={VCPKG_HOME / 'bt'}"
            run(vcpkg / "vcpkg.exe", "install", "openssl:x64-windows-static-md", buildtrees)
            # `install` leaves what another commit installed as it is.
            run(vcpkg / "vcpkg.exe", "upgrade", "--no-dry-run", buildtrees)
            stamp.write_text(VCPKG[1])
    return installed


def visual_studio():
    """The environment of the C compiler of Visual Studio."""
    where = Path(os.environ["ProgramFiles(x86)"], "Microsoft Visual Studio/Installer/vswhere.exe")
    found = run(where, "-latest", "-products", "*", "-requires", "Microsoft.VisualStudio.Component.VC.Tools.x86.x64",
                "-property", "installationPath").strip()
    script = Path(found, "VC/Auxiliary/Build/vcvars64.bat")
    # Without an installation the path would be one below the current folder.
    done = found and subprocess.run(f'"{script}" >nul && set', shell=True, capture_output=True, encoding="utf-8", errors="replace")
    if not done or done.returncode:
        raise RuntimeError("the C++ build tools of Visual Studio are missing")
    return dict(line.split("=", 1) for line in done.stdout.splitlines() if "=" in line)


def sources():
    listed = re.search(r"set\(PICOQUIC_LIBRARY_FILES(.*?)\)", (HOME / "picoquic/CMakeLists.txt").read_text(), re.S)
    return [HOME / "picoquic" / name for name in listed[1].split()] + [HOME / "picotls" / name for name in PICOTLS]


def cl(environment, folder, arguments):
    """Runs the compiler of Visual Studio. The arguments are too long for a command line."""
    response = folder / "cl.rsp"
    response.write_text("\n".join(f'"{argument}"' for argument in arguments))
    compiler = next(Path(path, "cl.exe") for name, value in environment.items() if name.upper() == "PATH"
                    for path in value.split(os.pathsep) if Path(path, "cl.exe").exists())
    done = subprocess.run([str(compiler), f"@{response}"], env=environment, capture_output=True, encoding="utf-8",
                          errors="replace")
    if done.returncode:
        raise RuntimeError(f"cl failed\n{done.stdout[-3000:]}{done.stderr[-3000:]}")


def compile_(files, program):
    includes = [HOME / name for name in INCLUDES]
    if not WINDOWS:
        run("cc", "-O2", "-DNDEBUG", "-D_GNU_SOURCE", "-pthread", *(f"-I{i}" for i in includes), *files, "-lcrypto",
            "-o", program)
        return
    ssl = openssl()
    environment = visual_studio()
    includes.append(ssl / "include")
    # Both libraries have a wincompat.h, so each has to find its own first.
    theirs = HOME / "picotls/picotlsvs/picotls"
    flags = ["/nologo", "/c", "/O2", "/MD", "/MP", "/w", "/DNDEBUG", "/DWIN32", "/D_WINDOWS", "/D_WINDOWS64"]
    # Several files have the same name, so those of each folder get their own folder of objects.
    groups = {}
    for file in [*files, HOME / "picotls/picotlsvs/picotls/wintimeofday.c"]:
        groups.setdefault(file.parent, []).append(file)
    objects = []
    for number, group in enumerate(groups.values()):
        out = HOME / "obj" / str(number)
        out.mkdir(parents=True, exist_ok=True)
        first = [theirs, *includes] if group[0].is_relative_to(HOME / "picotls") else [*includes, theirs]
        cl(environment, out, [*flags, *(f"/I{i}" for i in first), f"/Fo{out}/", *group])
        objects += [out / f"{file.stem}.obj" for file in group]
    cl(environment, HOME / "obj", ["/nologo", "/MD", f"/Fe{program}", *objects, ssl / "lib/libcrypto.lib",
                                   "ws2_32.lib", "crypt32.lib", "advapi32.lib", "user32.lib", "bcrypt.lib"])


def build():
    """The path of the program, made again only if something that decides it changed."""
    if MACOS:
        raise RuntimeError("the program on picoquic is built on Windows and Linux only")
    with alone("picoquic-build", HOME):
        key = hashlib.sha256((HERE / "peer.c").read_bytes() + Path(__file__).read_bytes()).hexdigest()
        stamp = HOME / "built"
        if PEER.exists() and stamp.exists() and stamp.read_text() == key:
            return PEER
        HOME.mkdir(parents=True, exist_ok=True)
        for name, (address, commit) in SOURCES.items():
            fetch(HOME / name, address, commit)
        run("git", "submodule", "update", "--quiet", "--init", "--depth", "1", cwd=HOME / "picotls")
        compile_([HERE / "peer.c", *sources()], PEER)
        stamp.write_text(key)
    return PEER


if __name__ == "__main__":
    print(build())
