"""Paths and settings shared by the check scripts."""
import contextlib
import os
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
TOOLS = Path(os.environ.get("QUIC_TOOLS", ROOT / ".tools"))  # shared by several checkouts
WINDOWS = sys.platform == "win32"
MACOS = sys.platform == "darwin"
RATTLE = TOOLS / "rattle-x86_64-windows"
# Before the source, the program to make and -O3. On Linux and macOS rustc builds the Rattle sources.
RATTLE_BUILD = [str(RATTLE / "build.cmd")] if WINDOWS else [sys.executable, str(ROOT / "rattle/rustc.py")]
EXE = ".exe" if WINDOWS else ""
BLOOD = TOOLS / "bin" / f"blood{EXE}"
# setup.sh links the Unix release here for proof/antt-project.json.
ANTT = TOOLS / "antt-x86_64-windows" / f"antt{EXE}"
# The checkout that setup.sh builds. Lyren has no compiler that runs on Windows.
LYREN = TOOLS / "lyren"
LIBS = "core,os,access,heap,global,alloc,std"
WORK = ROOT / ".work"
if not WINDOWS:
    # What setup.sh had to install. The openssl of macOS is LibreSSL, which has no Ed25519.
    os.environ["PATH"] = os.pathsep.join([str(TOOLS / "rust/bin"), str(TOOLS / "openssl/bin"), os.environ["PATH"]])


def blood_cache(folder):
    """Environment for a build that starts without anything built. Fetched packages stay in their usual place."""
    usual = Path.home() / ".cache/blood" if not WINDOWS else Path(os.environ["LOCALAPPDATA"], "blood/cache")
    packages = os.environ.get("BLOOD_PKG_CACHE") or usual / "v1/pkgs"
    return dict(os.environ, BLOOD_CACHE_DIR=str(folder), BLOOD_PKG_CACHE=str(packages))


@contextlib.contextmanager
def alone(name, folder=WORK):
    """Waits until no other process is in a block with this name. The system lets go of the file when a process dies.
    The file of the lock is in `folder`: what checkouts share has to be locked where it is."""
    folder.mkdir(parents=True, exist_ok=True)
    with open(folder / f"{name}.lock", "a") as file:
        if not WINDOWS:
            import fcntl
            fcntl.flock(file, fcntl.LOCK_EX)
            yield
            return
        import msvcrt
        while True:
            try:
                file.seek(0)
                msvcrt.locking(file.fileno(), msvcrt.LK_NBLCK, 1)
                break
            except OSError:
                time.sleep(0.05)
        try:
            yield
        finally:
            file.seek(0)
            msvcrt.locking(file.fileno(), msvcrt.LK_UNLCK, 1)


def build_blood(entry, exe, root=ROOT):
    """Builds a program of the Blood library, optimized. Of two builds at the same time Blood gives up the older one."""
    with alone("blood-build"):
        return subprocess.run([str(BLOOD), "build", entry, "--release", "-o", str(exe)], cwd=root / "blood",
                              capture_output=True, encoding="utf-8", errors="replace")


def lyren():
    """The command of Lyren. Its build writes down where it is."""
    try:
        return (LYREN / ".work/boot-path").read_text(encoding="utf-8").strip()
    except FileNotFoundError:
        sys.exit("Lyren is not installed: run ./setup.sh")


def copy_for_rustc(source, folder, mutation=None):
    """Copies the Rattle files below `source` as .rs files. What stable rustc does not have, such as vectors,
    is written another way in `for_rustc`, and on Linux and macOS what calls Windows in `for_unix`. `mutation` is a file,
    and what to replace in it by what."""
    overrides = ["for_rustc"]
    if not WINDOWS:
        overrides.append("for_unix")
    if MACOS:  # Older revisions built by bench.py.
        overrides.append("for_macos")
    for path in source.rglob("*.rt"):
        name = path.relative_to(source)
        owns = [(source / folder_ / name).with_suffix(".rs") for folder_ in overrides]
        text = next((own for own in owns if own.exists()), path).read_text(encoding="utf-8").replace("#![dialect(Rust)]", "", 1)
        if mutation and name.as_posix() == mutation[0]:
            text = text.replace(mutation[1], mutation[2])
        copy = (folder / name).with_suffix(".rs")
        copy.parent.mkdir(parents=True, exist_ok=True)
        copy.write_text(text, encoding="utf-8")
