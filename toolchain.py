"""Paths and settings shared by the check scripts."""
import contextlib
import os
import subprocess
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
TOOLS = Path(os.environ.get("QUIC_TOOLS", ROOT / ".tools"))  # shared by several checkouts
RATTLE = TOOLS / "rattle-x86_64-windows"
LIBS = "core,os,access,heap,global,alloc,std"
WORK = ROOT / ".work"


def blood_cache(folder):
    """Environment for a build that starts without anything built. Fetched packages stay in their usual place."""
    packages = os.environ.get("BLOOD_PKG_CACHE") or Path(os.environ["LOCALAPPDATA"], "blood/cache/v1/pkgs")
    return dict(os.environ, BLOOD_CACHE_DIR=str(folder), BLOOD_PKG_CACHE=str(packages))


@contextlib.contextmanager
def alone(name):
    """Waits until no other process is in a block with this name. The system lets go of the file when a process dies."""
    import msvcrt
    WORK.mkdir(exist_ok=True)
    with open(WORK / f"{name}.lock", "a") as file:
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
        return subprocess.run([str(TOOLS / "bin/blood.exe"), "build", entry, "--release", "-o", str(exe)], cwd=root / "blood",
                              capture_output=True, encoding="utf-8", errors="replace")


def copy_for_rustc(source, folder, mutation=None):
    """Copies the Rattle files below `source` as .rs files. What stable rustc does not have, such as vectors,
    is written another way in `for_rustc`. `mutation` is a file, and what to replace in it by what."""
    for path in source.rglob("*.rt"):
        name = path.relative_to(source)
        own = (source / "for_rustc" / name).with_suffix(".rs")
        text = (own if own.exists() else path).read_text(encoding="utf-8").replace("#![dialect(Rust)]", "", 1)
        if mutation and name.as_posix() == mutation[0]:
            text = text.replace(mutation[1], mutation[2])
        copy = (folder / name).with_suffix(".rs")
        copy.parent.mkdir(parents=True, exist_ok=True)
        copy.write_text(text, encoding="utf-8")
