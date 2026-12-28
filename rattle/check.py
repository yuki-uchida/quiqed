"""Build and run every *_check.rt below rattle/ with Rattle and rustc, in parallel.

python rattle/check.py            every module
python rattle/check.py buffers    only rattle/engine/buffers_check.rt
python rattle/check.py --mutate buffers engine/buffers.rt OLD NEW [FILE OLD NEW]...
                           succeeds when the check notices every single replacement

A check is a program of its own, so `mod` in it starts at its folder. A module that uses only
modules of its folder is checked there, the others by a check next to the folders.
"""
import concurrent.futures
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import toolchain
from toolchain import WORK

RATTLE = toolchain.RATTLE / "build.cmd"
DIALECT = "#![dialect(Rust)]"
SOURCES = {path.relative_to(HERE).as_posix(): path for path in HERE.rglob("*.rt")}
CHECKS = {Path(name).name.removesuffix("_check.rt"): name for name in sorted(SOURCES) if name.endswith("_check.rt")}


def run(command, **kwargs):
    return subprocess.run([str(c) for c in command], capture_output=True, text=True,
                          encoding="utf-8", errors="replace", timeout=120, **kwargs)


def check(module, compiler, mutation=None):
    """Return an error description, or None when the check passed."""
    with tempfile.TemporaryDirectory(dir=WORK) as td:
        exe = Path(td) / "check.exe"
        if compiler == "rattle":
            built = run([RATTLE, SOURCES[CHECKS[module]], exe, "-O3"], cwd=HERE)
        else:
            for name, source in SOURCES.items():
                text = source.read_text(encoding="utf-8").replace(DIALECT, "", 1)
                if mutation and name == mutation[0]:
                    text = text.replace(mutation[1], mutation[2])
                copy = (Path(td) / name).with_suffix(".rs")
                copy.parent.mkdir(parents=True, exist_ok=True)
                copy.write_text(text, encoding="utf-8")
            built = run(["rustc", "--edition=2021", "-Adead_code", "-Copt-level=1", "-Coverflow-checks=on",
                         Path(CHECKS[module]).with_suffix(".rs"), "-o", exe], cwd=td)
        if built.returncode:
            return f"build failed\n{built.stdout[-4000:]}{built.stderr[-4000:]}"
        try:
            result = run([exe])
        except subprocess.TimeoutExpired:
            return "timeout"
        if result.returncode or f"{module} ok" not in result.stdout:
            return f"exit {result.returncode}\n{result.stdout[-2000:]}{result.stderr[-2000:]}"
    return None


def main():
    WORK.mkdir(exist_ok=True)
    if sys.argv[1:2] == ["--mutate"]:
        module, *rest = sys.argv[2:]
        mutations = [rest[i:i + 3] for i in range(0, len(rest), 3)]
        for name, old, _ in mutations:
            if name not in SOURCES:
                sys.exit(f"there is no rattle/{name}")
            found = SOURCES[name].read_text(encoding="utf-8").count(old)
            if found != 1:
                sys.exit(f"{name} contains {found} times: {old}")
        missed = False
        with concurrent.futures.ThreadPoolExecutor(8) as pool:
            for m, error in zip(mutations, pool.map(lambda m: check(module, "rustc", m), mutations)):
                noticed = error and not error.startswith("build failed")
                missed |= not noticed
                print("noticed" if noticed else f"NOT NOTICED {error or ''}", f"{m[1]!r} -> {m[2]!r}")
        sys.exit(missed)
    modules = sys.argv[1:] or list(CHECKS)
    if set(modules) - set(CHECKS):
        sys.exit(f"unknown module, choose from {list(CHECKS)}")
    # The long ones first, so that none of them runs alone at the end.
    modules = sorted(modules, key=lambda m: -SOURCES[CHECKS[m]].stat().st_size)
    jobs = [(m, c) for c in ("rattle", "rustc") for m in modules]
    failed = False
    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        for (module, compiler), error in zip(jobs, pool.map(lambda job: check(*job), jobs)):
            print(f"{module} [{compiler}]", error or "ok")
            failed |= error is not None
    sys.exit(failed)


if __name__ == "__main__":
    main()
