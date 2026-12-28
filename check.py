"""Build and run rattle/*_check.rt and crypto/*_check.rt with Rattle and rustc, in parallel.

python check.py            every module
python check.py buffers    only rattle/buffers_check.rt
python check.py --mutate buffers buffers.rt OLD NEW [FILE OLD NEW]...
                           succeeds when the check notices every single replacement
"""
import concurrent.futures
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import toolchain
from toolchain import ROOT, WORK

RATTLE = toolchain.RATTLE / "build.cmd"
DIALECT = "#![dialect(Rust)]"
SOURCES = {path.name: path for folder in ("rattle", "crypto") for path in (ROOT / folder).glob("*.rt")}


def run(command, **kwargs):
    return subprocess.run([str(c) for c in command], capture_output=True, text=True,
                          encoding="utf-8", errors="replace", timeout=120, **kwargs)


def check(module, compiler, mutation=None):
    """Return an error description, or None when the check passed."""
    with tempfile.TemporaryDirectory(dir=WORK) as td:
        exe = Path(td) / "check.exe"
        if compiler == "rattle":
            built = run([RATTLE, SOURCES[f"{module}_check.rt"], exe], cwd=ROOT)
        else:
            for source in SOURCES.values():
                text = source.read_text(encoding="utf-8").replace(DIALECT, "", 1)
                if mutation and source.name == mutation[0]:
                    text = text.replace(mutation[1], mutation[2])
                (Path(td) / f"{source.stem}.rs").write_text(text, encoding="utf-8")
            built = run(["rustc", "--edition=2021", "-Adead_code", "-Cdebuginfo=0", "-Coverflow-checks=on",
                         f"{module}_check.rs", "-o", exe], cwd=td)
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
    known = sorted(name.removesuffix("_check.rt") for name in SOURCES if name.endswith("_check.rt"))
    modules = sys.argv[1:] or known
    if not modules or set(modules) - set(known):
        sys.exit(f"unknown module, choose from {known}")
    # The long ones first, so that none of them runs alone at the end.
    modules = sorted(modules, key=lambda m: -SOURCES[f"{m}_check.rt"].stat().st_size)
    jobs = [(m, c) for c in ("rattle", "rustc") for m in modules]
    failed = False
    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        for (module, compiler), error in zip(jobs, pool.map(lambda job: check(*job), jobs)):
            print(f"{module} [{compiler}]", error or "ok")
            failed |= error is not None
    sys.exit(failed)


if __name__ == "__main__":
    main()
