"""Build and run rattle/*_check.rt with Rattle and rustc, in parallel.

python check.py            every module
python check.py buffers    only rattle/buffers_check.rt
python check.py --mutate buffers buffers.rt OLD NEW
                           succeeds when the check notices OLD replaced by NEW
"""
import concurrent.futures
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
WORK = ROOT / ".work"
RATTLE = ROOT / ".tools/rattle-x86_64-windows/build.cmd"
DIALECT = "#![dialect(Rust)]"


def run(command, **kwargs):
    return subprocess.run([str(c) for c in command], capture_output=True, text=True,
                          encoding="utf-8", errors="replace", timeout=120, **kwargs)


def check(module, compiler, mutation=None):
    """Return an error description, or None when the check passed."""
    with tempfile.TemporaryDirectory(dir=WORK) as td:
        exe = Path(td) / "check.exe"
        if compiler == "rattle":
            built = run([RATTLE, f"rattle/{module}_check.rt", exe], cwd=ROOT)
        else:
            for source in (ROOT / "rattle").glob("*.rt"):
                text = source.read_text(encoding="utf-8").replace(DIALECT, "", 1)
                if mutation and source.name == mutation[0]:
                    if text.count(mutation[1]) != 1:
                        sys.exit(f"found {text.count(mutation[1])} times: {mutation[1]}")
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
        module, *mutation = sys.argv[2:]
        if not (ROOT / "rattle" / mutation[0]).is_file():
            sys.exit(f"no file rattle/{mutation[0]}")
        error = check(module, "rustc", mutation)
        if not error or error.startswith("build failed"):
            sys.exit(f"not noticed: {mutation}\n{error or ''}")
        print(f"{module} notices {mutation[1]!r} -> {mutation[2]!r}")
        return
    known = sorted(p.stem.removesuffix("_check") for p in (ROOT / "rattle").glob("*_check.rt"))
    modules = sys.argv[1:] or known
    if not modules or set(modules) - set(known):
        sys.exit(f"unknown module, choose from {known}")
    jobs = [(m, c) for m in modules for c in ("rattle", "rustc")]
    failed = False
    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        for (module, compiler), error in zip(jobs, pool.map(lambda job: check(*job), jobs)):
            print(f"{module} [{compiler}]", error or "ok")
            failed |= error is not None
    sys.exit(failed)


if __name__ == "__main__":
    main()
