"""Edit-to-executable times of the ported QUIC modules in Rattle and Blood.

The program is the trace of compare_blood.py: about 5000 lines in thirteen modules.
Every edit changes the behavior of nothing and the text of one function, so each
build has to compile again and its trace still has to match.
"""
import os
import shutil
import statistics
import sys
import tempfile
import time
from pathlib import Path

from compare_blood import BLOOD, RATTLE, ROOT, run, trace_of

ROUNDS = 5
# A function used by one module, and one that every other module depends on.
EDITS = {
    "leaf (encode)": ("encode", "return false"),
    "shared (core)": ("core", "16384"),
}


def edited(text, old, marker):
    """The same program with a different, equivalent expression in one place."""
    new = {"return false": f"return {marker}u64 == 0", "16384": f"({16384 + marker} - {marker})"}[old]
    if old not in text:
        raise SystemExit(f"{old} not found")
    return text.replace(old, new, 1)


def build(language, folder, cache):
    exe = folder / "trace.exe"
    if language == "rattle":
        command, env = [RATTLE, "trace.rt", exe], None
    else:
        command, env = [BLOOD, "build", "--dev", "-o", exe], dict(os.environ, BLOOD_CACHE_DIR=str(cache))
    start = time.perf_counter()
    built = run(command, cwd=folder, env=env)
    ms = (time.perf_counter() - start) * 1000
    if built.returncode:
        raise SystemExit(built.stdout[-3000:] + built.stderr[-3000:])
    return ms, trace_of(exe)


def main():
    times = {}
    with tempfile.TemporaryDirectory(prefix="quic-bench-") as td:
        td = Path(td)
        shutil.copytree(ROOT / "rattle", td / "rattle", ignore=shutil.ignore_patterns("*_check.rt", "*.exe"))
        shutil.copytree(ROOT / "blood_engine", td / "blood", ignore=shutil.ignore_patterns("*.exe"))
        reference = None
        for round_ in range(ROUNDS + 1):
            for language in ("rattle", "blood") if round_ % 2 else ("blood", "rattle"):
                folder = td / language
                suffix = "rt" if language == "rattle" else "blood"
                jobs = [("first build" if round_ == 0 else "no change", None)]
                jobs += list(EDITS.items()) if round_ else []
                for name, edit in jobs:
                    source = folder / f"{edit[0]}.{suffix}" if edit else None
                    before = source.read_text(encoding="utf-8") if edit else None
                    if edit:
                        source.write_text(edited(before, edit[1], round_), encoding="utf-8", newline="\n")
                    ms, trace = build(language, folder, td / "cache")
                    reference = reference or trace
                    if trace != reference:
                        raise SystemExit(f"{language}: {name} changed the trace")
                    times.setdefault((name, language), []).append(ms)
                    if edit:
                        source.write_text(before, encoding="utf-8", newline="\n")
    print(f"{'milliseconds, median (min to max)':36}{'Rattle':>24}{'Blood':>24}")
    for name in dict.fromkeys(name for name, _ in times):
        cells = [times[name, language] for language in ("rattle", "blood")]
        print(f"{name:36}" + "".join(f"{statistics.median(c):10.0f} ({min(c):.0f} to {max(c):.0f})".rjust(24) for c in cells))


if __name__ == "__main__":
    main()
