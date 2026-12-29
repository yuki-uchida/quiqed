"""Edit-to-executable times of the ported QUIC modules in Rattle and Blood.

The program is the trace of compare_engines.py: the whole engine, about 16800 lines of
Rattle in 23 modules.
Every edit changes the behavior of nothing and the text of one function, so each
build has to compile again and its trace still has to match. The traces are compared after
the last build, a few at a time, so that they do not disturb the times.
"""
import shutil
import statistics
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from compare_engines import run, trace_of
from toolchain import BLOOD, RATTLE_BUILD, ROOT, blood_cache

ROUNDS = 5
TRACES_AT_ONCE = 6
# A function used by one module, one of the connection itself, and one that every other
# module depends on.
EDITS = {
    "leaf (encode)": ("encode", "return false"),
    "engine (connection_send)": ("connection_send", "saturating_mul(3)"),
    "shared (core)": ("core", "16384"),
}


def edited(text, old, marker):
    """The same program with a different, equivalent expression in one place."""
    new = {
        "return false": f"return {marker}u64 == 0",
        "saturating_mul(3)": f"saturating_mul({3 + marker} - {marker})",
        "16384": f"({16384 + marker} - {marker})",
    }[old]
    if old not in text:
        raise SystemExit(f"{old} not found")
    return text.replace(old, new, 1)


def build(language, folder, cache):
    exe = folder / "trace.exe"
    if language == "rattle":
        command, env = [*RATTLE_BUILD, "trace.rt", exe], None
    else:
        command, env = [BLOOD, "build", "--dev", "-o", exe], blood_cache(cache)
    start = time.perf_counter()
    built = run(command, cwd=folder, env=env)
    ms = (time.perf_counter() - start) * 1000
    if built.returncode:
        raise SystemExit(built.stdout[-3000:] + built.stderr[-3000:])
    return ms, exe


def main():
    times, built = {}, []
    with tempfile.TemporaryDirectory(prefix="quic-bench-") as td:
        td = Path(td)
        shutil.copytree(ROOT / "rattle/engine", td / "rattle", ignore=shutil.ignore_patterns("*_check.rt", "*.exe"))
        shutil.copytree(ROOT / "blood", td / "blood", ignore=shutil.ignore_patterns("*.exe"))
        for round_ in range(ROUNDS + 1):
            for language in ("rattle", "blood") if round_ % 2 else ("blood", "rattle"):
                folder = td / language
                suffix = "rt" if language == "rattle" else "blood"
                jobs = [("first build" if round_ == 0 else "no change", None)]
                jobs += list(EDITS.items()) if round_ else []
                for name, edit in jobs:
                    source = folder / ("" if language == "rattle" else "engine") / f"{edit[0]}.{suffix}" if edit else None
                    before = source.read_text(encoding="utf-8") if edit else None
                    if edit:
                        source.write_text(edited(before, edit[1], round_), encoding="utf-8", newline="\n")
                    ms, exe = build(language, folder, td / "cache")
                    built.append((language, name, shutil.copy(exe, td / f"{len(built)}.exe")))
                    times.setdefault((name, language), []).append(ms)
                    if edit:
                        source.write_text(before, encoding="utf-8", newline="\n")
        with ThreadPoolExecutor(TRACES_AT_ONCE) as pool:
            traces = list(pool.map(lambda entry: hash(tuple(trace_of(entry[2]))), built))
        for (language, name, _), trace in zip(built, traces):
            if trace != traces[0]:
                raise SystemExit(f"{language}: {name} changed the trace")
    print(f"{'milliseconds, median (min to max)':36}{'Rattle':>24}{'Blood':>24}")
    for name in dict.fromkeys(name for name, _ in times):
        cells = [times[name, language] for language in ("rattle", "blood")]
        print(f"{name:36}" + "".join(f"{statistics.median(c):10.0f} ({min(c):.0f} to {max(c):.0f})".rjust(24) for c in cells))


if __name__ == "__main__":
    main()
