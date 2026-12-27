"""Windows edit-to-executable benchmark. Run from this checkout."""
import json
import os
import shutil
import statistics
import subprocess
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
TOOLS = Path(os.environ.get("QUIC_TOOLS", ROOT / ".tools"))  # shared by several checkouts
RATTLE = TOOLS / "rattle-x86_64-windows"
LIBS = "core,os,access,heap,global,alloc,std"
WORK = ROOT / ".work"
VALUES = [0,37,63,64,15293,16383,16384,494878333,1073741823,1073741824,151288809941952652,4611686018427387903]


def expected(marker):
    yield str(marker)
    for n in VALUES:
        width = next(w for w in [1,2,4,8] if n.bit_length() <= w*8-2)
        prefix = {1:0, 2:0x4000, 4:0x80000000, 8:0xc000000000000000}[width]
        yield f"{prefix+n} {n}"
    for x in range(3):
        for y in range(3):
            for event in range(4):
                state = [x, y]
                i = event % 2
                state[i] = 2 if event < 2 else max(1, state[i])
                yield f"{state[0]} {state[1]}"


def build(folder, language, marker, env):
    out = folder / "driver.exe"
    if language == "rattle":
        cmd = [RATTLE / "rattle.exe", "build", "--unproved", "--baseline",
               "--target", "x86_64-windows", "--library-crates", LIBS,
               "--crate-name", "app", "--output", out,
               *(f"{lib}={RATTLE / 'std' / lib}.rti" for lib in LIBS.split(",")),
               f"app=main.rt,{LIBS}"]
    else:
        cmd = [TOOLS / "bin/blood.exe", "build", "--dev", "-o", out]
    start = time.perf_counter_ns()
    result = subprocess.run(cmd, env=env, cwd=folder, capture_output=True)
    elapsed = (time.perf_counter_ns() - start) / 1e6
    if result.returncode:
        raise RuntimeError((result.stdout + result.stderr).decode(errors="replace"))
    output = subprocess.check_output([out], cwd=folder, timeout=10, text=True).splitlines()
    reference = list(expected(marker))
    if output != reference:
        raise ValueError((language, output, reference))
    return round(elapsed, 2)


def measure(folder):
    WORK.mkdir(exist_ok=True)
    env = dict(os.environ, BLOOD_CACHE_DIR=str(folder / "cache"))
    names = ["rattle", "blood"]
    for lang in names:
        shutil.copytree(ROOT / lang, folder / lang, ignore=shutil.ignore_patterns("*.exe", "target"))
    rows = []
    for i in range(6):
        for lang in names if i % 2 == 0 else reversed(names):
            src = folder / lang / ("main.rt" if lang == "rattle" else "main.blood")
            original = (ROOT / lang / src.name).read_text()
            if original.count("700001") != 1:
                raise ValueError(src)
            for mode in (["initial"] if i == 0 else ["unchanged", "edit"]):
                marker = 700001 + i - int(mode == "unchanged")
                if mode == "edit":
                    src.write_text(original.replace("700001", str(marker)))
                ms = build(src.parent, lang, marker, env)
                rows.append(dict(trial=i, language=lang, mode=mode, ms=ms))
                print(rows[-1], flush=True)
    for i in range(1, 6):
        lang = "blood"
        marker = 700001 + i
        cold = folder / f"fresh-{i}"
        shutil.copytree(ROOT / lang, cold)
        src = cold / "main.blood"
        src.write_text(src.read_text().replace("700001", str(marker)))
        fresh = dict(os.environ, BLOOD_CACHE_DIR=str(folder / f"empty-{i}"))
        ms = build(cold, lang, marker, fresh)
        rows.append(dict(trial=i, language=lang, mode="fresh", ms=ms))
    for lang in names:
        for mode in ["initial", "unchanged", "edit"] + (["fresh"] if lang == "blood" else []):
            values = [r["ms"] for r in rows if r["language"] == lang and r["mode"] == mode]
            print(lang, mode, statistics.median(values), min(values), max(values))
    (WORK / "timings.json").write_text(json.dumps(rows, indent=2))


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="quic-bench-") as tmp:
        measure(Path(tmp))
