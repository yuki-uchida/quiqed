"""Build rattle/engine/trace.rt and blood/trace, run both and compare every line.

python interop/compare_engines.py            compare the two traces
python interop/compare_engines.py --mutate   break the range set on a copy under .work and
                                   require that the comparison reports a difference
"""
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import toolchain
from toolchain import ROOT, WORK

RATTLE = toolchain.RATTLE / "build.cmd"
BLOOD = toolchain.TOOLS / "bin/blood.exe"
GROUPS = (
    "ranges ",
    "encode ",
    "frames ",
    "params ",
    "buffers ",
    "recovery ",
    "acks ",
    "cids ",
    "streams ",
    "packet ",
    "connection ",
    "peer ",
)
STATE_GROUPS = ("buffers ", "recovery ", "acks ", "cids ")
NEW_GROUP_MINIMUMS = {"streams ": 2500, "packet ": 300, "connection ": 6000, "peer ": 12000}
CONNECTION_EVENT_KINDS = (
    "Connected",
    "Closed",
    "Drained",
    "Stream",
    "DatagramReceived",
    "DatagramsUnblocked",
    "CidIssued",
    "CidRetired",
    "PathAvailable",
    "PathOpened",
    "PathClosed",
)


def run(command, **kwargs):
    return subprocess.run(
        [str(c) for c in command],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=180,
        **kwargs,
    )


def build_rattle(exe):
    built = run([RATTLE, "rattle/engine/trace.rt", exe], cwd=ROOT)
    if built.returncode:
        raise RuntimeError("rattle build failed\n" + built.stdout[-4000:] + built.stderr[-4000:])


def build_blood(package, exe, cache):
    built = run([BLOOD, "build", "--dev", "-o", exe], cwd=package, env=toolchain.blood_cache(cache))
    if built.returncode:
        raise RuntimeError("blood build failed\n" + built.stdout[-4000:] + built.stderr[-4000:])


def trace_of(exe):
    result = run([exe], cwd=ROOT)
    if result.returncode:
        raise RuntimeError(f"{Path(exe).name} exited {result.returncode}\n{result.stderr[-2000:]}")
    return result.stdout.splitlines()


def validate(lines):
    """Assert the trace covers every group and both parser results."""
    counts = {prefix: 0 for prefix in GROUPS}
    for line in lines:
        for prefix in GROUPS:
            if line.startswith(prefix):
                counts[prefix] += 1
                break
    for prefix, count in counts.items():
        need = 300 if prefix in STATE_GROUPS else 200
        if prefix in NEW_GROUP_MINIMUMS:
            need = NEW_GROUP_MINIMUMS[prefix]
        if count < need:
            raise AssertionError(f"group {prefix.strip()!r} has only {count} lines, need at least {need}")
    for prefix in ("buffers ", "cids ", "streams ", "packet "):
        subset = [line for line in lines if line.startswith(prefix)]
        if not any(" -> err " in line for line in subset):
            raise AssertionError(f"group {prefix.strip()!r} produced no error result")
        if not any(" -> ok " in line for line in subset):
            raise AssertionError(f"group {prefix.strip()!r} produced no success result")
    parsers = (
        ("frames parse_frame ", "frames::parse"),
        ("frames parse_path ", "path_frames::parse"),
        ("params decode ", "params::decode"),
    )
    for prefix, name in parsers:
        subset = [line for line in lines if line.startswith(prefix)]
        if not any(" -> ok " in line for line in subset):
            raise AssertionError(f"{name} produced no success result")
        if not any(" -> err " in line for line in subset):
            raise AssertionError(f"{name} produced no error result")
    connection = [line for line in lines if line.startswith("connection ")]
    events = [line for line in connection if line.startswith("connection event ")]
    for kind in CONNECTION_EVENT_KINDS:
        if not any(f"kind={kind} " in line or line.endswith(f"kind={kind}") for line in events):
            raise AssertionError(f"connection trace has no {kind} event")
    for prefix in ("connection tx ", "connection recv ", "connection timeout ", "connection stats ", "connection paths ", "connection end "):
        if not any(line.startswith(prefix) for line in connection):
            raise AssertionError(f"connection trace has no {prefix.strip()!r} lines")
    validate_peer(lines)
    return counts


def validate_peer(lines):
    """A hostile peer gets the error code of the RFC, and the random payloads reach far enough."""
    peer = [line for line in lines if line.startswith("peer ")]
    for line in peer:
        if line.endswith(" WRONG") or line.startswith(("peer invariant ", "peer unsendable", "peer setup-closed")):
            raise AssertionError(line)
    total = dict(part.split("=") for part in peer[-1].removeprefix("peer total ").split())
    packets, accepted, frames = (int(total[key]) for key in ("packets", "accepted", "frames"))
    if packets < 2000 or frames < 3000 or accepted * 3 < packets:
        raise AssertionError(peer[-1])


def compare(rattle_lines, blood_lines):
    for index in range(max(len(rattle_lines), len(blood_lines))):
        left = rattle_lines[index] if index < len(rattle_lines) else "<end of output>"
        right = blood_lines[index] if index < len(blood_lines) else "<end of output>"
        if left != right:
            return index + 1, left, right
    return None


def report(difference):
    line, left, right = difference
    print(f"first difference at line {line}")
    print("rattle: " + left)
    print("blood:  " + right)


def compare_traces(package, rattle_lines, cache):
    exe = Path(cache) / "blood_trace.exe"
    build_blood(package, exe, cache)
    blood_lines = trace_of(exe)
    difference = compare(rattle_lines, blood_lines)
    if difference is not None:
        return difference
    validate(rattle_lines)
    return None


def main():
    mutate = "--mutate" in sys.argv[1:]
    WORK.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=WORK) as td, tempfile.TemporaryDirectory(
        prefix="quiqed-blood-cache-"
    ) as cache:
        rattle_exe = ROOT / td / "rattle_trace.exe"
        build_rattle(rattle_exe)
        rattle_lines = trace_of(rattle_exe)
        if not mutate:
            difference = compare_traces(ROOT / "blood", rattle_lines, cache)
        else:
            package = Path(td) / "blood"
            shutil.copytree(ROOT / "blood", package, ignore=shutil.ignore_patterns("*.exe", "cache"))
            ranges = package / "engine/ranges.blood"
            text = ranges.read_text(encoding="utf-8")
            old = "    if start >= end {\n        return 0\n    }"
            new = "    if start > end {\n        return 0\n    }"
            if old not in text:
                raise RuntimeError("mutation target not found in blood/engine/ranges.blood")
            ranges.write_text(text.replace(old, new, 1), encoding="utf-8")
            difference = compare_traces(package, rattle_lines, cache)
            if difference is None:
                print("mutant produced no difference")
                return 1
            print("mutant detected")
            report(difference)
            return 0
    if difference is not None:
        report(difference)
        return 1
    print(f"blood port matches {len(rattle_lines)} lines")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (RuntimeError, AssertionError) as error:
        print(error)
        sys.exit(1)
