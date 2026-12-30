"""Test the Rattle RangeSet receive path against the AnTT receive model.

The AnTT model in proof/src/Receive.antt keeps a finite list of seen numbers.
This script transcribes its `receive` directly in Python, generates a
deterministic pseudo-random history of receive operations over small numbers on
two interleaved paths, and compares the model with RangeSet::insert(n, n + 1)
and RangeSet::contains from rattle/engine/ranges.rt, compiled with Rattle.

NOT PROVED: the Rattle code is only tested against the model; it is not proved
equal to the model or to the AnTT definitions.

`--mutate` breaks the temporary copy of ranges.rt (not the repository copy) and
succeeds only when the comparison detects the wrong implementation.
"""
from __future__ import annotations

import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WORK = ROOT / ".work"
sys.path.insert(0, str(ROOT))
from toolchain import RATTLE_BUILD  # noqa: E402

RANGES = ROOT / "rattle/engine" / "ranges.rt"

SIZE = 24
STEPS = 1200
# Both paths start empty again after this many steps, so new numbers keep
# appearing instead of every number being a duplicate after a short while.
ROUND = 40
SEED = 0x2026_1228
MUL = 6364136223846793005
INC = 1442695040888963407
MASK = (1 << 64) - 1

DRIVER_TEMPLATE = """#![dialect(Rust)]
mod ranges;

use crate::ranges::RangeSet;

const SIZE: u64 = __SIZE__;
const STEPS: u64 = __STEPS__;
const ROUND: u64 = __ROUND__;

fn bit(value: bool) -> u64 {
    let mut result = 0u64;
    if value {
        result = 1;
    }
    result
}

fn main() {
    let mut primary = RangeSet::new();
    let mut secondary = RangeSet::new();
    let mut seed = 0x2026_1228u64;
    println!("start");
    let mut k = 0u64;
    while k < SIZE {
        println!("{} {}", bit(primary.contains(k)), bit(secondary.contains(k)));
        k += 1;
    }
    let mut step = 0u64;
    while step < STEPS {
        if step % ROUND == 0 {
            primary = RangeSet::new();
            secondary = RangeSet::new();
        }
        seed = seed.wrapping_mul(__MUL__u64).wrapping_add(__INC__u64);
        let path = (seed >> 63) % 2;
        seed = seed.wrapping_mul(__MUL__u64).wrapping_add(__INC__u64);
        let n = (seed >> 33) % SIZE;
        let mut got = 0u64;
        if path == 0 {
            got = primary.insert(n, n + 1);
        } else {
            got = secondary.insert(n, n + 1);
        }
        println!("{} {} {}", path, n, got);
        let mut k = 0u64;
        while k < SIZE {
            println!("{} {}", bit(primary.contains(k)), bit(secondary.contains(k)));
            k += 1;
        }
        step += 1;
    }
    println!("done");
}
"""


class CheckError(Exception):
    """A build, run, or model-comparison failure."""


class SetupError(Exception):
    """A missing tool or a mutation that could not be applied."""


# Direct Python transcription of proof/src/Receive.antt's receive model.
# equal is structural equality on naturals; seen scans the finite list;
# a new number is consed onto the front, and a duplicate leaves the list alone.
def equal(a: int, b: int) -> bool:
    return a == b


def seen(n: int, state: tuple[int, ...]) -> bool:
    for x in state:
        if equal(n, x):
            return True
    return False


def receive(n: int, state: tuple[int, ...]) -> tuple[bool, tuple[int, ...]]:
    if seen(n, state):
        return False, state
    return True, (n,) + state


def operations() -> list[tuple[int, int]]:
    seed = SEED
    ops = []
    for _ in range(STEPS):
        seed = (seed * MUL + INC) & MASK
        path = (seed >> 63) % 2
        seed = (seed * MUL + INC) & MASK
        n = (seed >> 33) % SIZE
        ops.append((path, n))
    return ops


def driver_source() -> str:
    return (DRIVER_TEMPLATE
            .replace("__SIZE__", str(SIZE))
            .replace("__STEPS__", str(STEPS))
            .replace("__ROUND__", str(ROUND))
            .replace("__MUL__", str(MUL))
            .replace("__INC__", str(INC)))


def mutate_ranges(text: str) -> str:
    old = "end - start - known"
    new = "end - start"
    if text.count(old) != 1:
        raise SetupError("mutation target not found exactly once in ranges.rt")
    return text.replace(old, new)


def parse_ints(line: str, count: int, where: str) -> list[int]:
    parts = line.split()
    if len(parts) != count:
        raise CheckError(f"{where}: expected {count} fields, got {line!r}")
    try:
        return [int(part) for part in parts]
    except ValueError as exc:
        raise CheckError(f"{where}: non-integer field in {line!r}") from exc


def compare_output(stdout: str, ops: list[tuple[int, int]]) -> int:
    """Compare every step and return how many receives were new."""
    lines = stdout.splitlines()
    at = 0

    def line(where: str) -> str:
        nonlocal at
        if at >= len(lines):
            raise CheckError(f"{where}: output ended early")
        value = lines[at]
        at += 1
        return value

    if line("start marker") != "start":
        raise CheckError(f"start marker missing: got {lines[0]!r}")
    states: list[tuple[int, ...]] = [(), ()]
    for k in range(SIZE):
        primary, secondary = parse_ints(line(f"initial k={k}"), 2, f"initial k={k}")
        expected = (int(seen(k, states[0])), int(seen(k, states[1])))
        if (primary, secondary) != expected:
            raise CheckError(
                f"initial contains mismatch at k={k}: expected {expected}, got {(primary, secondary)}")

    accepted = 0
    for step, (path, n) in enumerate(ops):
        if step % ROUND == 0:
            states = [(), ()]
        where = f"step {step} (path {path}, number {n})"
        got_path, got_n, got = parse_ints(line(f"{where} header"), 3, f"{where} header")
        fresh, next_state = receive(n, states[path])
        expected_got = int(fresh)
        accepted += expected_got
        states[path] = next_state
        if (got_path, got_n) != (path, n):
            raise CheckError(f"{where}: header mismatch, got {(got_path, got_n)}")
        if got != expected_got:
            raise CheckError(
                f"{where}: model expected insert(n, n + 1) = {expected_got}, "
                f"Rattle returned {got}")
        for k in range(SIZE):
            primary, secondary = parse_ints(line(f"{where} k={k}"), 2, f"{where} k={k}")
            expected = (int(seen(k, states[0])), int(seen(k, states[1])))
            if (primary, secondary) != expected:
                raise CheckError(
                    f"{where}: contains mismatch at k={k}: expected {expected}, "
                    f"got {(primary, secondary)}")

    if line("done marker") != "done":
        raise CheckError("done marker missing")
    if at != len(lines):
        raise CheckError(f"unexpected extra output after done: {lines[at:]!r}")
    return accepted


def run_check(mutate: bool = False) -> int:
    if not Path(RATTLE_BUILD[-1]).is_file():
        raise SetupError(f"Rattle not found: {RATTLE_BUILD[-1]}")
    if not RANGES.is_file():
        raise SetupError(f"ranges.rt not found: {RANGES}")
    WORK.mkdir(exist_ok=True)
    source = RANGES.read_text(encoding="utf-8")
    if mutate:
        source = mutate_ranges(source)
    with tempfile.TemporaryDirectory(prefix="receive-check-", dir=WORK) as temp:
        root = Path(temp)
        (root / "ranges.rt").write_text(source, encoding="utf-8")
        (root / "driver.rt").write_text(driver_source(), encoding="utf-8")
        try:
            built = subprocess.run(
                [*RATTLE_BUILD, "driver.rt", "out.exe"], cwd=root,
                capture_output=True, text=True, encoding="utf-8", errors="replace",
                timeout=15)
        except subprocess.TimeoutExpired as exc:
            raise CheckError("Rattle build timed out") from exc
        if built.returncode:
            raise SetupError(
                f"Rattle build failed ({built.returncode}):\n"
                f"{built.stdout[-2000:]}{built.stderr[-2000:]}")
        exe = root / "out.exe"
        if not exe.is_file():
            raise CheckError("Rattle build produced no executable")
        try:
            result = subprocess.run(
                [str(exe)], cwd=root, capture_output=True, text=True,
                encoding="utf-8", errors="replace", timeout=10)
        except subprocess.TimeoutExpired as exc:
            raise CheckError("driver timed out") from exc
        if result.returncode:
            raise CheckError(
                f"driver exited {result.returncode}:\n"
                f"{result.stdout[-2000:]}{result.stderr[-2000:]}")
        return compare_output(result.stdout, operations())


def main() -> int:
    args = sys.argv[1:]
    if args not in ([], ["--mutate"]):
        print("usage: check_receive.py [--mutate]", file=sys.stderr)
        return 2
    mutate = args == ["--mutate"]
    try:
        accepted = run_check(mutate)
    except SetupError as exc:
        print(f"check_receive setup failed: {exc}", file=sys.stderr)
        return 1
    except CheckError as exc:
        if mutate:
            print(f"mutation detected (expected failure): {exc}")
            return 0
        print(f"check_receive failed: {exc}", file=sys.stderr)
        return 1
    if mutate:
        print("mutation was not detected: broken ranges.rt still passed", file=sys.stderr)
        return 1
    print(f"receive model matches Rattle: {accepted} new and {STEPS - accepted} duplicate "
          f"receives over {SIZE} numbers on two interleaved paths")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
