"""Test the Rattle Received window against the AnTT Window model.

The AnTT model in proof/src/Window.antt keeps a floor, a finite list of
remembered numbers, and a ghost list of every processed number (one entry per
processing). `fresh n s` says n is not below the floor and not remembered;
`receive n` remembers a fresh n and appends it to the ghost list; `forget f`
raises the floor to max floor f and drops remembered numbers below it.

This script transcribes `fresh` and `step` directly in Python. The model has no
range limit of its own: after a fresh receive the transcription counts the
contiguous runs of remembered numbers and, when there are more than 64, calls
`forget` with the bound that follows from keeping the 64 highest runs. It runs
the same deterministic pseudo-random events against this model and against
`Received` from rattle/engine/acks.rt compiled with Rattle. After every event it
compares is_new for the number and its neighbours, and the ranges in the ACK
frame that `write` produces (parsed in the driver and printed as a list).

NOT PROVED: the Rattle code is only tested against the model; it is not proved
equal to the model or to the AnTT definitions. The model does not keep the
largest, arrived, eliciting, deadline, delay, limit or path fields of Received.

`--mutate` breaks the temporary copy of acks.rt (not the repository copy) in
two ways, one after the other: the floor is not raised when ranges are dropped,
and confirmed removes one number too many. It succeeds only when the
comparison detects both wrong versions.
"""
from __future__ import annotations

import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WORK = ROOT / ".work"
sys.path.insert(0, str(ROOT))
from toolchain import RATTLE_BUILD  # noqa: E402

ACKS = ROOT / "rattle/engine" / "acks.rt"
MODULES = ("acks.rt", "core.rt", "encode.rt", "frames.rt", "ranges.rt", "stream.rt")

MAX_RANGES = 64
MAX_VARINT = (1 << 62) - 1
TOP = MAX_VARINT
BASE = (1 << 62) - 600

SEED = 0x2026_122A
MUL = 6364136223846793005
INC = 1442695040888963407
MASK = (1 << 64) - 1

RECEIVE, CONFIRM = 0, 1
PROBE_LIMIT = 2048

DRIVER_TEMPLATE = """#![dialect(Rust)]
mod acks;
mod core;
mod encode;
mod frames;
mod ranges;
mod stream;

use crate::acks::Received;
use crate::frames::{parse, Frame};

const OP_COUNT: u64 = __OP_COUNT__;
const OPS: [u64; __OPS_LEN__] = [
__OPS__
];

fn bit(value: bool) -> u64 {
    if value { 1 } else { 0 }
}

fn print_probe(tag: &str, code: u64, n: u64, r: &Received) {
    let left = n.saturating_sub(1);
    let right = n + 1;
    println!("{} {} {} {} {} {} {} {}", tag, code, n, left, right,
        bit(r.is_new(n)), bit(r.is_new(left)), bit(r.is_new(right)));
}

fn print_ranges(r: &mut Received) {
    let mut out: Vec<u8> = Vec::new();
    match r.write(&mut out, __LIMIT__, None, 0, 0) {
        None => println!("R 0"),
        Some(_) => {
            match parse(&out) {
                Ok((Frame::Ack(ack), _)) => {
                    let mut ranges: Vec<(u64, u64)> = Vec::new();
                    let mut it = ack.ranges();
                    while let Some(range) = it.next() {
                        ranges.push((range.smallest, range.largest));
                    }
                    print!("R {}", ranges.len());
                    let mut i = 0;
                    while i < ranges.len() {
                        let (smallest, largest) = ranges[i];
                        print!(" {} {}", smallest, largest);
                        i += 1;
                    }
                    println!("");
                }
                _ => println!("E parse"),
            }
        }
    }
}

fn main() {
    let mut received = Received::new(false);
    println!("start");
    print_ranges(&mut received);
    let mut at = 0u64;
    while at < OP_COUNT {
        let base = at * 2;
        let code = OPS[base as usize];
        let n = OPS[(base + 1) as usize];
        print_probe("B", code, n, &received);
        if code == 0 {
            received.record(n, false, 0, 0);
        } else {
            received.confirmed(n);
        }
        print_probe("A", code, n, &received);
        print_ranges(&mut received);
        at += 1;
    }
    println!("done");
}
"""


class CheckError(Exception):
    """A build, run, or model-comparison failure."""


class SetupError(Exception):
    """A missing tool or a mutation that could not be applied."""


# Direct Python transcription of proof/src/Window.antt's State, fresh, and step.
# floor is the floor; remembered and ghost are the remembered and ghost lists
# (newest first, one entry per processing). The ghost list is only read by
# the statistics, never by fresh or the remembered/floor update.
class Model:
    __slots__ = ("floor", "remembered", "ghost")

    def __init__(self) -> None:
        self.floor = 0
        self.remembered: tuple[int, ...] = ()
        self.ghost: tuple[int, ...] = ()


def seen_in(n: int, values: tuple[int, ...]) -> bool:
    # The transcriptions' list scan: equal is structural equality.
    for x in values:
        if x == n:
            return True
    return False


def count_in(n: int, values: tuple[int, ...]) -> int:
    total = 0
    for x in values:
        if x == n:
            total += 1
    return total


def fresh(n: int, state: Model) -> bool:
    # The model has no Bool type; its Bool test means "returns true".
    return state.floor <= n and not seen_in(n, state.remembered)


def receive_step(n: int, state: Model) -> Model:
    if fresh(n, state):
        nxt = Model()
        nxt.floor = state.floor
        nxt.remembered = (n,) + state.remembered
        nxt.ghost = (n,) + state.ghost
        return nxt
    return state


def forget_step(f: int, state: Model) -> Model:
    nxt = Model()
    nxt.floor = max(state.floor, f)
    nxt.remembered = tuple(x for x in state.remembered if nxt.floor <= x)
    nxt.ghost = state.ghost
    return nxt


def runs_of(remembered: tuple[int, ...]) -> list[tuple[int, int]]:
    """Disjoint touching-merged half-open runs [start, end), ascending."""
    values = sorted(set(remembered))
    runs: list[tuple[int, int]] = []
    for x in values:
        if runs and runs[-1][1] == x:
            runs[-1] = (runs[-1][0], x + 1)
        else:
            runs.append((x, x + 1))
    return runs


def record_model(n: int, state: Model, stats: Counter) -> Model:
    """One receive event plus the transcription's forget for the 64-run bound."""
    if not fresh(n, state):
        return state
    nxt = receive_step(n, state)
    runs = runs_of(nxt.remembered)
    if len(runs) > MAX_RANGES:
        drop = len(runs) - MAX_RANGES
        bound = runs[drop - 1][1]
        stats["range_limit_forgets"] += 1
        stats["over_64_runs"] += 1
        if len(runs) > stats["max_runs"]:
            stats["max_runs"] = len(runs)
        if drop > stats["max_dropped_runs"]:
            stats["max_dropped_runs"] = drop
        nxt = forget_step(bound, nxt)
    return nxt


def ack_ranges(remembered: tuple[int, ...]) -> list[tuple[int, int]]:
    """Ranges in the ACK frame, from the highest down, as (smallest, largest)."""
    runs = runs_of(remembered)
    ranges: list[tuple[int, int]] = []
    index = len(runs) - 1
    while index >= 0:
        start, end = runs[index]
        ranges.append((start, end - 1))
        index -= 1
    return ranges


def operations() -> list[tuple[int, int]]:
    """Deterministic pseudo-random low numbers, then planned busy-window events."""
    seed = SEED
    ops: list[tuple[int, int]] = []

    def draw() -> int:
        nonlocal seed
        seed = (seed * MUL + INC) & MASK
        return seed

    # Phase 1: reordered and repeated numbers in a window that moves on, first
    # dense (long runs), then sparse (more than 64 runs), with rare confirmations.
    base = 0
    for i in range(4000):
        dense = i < 2000
        base += i % 2 if dense else 3
        n = base + (draw() >> 20) % (200 if dense else 400)
        if (draw() >> 20) % 50 == 0:
            ops.append((CONFIRM, max(0, n - 200)))
        else:
            ops.append((RECEIVE, n))

    # Phase 2: build more than 64 isolated runs near 2^62; each new run past
    # 64 drops the lowest and raises the floor through keep_highest.
    for k in range(70):
        ops.append((RECEIVE, BASE + 2 * k))

    # Far below the new floor, never received before and above the old floor.
    for n in (1000, 77777):
        ops.append((RECEIVE, n))

    # Repeated numbers at or above the floor.
    ops.append((RECEIVE, BASE + 2 * 69))
    ops.append((RECEIVE, BASE + 2 * 69))
    ops.append((RECEIVE, BASE + 2 * 40))

    # A consecutive burst: one new run that merges each time.
    for j in range(8):
        ops.append((RECEIVE, BASE + 300 + j))

    # Numbers close to 2^62 - 1, with gaps and touching neighbours.
    for n in (TOP, TOP - 2, TOP - 4, TOP - 1, TOP - 3, TOP - 5, TOP - 6, TOP - 8, TOP - 10):
        ops.append((RECEIVE, n))
    ops.append((RECEIVE, TOP))
    ops.append((RECEIVE, TOP - 2))

    # Confirm a remembered number: removes numbers below it and keeps it.
    ops.append((CONFIRM, TOP - 2))
    ops.append((RECEIVE, TOP))
    ops.append((RECEIVE, TOP - 2))

    # Far below the floor and never received or long forgotten.
    for n in (1000, 77777, 5, BASE, BASE + 2, BASE + 14):
        ops.append((RECEIVE, n))

    # Another confirmation of a remembered high number.
    ops.append((CONFIRM, TOP - 1))
    ops.append((RECEIVE, TOP))
    ops.append((RECEIVE, 2000))
    return ops


def driver_source(ops: list[tuple[int, int]]) -> str:
    flat: list[int] = []
    for code, n in ops:
        flat.extend((code, n))
    lines = []
    for i in range(0, len(flat), 12):
        lines.append("    " + ", ".join(str(x) for x in flat[i:i + 12]) + ",")
    return (DRIVER_TEMPLATE
            .replace("__OP_COUNT__", str(len(ops)))
            .replace("__OPS_LEN__", str(len(flat)))
            .replace("__OPS__", "\n".join(lines))
            .replace("__LIMIT__", str(PROBE_LIMIT)))


def simulate(ops: list[tuple[int, int]]) -> tuple[list[str], Counter]:
    """Run the Python model on ops and return the expected driver output."""
    state = Model()
    expected: list[str] = ["start", "R 0"]
    stats: Counter = Counter()
    stats["steps"] = len(ops)
    high_cut = (1 << 62) - 1024

    def probe_line(tag: str, code: int, n: int) -> str:
        left = n - 1 if n > 0 else 0
        right = n + 1
        return "{} {} {} {} {} {} {} {}".format(
            tag, code, n, left, right,
            int(fresh(n, state)), int(fresh(left, state)), int(fresh(right, state)))

    def ranges_line() -> str:
        ranges = ack_ranges(state.remembered)
        line = f"R {len(ranges)}"
        for smallest, largest in ranges:
            line += f" {smallest} {largest}"
        return line

    for code, n in ops:
        expected.append(probe_line("B", code, n))
        if code == RECEIVE:
            stats["receive_ops"] += 1
            is_new = fresh(n, state)
            if is_new:
                stats["new_receives"] += 1
            else:
                stats["duplicate_receives"] += 1
                if state.floor <= n and seen_in(n, state.remembered):
                    stats["repeated_above_floor"] += 1
            if n < state.floor:
                stats["below_floor_events"] += 1
                if not seen_in(n, state.ghost):
                    stats["below_floor_never_received"] += 1
                    if state.floor > (1 << 61) and n < 1000000:
                        stats["far_below_floor_never_received"] += 1
            if n >= high_cut:
                stats["near_2_62"] += 1
            state = record_model(n, state, stats)
        else:
            stats["confirm_ops"] += 1
            before = len(state.remembered)
            before_floor = state.floor
            state = forget_step(n, state)
            if len(state.remembered) < before:
                stats["confirmed_removed"] += 1
            if state.floor > before_floor:
                stats["confirmed_raised_floor"] += 1
        if count_in(n, state.ghost) > 1:
            raise CheckError("model ghost list repeated a processed number")
        expected.append(probe_line("A", code, n))
        expected.append(ranges_line())

    expected.append("done")

    # Required situations: the comparison must have exercised all of these.
    for key, need in (("repeated_above_floor", 1),
                      ("below_floor_never_received", 1),
                      ("over_64_runs", 1)):
        if stats[key] < need:
            raise CheckError(f"required situation did not happen: {key}")
    if stats["max_runs"] <= MAX_RANGES:
        raise CheckError("required situation did not happen: more than 64 runs")
    if stats["range_limit_forgets"] == 0:
        raise CheckError("required situation did not happen: keep_highest forget")
    if stats["confirmed_removed"] == 0:
        raise CheckError("required situation did not happen: confirmed removed a number")
    if stats["far_below_floor_never_received"] == 0:
        raise CheckError("required situation did not happen: far below raised floor, never received")
    return expected, stats


def mutate_floor_not_raised(text: str) -> str:
    old = "                self.floor = floor;\n"
    new = "                let _ = floor;\n"
    if text.count(old) != 1:
        raise SetupError("mutation target (keep_highest floor raise) not found exactly once in acks.rt")
    return text.replace(old, new)


def mutate_confirmed_too_many(text: str) -> str:
    old = "        self.seen.remove(0, largest);\n"
    new = "        self.seen.remove(0, largest.saturating_add(1));\n"
    if text.count(old) != 1:
        raise SetupError("mutation target (confirmed remove) not found exactly once in acks.rt")
    return text.replace(old, new)


def compare_output(stdout: str, expected: list[str]) -> None:
    lines = stdout.splitlines()
    if len(lines) != len(expected):
        raise CheckError(
            f"output line count mismatch: expected {len(expected)}, got {len(lines)}")
    for index, (got, want) in enumerate(zip(lines, expected)):
        if got != want:
            kind = want.split()[0] if want else "start"
            raise CheckError(
                f"line {index} ({kind}) mismatch: expected {want!r}, got {got!r}")


def run_check(mutate: int = 0) -> Counter:
    if not Path(RATTLE_BUILD[-1]).is_file():
        raise SetupError(f"Rattle not found: {RATTLE_BUILD[-1]}")
    if not ACKS.is_file():
        raise SetupError(f"acks.rt not found: {ACKS}")
    ops = operations()
    expected, stats = simulate(ops)
    source = ACKS.read_text(encoding="utf-8")
    if mutate == 1:
        source = mutate_floor_not_raised(source)
    elif mutate == 2:
        source = mutate_confirmed_too_many(source)
    WORK.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="window-check-", dir=WORK) as temp:
        root = Path(temp)
        (root / "acks.rt").write_text(source, encoding="utf-8")
        for name in MODULES:
            if name == "acks.rt":
                continue
            (root / name).write_text((ROOT / "rattle/engine" / name).read_text(encoding="utf-8"),
                                     encoding="utf-8")
        (root / "driver.rt").write_text(driver_source(ops), encoding="utf-8")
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
        compare_output(result.stdout, expected)
    return stats


def print_stats(stats: Counter) -> None:
    print("comparison counts:")
    for key in ("steps", "receive_ops", "confirm_ops", "new_receives",
                "duplicate_receives", "repeated_above_floor", "below_floor_events",
                "below_floor_never_received", "far_below_floor_never_received",
                "near_2_62", "over_64_runs", "max_runs", "max_dropped_runs",
                "range_limit_forgets", "confirmed_removed", "confirmed_raised_floor"):
        print(f"  {key}: {stats[key]}")


def main() -> int:
    args = sys.argv[1:]
    if args not in ([], ["--mutate"]):
        print("usage: check_window.py [--mutate]", file=sys.stderr)
        return 2
    if args == ["--mutate"]:
        for number, label in ((1, "floor not raised when ranges are dropped"),
                              (2, "confirmed removes one number too many")):
            try:
                run_check(number)
            except SetupError as exc:
                print(f"check_window setup failed: {exc}", file=sys.stderr)
                return 1
            except CheckError as exc:
                print(f"mutation detected ({label}): {exc}")
            else:
                print(f"mutation was not detected: {label}", file=sys.stderr)
                return 1
        return 0
    try:
        stats = run_check(0)
    except SetupError as exc:
        print(f"check_window setup failed: {exc}", file=sys.stderr)
        return 1
    except CheckError as exc:
        print(f"check_window failed: {exc}", file=sys.stderr)
        return 1
    print(f"window model matches Rattle: {stats['steps']} events over the packet number window")
    print_stats(stats)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
