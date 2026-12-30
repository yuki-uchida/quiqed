"""Test Rattle SendBuffer and RecvBuffer against the AnTT send model.

The AnTT model in proof/src/Send.antt gives each byte of stream data a sender
status (todo / inFlight / acked), three per-path lists of copies (newest first,
each with an arrived bit), and a receiver delivery count. This script transcribes
those transitions directly in Python, one model state per byte, and runs the
same deterministic pseudo-random events against the model and against
SendBuffer/RecvBuffer from rattle/engine/buffers.rt compiled with Rattle. The driver
keeps copies of sent chunks in a list on three paths; ack and loss name a copy;
abandon removes all copies on a path.

After every step it compares the byte/chunk returned by poll(max, limit),
pending at limits SIZE and 0, done, buffered, the growth reported by insert,
and the bytes the application reads. Rounds restart from an empty stream about
every 60 steps. Chunks longer than one byte are requested as well.

NOT PROVED: the Rattle code is only tested against the model; it is not proved
equal to the model or to the AnTT definitions.

`--mutate` breaks the temporary copy of buffers.rt (not the repository copy) in
two ways, one after the other: lost data is not sent again, and acked data is
sent again. It succeeds only when the comparison detects both wrong versions.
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

BUFFERS = ROOT / "rattle/engine" / "buffers.rt"

SIZE = 24
ROUND = 60
ROUNDS = 40
STEPS = ROUNDS * ROUND
SEED = 0x2026_1229
MUL = 6364136223846793005
INC = 1442695040888963407
MASK = (1 << 64) - 1
STREAM = list(range(1, SIZE + 1))

RESET, POLL, ARRIVE, ACK, LOSS, ABANDON = range(6)

DRIVER_TEMPLATE = """#![dialect(Rust)]
mod buffers;
mod core;
mod ranges;
mod stream;

use crate::buffers::{Chunk, RecvBuffer, SendBuffer};

const SIZE: u64 = __SIZE__;
const OP_COUNT: u64 = __OP_COUNT__;
const OPS: [u64; __OPS_LEN__] = [
__OPS__
];

#[derive(Clone, Copy)]
struct WireCopy {
    offset: u64,
    len: u64,
    fin: bool,
    path: u64,
    arrived: bool,
}

fn bit(value: bool) -> u64 {
    if value { 1 } else { 0 }
}

fn main() {
    let mut stream = [0u8; __SIZE_USIZE__];
    let mut i = 0u64;
    while i < SIZE {
        stream[i as usize] = (i + 1) as u8;
        i += 1;
    }
    let mut send = SendBuffer::new();
    let mut recv = RecvBuffer::new();
    let mut copies: Vec<WireCopy> = Vec::new();
    let mut at = 0u64;
    while at < OP_COUNT {
        let base = at * 4;
        let code = OPS[base as usize];
        let a = OPS[(base + 1) as usize];
        let b = OPS[(base + 2) as usize];
        let c = OPS[(base + 3) as usize];
        if code == 0 {
            send = SendBuffer::new();
            recv = RecvBuffer::new();
            copies = Vec::new();
            send.write(&stream);
            send.finish();
            println!("R");
        } else if code == 1 {
            let mut found = 0u64;
            let mut offset = 0u64;
            let mut len = 0u64;
            let mut fin = false;
            if let Some(chunk) = send.poll(b as usize, c) {
                found = 1;
                offset = chunk.offset;
                len = chunk.len as u64;
                fin = chunk.fin;
                copies.push(WireCopy {
                    offset: offset,
                    len: len,
                    fin: fin,
                    path: a,
                    arrived: false,
                });
            }
            println!("P {} {} {} {}", found, offset, len, bit(fin));
        } else if code == 2 {
            let mut inserted = 0u64;
            let mut growth = 0u64;
            if a < copies.len() as u64 {
                let g = a as usize;
                let cp = copies[g];
                copies[g].arrived = true;
                let start = cp.offset as usize;
                let end = start + cp.len as usize;
                let got = recv.insert(cp.offset, &stream[start..end], cp.fin).unwrap();
                inserted = 1;
                growth = got;
            }
            println!("G {} {}", inserted, growth);
        } else if code == 3 {
            if a < copies.len() as u64 {
                let cp = copies[a as usize];
                if cp.arrived {
                    send.acked(&Chunk {
                        offset: cp.offset,
                        len: cp.len as usize,
                        fin: cp.fin,
                    });
                }
            }
            println!("E");
        } else if code == 4 {
            if a < copies.len() as u64 {
                let cp = copies[a as usize];
                send.lost(&Chunk {
                    offset: cp.offset,
                    len: cp.len as usize,
                    fin: cp.fin,
                });
            }
            println!("E");
        } else if code == 5 {
            let mut kept: Vec<WireCopy> = Vec::new();
            let mut j = 0u64;
            while j < copies.len() as u64 {
                let cp = copies[j as usize];
                if cp.path == a {
                    send.lost(&Chunk {
                        offset: cp.offset,
                        len: cp.len as usize,
                        fin: cp.fin,
                    });
                } else {
                    kept.push(cp);
                }
                j += 1;
            }
            copies = kept;
            println!("E");
        }
        let pending_size = send.pending(SIZE);
        let pending_zero = send.pending(0);
        let done = send.done();
        let buffered = send.buffered();
        let mut out = [0u8; __SIZE_USIZE__];
        let n = recv.read(&mut out);
        print!("O {} {} {} {} {}", bit(pending_size), bit(pending_zero), bit(done),
               buffered, n);
        let mut k = 0usize;
        while k < n {
            print!(" {}", out[k] as u64);
            k += 1;
        }
        println!("");
        at += 1;
    }
}
"""


class CheckError(Exception):
    """A build, run, or model-comparison failure."""


class SetupError(Exception):
    """A missing tool or a mutation that could not be applied."""


# Direct Python transcription of one byte's state in proof/src/Send.antt.
# status is todo, inFlight, or acked; copies[p] is the newest-first arrived list
# on path p; delivered is the count handed to the application (0 or 1).
class Unit:
    __slots__ = ("status", "copies", "delivered")

    def __init__(self) -> None:
        self.status = "todo"
        self.copies: list[list[bool]] = [[], [], []]
        self.delivered = 0

    def send(self, p: int) -> None:
        if self.status == "todo":
            self.status = "inFlight"
            self.copies[p].insert(0, False)

    def arrive(self, p: int, i: int) -> None:
        if i < len(self.copies[p]):
            self.copies[p][i] = True
            if self.delivered == 0:
                self.delivered = 1

    def ack(self, p: int, i: int) -> None:
        if i < len(self.copies[p]) and self.copies[p][i]:
            self.status = "acked"

    def lose(self, p: int, i: int) -> None:
        if i < len(self.copies[p]) and self.status != "acked":
            self.status = "todo"

    def abandon(self, p: int) -> None:
        if len(self.copies[p]) > 0:
            if self.status != "acked":
                self.status = "todo"
            self.copies[p] = []


class WireCopy:
    __slots__ = ("offset", "length", "fin", "path", "arrived", "gid")

    def __init__(self, offset: int, length: int, fin: bool, path: int, gid: int) -> None:
        self.offset = offset
        self.length = length
        self.fin = fin
        self.path = path
        self.arrived = False
        self.gid = gid


def bit(value: bool) -> int:
    return 1 if value else 0


def next_seed(seed: int) -> int:
    return (seed * MUL + INC) & MASK


def driver_source(ops: list[tuple[int, int, int, int]]) -> str:
    flat: list[int] = []
    for op in ops:
        flat.extend(op)
    lines = []
    for i in range(0, len(flat), 16):
        lines.append("    " + ", ".join(str(x) for x in flat[i:i + 16]) + ",")
    return (DRIVER_TEMPLATE
            .replace("__SIZE__", str(SIZE))
            .replace("__SIZE_USIZE__", str(SIZE))
            .replace("__OP_COUNT__", str(len(ops)))
            .replace("__OPS_LEN__", str(len(flat)))
            .replace("__OPS__", "\n".join(lines)))


def simulate() -> tuple[list[tuple[int, int, int, int]], list[str], Counter]:
    """Run the Python model on deterministic random events and return the script.

    The expected output lines are produced from the model state after every
    operation, in the same format the Rattle driver prints.
    """
    seed = SEED
    ops: list[tuple[int, int, int, int]] = []
    expected: list[str] = []
    stats: Counter = Counter()
    round_sends = [0] * SIZE

    units = [Unit() for _ in range(SIZE)]
    byte_ids: list[list[list[int]]] = [[[] for _ in range(3)] for _ in range(SIZE)]
    copies: list[WireCopy] = []
    per_byte_lost = [False] * SIZE
    front = 0
    next_gid = 0
    fin_acked = False
    fin_lost = False
    fin_sent = False
    recv_high = 0
    app_read = 0

    def draw() -> int:
        nonlocal seed
        seed = next_seed(seed)
        return seed

    def snapshot() -> str:
        nonlocal app_read
        lost_any = any(units[k].status == "todo" for k in range(front))
        # SendBuffer::pending(limit)
        def pending(limit: int) -> bool:
            if lost_any:
                return True
            if front < SIZE and front < limit:
                return True
            return (not fin_acked) and front == SIZE and (fin_lost or not fin_sent)

        pend_size = pending(SIZE)
        pend_zero = pending(0)
        base = 0
        while base < SIZE and units[base].status == "acked":
            base += 1
        buffered = SIZE - base
        all_acked = base == SIZE
        done = all_acked
        got = []
        while app_read < SIZE and units[app_read].delivered != 0:
            got.append(STREAM[app_read])
            app_read += 1
        line = "O {} {} {} {} {}".format(
            bit(pend_size), bit(pend_zero), bit(done), buffered, len(got))
        for value in got:
            line += f" {value}"
        return line

    def reset_round() -> None:
        nonlocal units, byte_ids, copies, per_byte_lost, front, next_gid
        nonlocal fin_acked, fin_lost, fin_sent, recv_high, app_read, round_sends
        units = [Unit() for _ in range(SIZE)]
        byte_ids = [[[] for _ in range(3)] for _ in range(SIZE)]
        copies = []
        per_byte_lost = [False] * SIZE
        front = 0
        next_gid = 0
        fin_acked = False
        fin_lost = False
        fin_sent = False
        recv_high = 0
        app_read = 0
        round_sends = [0] * SIZE
        ops.append((RESET, 0, 0, 0))
        expected.append("R")
        expected.append(snapshot())

    def apply_send_chunk(offset: int, length: int, fin: bool, path: int) -> None:
        nonlocal next_gid, fin_sent
        gid = next_gid
        next_gid += 1
        copies.append(WireCopy(offset, length, fin, path, gid))
        for byte in range(offset, offset + length):
            units[byte].send(path)
            byte_ids[byte][path].insert(0, gid)
            round_sends[byte] += 1
            if round_sends[byte] == 3:
                stats["units_sent_three_times"] += 1
            if round_sends[byte] > stats["max_sends_one_unit_in_round"]:
                stats["max_sends_one_unit_in_round"] = round_sends[byte]
        if fin:
            fin_sent = True

    def copy_event(kind: int) -> None:
        nonlocal fin_acked, fin_lost, recv_high
        existing = len(copies)
        if existing == 0:
            g = draw() % 3
        else:
            r = draw()
            if r % 100 < 12:
                g = existing + (r >> 32) % 2
            else:
                g = (r >> 17) % existing
        ops.append((kind, g, 0, 0))
        if g >= len(copies):
            expected.append("E" if kind != ARRIVE else "G 0 0")
            return
        cp = copies[g]
        start, end = cp.offset, cp.offset + cp.length
        if kind == ARRIVE:
            cp.arrived = True
            growth = max(0, end - recv_high)
            recv_high = max(recv_high, end)
            for byte in range(start, end):
                ids = byte_ids[byte][cp.path]
                idx = ids.index(cp.gid)
                units[byte].arrive(cp.path, idx)
            expected.append(f"G 1 {growth}")
        elif kind == ACK:
            if cp.arrived:
                counted_after_loss = False
                for byte in range(start, end):
                    ids = byte_ids[byte][cp.path]
                    idx = ids.index(cp.gid)
                    if units[byte].status != "acked" and per_byte_lost[byte]:
                        counted_after_loss = True
                    units[byte].ack(cp.path, idx)
                if counted_after_loss:
                    stats["ack_after_loss"] += 1
                if cp.fin:
                    fin_acked = True
                    fin_lost = False
            expected.append("E")
        elif kind == LOSS:
            if cp.arrived:
                stats["loss_on_arrived_copy"] += 1
            if cp.fin and not fin_acked:
                fin_lost = True
            for byte in range(start, end):
                ids = byte_ids[byte][cp.path]
                idx = ids.index(cp.gid)
                if units[byte].status != "acked":
                    per_byte_lost[byte] = True
                units[byte].lose(cp.path, idx)
            expected.append("E")

    for _round in range(ROUNDS):
        reset_round()
        for _step in range(ROUND):
            pick_seed = draw()
            pick = (pick_seed >> 32) % 100
            if pick < 30:
                p = draw() % 3
                mr = draw()
                if (mr >> 40) % 100 < 75:
                    max_len = 1
                else:
                    max_len = 2 + (mr >> 20) % 3
                lr = draw()
                if (lr >> 40) % 100 < 60:
                    limit = SIZE
                else:
                    limit = (lr >> 20) % (SIZE + 1)
                stats["poll_ops"] += 1
                ops.append((POLL, p, max_len, limit))
                # Expected poll result from the model plus driver bookkeeping.
                lost_bytes = [k for k in range(front) if units[k].status == "todo"]
                expected_chunk = None
                if max_len == 0:
                    expected_chunk = None
                elif lost_bytes:
                    first = lost_bytes[0]
                    run = 0
                    while (first + run < front and units[first + run].status == "todo"
                           and run < max_len):
                        run += 1
                    stop = first + run
                    fin = fin_lost and stop == SIZE
                    if fin:
                        fin_lost = False
                    expected_chunk = (first, run, fin)
                elif front < SIZE and front < limit:
                    length = min(SIZE - front, limit - front, max_len)
                    stop = front + length
                    fin = stop == SIZE and not fin_acked and not fin_sent
                    if fin:
                        fin_sent = True
                    expected_chunk = (front, length, fin)
                    front = stop
                if expected_chunk is None:
                    expected.append("P 0 0 0 0")
                else:
                    off, length, fin = expected_chunk
                    expected.append(f"P 1 {off} {length} {bit(fin)}")
                    if length > 1:
                        stats["chunk_longer_than_one"] += 1
                    apply_send_chunk(off, length, fin, p)
                if lost_bytes:
                    # first byte is a retransmission; it is still sent again
                    pass
            elif pick < 55:
                stats["arrive_ops"] += 1
                copy_event(ARRIVE)
            elif pick < 73:
                stats["ack_ops"] += 1
                copy_event(ACK)
            elif pick < 88:
                stats["loss_ops"] += 1
                copy_event(LOSS)
            else:
                stats["abandon_ops"] += 1
                p = draw() % 3
                ops.append((ABANDON, p, 0, 0))
                on_path = [cp for cp in copies if cp.path == p]
                if len(on_path) >= 2:
                    stats["abandon_several_copies"] += 1
                if on_path:
                    stats["abandon_with_copies"] += 1
                    for cp in on_path:
                        if cp.fin and not fin_acked:
                            fin_lost = True
                        start, end = cp.offset, cp.offset + cp.length
                        for byte in range(start, end):
                            ids = byte_ids[byte][p]
                            idx = ids.index(cp.gid)
                            if units[byte].status != "acked":
                                per_byte_lost[byte] = True
                            units[byte].lose(p, idx)
                    for byte in range(SIZE):
                        units[byte].abandon(p)
                        byte_ids[byte][p] = []
                    copies = [cp for cp in copies if cp.path != p]
                expected.append("E")
            expected.append(snapshot())

    if any(unit.delivered > 1 for unit in units):
        raise CheckError("model delivered a unit more than once")
    stats["steps"] = STEPS
    stats["rounds"] = ROUNDS
    for key in ("loss_on_arrived_copy", "ack_after_loss", "abandon_several_copies",
                "chunk_longer_than_one"):
        if stats[key] == 0:
            raise CheckError(f"required situation did not happen: {key}")
    if stats["units_sent_three_times"] == 0:
        raise CheckError("required situation did not happen: a unit sent three times")
    return ops, expected, stats


def compare_output(stdout: str, expected: list[str]) -> None:
    lines = stdout.splitlines()
    if len(lines) != len(expected):
        raise CheckError(f"output line count mismatch: expected {len(expected)}, got {len(lines)}")
    for index, (got, want) in enumerate(zip(lines, expected)):
        if got != want:
            op_index = index // 2
            kind = "result" if index % 2 == 0 else "snapshot"
            raise CheckError(
                f"{kind} mismatch at operation {op_index}: expected {want!r}, got {got!r}")


def mutate_lost_not_resent(text: str) -> str:
    old = "            self.lost_bytes += self.lost.insert(start, stop);\n"
    new = "            let _ = (start, stop);\n"
    if text.count(old) != 1:
        raise SetupError("mutation target (lost insert) not found exactly once in buffers.rt")
    return text.replace(old, new)


def mutate_acked_resent(text: str) -> str:
    old = ("            self.acked.insert(start, stop);\n"
           "            self.lost_bytes -= self.lost.remove(start, stop);\n")
    new = ("            self.acked.insert(start, stop);\n"
           "            self.lost_bytes += self.lost.insert(start, stop);\n")
    if text.count(old) != 1:
        raise SetupError("mutation target (acked remove lost) not found exactly once in buffers.rt")
    return text.replace(old, new)


def run_check(mutate: int = 0) -> Counter:
    if not Path(RATTLE_BUILD[-1]).is_file():
        raise SetupError(f"Rattle not found: {RATTLE_BUILD[-1]}")
    if not BUFFERS.is_file():
        raise SetupError(f"buffers.rt not found: {BUFFERS}")
    ops, expected, stats = simulate()
    WORK.mkdir(exist_ok=True)
    source = BUFFERS.read_text(encoding="utf-8")
    if mutate == 1:
        source = mutate_lost_not_resent(source)
    elif mutate == 2:
        source = mutate_acked_resent(source)
    with tempfile.TemporaryDirectory(prefix="send-check-", dir=WORK) as temp:
        root = Path(temp)
        (root / "buffers.rt").write_text(source, encoding="utf-8")
        for name in ("core.rt", "ranges.rt", "stream.rt"):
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
            raise CheckError(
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
    for key in ("steps", "rounds", "poll_ops", "arrive_ops", "ack_ops",
                "loss_ops", "abandon_ops", "abandon_with_copies",
                "loss_on_arrived_copy", "ack_after_loss", "abandon_several_copies",
                "chunk_longer_than_one", "units_sent_three_times",
                "max_sends_one_unit_in_round"):
        print(f"  {key}: {stats[key]}")


def main() -> int:
    args = sys.argv[1:]
    if args not in ([], ["--mutate"]):
        print("usage: check_send.py [--mutate]", file=sys.stderr)
        return 2
    if args == ["--mutate"]:
        for number, label in ((1, "lost data not sent again"),
                              (2, "acked data sent again")):
            try:
                run_check(number)
            except SetupError as exc:
                print(f"check_send setup failed: {exc}", file=sys.stderr)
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
        print(f"check_send setup failed: {exc}", file=sys.stderr)
        return 1
    except CheckError as exc:
        print(f"check_send failed: {exc}", file=sys.stderr)
        return 1
    print(f"send model matches Rattle: {SIZE} bytes, {STEPS} steps in {ROUNDS} rounds")
    print_stats(stats)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
