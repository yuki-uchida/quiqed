"""Test Rattle SentPackets<u64>, NewReno and CUBIC against the AnTT Flight model.

The AnTT model in proof/src/Flight.antt tracks, for one path (one packet
number space): next packet number, list of tracked packets (number and size),
inFlight, congestion window, fixed mtu, and a ghost list of settled numbers.
Events are send, probe, skip, ack, lose, congestion, collapse, reroute, and
discard.

This script transcribes the Flight model in Python and derives the ack window
growth `g`, the moment of `congestion` and what it leaves of the window
independently from the rules of RFC 9002 section 7 (slow start, congestion
avoidance, recovery period, minimum window 2 * mtu, persistent congestion) and,
for CUBIC, of RFC 9438 section 4, rounded as cubic.rt rounds. For each of the two
it runs at least 20,000 deterministic
pseudo-random events across many short runs starting from a fresh state against
both the Python model and `SentPackets<u64>` + `Congestion` from
rattle/engine/recovery.rt and recovery/, compiled with Rattle, driven the way connection_send.rt,
connection_receive.rt, and connection.rt drive them:
- `send`: gated on `in_flight < window`, records in SentPackets and calls on_sent;
- `probe`: ignores window (RFC 9002 section 7.5);
- `skip`: advances next packet number without tracking;
- `ack`: multi-range RangeSet, updates largest/loss_time, calls on_acked with
  the engine's app-limited check and then on_ack (or rejects Unsent with no state change);
- `detect_lost`: uses an Rtt estimator with times triggering both packet
  threshold and time threshold losses, calls on_lost and on_congestion per
  lost packet with bytes > 0;
- `collapse`: calls on_persistent;
- `reroute`: resets Congestion and zeroes bytes of all tracked packets (matching
  reset_route in connection_send.rt);
- `discard`: take_all + forget each packet's bytes.

After every event it compares: `in_flight`, `window`, the numbers returned as
acknowledged or lost (or Unsent error), the numbers still tracked, and
`next_pn`.

PROVED in proof/src/Flight.antt (for every start and every finite event list, for
any growth and any reduction, so whichever algorithm chooses them):
- inFlight equals the sum of sizes of tracked packets (no leak);
- every number occurs at most once across tracked and ghost lists;
- tracked packets stay tracked until entered into the ghost list;
- ack for a settled or unsent number leaves the whole state unchanged;
- window is never below 2 * mtu;
- when tracked is empty, inFlight is 0 and (for mtu >= 1) send tracks a packet;
- send tracks a packet only when inFlight < window, leaving inFlight < window + b.

ONLY TESTED here (NOT proved):
- that SentPackets<u64> and Congestion with NewReno and CUBIC match the model;
- the exact slow-start/congestion-avoidance growth `g`, the reductions to 1/2 and
  7/10, and recovery-start gating;
- RangeSet multi-range decoding, Rtt::loss_delay arithmetic, and u64
  saturation / MAX_PN bounds.
No number is left unused here (SentPackets::omit is never called), so the packet
threshold counts plain packet numbers.

`--mutate` breaks a temporary copy of these files in five ways, one
after the other, and succeeds only if every mutation is detected:
  (a) on_lost does not reduce in_flight;
  (b) on_congestion forgets the 2 * mtu floor;
  (c) skip does not use up a packet number;
  (d) ack drops an unacknowledged packet without returning it;
  (e) CUBIC halves the window.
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
from toolchain import LIBS, WINDOWS, RATTLE, RATTLE_BUILD, TOOLS  # noqa: E402

ENGINE = ROOT / "rattle/engine"
RATTLE_EXE = RATTLE / "rattle.exe"

SEED = 0x2026_122B
MUL = 6364136223846793005
INC = 1442695040888963407
MASK = (1 << 64) - 1

INITIAL_WINDOW_FLOOR = 14_720
PACKET_THRESHOLD = 3
GRANULARITY = 1_000
MAX_PN = 4_611_686_018_427_387_903
MTU_CHOICES = (1200, 1280, 1452)
START_CLOCK = 0  # the first packets are younger than the loss delay

ALGORITHMS = ("newreno", "cubic")
RUNS = 100  # for each of them
OPS_PER_RUN = 220  # 22,000 events for each of them

OP_RESET = 0
OP_SEND = 1
OP_PROBE = 2
OP_SKIP = 3
OP_ACK = 4
OP_DETECT_LOST = 5
OP_PERSISTENT = 6
OP_REROUTE = 7
OP_DISCARD = 8
OP_TICK = 9

DRIVER_TEMPLATE = """#![dialect(Rust)]
mod ranges;
mod recovery;

use crate::ranges::RangeSet;
use crate::recovery::{Algorithm, Congestion, Rtt, Sent, SentPackets};

// Flat op encoding: each record is (op, a, b, c, d, e, f, g) = 8 u64s.
const OP_COUNT: usize = __OP_COUNT__;
const STRIDE: usize = 8;
const OPS: [u64; __OPS_LEN__] = [
__OPS__
];

fn print_state(tag: &str, cc: &Congestion, sent: &mut SentPackets<u64>, ret: &[u64], err: bool) {
    let next = match sent.next_pn() {
        Some(n) => n as i128,
        None => -1,
    };
    print!("{} {} {} {} {}", tag, cc.in_flight, cc.window, next, if err { 1 } else { 0 });
    print!(" r {}", ret.len());
    let mut i = 0;
    while i < ret.len() {
        print!(" {}", ret[i]);
        i += 1;
    }
    let mut tracked: Vec<u64> = Vec::new();
    for p in sent.in_flight() {
        tracked.push(p.pn);
    }
    print!(" t {}", tracked.len());
    let mut j = 0;
    while j < tracked.len() {
        print!(" {}", tracked[j]);
        j += 1;
    }
    println!("");
}

fn main() {
    let mut mtu: u64 = 1200;
    let mut algorithm = Algorithm::NewReno;
    let mut cc = Congestion::new(algorithm, mtu);
    let mut sent: SentPackets<u64> = SentPackets::new(__PKT_THRESH__);
    let mut rtt = Rtt::new(100_000);
    rtt.update(100_000, 0);
    let mut now: u64 = __START_CLOCK__;
    let mut ret: Vec<u64> = Vec::new();

    let mut idx = 0usize;
    while idx < OP_COUNT {
        let base = idx * STRIDE;
        let op = OPS[base];
        let a = OPS[base + 1];
        let b = OPS[base + 2];
        let c = OPS[base + 3];
        let d = OPS[base + 4];
        let e = OPS[base + 5];
        let f = OPS[base + 6];
        let g = OPS[base + 7];
        ret.clear();
        let mut err = false;

        if op == 0 {
            // RESET: a = mtu, b = rtt_us, c = algorithm
            mtu = a;
            algorithm = if c == 0 { Algorithm::NewReno } else { Algorithm::Cubic };
            cc = Congestion::new(algorithm, mtu);
            sent = SentPackets::new(__PKT_THRESH__);
            rtt = Rtt::new(b);
            rtt.update(b, 0);
            now = __START_CLOCK__;
        } else if op == 1 {
            // SEND: a = bytes
            if cc.in_flight < cc.window {
                if let Some(pn) = sent.next_pn() {
                    let stamp = cc.on_sent(a, now);
                    sent.record(Sent { pn, time: now, bytes: a, eliciting: true, stamp, payload: pn });
                }
            }
        } else if op == 2 {
            // PROBE: a = bytes (ignores window, RFC 9002 section 7.5)
            if let Some(pn) = sent.next_pn() {
                let stamp = cc.on_sent(a, now);
                sent.record(Sent { pn, time: now, bytes: a, eliciting: true, stamp, payload: pn });
            }
        } else if op == 3 {
            // SKIP: packet holding only an ACK
            sent.skip();
        } else if op == 4 {
            // ACK: a = range_count (1..=3), (b,c), (d,e), (f,g)
            let mut ranges = RangeSet::new();
            if a >= 1 {
                ranges.insert(b, c);
            }
            if a >= 2 {
                ranges.insert(d, e);
            }
            if a >= 3 {
                ranges.insert(f, g);
            }
            let bound = if cc.slow_start() { cc.window / 2 } else { cc.window };
            let margin = 3u64.saturating_mul(mtu);
            let limited = cc.in_flight.saturating_add(margin) >= bound;
            match sent.ack(&ranges) {
                Ok(acked) => {
                    for pkt in acked {
                        ret.push(pkt.pn);
                        if pkt.bytes > 0 {
                            cc.on_acked(&pkt, limited);
                        }
                    }
                    cc.on_ack(now, &rtt);
                }
                Err(_) => {
                    err = true;
                }
            }
        } else if op == 5 {
            // DETECT_LOST: a = delta_us added to now
            now = now.saturating_add(a);
            let lost = sent.detect_lost(now, &rtt);
            for pkt in lost {
                ret.push(pkt.pn);
                if pkt.bytes > 0 {
                    cc.on_lost(&pkt, now);
                    cc.on_congestion(pkt.time, now);
                }
            }
        } else if op == 6 {
            // PERSISTENT congestion
            cc.on_persistent();
        } else if op == 7 {
            // REROUTE: exact logic of reset_route in connection_send.rt
            cc = Congestion::new(algorithm, mtu);
            for pkt in sent.in_flight() {
                pkt.bytes = 0;
            }
        } else if op == 8 {
            // DISCARD: take_all + forget each packet's bytes
            let all = sent.take_all();
            for pkt in all {
                ret.push(pkt.pn);
                cc.forget(pkt.bytes);
            }
        } else if op == 9 {
            // TICK: advance clock by a us
            now = now.saturating_add(a);
        }

        print_state("S", &cc, &mut sent, &ret, err);
        idx += 1;
    }
    println!("DONE");
}
"""


class CheckError(Exception):
    """A build, run, or model-comparison failure."""


class SetupError(Exception):
    """A missing tool or a mutation that could not be applied."""


def initial_window(mtu: int) -> int:
    # RFC 9002 section 7.2: min(10 * max_datagram_size, max(14720, 2 * max_datagram_size))
    return min(10 * mtu, max(INITIAL_WINDOW_FLOOR, 2 * mtu))


def loss_delay(rtt_us: int) -> int:
    # RFC 9002 section 6.1.2: max(9/8 * max(smoothed, latest), kGranularity)
    # After a single update with rtt_us, smoothed == latest == rtt_us.
    return max(GRANULARITY, rtt_us + rtt_us // 8)


class CubicModel:
    """RFC 9438 section 4, in bytes and microseconds."""

    def __init__(self) -> None:
        self.w_max = 0
        self.cwnd_prior = 0
        self.epoch: dict[str, int] | None = None

    @staticmethod
    def _rise(us: int, mtu: int) -> int:
        # C * t^3 with C = 0.4, by way of millionths of a square and of a cubic second.
        us = min(us, 260_000_000)
        return us * us // 10**6 * us // 10**6 * 2 * mtu // 5_000_000

    def _w_cubic(self, us: int, mtu: int) -> int:
        assert self.epoch is not None
        k = self.epoch["k"]
        return max(0, self.w_max - self._rise(k - us, mtu)) if us < k else self.w_max + self._rise(us - k, mtu)

    def reduce(self, cwnd: int, stats: Counter) -> int:
        if cwnd < self.w_max:
            stats["cubic_fast_convergence"] += 1
        self.w_max = cwnd * 17 // 20 if cwnd < self.w_max else cwnd
        self.cwnd_prior = cwnd
        self.epoch = None
        return cwnd * 7 // 10

    def timeout(self) -> None:
        self.w_max = 0
        self.epoch = None

    def pause(self, now: int) -> None:
        if self.epoch:
            self.epoch["updated"] = now

    def growth(self, acked: int, now: int, rtt_us: int, cwnd: int, mtu: int, stats: Counter) -> int:
        if acked == 0:
            self.pause(now)
            return 0
        if self.epoch is None:
            self.w_max = max(self.w_max, cwnd)
            k = 0
            for bit in reversed(range(28)):
                if self._rise(k + (1 << bit) - 1, mtu) < self.w_max - cwnd:
                    k += 1 << bit
            self.epoch = {"k": k, "t": 0, "updated": now, "w_est": cwnd, "acked": 0}
        e = self.epoch
        e["t"] += now - e["updated"]
        e["updated"] = now
        e["acked"] += acked * (9 if e["w_est"] < self.cwnd_prior else 17)
        e["w_est"] += e["acked"] // (17 * cwnd) * mtu
        e["acked"] %= 17 * cwnd
        if self._w_cubic(e["t"], mtu) < e["w_est"]:
            stats["cubic_reno_friendly"] += 1
            return max(0, e["w_est"] - cwnd)
        stats["cubic_curve"] += 1
        target = self._w_cubic(e["t"] + rtt_us, mtu)
        return min(max(0, target - cwnd), cwnd // 2) * acked // cwnd


class FlightModel:
    """Direct transcription of proof/src/Flight.antt plus independent RFC 9002 s7 rules."""

    __slots__ = (
        "next_pn", "tracked", "in_flight", "window", "mtu", "ghost",
        # Independent RFC 9002 section 7 state (computes `g` and `congestion` moment)
        "ssthresh", "recovery_start", "bytes_acked", "cubic",
        # Packet metadata needed for RFC 9002 loss detection / recovery period
        "sent_times", "largest_acked", "rtt_us", "now", "skipped", "lost_pns", "rerouted_pns",
    )

    def __init__(self, algorithm: str, mtu: int, rtt_us: int) -> None:
        self.cubic = CubicModel() if algorithm == "cubic" else None
        self.next_pn = 0
        self.tracked: list[tuple[int, int]] = []  # (pn, bytes), ascending
        self.in_flight = 0
        self.window = max(initial_window(mtu), 2 * mtu)
        self.mtu = mtu
        self.ghost: list[int] = []
        self.ssthresh: int | None = None
        self.recovery_start: int | None = None
        self.bytes_acked = 0
        self.sent_times: dict[int, int] = {}
        self.largest_acked: int | None = None
        self.rtt_us = rtt_us
        self.now = START_CLOCK
        self.skipped: set[int] = set()
        self.lost_pns: set[int] = set()
        self.rerouted_pns: set[int] = set()

    def _find(self, pn: int) -> int | None:
        for i, (p, _sz) in enumerate(self.tracked):
            if p == pn:
                return i
        return None

    def _app_limited(self) -> bool:
        slow_start = self.ssthresh is None or self.window < self.ssthresh
        bound = self.window // 2 if slow_start else self.window
        return self.in_flight + 3 * self.mtu >= bound

    def _rfc9002_ack_growth(self, size: int, sent_at: int, limited: bool) -> int:
        # RFC 9002 section 7.3: no growth if app-limited (here: not limited) or sent in recovery.
        if size == 0 or not limited:
            return 0
        if self.recovery_start is not None and sent_at <= self.recovery_start:
            return 0
        if self.ssthresh is None or self.window < self.ssthresh:
            # Slow start: grow by bytes acknowledged.
            return size
        # Congestion avoidance: accumulate bytes_acked; once >= window, grow by mtu.
        self.bytes_acked += size
        if self.cubic:
            return 0  # Once for the whole ACK, in step_ack.
        if self.bytes_acked >= self.window:
            self.bytes_acked -= self.window
            return self.mtu
        return 0

    def _rfc9002_congestion(self, sent_at: int, now: int, stats: Counter) -> bool:
        # RFC 9002 section 7.3.2: enter recovery only if packet sent after recovery_start.
        if self.recovery_start is not None and sent_at <= self.recovery_start:
            return False
        left = self.cubic.reduce(self.window, stats) if self.cubic else self.window // 2
        self.ssthresh = left
        # Flight.antt `congestion w`: window = max(w, 2 * mtu).
        self.window = max(left, 2 * self.mtu)
        self.recovery_start = now
        self.bytes_acked = 0
        return True

    def _wake(self) -> None:
        # RFC 9438 section 5.8: time with nothing in flight does not count.
        if self.cubic and self.in_flight == 0:
            self.cubic.pause(self.now)

    def step_send(self, size: int, stats: Counter) -> None:
        if self.in_flight < self.window:
            self._wake()
            pn = self.next_pn
            self.next_pn = pn + 1
            self.tracked.append((pn, size))
            self.in_flight += size
            self.sent_times[pn] = self.now
            stats["send_accepted"] += 1
        else:
            stats["send_refused"] += 1

    def step_probe(self, size: int, stats: Counter) -> None:
        if self.in_flight >= self.window:
            stats["probe_above_window"] += 1
        self._wake()
        pn = self.next_pn
        self.next_pn = pn + 1
        self.tracked.append((pn, size))
        self.in_flight += size
        self.sent_times[pn] = self.now
        stats["probe_ops"] += 1

    def step_skip(self, stats: Counter) -> None:
        self.skipped.add(self.next_pn)
        self.next_pn += 1
        stats["skip_ops"] += 1

    def step_ack(self, ranges: list[tuple[int, int]], stats: Counter) -> tuple[list[int], bool]:
        if not ranges:
            return [], False
        end = ranges[-1][1]
        if end > self.next_pn:
            stats["ack_unsent"] += 1
            return [], True
        # Check for late ACKs on lost / skipped packets inside these ranges.
        for lo, hi in ranges:
            for p in self.lost_pns:
                if lo <= p < hi:
                    stats["late_ack_for_lost"] += 1
            for p in self.skipped:
                if lo <= p < hi:
                    stats["ack_for_skipped"] += 1
        self.largest_acked = end - 1 if self.largest_acked is None else max(self.largest_acked, end - 1)
        limited = self._app_limited()
        acked: list[int] = []
        # Collect tracked packets in ascending order that fall inside any range.
        hits = [
            (pn, sz) for (pn, sz) in self.tracked
            if any(lo <= pn < hi for (lo, hi) in ranges)
        ]
        if len(ranges) >= 2:
            stats["ack_multi_range"] += 1
        for pn, sz in hits:
            if pn in self.rerouted_pns and sz == 0:
                stats["ack_after_reroute"] += 1
            idx = self._find(pn)
            assert idx is not None
            self.tracked.pop(idx)
            # Flight.antt `ack` step: truncated subtraction, ghost append, window += g.
            self.in_flight = max(0, self.in_flight - sz)
            self.ghost.append(pn)
            g = self._rfc9002_ack_growth(sz, self.sent_times[pn], limited)
            self.window += g
            acked.append(pn)
        if self.cubic and any(sz > 0 for _pn, sz in hits):
            self.window += self.cubic.growth(self.bytes_acked, self.now, self.rtt_us, self.window, self.mtu, stats)
            self.bytes_acked = 0
        if acked:
            stats["ack_hit_packets"] += len(acked)
        return acked, False

    def step_detect_lost(self, delta_us: int, stats: Counter) -> list[int]:
        self.now += delta_us
        if self.largest_acked is None:
            return []
        largest = self.largest_acked
        delay = loss_delay(self.rtt_us)
        lost_hits: list[tuple[int, int]] = []
        for pn, sz in self.tracked:
            if pn >= largest:
                continue
            by_pkt = (largest - pn) >= PACKET_THRESHOLD
            by_time = self.sent_times[pn] + delay <= self.now
            if by_pkt or by_time:
                if by_pkt:
                    stats["loss_by_packet_threshold"] += 1
                if by_time:
                    stats["loss_by_time_threshold"] += 1
                lost_hits.append((pn, sz))
        lost_pns: list[int] = []
        events_this_call = 0
        nonzero_losses = 0
        for pn, sz in lost_hits:
            idx = self._find(pn)
            assert idx is not None
            self.tracked.pop(idx)
            self.in_flight = max(0, self.in_flight - sz)
            self.ghost.append(pn)
            self.lost_pns.add(pn)
            lost_pns.append(pn)
            if sz > 0:
                nonzero_losses += 1
                if self._rfc9002_congestion(self.sent_times[pn], self.now, stats):
                    events_this_call += 1
                    stats["congestion_events"] += 1
                    if self.window == 2 * self.mtu:
                        stats["window_at_floor"] += 1
        if nonzero_losses >= 2 and events_this_call == 1:
            stats["multi_loss_single_reduction"] += 1
        return lost_pns

    def step_persistent(self, stats: Counter) -> None:
        self.window = 2 * self.mtu
        if self.cubic:
            self.cubic.timeout()
        self.recovery_start = None
        self.bytes_acked = 0
        stats["persistent_ops"] += 1
        stats["window_at_floor"] += 1

    def step_reroute(self, stats: Counter) -> None:
        if self.tracked and self.in_flight > 0:
            stats["reroute_with_in_flight"] += 1
            for pn, _sz in self.tracked:
                self.rerouted_pns.add(pn)
        # Flight.antt `reroute w`: zero all tracked sizes, in_flight = 0, window = max(w, 2*mtu).
        self.tracked = [(pn, 0) for (pn, _sz) in self.tracked]
        self.in_flight = 0
        w = initial_window(self.mtu)
        self.window = max(w, 2 * self.mtu)
        self.ssthresh = None
        self.recovery_start = None
        self.bytes_acked = 0
        if self.cubic:
            self.cubic = CubicModel()
        stats["reroute_ops"] += 1

    def step_discard(self, stats: Counter) -> list[int]:
        out: list[int] = []
        for pn, sz in self.tracked:
            self.ghost.append(pn)
            self.in_flight = max(0, self.in_flight - sz)
            out.append(pn)
        self.tracked = []
        stats["discard_ops"] += 1
        return out

    def check_invariants(self) -> None:
        if self.in_flight != sum(sz for _pn, sz in self.tracked):
            raise CheckError("model invariant violated: in_flight != sum of tracked sizes")
        if self.window < 2 * self.mtu:
            raise CheckError("model invariant violated: window < 2 * mtu")
        if len(set(pn for pn, _ in self.tracked) | set(self.ghost)) != len(self.tracked) + len(self.ghost):
            raise CheckError("model invariant violated: duplicate pn in tracked + ghost")


def merge_ranges(raw: list[tuple[int, int]]) -> list[tuple[int, int]]:
    """Canonical sorted disjoint non-touching half-open intervals matching RangeSet."""
    valid = sorted((a, b) for a, b in raw if a < b)
    out: list[tuple[int, int]] = []
    for a, b in valid:
        if out and a <= out[-1][1]:
            out[-1] = (out[-1][0], max(out[-1][1], b))
        else:
            out.append((a, b))
    return out


def generate_and_simulate() -> tuple[list[tuple[int, ...]], list[str], Counter]:
    seed = SEED

    def draw(n: int) -> int:
        nonlocal seed
        seed = (seed * MUL + INC) & MASK
        return (seed >> 16) % n

    ops: list[tuple[int, ...]] = []
    expected: list[str] = []
    stats = Counter()

    def record_expected(m: FlightModel, ret: list[int], err: bool) -> None:
        m.check_invariants()
        tracked = [pn for pn, _sz in m.tracked]
        parts = ["S", str(m.in_flight), str(m.window), str(m.next_pn), "1" if err else "0",
                 "r", str(len(ret)), *(str(x) for x in ret),
                 "t", str(len(tracked)), *(str(x) for x in tracked)]
        expected.append(" ".join(parts))

    for run_idx in range(RUNS * len(ALGORITHMS)):
        algorithm = run_idx // RUNS
        mtu = MTU_CHOICES[run_idx % len(MTU_CHOICES)]
        rtt_us = 40_000 + draw(80_000)
        m = FlightModel(ALGORITHMS[algorithm], mtu, rtt_us)
        op = (OP_RESET, mtu, rtt_us, algorithm, 0, 0, 0, 0)
        ops.append(op)
        record_expected(m, [], False)

        for step_idx in range(OPS_PER_RUN - 1):
            stats["events"] += 1
            stats[f"{ALGORITHMS[algorithm]}_events"] += 1
            r = draw(100)
            if r < 34:
                # SEND with realistic sizes including full-MTU and small packets
                sz = mtu if draw(3) != 0 else 100 + draw(mtu - 99)
                ops.append((OP_SEND, sz, 0, 0, 0, 0, 0, 0))
                m.step_send(sz, stats)
                record_expected(m, [], False)
            elif r < 40:
                # PROBE (ignores window)
                sz = mtu if draw(2) == 0 else 128 + draw(mtu)
                ops.append((OP_PROBE, sz, 0, 0, 0, 0, 0, 0))
                m.step_probe(sz, stats)
                record_expected(m, [], False)
            elif r < 45:
                # SKIP
                ops.append((OP_SKIP, 0, 0, 0, 0, 0, 0, 0))
                m.step_skip(stats)
                record_expected(m, [], False)
            elif r < 68:
                # ACK with 1..3 ranges; mix of in-range, multi-range, skipped, lost, and unsent.
                raw_ranges: list[tuple[int, int]] = []
                mode = draw(20)
                if mode == 0 and m.next_pn < MAX_PN - 10:
                    # Deliberately unsent packet number
                    lo = m.next_pn + draw(3)
                    raw_ranges.append((lo, lo + 1 + draw(2)))
                elif mode == 1 and m.lost_pns:
                    # Late ACK for a previously lost packet
                    p = sorted(m.lost_pns)[draw(len(m.lost_pns))]
                    raw_ranges.append((p, p + 1))
                elif mode == 2 and m.skipped:
                    # ACK for a skipped packet
                    p = sorted(m.skipped)[draw(len(m.skipped))]
                    raw_ranges.append((p, p + 1))
                elif m.next_pn > 0:
                    n_ranges = 1 + draw(3)
                    for _ in range(n_ranges):
                        lo = draw(m.next_pn)
                        span = 1 + draw(4)
                        hi = min(m.next_pn, lo + span)
                        raw_ranges.append((lo, hi))
                else:
                    raw_ranges.append((0, 1))
                canon = merge_ranges(raw_ranges)[:3]
                if not canon:
                    canon = [(0, 0)]
                padded = canon + [(0, 0)] * (3 - len(canon))
                ops.append((OP_ACK, len(canon),
                            padded[0][0], padded[0][1],
                            padded[1][0], padded[1][1],
                            padded[2][0], padded[2][1]))
                ret, err = m.step_ack(canon, stats)
                record_expected(m, ret, err)
            elif r < 82:
                # DETECT_LOST with delta sometimes below loss_delay (packet threshold only)
                # and sometimes above loss_delay (time threshold).
                delay = loss_delay(m.rtt_us)
                if draw(3) == 0:
                    delta = delay + draw(delay)
                else:
                    delta = draw(max(1, delay // 4))
                ops.append((OP_DETECT_LOST, delta, 0, 0, 0, 0, 0, 0))
                ret = m.step_detect_lost(delta, stats)
                record_expected(m, ret, False)
            elif r < 86:
                # PERSISTENT congestion
                ops.append((OP_PERSISTENT, 0, 0, 0, 0, 0, 0, 0))
                m.step_persistent(stats)
                record_expected(m, [], False)
            elif r < 90:
                # REROUTE
                ops.append((OP_REROUTE, 0, 0, 0, 0, 0, 0, 0))
                m.step_reroute(stats)
                record_expected(m, [], False)
            elif r < 93:
                # DISCARD
                ops.append((OP_DISCARD, 0, 0, 0, 0, 0, 0, 0))
                ret = m.step_discard(stats)
                record_expected(m, ret, False)
            else:
                # TICK clock forward
                delta = 5_000 + draw(40_000)
                ops.append((OP_TICK, delta, 0, 0, 0, 0, 0, 0))
                m.now += delta
                record_expected(m, [], False)

    expected.append("DONE")

    required = (
        "late_ack_for_lost",
        "ack_unsent",
        "ack_for_skipped",
        "loss_by_packet_threshold",
        "loss_by_time_threshold",
        "multi_loss_single_reduction",
        "window_at_floor",
        "probe_above_window",
        "reroute_with_in_flight",
        "ack_after_reroute",
        "send_refused",
        "ack_multi_range",
        "discard_ops",
        "persistent_ops",
        "cubic_fast_convergence",
        "cubic_reno_friendly",
        "cubic_curve",
    )
    for algorithm in ALGORITHMS:
        if stats[f"{algorithm}_events"] < 20_000:
            raise CheckError(f"need at least 20000 events of {algorithm}, got {stats[f'{algorithm}_events']}")
    for key in required:
        if stats[key] == 0:
            raise CheckError(f"required situation did not occur: {key}")
    return ops, expected, stats


def driver_source(ops: list[tuple[int, ...]]) -> str:
    flat: list[int] = []
    for row in ops:
        flat.extend(row)
    lines = []
    for i in range(0, len(flat), 8):
        lines.append("    " + ", ".join(str(x) for x in flat[i:i + 8]) + ",")
    return (DRIVER_TEMPLATE
            .replace("__OP_COUNT__", str(len(ops)))
            .replace("__OPS_LEN__", str(len(flat)))
            .replace("__OPS__", "\n".join(lines))
            .replace("__PKT_THRESH__", str(PACKET_THRESHOLD))
            .replace("__START_CLOCK__", str(START_CLOCK)))


def apply_mutation(sources: dict[str, str], kind: str) -> None:
    if kind == "a":
        old = (
            "    pub fn on_lost<T>(&mut self, packet: &Sent<T>, now: u64) {\n"
            "        self.in_flight = self.in_flight.saturating_sub(packet.bytes);\n"
        )
        new = (
            "    pub fn on_lost<T>(&mut self, packet: &Sent<T>, now: u64) {\n"
        )
        label = "on_lost does not reduce in_flight"
    elif kind == "b":
        old = "        self.window = reduced.max(least_window(self.mtu));\n"
        new = "        self.window = reduced;\n"
        label = "on_congestion forgets the floor"
    elif kind == "c":
        old = (
            "    pub fn skip(&mut self) {\n"
            "        assert!(self.next_pn().is_some());\n"
            "        self.next += 1;\n"
            "    }\n"
        )
        new = (
            "    pub fn skip(&mut self) {\n"
            "        assert!(self.next_pn().is_some());\n"
            "    }\n"
        )
        label = "skip does not use up a number"
    elif kind == "d":
        old = (
            "            if hit {\n"
            "                acked.push(packet);\n"
            "            } else {\n"
            "                kept.push(packet);\n"
            "            }\n"
        )
        new = (
            "            if hit {\n"
            "                acked.push(packet);\n"
            "            }\n"
        )
        label = "ack drops an unacknowledged packet without returning it"
    elif kind == "e":
        old = "        window.saturating_mul(7) / 10\n"
        new = "        window / 2\n"
        label = "CUBIC halves the window"
    else:
        raise SetupError(f"unknown mutation: {kind}")
    found = [name for name, source in sources.items() for _ in range(source.count(old))]
    if len(found) != 1:
        raise SetupError(f"mutation target ({label}) not found exactly once")
    sources[found[0]] = sources[found[0]].replace(old, new)


def compare_output(stdout: str, expected: list[str]) -> None:
    lines = stdout.splitlines()
    if len(lines) != len(expected):
        raise CheckError(f"line count mismatch: expected {len(expected)}, got {len(lines)}")
    for index, (got, want) in enumerate(zip(lines, expected)):
        if got != want:
            raise CheckError(
                f"line {index} mismatch:\n  expected: {want}\n  got:      {got}")


def run_check(mutate: str | None = None) -> Counter:
    if WINDOWS and not RATTLE_EXE.is_file():
        raise SetupError(f"Rattle compiler not found: {RATTLE_EXE} (TOOLS={TOOLS})")

    ops, expected, stats = generate_and_simulate()
    files = [ENGINE / "ranges.rt", ENGINE / "recovery.rt", *(ENGINE / "recovery").glob("*.rt")]
    sources = {file.relative_to(ENGINE).as_posix(): file.read_text(encoding="utf-8") for file in files}
    if mutate is not None:
        apply_mutation(sources, mutate)

    WORK.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="flight-check-", dir=WORK) as temp:
        root = Path(temp)
        (root / "recovery").mkdir()
        for name, source in sources.items():
            (root / name).write_text(source, encoding="utf-8")
        (root / "main.rt").write_text(driver_source(ops), encoding="utf-8")
        exe = root / "driver.exe"
        cmd = [
            str(RATTLE_EXE), "build", "--unproved", "--baseline",
            "--target", "x86_64-windows", "--library-crates", LIBS,
            "--crate-name", "app", "--output", str(exe),
            *(f"{lib}={RATTLE / 'std' / lib}.rti" for lib in LIBS.split(",")),
            f"app=main.rt,{LIBS}",
        ]
        if not WINDOWS:
            cmd = [*RATTLE_BUILD, "main.rt", str(exe)]
        try:
            built = subprocess.run(
                cmd, cwd=root, capture_output=True, text=True,
                encoding="utf-8", errors="replace", timeout=15)
        except subprocess.TimeoutExpired as exc:
            raise SetupError("Rattle build timed out") from exc
        if built.returncode:
            raise SetupError(
                f"Rattle build failed ({built.returncode}):\n"
                f"{built.stdout[-2000:]}{built.stderr[-2000:]}")
        if not exe.is_file():
            raise SetupError("Rattle build produced no executable")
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
    print("situation counts:")
    for key in (
        "events",
        "send_accepted",
        "send_refused",
        "probe_ops",
        "probe_above_window",
        "skip_ops",
        "ack_multi_range",
        "ack_hit_packets",
        "late_ack_for_lost",
        "ack_unsent",
        "ack_for_skipped",
        "loss_by_packet_threshold",
        "loss_by_time_threshold",
        "congestion_events",
        "multi_loss_single_reduction",
        "window_at_floor",
        "persistent_ops",
        "reroute_ops",
        "reroute_with_in_flight",
        "ack_after_reroute",
        "discard_ops",
        "cubic_fast_convergence",
        "cubic_reno_friendly",
        "cubic_curve",
    ):
        print(f"  {key}: {stats[key]}")


def main() -> int:
    args = sys.argv[1:]
    if args not in ([], ["--mutate"]):
        print("usage: check_flight.py [--mutate]", file=sys.stderr)
        return 2
    if args == ["--mutate"]:
        mutations = (
            ("a", "on_lost does not reduce in_flight"),
            ("b", "on_congestion forgets the floor"),
            ("c", "skip does not use up a number"),
            ("d", "ack drops an unacknowledged packet without returning it"),
            ("e", "CUBIC halves the window"),
        )
        for kind, label in mutations:
            try:
                run_check(kind)
            except SetupError as exc:
                print(f"check_flight setup failed: {exc}", file=sys.stderr)
                return 1
            except CheckError as exc:
                first_line = str(exc).splitlines()[0]
                print(f"mutation ({kind}) detected ({label}): {first_line}")
            else:
                print(f"mutation ({kind}) was NOT detected: {label}", file=sys.stderr)
                return 1
        return 0
    try:
        stats = run_check(None)
    except SetupError as exc:
        print(f"check_flight setup failed: {exc}", file=sys.stderr)
        return 1
    except CheckError as exc:
        print(f"check_flight failed: {exc}", file=sys.stderr)
        return 1
    print(f"flight model matches Rattle: {stats['events']} events across {RUNS * len(ALGORITHMS)} runs")
    print_stats(stats)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
