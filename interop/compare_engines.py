"""Build rattle/engine/trace.rt and blood/trace, run both and compare every line.

python interop/compare_engines.py            compare the two traces
python interop/compare_engines.py --mutate [TEXT]   plant each of MISTAKES, or those with TEXT in their name, in
                                   a copy of the Blood library and require that the comparison reports a difference
"""
import concurrent.futures
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import toolchain
from toolchain import BLOOD, RATTLE_BUILD, ROOT, WORK

GROUPS = (
    "ranges ",
    "encode ",
    "frames ",
    "params ",
    "buffers ",
    "recovery ",
    "acks ",
    "cids ",
    "mtu ",
    "streams ",
    "packet ",
    "connection ",
    "peer ",
)
STATE_GROUPS = ("buffers ", "recovery ", "acks ", "cids ", "mtu ")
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
    "Early",
    "EarlyRefused",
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


# What --mutate plants in a copy of the Blood library: a name, the file, the text and its replacement.
MISTAKES = [
    ("CE ignored", "engine/ecn.blood", "let congestion = c.ce > e.ce", "let congestion = false"),
    ("CE does not lower the window", "engine/connection_receive.blood",
     "            c.paths[pi].congestion.on_ecn(c.paths[pi].newest_acked, now)\n", ""),
    ("BBR does not see CE", "engine/congestion.blood", "        bbr.note_loss(cc.rate)\n", ""),
    ("ECN stopped by a Retry", "engine/connection_send.blood", "if p.route != route { p.ecn.retire() }",
     "p.ecn.retire()"),
    ("empty range", "engine/ranges.blood", "    if start >= end {\n        return 0\n    }", "    if start > end {\n        return 0\n    }"),
    ("answers kept", "engine/connection_send.blood", "        eliciting: false,\n        off_route: true,",
     "        eliciting: true,\n        off_route: true,"),
    ("room of a short packet", "engine/connection_send.blood", "ROOM_SHORT + counts + dcid", "28 + dcid"),
    ("room of a long packet", "engine/connection_send.blood", "ROOM_LONG + counts + dcid", "8 + dcid"),
    ("empty datagrams", "engine/connection.blood", "DATAGRAM_COST: u64 = 64", "DATAGRAM_COST: u64 = 1"),
    ("any PATH_RESPONSE", "engine/connection_receive.blood",
     "{ answered = challenge.answered(data) }",
     "{ answered = .Some(true) }"),
    ("MAX_PATH_ID below the first limit", "engine/connection_receive.blood",
     "if value < c.peer_initial_max_path_id {",
     "if value < 0 {"),
    ("MAX_PATH_ID lowers the limit", "engine/connection_receive.blood",
     "if value > c.peer_max_path_id {",
     "if value != c.peer_max_path_id {"),
    ("MAX_PATH_ID not sent again", "engine/connection_receive.blood",
     "c.max_path_due = true",
     "c.max_path_due = false"),
    ("older path status", "engine/connection_receive.blood",
     "            let newer = match c.paths[pi].peer_status_seq {\n                .Some(s) => sequence > s,",
     "            let newer = match c.paths[pi].peer_status_seq {\n                .Some(s) => sequence != s,"),
    ("last validated path given up", "engine/connection_send.blood",
     "if c.paths[i].id != path && c.paths[i].validated && c.paths[i].abandon_code.is_none() {",
     "if c.paths[i].id != path && c.paths[i].abandon_code.is_none() {"),
    ("faster path's round trip not taken off", "engine/connection_send.blood",
     "saturating_mul(once, rtt - ahead)", "saturating_mul(once, rtt)"),
    ("slower path not held back enough", "engine/connection_send.blood",
     "waiting >= faster\n", "waiting >= faster / 2\n"),
    ("nothing taken over", "engine/connection_send.blood", "        c.take_over(now)\n", ""),
    ("slowest path takes over", "engine/connection_send.blood",
     "!found || own < rtt ||", "!found || own > rtt ||"),
    ("copy counted as there at once", "engine/connection_send.blood",
     "let copy = std.u64.saturating_add(now, rtt)", "let copy = now"),
    ("no number left unused", "engine/connection_send.blood", "c.paths[pi].space.sent.omit_due() {", "false {"),
    ("ACK of an unused number", "engine/recovery.blood", "if ranges.contains(sp.omitted[recent]) {", "if false {"),
    ("unused number taken for a packet", "engine/recovery.blood", "largest - packet.pn - unused >=", "largest - packet.pn >="),
    ("free window not used up", "engine/recovery.blood", "left -= bytes", "left -= 0"),
    ("taken over twice", "engine/recovery.blood",
     "if !waits && pkt.eliciting && !pkt.payload.requeued &&", "if !waits && pkt.eliciting &&"),
    ("taken over while the pacer holds", "engine/connection_send.blood",
     "if start > now { 0 } else { std.num.min(c.paths[best].congestion.available(), c.paths[best].credit(now)) }",
     "c.paths[best].congestion.available()"),
    ("a question fills the window", "engine/connection_send.blood", "if eliciting && !asks { len }", "if eliciting { len }"),
    ("a lost question is congestion", "engine/connection_receive.blood", "            if asked { continue }\n", ""),
    ("silence says nothing about sizes", "engine/connection_send.blood", "c.paths[pi].mtu.start_over()", "c.paths[pi].resized()"),
    ("the middle rounded down", "engine/mtu.blood", "(bound - m.size + 1) / 2", "(bound - m.size) / 2"),
    ("a second Retry", "engine/connection_receive.blood",
     "        || c.ids.retry.is_some()\n        || std.slice.eq(scid", "        || std.slice.eq(scid"),
    ("Retry after an answer", "engine/connection_receive.blood",
     "        || c.stats.received_packets > 0\n        || c.ids.retry.is_some()\n        || std.slice.eq(scid",
     "        || c.ids.retry.is_some()\n        || std.slice.eq(scid"),
    ("versions after a Retry", "engine/connection_receive.blood",
     "        || c.ids.retry.is_some()\n        || !std.slice.eq(dcid", "        || !std.slice.eq(dcid"),
    ("versions after an answer", "engine/connection_receive.blood", "        || c.stats.received_packets > 0\n", ""),
    ("Retry with the ID that the client chose", "engine/connection_receive.blood",
     "        || std.slice.eq(scid, c.ids.original.view_of())\n", ""),
    ("any Retry tag", "engine/connection_receive.blood", "if !std.slice.eq(right[..], packet[end..]) {", "if false {"),
    ("round trip to one of several packets", "engine/connection_receive.blood",
     "if sent.len() > 0 && !repeated {", "if sent.len() > 0 {"),
    ("silence before Retry counts", "engine/connection_send.blood",
     "    p.pto_count = 0\n    p.space.probes = 0\n", "    p.space.probes = 0\n"),
    ("Retry does not count as heard", "engine/connection_receive.blood",
     "    c.last_activity = now\n    c.sent_since_recv = false\n    // The server has forgotten",
     "    // The server has forgotten"),
    ("Retry ID not compared", "engine/connection_receive.blood", " || peer.retry_source_cid != c.ids.retry {", " {"),
    ("no room to close behind a long token", "engine/connection_send.blood", "lo(limit, out.len() + 400)", "lo(limit, start + 400)"),
    ("ID and token run together", "engine/retry.blood", "    out.push(scid.len().to_u8())\n", ""),
    ("early data kept after a refusal", "engine/connection_receive.blood", "        c.forget_early()\n", ""),
    ("early data stays in flight after a refusal", "engine/connection_receive.blood",
     "            c.paths[pi].congestion.forget(packet.bytes)\n", ""),
    ("early data answered only after the handshake", "engine/connection_send.blood",
     "\n        && !(c.side == .Server && c.tls.early() == .Accepted) {", " {"),
    ("early data never announced to the server", "engine/connection_receive.blood",
     "        c.events.push_back(Event.Early)\n", ""),
    ("early data without the remembered limits", "engine/connection.blood",
     "                c.streams.set_peer(old)\n", ""),
    ("early data taken, and open streams keep the old limits", "engine/connection_receive.blood",
     "c.streams.raise_peer(peer)", "c.streams.set_peer(peer)"),
    ("raised limits in the order of opening", "engine/streams.blood",
     "    for (id, i) in s.places.entries_cloned() {\n",
     "    for i in 0..s.streams.len() {\n        let id = s.streams[i].id\n"),
    ("early data that nobody answers for is not refused", "engine/connection_send.blood",
     "    c.answer_early(now, false)\n", ""),
    ("the route before a migration is not asked", "engine/connection_send.blood",
     "                c.paths[pi].probe = .Some(Probe { route: old, challenge: Challenge.new(now, period) })\n", ""),
    ("a return does not end the question", "engine/connection_send.blood",
     "                if probe.route == route { c.paths[pi].end_probe() }\n", ""),
    ("the ID of a route that failed goes on", "engine/connection_send.blood",
     "            let _ = c.paths[pi].remote_ids.switch(false)\n", ""),
    ("the route before shows the new connection ID", "engine/connection_send.blood",
     "if before { ids.before_or_current() } else { ids.current() }", "ids.current()"),
    ("a small answer shows that full datagrams get through", "engine/connection.blood",
     "return .Some(sent.1)", "return .Some(true)"),
    ("a challenge of full size counts as small", "engine/connection_send.blood", "next.last_was_full()\n", ""),
    ("a challenge repeats its bytes", "engine/connection_send.blood",
     "            let token = [0u8; 8]\n            c.tls.random(mut token)\n", "            let token = [0u8; 8]\n"),
    ("only the last challenge counts", "engine/connection.blood", "c.count % MAX_CHALLENGES", "0"),
    ("an ACK for an Initial packet ends the backoff of the client", "engine/connection_receive.blood",
     "if !(c.side == .Client && space == .Initial) {", "if true {"),
    ("the other handshake space is not probed", "engine/connection_send.blood", "        c.handshake.probes = 2\n    }\n", "    }\n"),
    ("the lowest round trip outlives an outage", "engine/connection_receive.blood",
     "                c.paths[i].rtt.min = c.paths[i].rtt.latest\n", ""),
    ("old keys after new ones", "engine/connection_receive.blood", "if opened.stale {", "if false {"),
    ("a stream still flows when all of it has arrived", "engine/streams.blood",
     "                    if s.streams[idx].send.more {\n                        s.count_flowing(idx)\n                    }\n", ""),
    ("what waits flows with nothing on its way", "engine/streams.blood",
     "s.waiting() > 0 && s.buffered > s.unsent_bytes", "s.waiting() > 0"),
    ("a lost DATA_BLOCKED stays lost", "engine/streams.blood",
     ".DataBlocked(_) => s.control_insert(Control.DataBlocked),", ".DataBlocked(_) => {},"),
    ("a lost STREAM_DATA_BLOCKED stays lost", "engine/streams.blood",
     ".StreamDataBlocked { id, .. } => s.control_insert(Control.StreamDataBlocked(id)),", ".StreamDataBlocked { .. } => {},"),
    ("a lost STREAMS_BLOCKED stays lost", "engine/streams.blood",
     ".StreamsBlocked { dir, .. } => s.control_insert(Control.StreamsBlocked(dir)),", ".StreamsBlocked { .. } => {},"),
    ("the connection ID before a migration is not given back", "engine/cids.blood",
     "        ids.unsent.push_back(ids.before[0].sequence)\n", ""),
    ("early streams counted one too many", "engine/connection.blood",
     "(id >> 2) < c.early_streams", "(id >> 2) <= c.early_streams"),
    ("waiting for the pacer always uses the window", "engine/connection_receive.blood",
     "c.paths[pi].congestion.in_flight.saturating_add(held)", "c.paths[pi].paced_until.is_some() || c.paths[pi].congestion.in_flight"),
    ("what the pacer holds does not use the window", "engine/connection_receive.blood",
     "let held = if c.paths[pi].paced_until.is_some() {", "let held = if false {"),
    ("what the peer does not allow uses the window", "engine/streams.blood",
     "std.num.min(s.unsent_bytes, s.peer_max_data - s.conn_sent)", "s.unsent_bytes"),
    ("CUBIC reduces by half", "engine/cubic.blood", "window.saturating_mul(7) / 10", "window / 2"),
    ("CUBIC makes no room for others", "engine/cubic.blood", "window.saturating_mul(17) / 20", "window"),
    ("CUBIC never grows as fast as Reno", "engine/cubic.blood", "{ FRIENDLY } else { RENO }", "{ FRIENDLY } else { FRIENDLY }"),
    ("CUBIC counts silent time", "engine/congestion.blood", "        cubic.wake(now)\n", ""),
    ("CUBIC counts time with little to send", "engine/cubic.blood", "        c.wake(now)\n", ""),
    ("An ACK without a new sample still counts", "engine/congestion.blood",
     "let .Some(newest) = cc.rate.newest else { return }",
     "let newest = cc.rate.newest.unwrap_or((quiqed.engine.rate.Stamp.default(), now))"),
    ("CUBIC keeps its plateau after persistent congestion", "engine/cubic.blood", "    c.plateau = 0\n", ""),
    ("CUBIC grows as fast as slow start", "engine/cubic.blood",
     "std.num.min(target.saturating_sub(window), window / 2)", "target.saturating_sub(window)"),
    ("SCReAM forgets a loss soon after another", "engine/scream.blood", "    s.lost = true\n", ""),
    ("SCReAM gives way to a queue that gets shorter", "engine/scream.blood", " && s.delay >= s.delay_before", ""),
    ("SCReAM keeps the lowest round trip for ever", "engine/scream.blood",
     "    s.forget_delay()\n    let time", "    let time"),
    ("SCReAM widens the window by what was lost before persistent congestion", "engine/scream.blood", "    s.settled = settled\n    s.drain", "    s.drain"),
    ("SCReAM grows without being used", "engine/scream.blood", "{ grown } else { window }", "{ grown } else { grown }"),
    ("SCReAM paces without a lowest rate", "engine/scream.blood",
     "std.num.max(window, rtt.saturating_mul(LEAST_PACE) / 1_000_000)", "window"),
    ("BBRv1 keeps every bandwidth", "engine/bbr1.blood", "        b.rates[(b.round - back) % BANDWIDTH_ROUNDS] = 0\n", "        let _ = back\n"),
    ("BBRv1 takes the pauses of the application for a slow path", "engine/bbr1.blood",
     "if rate < b.bandwidth && sample.stamp.limited {", "if false {"),
    ("BBRv1 starts the cycle anywhere", "engine/bbr1.blood", "now % 7", "now % 8"),
    ("BBRv1 pauses and measures the round trip all the same", "engine/bbr1.blood", "        b.idle_restart = true\n", ""),
    ("BBRv1 does not hold back after a loss", "engine/bbr1.blood", "    b.recovery = .Conserve\n", ""),
    ("BBRv1 stays with a small window after ProbeRTT", "engine/bbr1.blood",
     "            window = std.num.max(window, b.prior_window)\n            if b.filled {", "            if b.filled {"),
    ("BBRv1 is paced by its window", "engine/connection.blood",
     "p.pacer.credit(now, p.congestion.pace(p.rtt.smoothed), p.rtt.smoothed)", "p.pacer.credit(now, p.congestion.window, p.rtt.smoothed)"),
    ("BBRv2 and BBRv3 search at the same moment on every path", "engine/bbr.blood", "2_000_000 + (random >> 1) % 1_000_000", "2_000_000"),
    ("BBRv3 does not stop early after too many losses", "engine/bbr.blood",
     "if b.probe_too_high && reached > b.inflight_longterm {", "if false {"),
    ("BBRv2 and BBRv3 raise their limit in even steps", "engine/bbr.blood", "    b.up_rounds = std.num.min(b.up_rounds + 1, 30)\n", ""),
    ("BBRv2 sends more than arrives after a loss", "engine/bbr.blood",
     "    if b.version == .Two {\n        let acked", "    if false {\n        let acked"),
    ("BBRv2 waits as long as BBRv3 for a lower round trip", "engine/bbr.blood",
     "PROBE_RTT_INTERVAL: u64 = 5_000_000", "PROBE_RTT_INTERVAL: u64 = 10_000_000"),
    ("BBRv2 and BBRv3 forget that ACKs came together", "engine/bbr.blood", ".saturating_add(b.extra_acked)", ""),
]


def build_rattle(exe):
    # Optimized, as the run takes longer than the build. Overflow is still trapped, in Blood, too.
    built = run([*RATTLE_BUILD, "rattle/engine/trace.rt", exe, "-O3"], cwd=ROOT)
    if built.returncode:
        raise RuntimeError("rattle build failed\n" + built.stdout[-4000:] + built.stderr[-4000:])


def build_blood(package, exe, cache):
    built = run([BLOOD, "build", "quiqed.trace.main", "--release", "-o", exe], cwd=package, env=toolchain.blood_cache(cache))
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
    validate_scream(lines)
    validate_choice(connection)
    validate_sizes(connection)
    validate_bbr(lines)
    validate_peer(lines)
    return counts


def validate_scream(lines):
    """A loss waits for its round trip, and the lowest round trip is measured anew."""
    scream = [line for line in lines if line.startswith("recovery scream ")]
    if not any(" lost=true " in line for line in scream) or all(line.endswith(" drain=-") for line in scream):
        raise AssertionError("the trace of SCReAM has no loss that waits, or never lets the queue drain")


def validate_choice(connection):
    """Scenes with two and three ways use both the rule for slower paths and taking over often."""
    sums = {}
    for line in connection:
        if line.startswith("connection choice "):
            run, paths, held, took = (int(part.split("=")[1]) for part in line.split()[2:])
            if run >= 56:
                before = sums.get(paths, (0, 0))
                sums[paths] = (before[0] + held, before[1] + took)
    for paths in (2, 4):
        held, took = sums.get(paths, (0, 0))
        # One scene with random losses alone moves the second number by about 15.
        if held < 500 or took < 40:
            raise AssertionError(f"max_paths={paths} scenes: data held back {held} times, {took} packets taken over")


def validate_sizes(connection):
    """Paths find the largest size and several in between."""
    sizes = {int(size) for line in connection if line.startswith("connection paths ") for size in re.findall(r"mtu:(\d+)", line)}
    if not {1200, 1452} < sizes or len(sizes) < 6:
        raise AssertionError(f"datagram sizes of the paths: {sorted(sizes)}")


def validate_bbr(lines):
    """The simulated bottleneck leads every version into every state, version 1 also with a loss to recover from in each,
    and sets every limit of the versions 2 and 3 at some time."""
    later = {"startup", "drain", "down", "cruise", "refill", "up", "probe-rtt"}
    for name, wanted in (("bbr1", {"startup", "drain", "probe-bw", "probe-rtt"}), ("bbr2", later), ("bbr3", later)):
        link = [line for line in lines if line.startswith(f"recovery bottleneck {name} ")]
        found = [line.split(" control=")[1].split(",") for line in link]
        if missing := wanted - {numbers[0] for numbers in found}:
            raise AssertionError(f"{name} was never in {sorted(missing)}")
        if not any(" persistent " in line for line in link):
            raise AssertionError(f"{name} met no persistent congestion")
        if name == "bbr1":
            if missing := wanted - {numbers[0] for numbers in found if numbers[1] == "1"}:
                raise AssertionError(f"bbr1 had no loss to recover from in {sorted(missing)}")
            continue
        for index, limit in enumerate(("bw_shortterm", "inflight_shortterm", "inflight_longterm"), 7):
            if all(numbers[index] == str(2**64 - 1) for numbers in found):
                raise AssertionError(f"{name} never sets {limit}")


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


def blood_trace(package, cache):
    exe = Path(cache) / "blood_trace.exe"
    build_blood(package, exe, cache)
    return trace_of(exe)


def rattle_trace(folder):
    exe = Path(folder) / "rattle_trace.exe"
    build_rattle(exe)
    return trace_of(exe)


def with_mistake(folder, mistake):
    """The trace of a copy of the Blood library with one mistake."""
    name, file, old, new = mistake
    package = Path(folder) / name / "blood"
    shutil.copytree(ROOT / "blood", package, ignore=shutil.ignore_patterns("*.exe", "cache"))
    text = (package / file).read_text(encoding="utf-8")
    if old not in text:
        raise RuntimeError(f"no text to replace for {name!r} in blood/{file}")
    (package / file).write_text(text.replace(old, new, 1), encoding="utf-8", newline="\n")
    cache = package.with_name("cache")
    # Most of the library is the same as in the build before.
    shutil.copytree(Path(folder) / "cache", cache)
    return blood_trace(package, cache)


def main():
    WORK.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="quiqed-engines-", ignore_cleanup_errors=True) as folder, \
            concurrent.futures.ThreadPoolExecutor(4) as pool:
        rattle = pool.submit(rattle_trace, folder)
        cache = Path(folder) / "cache"
        cache.mkdir()
        if "--mutate" not in sys.argv[1:]:
            blood = pool.submit(blood_trace, ROOT / "blood", cache)
            difference = compare(rattle.result(), blood.result())
            if difference:
                report(difference)
                return 1
            validate(rattle.result())
            print(f"blood port matches {len(rattle.result())} lines")
            return 0
        build_blood(ROOT / "blood", Path(folder) / "blood.exe", cache)
        text = sys.argv[sys.argv.index("--mutate") + 1:]
        planted = [mistake for mistake in MISTAKES if not text or text[0] in mistake[0]]
        if not planted:
            raise RuntimeError(f"no mistake has {text[0]!r} in its name")
        traces = [(mistake[0], pool.submit(with_mistake, folder, mistake)) for mistake in planted]
        missed = 0
        for name, trace in traces:
            difference = compare(rattle.result(), trace.result())
            print(f"{'noticed' if difference else 'NOT NOTICED'}  {name}")
            if difference:
                report(difference)
            missed += difference is None
        return min(missed, 1)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (RuntimeError, AssertionError) as error:
        print(error)
        sys.exit(1)
