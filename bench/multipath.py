"""Measures Multipath QUIC: how fast a transfer is over several lines, beside other libraries with the same.

python bench/multipath.py measure [--rounds 5]    keeps the result in bench/multipath.jsonl
python bench/multipath.py measure --only NAME,... [--network NAME,...]    prints a subset without changing the report
python bench/multipath.py draw     writes the tables of docs/multipath.md, in both languages
python bench/multipath.py check    ends with 1 if the tables do not belong to the log

Both ends are the `peer` of docs/endpoint.md of the same library, and the server sends. Between them stands the relay
of interop/run.py, which gives every line of the client a rate, a delay and losses. So the lines are simulated, and
the numbers say how a library uses several of them, not how fast it is on a computer (bench/bench.py measures that).
"""
import argparse
import json
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from statistics import quantiles

BENCH = Path(__file__).resolve().parent
sys.path[:0] = [str(BENCH.parent), str(BENCH.parent / "interop")]
import chart
from chart import BUSY
from multipath_chart import LOG, draw, pages, speed
from picoquic.build import SOURCES
from run import MULTIPLE, TIMEOUT, Relay, Server, all_used, build, certificates, checked, client_command, cut_done, further_lines, works
from toolchain import WINDOWS, WORK

# Each library with the congestion control that it has by itself, and ours with that of noq as well.
VARIANTS = {"rattle": ("rattle", []), "blood": ("blood", []), "noq": ("noq", []), "picoquic": ("picoquic", []),
            "rattle cubic": ("rattle", ["--congestion", "cubic"]), "blood cubic": ("blood", ["--congestion", "cubic"])}
# Seconds that a measurement waits in all for other programs to use less than BUSY of the computer.
PATIENCE = 1800
# A line: bytes a second in each direction, seconds of delay in each direction, and the share of datagrams that is lost.
LINE = dict(rate=3_000_000, delay=0.010, loss=0.0)
# For each network its lines, how many bytes the server sends, and after how many the first line is cut.
# The amounts are about 3 seconds of work.
NETWORKS = {
    "one line": {"lines": [LINE], "bytes": 9_000_000, "cut_after": None},
    "three lines": {"lines": [LINE] * 3, "bytes": 27_000_000, "cut_after": None},
    "unequal lines": {"lines": [LINE, dict(LINE, delay=0.050), dict(LINE, rate=1_000_000)], "bytes": 20_000_000, "cut_after": None},
    "lossy lines": {"lines": [dict(LINE, loss=0.01)] * 3, "bytes": 15_000_000, "cut_after": None},
    "a line cut": {"lines": [LINE] * 3, "bytes": 27_000_000, "cut_after": 9_000_000},
}


def sample(program, options, network, folder):
    """One transfer: the bytes, the seconds, the processor seconds of server and client, the bytes that the server
    sent on each line, and the shares of the time that the relay and other programs used the processor."""
    spec = NETWORKS[network]
    lines, size, cut_after = spec["lines"], spec["bytes"], spec["cut_after"]
    server = Server(program, folder / "p256.der", folder / "p256.key.der",
                    *(["--paths", 4] if len(lines) > 1 else []), *options)
    relay = None
    try:
        host, port = server.address.rsplit(":", 1)
        relay = Relay((host, int(port)), shapes=lines, cut_after=cut_after, cut_first=True)
        command, total = client_command(program, relay, *(further_lines() if len(lines) > 1 else []), *options,
                                        size=size, folder=folder)
        before = times(server)
        before_bytes = sum(dict(relay.bytes).values())
        with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as process:
            try:
                out, errors = process.communicate(timeout=TIMEOUT)
            except subprocess.TimeoutExpired:
                process.kill()
                raise RuntimeError(f"the client is not done after {TIMEOUT} s")
            used = times(server, before, process)
            done = subprocess.CompletedProcess(command, process.returncode, out, errors)
        seconds = int(works(checked(done, relay, total, before_bytes)).split()[0]) / 1000
        cut_done(relay)
        all_used(relay, len(lines))
        # Copies: the thread of the relay may still add a line.
        sent = dict(relay.bytes)
        carried = [sent.get(address, 0) for address in list(relay.lines)]
        return {"bytes": size, "seconds": seconds, "server_cpu": used[0], "client_cpu": used[1],
                "sent_per_line": carried, "relay_load": used[2], "others_load": used[3]}
    finally:
        if relay:
            relay.close()
        server.close()


def times(server, before=None, process=None):
    """The processor seconds so far, or with `before` those since then: of the server and of the client, and as
    shares of the time between, of this program with its relay and of all others."""
    from on_windows import ended_time, process_time, system_time
    # Not time.monotonic(), which goes in steps of 16 ms on Windows: a client that fails at once takes less.
    now = [process_time(server.process), ended_time(process), time.process_time(), *system_time(), time.perf_counter()]
    if before is None:
        return now
    served, client_, relay, busy, total, wall = (after - at for after, at in zip(now, before))
    others = max(0.0, busy - served - client_ - relay) / total if total else 0.0
    return [round(served, 4), round(client_, 4), round(relay / wall, 2) if wall else 0.0, round(others, 2)]


def wait_for_quiet(patience):
    """Waits before a transfer, so that its result has no say in whether it counts. Returns the seconds that are left to wait."""
    from on_windows import system_time
    while True:
        busy, total = system_time()
        time.sleep(0.5)
        now, then = system_time()
        if patience <= 0 or (now - busy) / max(then - total, 0.001) <= BUSY:
            return patience
        time.sleep(2)
        patience -= 2.5


def programs_of(libraries, folder):
    """The command of each library, optimized as for bench/bench.py. run.py builds noq without optimization."""
    from bench import OWN, build_others, build_own
    built = build_own(folder, sorted(libraries & set(OWN)))
    built.update(build_others(sorted(libraries & {"noq"})))
    return {**{name: [str(exe)] for name, exe in built.items()},
            **({"picoquic": build("picoquic", folder)} if "picoquic" in libraries else {})}


def measure(options):
    if not WINDOWS:
        sys.exit("measure needs Windows for CPU accounting")
    from bench import done, measured, refuse_busy, versions
    names = options.only.split(",") if options.only else list(VARIANTS)
    networks = options.network.split(",") if options.network else list(NETWORKS)
    (WORK / "bench").mkdir(parents=True, exist_ok=True)
    samples = {network: {name: [] for name in names} for network in networks}
    failures = {network: {name: [] for name in names} for network in networks}
    patience = PATIENCE
    with tempfile.TemporaryDirectory(dir=WORK / "bench") as folder:
        folder = Path(folder)
        certificates(folder)
        programs = programs_of({VARIANTS[name][0] for name in names}, folder)
        for network in networks:
            for round_ in range(options.rounds):
                # Each round starts with another program, so that none has a better place.
                at = round_ % len(names)
                for name in names[at:] + names[:at]:
                    library, extra = VARIANTS[name]
                    patience = wait_for_quiet(patience)
                    try:
                        result = sample(programs[library], extra, network, folder)
                        samples[network][name].append(result)
                        print(f"{network:14} {name:13} {speed(result):6.2f} MB/s  relay {result['relay_load']:.0%}  "
                              f"others {result['others_load']:.0%}")
                    except RuntimeError as error:
                        failures[network][name].append(str(error))
                        print(f"{network:14} {name:13} FAIL {error}")
                    # Keeps what was measured if the run is stopped.
                    (WORK / "bench/multipath-progress.json").write_text(
                        json.dumps({"samples": samples, "failures": failures}), encoding="utf-8")
    if options.only or options.network:
        print("Partial measurement, leaving the report unchanged.")
        return
    shares = sorted(run["others_load"] for found in samples.values() for runs in found.values() for run in runs)
    if not shares:
        sys.exit("no completed transfers")
    load = round(quantiles(shares)[2] if len(shares) > 1 else shares[0], 2)
    entry = {
        **{key: value for key, value in measured(load, 0).items() if key != "rounds_given_up"},
        "revision": done(["git", "rev-parse", "--short=7", "HEAD"]),
        "changed": bool(done(["git", "status", "--porcelain", "rattle", "blood"])),
        "versions": {**{name: found for name, found in versions().items() if name == "noq"}, "picoquic": picoquic_revision()},
        "networks": {network: NETWORKS[network] for network in networks},
        "samples": samples,
        "failures": failures,
    }
    refuse_busy(entry, options)
    with open(LOG, "a", encoding="utf-8", newline="\n") as file:
        file.write(json.dumps(entry) + "\n")
    draw()


def picoquic_revision():
    return SOURCES["picoquic"][1][:7]


def check_log():
    """Every record of the log says what the measurement promises."""
    for at, entry in enumerate(chart.lines(LOG), 1):
        for network, variants in entry["samples"].items():
            spec = entry["networks"][network]
            lines, size = spec["lines"], spec["bytes"]
            for name, runs in variants.items():
                where = f"record {at} ({entry['revision']}), network {network}, program {name}"
                assert runs or entry["failures"][network][name], f"{where}: no sample and no failure"
                for run in runs:
                    assert run["bytes"] == size and run["seconds"] > 0 and len(run["sent_per_line"]) == len(lines), f"{where}: {run}"
                    assert sum(run["sent_per_line"]) > size and min(run["sent_per_line"]) > 0, f"{where}: {run}"
                    assert size / run["seconds"] <= sum(line["rate"] for line in lines), f"{where}: {run}"


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    one = commands.add_parser("measure")
    one.add_argument("--rounds", type=int, default=5)
    one.add_argument("--only", metavar="NAME,...", help=f"of {', '.join(VARIANTS)}")
    one.add_argument("--network", metavar="NAME,...", help=f"of {', '.join(NETWORKS)}")
    one.add_argument("--busy", action="store_true", help=f"keep it although others used more than {BUSY:.0%} of the computer".replace("%", "%%"))
    commands.add_parser("draw")
    commands.add_parser("check")
    options = parser.parse_args()
    if options.command == "measure":
        measure(options)
    elif options.command == "draw":
        draw()
    elif options.command == "check":
        check_log()
        if wrong := [page.name for page, text in pages().items() if page.read_text(encoding="utf-8") != text]:
            sys.exit("run `python bench/multipath.py draw`: outdated " + ", ".join(wrong))


if __name__ == "__main__":
    assert set(library for library, _ in VARIANTS.values()) <= set(MULTIPLE)
    main()
