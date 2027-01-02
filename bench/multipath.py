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
from statistics import median

BENCH = Path(__file__).resolve().parent
sys.path[:0] = [str(BENCH.parent), str(BENCH.parent / "interop")]
import chart
from chart import BUSY
from run import MULTIPLE, Relay, Server, build, certificates, client, further_lines, works
from toolchain import ROOT, WINDOWS, WORK

LOG = BENCH / "multipath.jsonl"
MARK = ("<!-- multipath: python bench/multipath.py measure -->", "<!-- /multipath -->")
# Each library with the congestion control that it has by itself, and ours with that of noq as well.
VARIANTS = {"rattle": ("rattle", []), "blood": ("blood", []), "noq": ("noq", []), "picoquic": ("picoquic", []),
            "rattle cubic": ("rattle", ["--congestion", "cubic"]), "blood cubic": ("blood", ["--congestion", "cubic"])}
SHOWN = {"rattle": "Rattle", "blood": "Blood", "noq": "noq", "picoquic": "picoquic",
         "rattle cubic": "Rattle, CUBIC", "blood cubic": "Blood, CUBIC"}
# Seconds that a measurement waits in all for other programs to use less than BUSY of the computer.
PATIENCE = 1800
# A line: bytes a second in each direction, seconds of delay in each direction, and the share of datagrams that is lost.
LINE = dict(rate=3_000_000, delay=0.010, loss=0.0)
# For each network its lines, how many bytes the server sends, and after how many the first line is cut.
# The amounts are about 3 seconds of work.
NETWORKS = {
    "one line": ([LINE], 9_000_000, None),
    "three lines": ([LINE] * 3, 27_000_000, None),
    "unequal lines": ([LINE, dict(LINE, delay=0.050), dict(LINE, rate=1_000_000)], 20_000_000, None),
    "lossy lines": ([dict(LINE, loss=0.01)] * 3, 15_000_000, None),
    "a line cut": ([LINE] * 3, 27_000_000, 9_000_000),
}


def sample(program, options, network, folder):
    """One transfer: the bytes, the seconds, the processor seconds of server and client, the bytes that the server
    sent on each line, and the shares of the time that the relay and other programs used the processor."""
    lines, size, cut_after = NETWORKS[network]
    server = Server(program, folder / "p256.der", folder / "p256.key.der",
                    *(["--paths", 4] if len(lines) > 1 else []), *options)
    relay = None
    try:
        host, port = server.address.rsplit(":", 1)
        relay = Relay((host, int(port)), shapes=lines, cut_after=cut_after, cut_first=True)

        def timed(command, *, capture_output, text, timeout):
            nonlocal used
            before = times(server)
            with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=text) as process:
                try:
                    out, errors = process.communicate(timeout=timeout)
                except subprocess.TimeoutExpired:
                    process.kill()
                    raise
                used = times(server, before, process)
                return subprocess.CompletedProcess(command, process.returncode, out, errors)

        used = None
        seconds = int(works(client(program, relay, *(further_lines() if len(lines) > 1 else []), *options,
                                   size=size, folder=folder, run_client=timed)).split()[0]) / 1000
        if cut_after and relay.cut is None:
            raise RuntimeError("the line was never cut")
        if len(relay.lines) != len(lines) or len(relay.bytes) != len(lines):
            raise RuntimeError(f"not all lines were used: {dict(relay.bytes)}")
        carried = [relay.bytes[address] for address in relay.lines]
        return [size, seconds, *used[:2], carried, *used[2:]]
    finally:
        if relay:
            relay.close()
        server.close()


def times(server, before=None, process=None):
    """The processor seconds so far, or with `before` those since then: of the server and of the client, and as
    shares of the time between, of this program with its relay and of all others."""
    from on_windows import ended_time, process_time, system_time
    now = [process_time(server.process), ended_time(process), time.process_time(), *system_time(), time.monotonic()]
    if before is None:
        return now
    served, client_, relay, busy, total, wall = (after - at for after, at in zip(now, before))
    others = max(0.0, busy - served - client_ - relay) / total if total else 0.0
    return [round(served, 4), round(client_, 4), round(relay / wall, 2), round(others, 2)]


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
    from bench import done, measured, versions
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
                        print(f"{network:14} {name:13} {speed(result):6.2f} MB/s  relay {result[5]:.0%}  others {result[6]:.0%}")
                    except RuntimeError as error:
                        failures[network][name].append(str(error))
                        print(f"{network:14} {name:13} FAIL {error}")
                    (WORK / "bench/multipath-progress.json").write_text(
                        json.dumps({"samples": samples, "failures": failures}), encoding="utf-8")
    shares = sorted(run[6] for found in samples.values() for runs in found.values() for run in runs)
    if not shares:
        sys.exit("no completed transfers")
    load = shares[len(shares) * 3 // 4]
    entry = {
        **measured(load, 0),
        "revision": done(["git", "rev-parse", "--short=7", "HEAD"]),
        "changed": bool(done(["git", "status", "--porcelain", "rattle", "blood"])),
        "versions": {**{name: found for name, found in versions().items() if name == "noq"}, "picoquic": picoquic_revision()},
        "networks": {network: NETWORKS[network] for network in networks},
        "samples": samples,
        "failures": failures,
    }
    del entry["rounds_given_up"]
    if load > BUSY and not options.busy:
        sys.exit(f"not kept: others used {load:.0%} of the computer or more in a quarter of the samples. Measure again, or keep it with --busy")
    if options.only or options.network:
        print("Partial measurement, leaving the report unchanged.")
        return
    with open(LOG, "a", encoding="utf-8", newline="\n") as file:
        file.write(json.dumps(entry) + "\n")
    draw()


def picoquic_revision():
    sys.path.insert(0, str(ROOT / "interop/picoquic"))
    from build import SOURCES
    return SOURCES["picoquic"][1][:7]


def speed(run):
    """Millions of bytes of the content a second."""
    return run[0] / max(run[1], 0.001) / 1e6


def cell(runs, failed, value, form):
    found = sorted(value(run) for run in runs)
    text = f"{median(found):{form}}<br>{found[0]:{form}}–{found[-1]:{form}}" if found else ""
    return "<br>".join(filter(None, [text, f"✗ {len(failed)}/{len(failed) + len(found)}" if failed else ""]))


WORDS = {
    "": {"networks": {"one line": "One line", "three lines": "Three equal lines", "unequal lines": "Three unequal lines",
                      "lossy lines": "Three lines with 1% loss", "a line cut": "Three lines, the first is cut after a third"},
         "speed": "Content a second (MB/s)", "cost": "Processor time of both ends (seconds per GB)",
         "sent": "Sent by the server, as a multiple of the content", "split": "Share of each line in what the server sent",
         "network": "Network", "where": "Measured on {date}, {machine}, commit {revision}. noq {noq}, picoquic {picoquic}. "
         "In three quarters of the samples other programs used {load:.0%} of the CPU or less, and the relay at most {relay:.0%} of one core."},
    ".ja": {"networks": {"one line": "回線1本", "three lines": "同じ回線3本", "unequal lines": "違う回線3本",
                         "lossy lines": "損失1%の回線3本", "a line cut": "回線3本で、3分の1を送ったら1本目が切れる"},
            "speed": "1秒あたりの内容（MB/秒）", "cost": "両端のプロセッサ時間（内容1 GBあたりの秒）",
            "sent": "サーバーが送った量（内容の何倍か）", "split": "サーバーが送った量のうち、回線ごとの割合",
            "network": "回線の条件", "where": "測った日 {date}、{machine}、コミット{revision}。noq {noq}、picoquic {picoquic}。"
            "ほかのプログラムが使ったCPUは、測った回の4分の3で{load:.0%}以下、中継が使ったのは多くても1コアの{relay:.0%}だった。"},
}


def found(entry, mark):
    """The tables of a measurement: for each its title, its head and its rows. A column for each program."""
    words = WORDS[mark]
    names = list(next(iter(entry["samples"].values())))
    head = [words["network"], *(SHOWN[name] for name in names)]
    measures = [("speed", speed, ".2f"), ("sent", lambda run: sum(run[4]) / run[0], ".3f")]
    if any(run[2] for runs_of in entry["samples"].values() for runs in runs_of.values() for run in runs):
        measures.insert(1, ("cost", lambda run: (run[2] + run[3]) / run[0] * 1e9, ".1f"))
    out = [(words[key], head, [[words["networks"][network], *(cell(runs[name], entry["failures"][network][name], value, form) for name in names)]
                               for network, runs in entry["samples"].items()]) for key, value, form in measures]
    rows = []
    for network, runs in entry["samples"].items():
        if len(entry["networks"][network][0]) == 1:
            continue
        row = [words["networks"][network]]
        for name in names:
            shares = [[carried / sum(run[4]) for carried in run[4]] for run in runs[name]]
            row.append(" / ".join(f"{median(line):.0%}" for line in zip(*shares)) if shares else "")
        rows.append(row)
    return out + ([(words["split"], head, rows)] if rows else [])


def where(entry, mark):
    relay = max(run[5] for runs_of in entry["samples"].values() for runs in runs_of.values() for run in runs)
    warning = ""
    if entry["others_load"] > BUSY:
        warning = ("ほかのプログラムの負荷が高いため参考値。 " if mark else "High background load. Treat these numbers as preliminary. ")
    return warning + WORDS[mark]["where"].format(date=entry["measured"][:10], machine=entry["machine"], revision=entry["revision"],
                                       noq=entry["versions"]["noq"]["noq"], picoquic=entry["versions"]["picoquic"],
                                       load=entry["others_load"], relay=relay)


def tables(entry, mark):
    out = []
    for title, head, rows in found(entry, mark):
        out += [f"**{title}**", "", chart.table(head, rows, range(1, len(head))), ""]
    return "\n".join([*out, where(entry, mark)])


def pages():
    """Every page with tables, as it has to be."""
    entries = chart.lines(LOG)
    out = {}
    for mark in WORDS:
        page = ROOT / f"docs/multipath{mark}.md"
        text = page.read_text(encoding="utf-8")
        if entries:
            start, rest = text.split(MARK[0])
            text = f"{start}{MARK[0]}\n\n{tables(entries[-1], mark)}\n\n{MARK[1]}{rest.split(MARK[1])[1]}"
        out[page] = text
    return out


def draw():
    for page, text in pages().items():
        page.write_text(text, encoding="utf-8", newline="\n")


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
    elif wrong := [page.name for page, text in pages().items() if page.read_text(encoding="utf-8") != text]:
        sys.exit("run `python bench/multipath.py draw`: outdated " + ", ".join(wrong))


if __name__ == "__main__":
    assert set(library for library, _ in VARIANTS.values()) <= set(MULTIPLE)
    main()
