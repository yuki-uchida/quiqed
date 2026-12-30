"""Measures the two libraries beside other QUIC libraries, and keeps the results with what was changed.

python bench/bench.py measure [--before REVISION]    the working tree, and REVISION in the same rounds
python bench/bench.py measure --revision REVISION    an older version instead of the working tree
python bench/bench.py log LIBRARY CHANGE IN_ENGLISH [--reverted]    adds the last measurement to the log and draws it
python bench/bench.py releases [--keep]    the other libraries alone: the releases of bench/releases.json, side by side
python bench/bench.py draw     draws the charts and writes the tables of README.md and bench/README.md, in both languages
python bench/bench.py check    ends with 1 if what is drawn does not belong to the log

A Mac has logs of its own, bench/mac.jsonl and bench/mac-releases.jsonl, because only what one computer measured can be
compared over time.
Every program is the `peer` of docs/endpoint.md: both ends are of the same library, talk over UDP on this
computer, and the client compares every byte. How to use this for tuning is in .agents/skills/tune-performance.
"""
import argparse
import hashlib
import io
import json
import random
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from statistics import median, quantiles

BENCH = Path(__file__).resolve().parent
sys.path[:0] = [str(BENCH.parent), str(BENCH.parent / "interop")]
import chart
from chart import BUSY
from run import Server, certificates
from toolchain import EXE, MACOS, WINDOWS, RATTLE_BUILD, ROOT, WORK, build_blood

if MACOS:
    from on_macos import ended_time, process_time, processor, system_time
elif WINDOWS:
    from on_windows import ended_time, process_time, processor, system_time

SYSTEM = "macOS" if MACOS else "Windows"
LAST = WORK / "bench/last.json"
OWN = ["rattle", "blood"]
OTHERS = {"quinn": "quinn", "noq": "noq", "s2n-quic": "s2n"}
# What a sample is about to take, in seconds, and the least and the first amount of each kind of work.
SAMPLE = 0.6
KINDS = {"bulk": 16 << 20, "requests": 1000, "connections": 20}
# How many runs before the samples lead to the amount. On a Mac a program is slow at first, so that the small first
# amount says little. Windows keeps the one that its log was made with, or the points would not connect.
TRIES = 4 if MACOS else 1
SMALL = 1000
TIMEOUT = 60
# A round in which others used more than BUSY is measured again, until the rounds given up have taken PATIENCE seconds.
# If it was still more in a quarter of the samples, the result is not kept.
PATIENCE = 300


def arguments(kind, amount):
    """The client's STREAMS and SIZE and options for so many bytes, requests or connections."""
    return {"bulk": [1, amount], "requests": [amount, SMALL], "connections": [1, SMALL, "--times", amount]}[kind]


def done(command, cwd=ROOT):
    result = subprocess.run([str(c) for c in command], cwd=cwd, capture_output=True, encoding="utf-8", errors="replace")
    if result.returncode:
        sys.exit(f"{' '.join(map(str, command))}\n{result.stdout[-3000:]}{result.stderr[-3000:]}")
    return result.stdout.strip()


def build_own(folder, names, revision=None):
    """The programs of the libraries in this repository, from the working tree or from an older revision."""
    root = ROOT
    if revision:
        root = folder / "source"
        archive = subprocess.run(["git", "archive", revision, "rattle", "blood"], cwd=ROOT, capture_output=True, check=True)
        tarfile.open(fileobj=io.BytesIO(archive.stdout)).extractall(root)
        if MACOS and not any((root / "rattle" / name).exists() for name in ("for_unix", "for_macos")):
            sys.exit(f"{revision} is from before quiqed ran on macOS")
    programs = {}
    for name in names:
        exe = folder / f"{name}.exe"
        if name == "blood":
            built = build_blood("quiqed.peer.main", exe, root)
            if built.returncode:
                sys.exit(f"blood does not build\n{built.stdout[-3000:]}{built.stderr[-3000:]}")
        else:
            done([*RATTLE_BUILD, root / "rattle/peer.rt", exe, "-O3"])
        programs[name] = exe
    return programs


def build_others(names):
    for name in names:
        done(["cargo", "build", "--release", "--locked"], ROOT / "interop" / OTHERS[name])
    return {name: ROOT / f"interop/{OTHERS[name]}/target/release/quiqed-peer-{OTHERS[name]}{EXE}" for name in names}


def locked(file):
    """The packages of a Cargo.lock with their versions."""
    return dict(re.findall(r'name = "([^"]+)"\nversion = "([^"]+)"', file.read_text(encoding="utf-8")))


def build_release(name, version, pinned):
    """The program on another release of a library, with all other packages as in the current one."""
    source, folder = ROOT / "interop" / OTHERS[name], WORK / f"bench/releases/{name}-{version}"
    toml = re.sub('version = "=[^"]+"', f'version = "={version}"', (source / "Cargo.toml").read_text(encoding="utf-8"), count=1)
    # The program of noq is the one of Quinn.
    toml = toml.replace("../quinn/", f"{(ROOT / 'interop/quinn').as_posix()}/")
    program = ROOT / "interop" / ("quinn" if name == "noq" else OTHERS[name]) / "src/main.rs"
    parts = [toml, json.dumps(pinned), program.read_text(encoding="utf-8"), (source / "Cargo.lock").read_text(encoding="utf-8")]
    made_from = hashlib.sha256("".join(parts).encode()).hexdigest()[:12]
    exe = folder / f"{made_from}.exe"
    if not exe.exists():
        shutil.rmtree(folder, ignore_errors=True)
        folder.mkdir(parents=True)
        (folder / "Cargo.toml").write_text(toml, encoding="utf-8")
        shutil.copy(source / "Cargo.lock", folder)
        if name != "noq":
            shutil.copytree(source / "src", folder / "src")
        for package, precise in pinned.items():
            done(["cargo", "update", "-p", package, "--precise", precise], folder)
        # Most of the work is done in packages of their own, which Cargo.lock would leave at the current version.
        for package, used in locked(folder / "Cargo.lock").items():
            if package in (f"{name}-proto", f"{name}-udp") and pinned.get(package) != used:
                sys.exit(f"bench/releases.json has to say which {package} belongs to {name} {version}; it would be {used}")
        target = WORK / "bench/releases/target"
        done(["cargo", "build", "--release", "--target-dir", target], folder)
        shutil.copy(target / f"release/quiqed-peer-{OTHERS[name]}{EXE}", exe)
    return exe


def versions():
    """The versions of the other libraries that interop/ pins, with the packages that decide their speed."""
    found = {}
    for name, folder in OTHERS.items():
        packages = locked(ROOT / "interop" / folder / "Cargo.lock")
        found[name] = {package: packages[package] for package in (name, f"{name}-proto", f"{name}-udp", "aws-lc-rs") if package in packages}
    return found


def sample(program, kind, amount, folder):
    """Seconds for the work, seconds of processor time of the server and of the client, and the share of the
    computer that other programs used meanwhile."""
    server = Server([str(program)], folder / "p256.der", folder / "p256.key.der")
    try:
        before, ended, (busy, total) = process_time(server.process), ended_time(), system_time()
        command = [program, "client", server.address, "localhost", folder / "root.der", *arguments(kind, amount)]
        client = subprocess.Popen([str(c) for c in command], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            out, errors = client.communicate(timeout=TIMEOUT)
        except subprocess.TimeoutExpired:
            client.kill()
            raise RuntimeError(f"not done after {TIMEOUT} s")
        size = amount if kind == "bulk" else amount * SMALL
        if client.returncode or out.split()[:2] != ["ok", str(size)]:
            raise RuntimeError(f"{out} {errors}".strip())
        used = process_time(server.process) - before, ended_time(client) - ended
        busy, total = (after - at for after, at in zip(system_time(), (busy, total)))
        # The clock of Windows goes in steps of 16 ms. In a shorter sample it may stand still, and says nothing about others.
        return int(out.split()[2]) / 1000, *used, max(0.0, busy - sum(used)) / total if total else 0.0
    finally:
        server.close()


def compare(programs, folder, rounds):
    """The samples of every program for each kind of work, the share of the computer that others used (in a quarter
    of the samples it was more), and how many rounds were given up because others used too much."""
    samples, others, given_up, lost = {}, [], 0, 0.0
    for kind, least in KINDS.items():
        taken, amounts = samples.setdefault(kind, {}), {}
        for name, program in programs.items():
            # Not counted: it warms up, and tells how much work takes about as long as a sample should.
            amount = least
            try:
                for _ in range(TRIES):
                    amount = max(least, round(amount * SAMPLE / max(sample(program, kind, amount, folder)[0], 0.001)))
            except RuntimeError as error:
                # Older versions of the program know fewer options.
                if "wrong arguments" not in str(error):
                    raise
                continue
            taken[name], amounts[name] = [], amount
        # Each round starts with another program, so that none has a better place.
        order = list(taken)
        for round_ in range(rounds):
            at = round_ % max(1, len(order))
            # On a Mac the program that ran before seems to matter too: in a fixed order, the same one differed by 4% from itself.
            turns = random.sample(order, len(order)) if MACOS else order[at:] + order[:at]
            while True:
                start = time.monotonic()
                results = {name: sample(programs[name], kind, amounts[name], folder) for name in turns}
                # The whole round, so that its samples still belong together, and never because of its speeds.
                if all(share <= BUSY for *_, share in results.values()) or lost >= PATIENCE:
                    break
                given_up, lost = given_up + 1, lost + time.monotonic() - start
            for name, (*result, share) in results.items():
                taken[name].append([amounts[name], *(round(value, 4) for value in result)])
                others.append(share)
    return samples, round(quantiles(others)[2], 2), given_up


def measured(load, given_up):
    return {"measured": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%MZ"), "machine": processor(),
            "others_load": load, "rounds_given_up": given_up}


def measure(options):
    names = options.only.split(",") if options.only else [*OTHERS, *OWN]
    own = [name for name in names if name in OWN]
    (WORK / "bench").mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=WORK / "bench") as folder:
        folder = Path(folder)
        certificates(folder)
        programs = build_others([name for name in names if name in OTHERS])
        (folder / "now").mkdir()
        programs.update(build_own(folder / "now", own, options.revision))
        if options.before:
            (folder / "before").mkdir()
            programs.update({f"{name} before": exe for name, exe in build_own(folder / "before", own, options.before).items()})
        samples, *noise = compare(programs, folder, options.rounds)
    entry = {
        **measured(*noise),
        "revision": done(["git", "rev-parse", "--short=7", options.revision or "HEAD"]),
        "changed": not options.revision and bool(done(["git", "status", "--porcelain", "rattle", "blood"])),
        "before": options.before and done(["git", "rev-parse", "--short=7", options.before]),
        "versions": versions(),
        "samples": samples,
    }
    LAST.write_text(json.dumps(entry), encoding="utf-8")
    report(entry)


def releases(options):
    """Measures the releases of the other libraries. Their charts show the last run only, whose numbers all belong together."""
    wanted = json.loads((BENCH / "releases.json").read_text(encoding="utf-8"))
    programs = {f"{name} {version}": build_release(name, version, about.get("with", {}))
                for name, known in wanted.items() for version, about in known.items()}
    with tempfile.TemporaryDirectory(dir=WORK / "bench") as folder:
        certificates(Path(folder))
        samples, *noise = compare(programs, Path(folder), options.rounds)
    entry = {**measured(*noise), "samples": samples,
             "dates": {f"{name} {version}": about["date"] for name, known in wanted.items() for version, about in known.items()}}
    report(entry)
    if options.keep:
        refuse_busy(entry, options)
        with open(chart.RELEASES[SYSTEM], "a", encoding="utf-8", newline="\n") as file:
            file.write(json.dumps(entry) + "\n")
        chart.draw()


def refuse_busy(entry, options):
    if entry["others_load"] > BUSY and not options.busy:
        sys.exit(f"not kept: others used {entry['others_load']:.0%} of the computer or more in a quarter of the samples. Measure again, or keep it with --busy")


def report(entry):
    print(f"{entry['machine']}, others used up to {entry['others_load']:.0%} of the computer in three quarters of the samples")
    if entry["rounds_given_up"]:
        print(f"{entry['rounds_given_up']} rounds were measured again, because others used more than {BUSY:.0%} during a sample")
    if entry["others_load"] > BUSY:
        print("TOO BUSY: do not trust these numbers")
    for kind, taken in entry["samples"].items():
        print(f"\n{kind} ({'MiB' if kind == 'bulk' else kind} per second)")
        for name, runs in taken.items():
            speeds = sorted(chart.KINDS[kind].speed(run) for run in runs)
            line = f"  {name:16} {median(speeds):10,.1f}  ({speeds[0]:,.1f} - {speeds[-1]:,.1f})"
            line += f"  processor per {chart.KINDS[kind].each}: server {chart.cost(kind, runs, 2):7.3f} ms, client {chart.cost(kind, runs, 3):7.3f} ms"
            if f"{name} before" in taken:
                old = median(chart.KINDS[kind].speed(run) for run in taken[f"{name} before"])
                line += f"  {median(speeds) / old - 1:+.1%}"
            print(line)


def log(options):
    entry = json.loads(LAST.read_text(encoding="utf-8"))
    refuse_busy(entry, options)
    if left_out := {*OTHERS, *OWN} - set(entry["samples"]["bulk"]):
        sys.exit(f"not kept: measured without {', '.join(sorted(left_out))}, and the charts show all of them")
    with open(chart.LOGS[SYSTEM], "a", encoding="utf-8", newline="\n") as file:
        file.write(json.dumps({"change": options.change, "change_en": options.change_en, "library": options.library, "kept": not options.reverted, **entry},
                              ensure_ascii=False) + "\n")
    LAST.unlink()
    chart.draw()


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    one = commands.add_parser("measure")
    one.add_argument("--before", metavar="REVISION")
    one.add_argument("--revision")
    one.add_argument("--only", metavar="NAME,...", help=f"of {', '.join([*OTHERS, *OWN])}")
    other = commands.add_parser("releases")
    other.add_argument("--keep", action="store_true", help="add the result to its log and draw it")
    for command in one, other:
        command.add_argument("--rounds", type=int, default=5)
    one = commands.add_parser("log")
    one.add_argument("library", choices=[*OWN, "both", *OTHERS])
    one.add_argument("change", help="what was changed, in Japanese")
    one.add_argument("change_en", help="the same in English")
    one.add_argument("--reverted", action="store_true")
    for command in one, other:
        command.add_argument("--busy", action="store_true", help=f"keep it although others used more than {BUSY:.0%}% of the computer")
    commands.add_parser("draw")
    commands.add_parser("check")
    options = parser.parse_args()
    if not (MACOS or WINDOWS) and options.command not in ("check", "draw"):
        parser.error("Measurements require Windows or macOS")
    if options.command == "measure":
        measure(options)
    elif options.command == "releases":
        releases(options)
    elif options.command == "log":
        log(options)
    elif options.command == "draw":
        chart.draw()
    elif wrong := chart.outdated():
        sys.exit("run `python bench/bench.py draw`: outdated " + ", ".join(wrong))


if __name__ == "__main__":
    main()
