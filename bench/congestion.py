"""Compares the algorithms of congestion control on simulated networks. The same commit gives the same numbers everywhere.

python bench/congestion.py [--only NAME,...] [--seed FIRST] [--json FILE]    prints tables, or writes FILE instead
python bench/congestion.py --check                                           checks the simulation itself
"""
import argparse
import concurrent.futures
import json
import os
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from toolchain import RATTLE_BUILD, ROOT, WORK

# Links of 25, 10, 100 and 5 Mbit/s. A datagram has 1,200 bytes, so that each takes a whole number of microseconds.
HOME, SLOW, FAST, CALL = 3_125_000, 1_250_000, 12_500_000, 625_000
# For the program: the kind of the scenario, the seconds measured, from and until, and how many seeds.
RUNS = {
    "startup": ("one", 0, 2, 4),
    "broadband": ("one", 10, 40, 4),
    "bloated": ("one", 20, 120, 4),
    "shallow": ("one", 10, 40, 4),
    "long_fat": ("one", 5, 40, 4),
    "loss_1": ("one", 5, 40, 4),
    "loss_3": ("one", 5, 40, 4),
    "rate_drop": ("drop", 5, 60, 4),
    "two_flows": ("same", 20, 50, 12),
    "beside_newreno": ("other", 20, 50, 12),
    "real_time": ("frames", 5, 40, 4),
}


def scenario(id, name, name_ja, about, about_ja, rate=HOME, rtt=40, buffer=40, loss=0, flows=1):
    return {"id": id, "name": name, "name_ja": name_ja, "about": about, "about_ja": about_ja,
            "rate": rate, "rtt_ms": rtt, "buffer_ms": buffer, "loss_permille": loss, "flows": flows}


SCENARIOS = [
    scenario("startup", "The first two seconds", "最初の2秒",
             "A transfer on the broadband link, from the first packet of the handshake on.",
             "ふつうの回線での転送を、ハンドシェイクの最初のパケットから測る。"),
    scenario("broadband", "Broadband", "ふつうの回線",
             "The buffer holds as much as the link carries in one round trip.",
             "バッファーに、1往復の間に回線が運ぶ量と同じだけ入る。"),
    scenario("bloated", "Bloated buffer", "大きすぎるバッファー",
             "The buffer holds eight times what the link carries in one round trip.",
             "バッファーに、1往復の間に回線が運ぶ量の8倍が入る。", SLOW, buffer=320),
    scenario("shallow", "Shallow buffer", "浅いバッファー",
             "The buffer holds about a seventh of what the link carries in one round trip.",
             "バッファーに、1往復の間に回線が運ぶ量の約7分の1しか入らない。", buffer=6),
    scenario("long_fat", "Long and fast", "遠くて速い回線",
             "About 2,100 datagrams are under way when the link is full.",
             "回線がいっぱいのとき、約2,100個のデータグラムが途中にある。", FAST, rtt=200),
    scenario("loss_1", "1% random loss", "1%の損失",
             "Packets get lost although the link is not full.",
             "回線がいっぱいでなくても、パケットが失われる。", loss=10),
    scenario("loss_3", "3% random loss", "3%の損失",
             "Packets get lost although the link is not full.",
             "回線がいっぱいでなくても、パケットが失われる。", loss=30),
    scenario("rate_drop", "The rate drops and comes back", "速さが落ちて戻る回線",
             "From second 20 to second 40 the link has a quarter of its rate, and its buffer takes four times as long to empty.",
             "20秒から40秒まで回線の速さが4分の1になり、バッファーが空くまでの時間は4倍になる。"),
    scenario("two_flows", "Two of the same", "同じ方式の2本",
             "The second transfer starts 5 to 6 seconds after the first.",
             "2本目の転送は、1本目の5〜6秒後に始まる。", flows=2),
    scenario("beside_newreno", "Beside NewReno", "NewRenoと並べる",
             "One transfer shares the link with one of NewReno.",
             "NewRenoの転送1本と、回線を分け合う。", flows=2),
    scenario("real_time", "Real-time frames", "リアルタイムのフレーム",
             "A frame every 33 ms, which take 60% of the link together.",
             "33 msごとに1フレームを送る。合わせて回線の60%を使う。", CALL, buffer=100),
]
METRICS = {
    "goodput": {"name": "Data received, share of the link", "name_ja": "届いたデータの、回線に占める割合", "unit": "%", "better": "more"},
    "queue_p50": {"name": "Queue delay, median", "name_ja": "待ち行列での遅れ、中央値", "unit": "ms", "better": "less"},
    "queue_p95": {"name": "Queue delay, 95th percentile", "name_ja": "待ち行列での遅れ、95パーセンタイル", "unit": "ms", "better": "less"},
    "lost": {"name": "Packets lost", "name_ja": "失われたパケット", "unit": "%", "better": "less"},
    "fairness": {"name": "Fairness (Jain), 100% is equal", "name_ja": "公平さ（Jain）、100%で同じ量", "unit": "%", "better": "more"},
    "fair_after": {"name": "Time until both share fairly", "name_ja": "公平に分け合うまでの時間", "unit": "s", "better": "less"},
    # Neither more nor less: 50% is fair.
    "share": {"name": "Share beside NewReno, 50% is fair", "name_ja": "NewRenoと並べたときの取り分、50%で公平", "unit": "%", "better": "half"},
    "frame_p95": {"name": "Time for a frame to arrive, 95th percentile", "name_ja": "フレームが届くまでの時間、95パーセンタイル", "unit": "ms", "better": "less"},
}
# What the program counts in one of each unit.
PARTS = {"%": 100, "ms": 1000, "s": 1_000_000}


def done(*command):
    result = subprocess.run([str(c) for c in command], cwd=ROOT, capture_output=True, encoding="utf-8", errors="replace")
    if result.returncode:
        sys.exit(f"{' '.join(map(str, command))}\n{result.stdout[-3000:]}{result.stderr[-3000:]}")
    return result.stdout


def measure(exe, seed, algorithm, scenario):
    kind, start, end, seeds = RUNS[scenario["id"]]
    network = [scenario[key] for key in ("rate", "rtt_ms", "buffer_ms", "loss_permille")]
    lines = dict(line.split() for line in done(exe, algorithm, kind, *network, start, end, seed, seeds).splitlines())
    if kind == "frames":
        # It is what the frames need.
        del lines["goodput"]
    return {name: round(int(value) / PARTS[METRICS[name]["unit"]], 2) for name, value in lines.items()}


def table(scenario, results):
    print(f"\n{scenario['name']}: {scenario['rate'] * 8 / 1e6:g} Mbit/s, {scenario['rtt_ms']} ms, buffer {scenario['buffer_ms']} ms, "
          f"loss {scenario['loss_permille'] / 10:g}%")
    columns = list(next(iter(results.values()))[scenario["id"]])
    print(f"{'':10}" + "".join(f"{name + ' ' + METRICS[name]['unit']:>14}" for name in columns))
    for algorithm, found in results.items():
        print(f"{algorithm:10}" + "".join(f"{found[scenario['id']][name]:14.2f}" for name in columns))


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--only", metavar="NAME,...")
    parser.add_argument("--seed", metavar="FIRST", type=int, default=0, help="other seeds show how far chance moves the numbers")
    parser.add_argument("--json", metavar="FILE", type=Path)
    parser.add_argument("--check", action="store_true")
    options = parser.parse_args()
    WORK.mkdir(exist_ok=True)
    exe = WORK / "congestion_times.exe"
    done(*RATTLE_BUILD, "rattle/engine/congestion_times.rt", exe, "-O3")
    known = done(exe, "algorithms").split()
    pool = concurrent.futures.ThreadPoolExecutor(os.cpu_count())
    if options.check:
        list(pool.map(lambda names: done(exe, "check", *names), [[], *([name] for name in known)]))
        return print("ok")
    algorithms = options.only.split(",") if options.only else known
    if set(algorithms) - set(known):
        sys.exit(f"unknown algorithm, choose from {', '.join(known)}")
    # The longest first, so that none of them runs alone at the end.
    jobs = sorted(((name, one) for name in algorithms for one in SCENARIOS),
                  key=lambda job: -job[1]["rate"] * RUNS[job[1]["id"]][2] * RUNS[job[1]["id"]][3])
    results = {name: {} for name in algorithms}
    for (name, one), found in zip(jobs, pool.map(lambda job: measure(exe, options.seed, *job), jobs)):
        results[name][one["id"]] = found
    if not options.json:
        for one in SCENARIOS:
            table(one, results)
        return
    options.json.write_text(json.dumps({
        "revision": done("git", "rev-parse", "--short=7", "HEAD").strip(),
        "changed": bool(done("git", "status", "--porcelain", "rattle", "bench/congestion.py").strip()),
        "algorithms": algorithms, "metrics": METRICS, "results": results,
        # With other seconds or seeds the same engine gives other numbers, so whoever compares two results needs these.
        "scenarios": [{**one, "run": [*RUNS[one["id"]], options.seed]} for one in SCENARIOS],
    }, ensure_ascii=False, indent=1), encoding="utf-8")


if __name__ == "__main__":
    main()
