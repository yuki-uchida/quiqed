"""python bench/check_report.py [FOLDER]: the report can be made from the logs and from made-up histories of CI, and the
history keeps every line when two runs overlap. With a FOLDER, the pages of the made-up histories stay there, to look at."""
import copy
import json
import random
import re
import subprocess
import sys
import tempfile
from html.parser import HTMLParser
from pathlib import Path

import compare
import congestion
import report

MADE = {"when": "2027-01-01 00:00 UTC", "commit": "0" * 40, "changed": False, "run": "1"}
SPEEDS = {"quinn": 1, "noq": 0.95, "s2n-quic": 0.8, "rattle": 1.45, "blood": 1.2}
# What bench/congestion.py writes, with fewer scenarios and with the metrics that each of them has.
SCENARIOS = [("steady", "One flow, deep buffer", "1本、深いバッファー", 1_250_000, 40, 100, 0, 1), ("lossy", "Random loss of 1%", "無作為な損失1%", 6_250_000, 100, 100, 10, 1),
             ("two_flows", "Two of the same", "同じ方式の2本", 2_500_000, 40, 100, 0, 2), ("beside_newreno", "Beside NewReno", "NewRenoと並べる", 2_500_000, 40, 100, 0, 2),
             ("real_time", "Real-time frames", "リアルタイムのフレーム", 625_000, 40, 100, 0, 1)]
METRICS = {"goodput": ("Data received", "届いたデータ", "%", "more"), "queue_p50": ("Queue delay, median", "待ち行列での遅れ、中央値", "ms", "less"),
           "queue_p95": ("Queue delay, 95th percentile", "待ち行列での遅れ、95パーセンタイル", "ms", "less"), "lost": ("Packets lost", "失われたパケット", "%", "less"),
           "fairness": ("Fairness (Jain)", "公平さ（Jain）", "%", "more"), "fair_after": ("Time until both share fairly", "公平に分け合うまでの時間", "s", "less"),
           "share": ("Share beside NewReno", "NewRenoと並べたときの取り分", "%", "half"), "frame_p95": ("Time for a frame to arrive", "フレームが届くまでの時間", "ms", "less")}
OWN_METRICS = {"two_flows": ("fairness", "fair_after"), "beside_newreno": ("share",), "real_time": ("frame_p95",)}


def simulated(number, algorithms):
    """Made-up numbers in the form that bench/congestion.py promises. They change with every fifth commit."""
    results = {}
    for at, algorithm in enumerate(algorithms):
        for scenario, *_, buffer, loss, _ in SCENARIOS:
            of = random.Random(f"{algorithm} {scenario} {number // 5}")
            found = {"goodput": of.uniform(70, 97), "queue_p50": buffer * of.uniform(0.05, 0.6), "queue_p95": buffer * of.uniform(0.6, 1), "lost": loss / 10 + of.random(),
                     "fairness": of.uniform(80, 100), "fair_after": of.uniform(5, 60), "share": of.uniform(30, 70), "frame_p95": of.uniform(35, 120)}
            # A metric that does not apply is left out.
            own = {name for names in OWN_METRICS.values() for name in names} - set(OWN_METRICS.get(scenario, ()))
            own |= {"goodput"} if scenario == "real_time" else set()
            results.setdefault(algorithm, {})[scenario] = {name: round(value, 2) for name, value in found.items() if name not in own}
    return {"revision": f"{number:07x}", "changed": False, "algorithms": algorithms, "results": results,
            "scenarios": [dict(zip(("id", "name", "name_ja", "rate", "rtt_ms", "buffer_ms", "loss_permille", "flows"), one), about=f"Made up: {one[1]}",
                               about_ja=f"作りもの：{one[2]}", run=["one", 20, 120, 4, 0]) for one in SCENARIOS],
            "metrics": {name: dict(zip(("name", "name_ja", "unit", "better"), about)) for name, about in METRICS.items()}}


def measured(number, changes={}, load=0.01):
    """A made-up run. `changes` says by how much a program is faster than before, by panel and library."""
    of = random.Random(number)
    medians = {}
    for panel in report.PANELS:
        found = medians[panel] = {name: 200 * speed * of.uniform(0.97, 1.03) for name, speed in SPEEDS.items()}
        for name in report.OWN:
            found[f"{name} before"] = found[name] / (1 + changes.get((panel, name), 0))
    return {"measured": f"2027-01-{number % 28 + 1:02}T00:00Z", "machine": f"Made-up processor {'ABC'[number % 3]}", "others_load": load, "rounds_given_up": 0,
            "revision": f"{number:07x}", "before": f"{number - 1:07x}", "versions": {"quinn": {"quinn": "0.0.0"}}, "medians": medians}


def many(count=100):
    """BBRv3 comes later, and SCReAMv2 later still."""
    entries = []
    for number in range(1, count + 1):
        algorithms = ["newreno", "cubic", "bbr1", "bbr2", *["bbr3"] * (number > count * 0.8), *["scream"] * (number > count * 0.9)]
        of = random.Random(number)
        changes = {(panel, name): of.uniform(-0.01, 0.01) * noise for panel, noise in report.NOISE.items() for name in report.OWN}
        changes.update({("requests", "rattle"): 0.3} if number == count - 5 else {("bulk", "blood"): -0.08} if number == count - 12 else {})
        entries.append({"run": number, "number": number, "bench": measured(number, changes), "congestion": simulated(number, algorithms)})
    return entries


class Tags(HTMLParser):
    """Every element with its class, and whether each one is closed."""
    def __init__(self, text):
        super().__init__()
        self.open, self.seen, self.words = [], [], []
        self.feed(text)
        assert not self.open, self.open

    def handle_starttag(self, tag, attributes):
        self.seen.append((tag, dict(attributes).get("class")))
        for name, value in attributes:
            assert name not in ("src", "srcset") and not name.startswith("on"), (name, value)
        assert tag not in ("script", "link", "iframe", "img"), tag
        if tag not in ("meta", "br"):
            self.open.append(tag)

    def handle_startendtag(self, tag, attributes):
        self.seen.append((tag, None))

    def handle_endtag(self, tag):
        assert self.open.pop() == tag, tag

    def handle_data(self, data):
        self.words.append(data)


def check_page(name, entries, folder):
    report.build(folder / name, entries, MADE)
    pages = {mark: (folder / name / f"index{mark}.html").read_text(encoding="utf-8") for mark in ("", ".ja")}
    tags = {mark: Tags(page) for mark, page in pages.items()}
    assert "url(" not in pages[""] and "@import" not in pages[""], "the page must not ask for anything else"
    # What is taken back or marked has the same place in both, so the languages differ in words only.
    assert tags[""].seen == tags[".ja"].seen, f"{name}: the languages differ in more than words"
    return pages[""]


def check_pages(folder):
    entry = report.chart.lines(report.multipath.LOG)[-1]
    for network, variants in entry["samples"].items():
        lines, size, _ = entry["networks"][network]
        for name, runs in variants.items():
            assert runs or entry["failures"][network][name]
            for run in runs:
                assert run[0] == size and run[1] > 0 and len(run[4]) == len(lines)
                assert sum(run[4]) > size and min(run[4]) > 0
                assert size / run[1] <= sum(line["rate"] for line in lines)
    page = check_page("no-history", [], folder)
    assert 'id="congestion"' not in page and report.TEXT[""]["ci_none"] in page
    assert "Quinn" in page and "<h3>Windows</h3>" in page and "<h3>macOS</h3>" in page
    assert 'id="multipath"' in page and "picoquic" in page

    history = many()
    page = check_page("one-entry", history[-1:], folder)
    assert 'id="congestion"' in page and "SCReAMv2" in page
    page = check_page("many-entries", history, folder)
    assert "#41 " in page and "#40 " not in page, "only the newest runs are drawn"
    assert "▲ +30.0%" in page and "▼ -8.0%" in page
    page = check_page("no-congestion", [{key: value for key, value in entry.items() if key != "congestion"} for entry in history], folder)
    assert 'id="congestion"' not in page
    page = check_page("only-congestion", [{key: value for key, value in history[-1].items() if key != "bench"}], folder)
    assert 'id="congestion"' in page and report.TEXT[""]["ci_none"] in page

    # Another rate is another question, and so are other seconds or seeds, so the numbers from before are not compared with those from now.
    other = copy.deepcopy(history[-2:])
    other[0]["congestion"]["results"]["newreno"]["steady"]["goodput"] = 12345
    assert "(was 12,345, worse)" in check_page("same-scenario", other, folder)
    for key, value in ("rate", 1), ("run", ["one", 20, 200, 1, 0]), ("run", ["one", 20, 120, 4, 100]):
        changed = copy.deepcopy(other)
        changed[0]["congestion"]["scenarios"][0][key] = value
        assert "(was 12,345" not in check_page("other-scenario", changed, folder), (key, value)
    other[0]["congestion"]["scenarios"][0]["about"] = "Said in other words"
    assert "(was 12,345, worse)" in check_page("other-words", other, folder)

    # A run on a busy computer is in the table, but not in the charts.
    busy = copy.deepcopy(history[-3:])
    busy[1]["bench"]["others_load"] = 0.5
    page = check_page("busy", busy, folder)
    assert f"<title>#{busy[0]['number']} " in page and f"<title>#{busy[1]['number']} " not in page and report.TEXT[""]["busy"] in page

    # Algorithms without a colour look alike, but each one has a line of its own.
    unknown = copy.deepcopy(history[-2:])
    for entry in unknown:
        entry["congestion"]["algorithms"] += ["new", "newer"]
        entry["congestion"]["results"].update({name: entry["congestion"]["results"]["cubic"] for name in ("new", "newer")})
    page = check_page("without-colours", unknown, folder)
    assert report.TEXT[""]["not_judged"].format("new; newer") in page
    assert page.count(f'<polyline class="line a{len(report.COLOURS)} ') == 2 * page.count('<polyline class="line a0 ') > 0

    check_definitions(copy.deepcopy(history[-2:]), folder)

    hostile = copy.deepcopy(history[-1:])
    hostile[0]["bench"]["machine"] = hostile[0]["bench"]["revision"] = '"><script>'
    hostile[0]["congestion"]["algorithms"].append("<script>")
    hostile[0]["congestion"]["results"]["<script>"] = hostile[0]["congestion"]["results"]["cubic"]
    check_page("hostile", hostile, folder)


def check_compare(folder):
    """The two pages beside the report: every feature and test case is complete, and both languages have the same shape."""
    data = json.loads(compare.FEATURES.read_text(encoding="utf-8"))
    names = [one["name"] for one in data["libraries"]]
    for one in data["features"]:
        assert one["quiqed"] in "ypn" and len(one["libraries"]) == len(names) and set(one["libraries"]) <= set("yptn"), one["id"]
        # Who has a feature, fully or in part, is shown with a line of its source, and nobody else.
        assert set(one["evidence"]) == {name for name, state in zip(names, one["libraries"]) if state in "yp"}, one["id"]
        assert one["area"] in {area["id"] for area in data["areas"]}, one["id"]
    results = json.loads(compare.RESULTS.read_text(encoding="utf-8"))
    assert all(set(of) == {one["abbr"] for one in compare.TESTS} for role in ("server", "client") for of in results[role].values())
    assert {one["quiqed"] for one in compare.TESTS} <= set(compare.BADGES)
    matrix = {"servers": ["a", "b"], "clients": ["c"], "results": [[{"abbr": "H", "result": "succeeded"}], [{"abbr": "H", "result": "failed"}, {"abbr": "E", "result": "unsupported"}]]}
    found = compare.counted(matrix)
    assert found["server"]["a"]["H"] == [1, 0] and found["server"]["b"]["H"] == [0, 1] and found["client"]["c"]["H"] == [1, 1] and found["client"]["c"]["E"] == [0, 0]
    for name in "features", "interop":
        pages = [(folder / "no-history" / f"{name}{mark}.html").read_text(encoding="utf-8") for mark in ("", ".ja")]
        assert Tags(pages[0]).seen == Tags(pages[1]).seen, f"{name}: the languages differ in more than words"
        assert all("url(" not in page and "@import" not in page for page in pages)
        if name == "interop":
            assert all(item in page for page, mark in zip(pages, ("", ".ja")) for item in compare.TEXT[mark]["join_items"]), "what it takes is not on the page"


def check_definitions(entries, folder):
    """The scenarios and metrics that bench/congestion.py really has, with made-up numbers."""
    for at, entry in enumerate(entries):
        found = entry["congestion"]
        found.update(scenarios=congestion.SCENARIOS, metrics=congestion.METRICS, results={
            algorithm: {one["id"]: {metric: 10.0 + at for metric in congestion.METRICS} for one in congestion.SCENARIOS} for algorithm in found["algorithms"]})
    unknown = {about["better"] for about in congestion.METRICS.values()} - set(report.TEXT[""]["better"])
    assert not unknown, f"the report has no words for {unknown}"
    # A network with a limit of its own has to be one that is there.
    named = {name for metrics in report.CHANCE.values() for chance in metrics.values() if isinstance(chance, dict) for name in chance} - {None}
    assert named <= {one["id"] for one in congestion.SCENARIOS}, named
    assert all(set(metrics) == set(congestion.METRICS) for metrics in report.CHANCE.values()), "a metric without a limit"
    page = check_page("real-definitions", entries, folder)
    assert all(report.html(about["name"]) in page for about in [*congestion.SCENARIOS, *congestion.METRICS.values()])


def check_axis():
    """Lines close together get an axis of their own, and stay inside the chart. Others start at zero."""
    def drawn(*values):
        parts = "".join(report.chart.lines_panel(50, 24, "", ["a", "b"], {str(at): [report.Point(0, one, "x"), report.Point(1, one, "x")]
                                                                       for at, one in enumerate(values)}, unit="", ends=False, closer=True))
        places = [float(one) for one in re.findall(r'cy="([\d.]+)"', parts)]
        assert all(24 <= one <= 154 for one in places), (values, places)
        return max(places) - min(places), ">0</text>" in parts

    assert drawn(94, 97)[0] > 30 and not drawn(94, 97)[1]
    assert drawn(97, 97.1)[0] < 5, "a small difference looks like a large one"
    assert drawn(10, 97)[1] and drawn(0, 0)[1]


def check_marks():
    for panel, change, load, expected in [("bulk", -0.08, 0, "slower"), ("bulk", 0.08, 0, "faster"), ("bulk", -0.05, 0, ""), ("requests", -0.2, 0, ""),
                                          ("requests", -0.3, 0, "slower"), ("connections", -0.03, 0, "slower"), ("connections", -0.015, 0, ""),
                                          ("efficiency", -0.5, 0, ""), ("bulk", -0.5, 0.5, "")]:
        entry = {"bench": measured(1, {(panel, "rattle"): change}, load)}
        assert report.change_of(entry, panel, "rattle")[2] == expected, (panel, change, load)

    # Two standard deviations of one number are 0.1 for the goodput, so 0.28 between two commits is twice what chance does.
    for algorithm, scenario, metric, old, new, expected in [
            ("newreno", "broadband", "goodput", 96, 95.75, ""), ("newreno", "broadband", "goodput", 96, 95.7, "slower"), ("cubic", "broadband", "goodput", 95, 96, "faster"),
            ("newreno", "loss_1", "goodput", 10, 7.5, ""), ("newreno", "loss_1", "goodput", 10, 7.4, "slower"), ("cubic", "bloated", "queue_p50", 200, 250, "slower"),
            # One datagram more in the queue of the slowest link says nothing.
            ("newreno", "real_time", "queue_p95", 19.2, 21.12, ""), ("newreno", "real_time", "queue_p95", 19.2, 23.04, "slower"),
            ("cubic", "beside_newreno", "share", 80, 60, "faster"), ("cubic", "beside_newreno", "share", 40, 20, "slower"),
            ("bbr2", "loss_1", "goodput", 60, 30, ""), ("bbr2", "loss_1", "goodput", 60, 20, "slower"), ("bbr3", "broadband", "goodput", 95, 90, "slower"),
            ("scream", "broadband", "queue_p50", 30, 25, "faster"), ("new", "broadband", "goodput", 96, 20, ""), ("newreno", "broadband", "new_metric", 1, 100, "")]:
        better = {"goodput": "more", "queue_p50": "less", "queue_p95": "less", "share": "half"}.get(metric, "more")
        assert report.verdict(algorithm, scenario, metric, better, old, new) == expected, (algorithm, scenario, metric, old, new)


def check_history(folder):
    """Runs that end at the same time, a run that is repeated, and a new year, with a repository of its own."""
    remote, report.ROOT = folder / "remote", folder / "clone"
    for command in ["init", "--quiet", "--bare", remote], ["init", "--quiet", report.ROOT]:
        subprocess.run(["git", *map(str, command)], check=True)
    remote, fetched = str(remote), report.fetched
    assert report.history(remote) == []

    def overlapped(numbers):
        """Before a run pushes, the next one is faster, also when there is no history yet."""
        def slow(remote):
            tip = fetched(remote)
            if numbers:
                add(numbers.pop())
            return tip
        report.fetched = slow

    def add(number, run=None, year=2027):
        report.record({"run": run or number, "number": number, "bench": measured(number)}, remote, year)

    overlapped([3, 2])
    add(1)
    report.fetched = fetched
    assert [entry["number"] for entry in report.history(remote)] == [1, 2, 3]
    add(4, year=2028)
    add(2)
    assert [entry["number"] for entry in report.history(remote)] == [1, 2, 3, 4]
    lines = [subprocess.run(["git", "-C", remote, "show", f"{report.BRANCH}:{year}.jsonl"], check=True, capture_output=True).stdout.count(b"\n") for year in (2027, 2028)]
    assert lines == [4, 1], "lines are only added"

    # The simulation runs when what it uses is not as it was at the last numbers, whichever run made them.
    def commit(name):
        path = report.ROOT / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(path.read_text() + "x" if path.exists() else "x")
        report.git("add", name)
        report.git("-c", "user.name=x", "-c", "user.email=x@example.com", "commit", "--quiet", "-m", name)
        return report.git("rev-parse", "--short=7", "HEAD").decode().strip()

    commit("rattle/engine/core.rt")
    revision = commit("bench/congestion.py")
    assert report.congestion_due(remote), "there are no numbers yet"
    report.record({"run": 5, "number": 5, "congestion": {"revision": revision}}, remote, 2028)
    add(5, year=2028)
    assert {"bench", "congestion"} <= set(report.history(remote)[-1]), "the run was repeated without the simulation"
    commit("blood/engine/core.blood")
    add(6, year=2028)
    assert not report.congestion_due(remote)
    commit("rattle/engine/core.rt")
    commit("README.md")
    assert report.congestion_due(remote), "the push before changed the engine, and nobody measured it"

    try:
        report.history(remote + "-gone")
    except subprocess.CalledProcessError:
        return
    raise AssertionError("a remote that does not answer looks like one without a history")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as own:
        pages = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(own, "pages")
        check_pages(pages)
        check_compare(pages)
        check_axis()
        check_marks()
        check_history(Path(own))
    print("the report can be made from every history")
