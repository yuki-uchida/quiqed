"""python bench/check_report.py [FOLDER]: the report can be made from the logs and from made-up histories of CI, and the
history keeps every line when two runs overlap. With a FOLDER, the pages of the made-up histories stay there, to look at."""
import copy
import random
import subprocess
import sys
import tempfile
from html.parser import HTMLParser
from pathlib import Path

import report

MADE = {"when": "2027-01-01 00:00 UTC", "commit": "0" * 40, "changed": False, "run": "1"}
SPEEDS = {"quinn": 1, "noq": 0.95, "s2n-quic": 0.8, "rattle": 1.45, "blood": 1.2}
SCENARIOS = [("steady", "One flow, deep buffer", "1本、深いバッファ", 10, 40, 100, 0, 1), ("shallow", "One flow, shallow buffer", "1本、浅いバッファ", 100, 40, 10, 0, 1),
             ("lossy", "Random loss of 1%", "無作為な損失1%", 50, 100, 100, 10, 1), ("two", "Two flows of the same kind", "同じ種類の2本", 20, 40, 100, 0, 2)]
METRICS = {"goodput": ("Goodput", "届いた速さ", "Mbit/s", "more"), "queue_p50": ("Queue, median", "待ち行列の中央値", "ms", "less"),
           "queue_p95": ("Queue, 95 of 100", "待ち行列の95%点", "ms", "less"), "lost": ("Lost packets", "失われたパケット", "%", "less"),
           "fairness": ("Fairness (Jain)", "公平さ（Jain）", "", "more"), "share": ("Share beside NewReno", "NewRenoと並ぶときの取り分", "%", "more")}


def simulated(number, algorithms):
    """Made-up numbers in the form that bench/congestion.py promises. They change with every fifth commit."""
    results = {}
    for at, algorithm in enumerate(algorithms):
        for scenario, *_, rate, _, buffer, loss, flows in SCENARIOS:
            of = random.Random(f"{algorithm} {scenario} {number // 5}")
            found = {"goodput": rate * of.uniform(0.7, 0.98), "queue_p50": buffer * of.uniform(0.05, 0.6), "queue_p95": buffer * of.uniform(0.6, 1), "lost": loss / 10 + of.random()}
            # A metric that does not apply is left out.
            results.setdefault(algorithm, {})[scenario] = {**found, **({"fairness": of.uniform(0.8, 1), "share": of.uniform(30, 70)} if flows > 1 else {})}
    return {"revision": f"{number:07x}", "changed": False, "algorithms": algorithms, "results": results,
            "scenarios": [dict(zip(("id", "name", "name_ja", "rate", "rtt_ms", "buffer_ms", "loss_permille", "flows"), one), about=f"Made up: {one[1]}",
                               about_ja=f"作りもの：{one[2]}") for one in SCENARIOS],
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
        algorithms = ["newreno", "cubic", "bbrv1", "bbrv2", *["bbrv3"] * (number > count * 0.8), *["scream"] * (number > count * 0.9)]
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
    page = check_page("no-history", [], folder)
    assert 'id="congestion"' not in page and report.TEXT[""]["ci_none"] in page
    assert "Quinn" in page and "<h3>Windows</h3>" in page and "<h3>macOS</h3>" in page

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

    # Another rate is another question, so the numbers from before are not compared with those from now.
    other = copy.deepcopy(history[-2:])
    other[1]["congestion"]["results"]["newreno"]["steady"]["goodput"] = 2 * other[0]["congestion"]["results"]["newreno"]["steady"]["goodput"]
    assert "(+100.0%)" in check_page("same-scenario", other, folder)
    other[1]["congestion"]["scenarios"][0]["rate"] = 1000
    assert "(+100.0%)" not in check_page("other-scenario", other, folder)

    hostile = copy.deepcopy(history[-1:])
    hostile[0]["bench"]["machine"] = hostile[0]["bench"]["revision"] = '"><script>'
    hostile[0]["congestion"]["algorithms"].append("<script>")
    hostile[0]["congestion"]["results"]["<script>"] = hostile[0]["congestion"]["results"]["cubic"]
    check_page("hostile", hostile, folder)


def check_marks():
    for panel, change, load, expected in [("bulk", -0.08, 0, "slower"), ("bulk", 0.08, 0, "faster"), ("bulk", -0.05, 0, ""), ("requests", -0.2, 0, ""),
                                          ("requests", -0.3, 0, "slower"), ("connections", -0.03, 0, "slower"), ("connections", -0.015, 0, ""),
                                          ("efficiency", -0.5, 0, ""), ("bulk", -0.5, 0.5, "")]:
        entry = {"bench": measured(1, {(panel, "rattle"): change}, load)}
        assert report.change_of(entry, panel, "rattle")[2] == expected, (panel, change, load)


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
    try:
        report.history(remote + "-gone")
    except subprocess.CalledProcessError:
        return
    raise AssertionError("a remote that does not answer looks like one without a history")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as own:
        check_pages(Path(sys.argv[1]) if len(sys.argv) > 1 else Path(own, "pages"))
        check_marks()
        check_history(Path(own))
    print("the report can be made from every history")
