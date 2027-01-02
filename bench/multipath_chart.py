"""Reads the log of bench/multipath.py and writes the tables of docs/multipath*.md; the report shows the panel it draws."""
from pathlib import Path
from statistics import median

import chart
from chart import BUSY, OWN, bar, text

BENCH = Path(__file__).resolve().parent
ROOT = BENCH.parent
LOG = BENCH / "multipath.jsonl"
MARK = ("<!-- multipath: python bench/multipath.py measure -->", "<!-- /multipath -->")
SHOWN = {"rattle": chart.NAMES["rattle"], "blood": chart.NAMES["blood"], "noq": chart.NAMES["noq"], "picoquic": "picoquic",
         "rattle cubic": f"{chart.NAMES['rattle']}, CUBIC", "blood cubic": f"{chart.NAMES['blood']}, CUBIC"}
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


def speed(run):
    """Millions of bytes of the content a second."""
    return run["bytes"] / max(run["seconds"], 0.001) / 1e6


def with_failures(text, failed, finished):
    """The text of a cell, and under it how many of the transfers failed."""
    return "<br>".join(filter(None, [text, f"✗ {len(failed)}/{len(failed) + finished}" if failed else ""]))


def cell(runs, failed, value, form):
    found = sorted(value(run) for run in runs)
    text = f"{median(found):{form}}<br>{found[0]:{form}}–{found[-1]:{form}}" if found else ""
    return with_failures(text, failed, len(found))


def found(entry, mark):
    """The tables of a measurement: for each its title, its head and its rows. A column for each program."""
    words = WORDS[mark]
    names = list(next(iter(entry["samples"].values())))
    head = [words["network"], *(SHOWN[name] for name in names)]
    measures = [("speed", speed, ".2f"), ("sent", lambda run: sum(run["sent_per_line"]) / run["bytes"], ".3f")]
    if any(run["server_cpu"] for runs_of in entry["samples"].values() for runs in runs_of.values() for run in runs):
        measures.insert(1, ("cost", lambda run: (run["server_cpu"] + run["client_cpu"]) / run["bytes"] * 1e9, ".1f"))
    out = [(words[key], head, [[words["networks"][network], *(cell(runs[name], entry["failures"][network][name], value, form) for name in names)]
                               for network, runs in entry["samples"].items()]) for key, value, form in measures]
    rows = []
    for network, runs in entry["samples"].items():
        if len(entry["networks"][network]["lines"]) == 1:
            continue
        row = [words["networks"][network]]
        for name in names:
            shares = [[carried / sum(run["sent_per_line"]) for carried in run["sent_per_line"]] for run in runs[name]]
            split = " / ".join(f"{median(line):.0%}" for line in zip(*shares)) if shares else ""
            row.append(with_failures(split, entry["failures"][network][name], len(shares)))
        rows.append(row)
    return out + ([(words["split"], head, rows)] if rows else [])


def where(entry, mark):
    relay = max(run["relay_load"] for runs_of in entry["samples"].values() for runs in runs_of.values() for run in runs)
    warning = ""
    if entry["others_load"] > BUSY:
        warning = ("ほかのプログラムの負荷が高いため参考値。 " if mark else "High background load. Treat these numbers as preliminary. ")
    changed = (chart.JAPANESE if mark else chart.ENGLISH).changed
    revision = changed.format(entry["revision"]) if entry["changed"] else entry["revision"]
    return warning + WORDS[mark]["where"].format(date=entry["measured"][:10], machine=entry["machine"], revision=revision,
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


def panels(entry, words):
    """The speed of every program in every network, as the title, height and parts of a chart."""
    said = WORDS[words.mark]
    most = max(sum(line["rate"] for line in network["lines"]) for network in entry["networks"].values()) / 1e6
    out = []
    for network, runs in entry["samples"].items():
        title = said["networks"][network]
        parts = [text(10, 20, title, "head")]
        for row, (name, samples) in enumerate(runs.items()):
            y = 30 + row * 24
            parts.append(text(106, y + 13, SHOWN[name], "", "end"))
            failed = len(entry["failures"][network][name])
            if failed:
                parts.append(text(424, y + 13, f"✗ {failed}/{failed + len(samples)}", "soft", "end"))
            if not samples:
                continue
            found = [speed(run) for run in samples]
            middle = median(found)
            long = middle / most * 216
            own = name.split()[0]
            note = f"{SHOWN[name]} {middle:.2f}{words.about.format(words.span.format(f'{min(found):.2f}', f'{max(found):.2f}'))} MB/s"
            parts += [bar(114, y, long, own if own in OWN else "other", note), text(122 + long, y + 13, f"{middle:.2f}", "soft")]
        out.append((title, 36 + len(runs) * 24, parts))
    return out
