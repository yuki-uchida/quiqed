"""Makes the performance report, https://yuki-uchida.github.io/quiqed/, and keeps what CI measured.

python bench/report.py build FOLDER [--offline]    writes index.html and index.ja.html, and the pages of bench/compare.py
python bench/report.py record FOLDER    adds bench.json and congestion.json of a run, or the one that is there, to the history
python bench/report.py due    says whether something that decides the numbers of bench/congestion.py changed since the last ones

The history is a branch of its own, because main takes changes only by PR: one line of JSON for each run, in one file for
each year, and only ever added to. .github/workflows/bench.yml measures and records, report.yml builds and publishes.
.agents/skills/performance-report says how to add something and what may be concluded.
"""
import argparse
import json
import os
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from html import escape
from pathlib import Path
from statistics import median

import chart
import compare
import multipath
from chart import ENGLISH, JAPANESE, NAMES, OWN, PANELS, Point

ROOT = Path(__file__).resolve().parent.parent
BRANCH = "performance-data"
REPOSITORY = "https://github.com/yuki-uchida/quiqed"
# By how many percent 95 of 100 comparisons of the same code differed at most on GitHub, with 20 rounds. How it was found is
# in .agents/skills/tune-performance under "CI". For the efficiency it is not known, so no change of it is marked.
NOISE = {"bulk": 3, "requests": 12, "connections": 1}
# A change is marked when it is this many times larger than that.
CLEARLY = 2
# What decides the numbers of the simulation of congestion control. It uses nothing else of the library.
SIMULATED = ["rattle/engine", "bench/congestion.py"]
# How far chance moves its numbers: two standard deviations, in the unit of the metric, from the table in bench/README.md under
# "Congestion control". Where networks differ much, by network, with None for the others.
CLASSIC = {"queue_p50": 0.7, "queue_p95": 0.7, "fairness": 1.4, "fair_after": 3.2, "share": 2.8, "frame_p95": 0.7,
          "goodput": {"loss_1": 0.9, "loss_3": 0.9, None: 0.1}, "lost": {"loss_1": 0.3, "loss_3": 0.3, None: 0.1}}
STEADY = {"queue_p50": 0.9, "queue_p95": 1.5, "fairness": 1, "fair_after": 2.9, "share": 0.8, "frame_p95": 0.7, "lost": 0.2,
          "goodput": {"loss_1": 1, "loss_3": 1, None: 0.2}}
CHANCE = {
    "newreno": CLASSIC, "cubic": CLASSIC, "scream": STEADY, "bbr1": STEADY,
    "bbr2": {"queue_p50": 1.1, "queue_p95": {"rate_drop": 70, None: 2.5}, "fairness": 4.4, "fair_after": 9.2, "share": 6.1, "frame_p95": 4, "lost": 0.2,
             "goodput": {"loss_1": 12, "shallow": 7, None: 1.2}},
    "bbr3": {"queue_p50": 1.7, "queue_p95": {"loss_1": 8, None: 1}, "fairness": 0.6, "fair_after": 3.3, "share": 1.9, "frame_p95": 0.7, "lost": 0.2,
             "goodput": {"loss_1": 4.5, "loss_3": 4.5, None: 0.6}}}
# How many runs the charts and the table show, and how many commits the charts of the congestion control.
RUNS, LISTED, COMMITS = 60, 20, 30
# The order decides the colour, so a new algorithm goes to the end.
ALGORITHMS = {"newreno": "NewReno", "cubic": "CUBIC", "bbr1": "BBRv1", "bbr2": "BBRv2", "bbr3": "BBRv3", "scream": "SCReAMv2"}
# For light and dark. All six stay apart for the two common kinds of colour-blindness too, and none is the one of Rattle or Blood.
COLOURS = [("#1d9999", "#198585"), ("#bb881a", "#e2a520"), ("#16556a", "#a6e2fb"), ("#8688fe", "#635aea"), ("#7935c6", "#ba93fb"), ("#901308", "#d42515")]


# The history

def git(*command, env=None, **options):
    return subprocess.run(["git", *command], cwd=ROOT, check=True, stdout=subprocess.PIPE, env=dict(os.environ, **env or {}), **options).stdout


def fetched(remote):
    """The newest commit of the history, or None before the first run. A remote that does not answer is an error,
    or a page without its history would be published."""
    if not git("ls-remote", remote, f"refs/heads/{BRANCH}"):
        return None
    git("fetch", "--quiet", remote, f"refs/heads/{BRANCH}")
    return git("rev-parse", "FETCH_HEAD").decode().strip()


def history(remote="origin"):
    """What CI measured, in the order in which the runs were started. Of a run that was repeated, the last result of each kind,
    because the simulation may have run only the first time."""
    tip = fetched(remote)
    names = git("ls-tree", "--name-only", tip).decode().split() if tip else []
    entries = [json.loads(line) for name in names if name.endswith(".jsonl") for line in git("show", f"{tip}:{name}").splitlines()]
    runs = {}
    for entry in entries:
        runs.setdefault(entry["run"], {}).update(entry)
    return sorted(runs.values(), key=lambda entry: entry["number"])


def congestion_due(remote="origin"):
    """Whether the simulation would give other numbers than those in the history. Not whether this push changed something,
    or what a failed run left out would stay out."""
    known = [entry["congestion"]["revision"] for entry in history(remote) if "congestion" in entry]
    # A revision that is not here any more counts as another one.
    return not known or subprocess.run(["git", "diff", "--quiet", known[-1], "HEAD", "--", *SIMULATED], cwd=ROOT).returncode != 0


def entry_of(folder, run, number):
    """What the history keeps of a run. The single samples stay with the run, or every clone would carry them."""
    entry = {"run": run, "number": number}
    if (path := folder / "bench.json").exists():
        measured = json.loads(path.read_text(encoding="utf-8"))
        kept = ("measured", "machine", "others_load", "rounds_given_up", "revision", "before", "versions")
        entry["bench"] = {**{key: measured[key] for key in kept}, "medians": {
            panel: {name: round(median(map(value, runs)), 3) for name, runs in measured["samples"][kind].items()}
            for panel, (kind, value) in PANELS.items()}}
    if (path := folder / "congestion.json").exists():
        entry["congestion"] = json.loads(path.read_text(encoding="utf-8"))
    if len(entry) == 2:
        sys.exit(f"{folder} has neither bench.json nor congestion.json")
    return entry


def record(entry, remote="origin", year=None):
    """Adds the entry to the history. If another run was faster, the push is refused, and it starts again from the new state."""
    name = f"{year or datetime.now(timezone.utc).year}.jsonl"
    line = json.dumps(entry, ensure_ascii=False).encode() + b"\n"
    author = [option for key in ("author", "committer") for option in (
        (f"GIT_{key.upper()}_NAME", "github-actions[bot]"),
        (f"GIT_{key.upper()}_EMAIL", "41898282+github-actions[bot]@users.noreply.github.com"))]
    for attempt in range(10):
        tip = fetched(remote)
        with tempfile.TemporaryDirectory() as folder:
            index = {"GIT_INDEX_FILE": str(Path(folder, "index"))}
            before = b""
            if tip:
                git("read-tree", tip, env=index)
                if name in git("ls-tree", "--name-only", tip).decode().split():
                    before = git("show", f"{tip}:{name}")
            blob = git("hash-object", "-w", "--stdin", input=before + line).decode().strip()
            git("update-index", "--add", "--cacheinfo", f"100644,{blob},{name}", env=index)
            tree = git("write-tree", env=index).decode().strip()
        commit = git("commit-tree", tree, *(["-p", tip] if tip else []), "-m", f"Run {entry['number']}", env=dict(author)).decode().strip()
        # Never forced, so nothing that is there can get lost.
        if not subprocess.run(["git", "push", "--quiet", remote, f"{commit}:refs/heads/{BRANCH}"], cwd=ROOT).returncode:
            return
    sys.exit(f"the history did not take the entry in {attempt + 1} attempts")


# The page

TEXT = {"": {
    "language": "en", "other": '<a href="index.ja.html" lang="ja">日本語</a>', "title": "quiqed performance report",
    "lead": f'<a href="{REPOSITORY}">quiqed</a> is QUIC written twice, in Rattle and in Blood. This page shows how fast both are beside '
            "Quinn, noq and s2n-quic, how that developed, and what the congestion control does. CI makes it again by itself.",
    "made": "Made on {when} from commit {commit}{run}.", "by": " by <a href=\"{}\">this run</a>",
    "development": "On the development computers", "multipath": "Several paths", "releases": "Releases of the other libraries", "ci": "In CI, over time",
    "congestion": "Congestion control", "about": "About this page",
    "development_text": "Both ends are the same library and talk over UDP inside one computer, so this is not the speed over a real network. "
                        "Each library keeps its default cipher. Compare the libraries within one system, not the two systems. "
                        f'<a href="{REPOSITORY}/blob/main/bench/README.md">How it is measured, and where the differences come from.</a>',
    "multipath_text": "Multipath QUIC over lines that a relay simulates on one computer: 24 Mbit/s and 20 ms of round trip each, "
                      "unless said otherwise. The server sends. Both ends are the same library, each with its own congestion control "
                      "(NewReno in Rattle, Blood and picoquic, CUBIC in noq), and Rattle and Blood with CUBIC as well. "
                      "The median of the transfers that finished, and ✗ for how many of the five did not. "
                      f'<a href="{REPOSITORY}/blob/main/docs/multipath.md">How it is measured, and what was tested with other libraries.</a>',
    "newest": "Newest measurement", "numbers": "The numbers", "developed": "Over time, with Quinn in the same rounds as 100%",
    "changes": "Changes, the newest first", "earlier": "{} earlier changes",
    "releases_text": "All releases of a system were measured in the same rounds. In brackets is the difference from the release before, "
                     "only if the ranges do not overlap. The newest release of each is darker.",
    "ci_text": "Each change of the code is measured on a computer of GitHub, in the same rounds as the version before it and the other libraries. "
               "The computers differ from run to run. So this shows no speeds, only ratios within one run, and even these depend on the processor.",
    "ci_none": "No run has added its result yet.",
    "beside": "Beside Quinn in the same rounds (100%)", "beside_text": "One point for each run. They are not connected, because the processors differ. "
                   "Runs on a computer that was too busy have no points, here and in the charts below.",
    "change": "Beside the version before the change",
    "change_text": "Small differences mean nothing: a program can be a fifth faster or slower from one start to the next. Of 100 comparisons of the same code, "
                   "95 stay within the shaded range (about {bulk}% for large transfers, {requests}% for small requests, {connections}% for new connections, "
                   "estimated from 3 runs on 3 kinds of processors). "
                   "Only what is more than {clearly} times larger is marked, with ▼ for slower and ▲ for faster. A mark is a reason to measure "
                   "on a development computer, not a proof. The noise of the efficiency is not known, so it is never marked.",
    "marked": "Marked in the runs shown here:", "unmarked": "No change is marked in the runs shown here.",
    "runs": "The runs, the newest first", "runs_head": ["Run", "Version", "Computer"], "against": "beside {}", "load": "others used {:.0%}",
    "busy": "too busy, do not trust it", "runs_text": "Beside Quinn, and in brackets beside the version before.",
    "congestion_text": "A deterministic simulation: the same commit gives the same numbers on every computer. The numbers say how the "
                       "algorithms behave in these scenarios, not on every network. Newest result: commit {commit}. Where a number changed, "
                       "the one of the commit measured before it is in brackets.",
    "chance_text": "But any change of the engine also changes what chance does, so a small difference between two commits means nothing. "
                   "A change is called better or worse only if it is more than {clearly} times what about 95 of 100 comparisons stay within by chance. "
                   "How much that is depends on the algorithm and the network. BBRv2 moves most.",
    "not_judged": "For {} it was not measured yet, so a changed number stands there without a verdict.",
    "marked_commits": "Better or worse in the commits shown here:", "unmarked_commits": "No change in the commits shown here is that large.",
    "scenario": "Scenario", "scenarios": "The scenarios", "scenarios_head": ["Scenario", "What happens", "Rate (Mbit/s)", "RTT (ms)", "Buffer (ms)", "Loss (%)", "Flows"],
    "better": {"more": "more is better", "less": "less is better", "half": "closest to 50% is best"}, "was": " (was {}{})", "verdict": {"": "", "faster": ", better", "slower": ", worse"}, "trend": "{} over the commits",
    "axes": "Where the values are close together, the axis does not start at zero.",
    "about_text": "The page is made from the newest main and the history of CI after every measurement: when code or the way of measuring reaches main, "
                  "once a week, and by hand. The measurements on the development computers are added by hand together with the change that they are about.",
    "links": [("The runs", "actions/workflows/bench.yml"), ("The history of CI, one line for each run", f"tree/{BRANCH}"),
              ("The logs of the development computers", "tree/main/bench"), ("How the report is made", "blob/main/.agents/skills/performance-report/SKILL.md")],
}, ".ja": {
    "language": "ja", "other": '<a href="index.html" lang="en">English</a>', "title": "quiqedの性能レポート",
    "lead": f'<a href="{REPOSITORY}">quiqed</a>は、QUICをRattleとBloodで1つずつ書いたもの。このページは、両方の速さをQuinn、noq、s2n-quicと並べ、'
            "その移り変わりと、輻輳制御の動きを示す。CIが自動で作り直す。",
    "made": "{when}に、コミット{commit}から{run}作った。", "by": "<a href=\"{}\">この実行</a>で",
    "development": "開発用のPCでの速さ", "multipath": "複数の経路", "releases": "ほかのライブラリの版ごとの速さ", "ci": "CIでの移り変わり",
    "congestion": "輻輳制御", "about": "このページについて",
    "development_text": "両端は同じライブラリで、1台のPCの中でUDPを通して話す。実際のネットワークでの速さではない。"
                        "暗号は、それぞれの既定のものを使う。比べてよいのは1つのOSの中のライブラリどうしで、2つのOSの値ではない。"
                        f'<a href="{REPOSITORY}/blob/main/bench/README.ja.md">測り方と、差の理由。</a>',
    "multipath_text": "1台のPCの中で中継が模した回線の上の、マルチパスQUIC。回線は、断りがなければ1本ごとに24 Mbit/秒、往復20ミリ秒。"
                      "送るのはサーバー。両端は同じライブラリで、輻輳制御はそれぞれの既定（Rattle、Blood、picoquicはNewReno、noqはCUBIC）。"
                      "RattleとBloodはCUBICでも測る。値は最後まで届いた転送の中央値で、✗は5回のうち届かなかった回数。"
                      f'<a href="{REPOSITORY}/blob/main/docs/multipath.ja.md">測り方と、ほかのライブラリと試したこと。</a>',
    "newest": "いちばん新しい測定", "numbers": "数値", "developed": "移り変わり（同じ回のQuinnを100%とする）",
    "changes": "変更（新しい順）", "earlier": "それより前の{}件",
    "releases_text": "1つのOSのすべての版を、同じ回の中で測った。かっこの中は前の版との差で、範囲が重ならないときだけ書く。"
                     "それぞれのいちばん新しい版は濃い色で示す。",
    "ci_text": "コードの変更ごとに、GitHubのPCで、変更前の版とほかのライブラリを同じ回の中で測る。"
               "PCは実行ごとに違う。そのため速さそのものは示さず、1回の実行の中での比だけを示す。その比も、プロセッサによって変わる。",
    "ci_none": "結果を加えた実行は、まだない。",
    "beside": "同じ回のQuinnとの比（Quinnが100%）", "beside_text": "点1つが1回の実行。プロセッサが違うので、線では結ばない。"
                   "PCが混みすぎていた実行の点は、ここにも下のグラフにも描かない。",
    "change": "変更前の版との差",
    "change_text": "小さな差に意味はない。同じプログラムでも、起動ごとに2割ほど速さが変わることがある。同じコードどうしの比較は、100回のうち95回が色を付けた範囲に収まる"
                   "（大きな転送で約{bulk}%、小さな要求で約{requests}%、新しい接続で約{connections}%。3種類のプロセッサでの3回の実行からの見積もり）。"
                   "その{clearly}倍を超えた差だけに印を付ける。▼は遅くなった、▲は速くなった。印は開発用のPCで測り直す理由で、証明ではない。"
                   "軽さの誤差は分かっていないので、印を付けない。",
    "marked": "ここに示す実行で印が付いたもの：", "unmarked": "ここに示す実行で、印が付いた変更はない。",
    "runs": "実行（新しい順）", "runs_head": ["実行", "版", "PC"], "against": "比べた版 {}", "load": "ほかの使用 {:.0%}",
    "busy": "混みすぎ。信じないこと", "runs_text": "Quinnとの比。かっこの中は変更前の版との差。",
    "congestion_text": "決定的なシミュレーションで、同じコミットなら、どのPCでも同じ数値になる。"
                       "分かるのはこれらの場面での動きで、あらゆるネットワークでの動きではない。"
                       "いちばん新しい結果はコミット{commit}。変わった値には、その前に測ったコミットの値をかっこの中に書く。",
    "chance_text": "ただし、エンジンをどう変えても偶然の出方が変わるので、コミットどうしの小さな差に意味はない。"
                   "偶然だけの比較100回のうち約95回が収まる差の{clearly}倍を超えたときだけ、改善か悪化と書く。"
                   "その大きさは、方式と回線によって違う。いちばん動くのはBBRv2。",
    "not_judged": "{}では、まだ測っていないので、変わった値を判定なしで示す。",
    "marked_commits": "ここに示すコミットで、改善か悪化と言えるもの：", "unmarked_commits": "ここに示すコミットに、それほど大きな変化はない。",
    "scenario": "場面", "scenarios": "場面の説明", "scenarios_head": ["場面", "内容", "速さ（Mbit/秒）", "RTT（ミリ秒）", "バッファー（ミリ秒）", "損失（%）", "フロー"],
    "better": {"more": "大きいほどよい", "less": "小さいほどよい", "half": "50%に近いほどよい"}, "was": "（前は{}{}）", "verdict": {"": "", "faster": "、改善", "slower": "、悪化"}, "trend": "{}の、コミットごとの移り変わり",
    "axes": "値が近いところに集まっているグラフの軸は、0から始まらない。",
    "about_text": "このページは、測定のたびに、最新のmainとCIの履歴から作る。測るのは、コードか測り方の変更がmainに入ったとき、週に1度、そして手で始めたとき。"
                  "開発用のPCでの測定は、対象の変更と一緒に手で加える。",
    "links": [("実行の一覧", "actions/workflows/bench.yml"), ("CIの履歴（1回の実行が1行）", f"tree/{BRANCH}"),
              ("開発用のPCの記録", "tree/main/bench"), ("レポートの作り方", "blob/main/.agents/skills/performance-report/SKILL.ja.md")],
}}

# For light and dark: the page, its text, soft text, lines, the shaded range, slower, faster, and the algorithms with gray for all others.
PALETTE = {"back": ("#ffffff", "#191919"), "ink": ("#191919", "#efefef"), "soft": ("#666666", "#9c9c9c"), "rule": ("#e6e6e6", "#303030"),
           "band": ("#efefef", "#2a2a2a"), "slower": ("#c02f30", "#eb6263"), "faster": ("#006c10", "#0aac23"), "link": ("#1b64be", "#6aabf1"),
           **{f"a{at}": colours for at, colours in enumerate([*COLOURS, ("#8a8a8a", "#8a8a8a")])}}
STYLE = chart.STYLE + """
:root { color-scheme: light dark; %s }
@media (prefers-color-scheme: dark) { :root { %s } }
* { box-sizing: border-box }
body { margin: 0 auto; max-width: 1080px; padding: 16px; background: var(--back); color: var(--ink); font: 16px/1.6 system-ui, 'Segoe UI', 'Yu Gothic UI', 'Hiragino Sans', sans-serif }
h1 { font-size: 26px; line-height: 1.3; margin: 8px 0 } h2 { font-size: 21px; margin: 48px 0 8px; padding-top: 12px; border-top: 1px solid var(--rule) }
h3 { font-size: 17px; margin: 28px 0 4px } h4 { font-size: 15px; margin: 20px 0 4px } p { margin: 8px 0; overflow-wrap: anywhere } a { color: var(--link) }
.note { color: var(--soft); font-size: 14px } nav { display: flex; flex-wrap: wrap; gap: 4px 18px; margin: 12px 0 } nav :last-child { margin-left: auto }
.charts { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%%, 400px), 1fr)); gap: 12px 20px }
figure { margin: 0 } figcaption { font-size: 14px } svg { display: block; width: 100%%; max-width: 460px; height: auto }
.scroll { overflow-x: auto; margin: 8px 0 } table { border-collapse: collapse; font-size: 14px; line-height: 1.45 }
th, td { padding: 6px 8px; border-bottom: 1px solid var(--rule); text-align: left; vertical-align: top } th { font-weight: 600 } .number { text-align: right } td.number, .short { white-space: nowrap } td.number { font-variant-numeric: tabular-nums }
.wide td, .runs td { min-width: 100px } .changes td:nth-child(5), .scenarios td:nth-child(2) { min-width: 200px } .scenarios td:first-child { min-width: 120px } .scenarios th.number { min-width: 84px } .wide :is(th, td):first-child { position: sticky; left: 0; background: var(--back) } summary { cursor: pointer; margin: 8px 0; color: var(--link) }
.legend { display: flex; flex-wrap: wrap; gap: 2px 16px; font-size: 14px; margin: 8px 0 } .dot { display: inline-block; width: 10px; height: 10px; border-radius: 5px; margin-right: 6px; background: var(--c) }
.dot.rattle { --c: #257de0 } .dot.blood { --c: #f47230 } .dot.open { border: 2px solid var(--soft); background: none }
.meter { display: block; height: 3px; min-width: 1px; margin: 3px 0 0 auto; border-radius: 2px; background: var(--c) }
.slower { color: var(--slower); font-weight: 600 } .faster { color: var(--faster); font-weight: 600 } rect.band { fill: var(--band) }
""" % tuple("; ".join(f"--{name}: {colours[at]}" for name, colours in PALETTE.items()) for at in range(2)) + "".join(
    f".a{at} {{ --c: var(--a{at}); fill: var(--c) }} .line.a{at} {{ stroke: var(--c); fill: none }}\n" for at in range(len(COLOURS) + 1))


class Html(str):
    """Text that is HTML already. Everything else is escaped."""


def html(value):
    return value if isinstance(value, Html) else escape(value).replace("&lt;br&gt;", "<br>")


def table(head, rows, numbers, style=""):
    def row(cells, tag):
        # Dates and names of libraries must not break at their hyphens.
        styles = ["number" if at in numbers else "short" if "-" in cell and len(cell) <= 12 else "" for at, cell in enumerate(cells)]
        return "<tr>" + "".join(f'<{tag} class="{one}">{html(cell)}</{tag}>' for one, cell in zip(styles, cells)) + "</tr>"
    return "\n".join([f'<div class="scroll"><table class="{style}">', row(head, "th"), *(row(cells, "td") for cells in rows), "</table></div>"])


def details(name, *inside):
    return "\n".join([f"<details><summary>{html(name)}</summary>", *inside, "</details>"])


def picture(title, height, parts, width=430):
    """One panel for itself, so that the page can put them beside each other or, on a phone, below each other."""
    return chart.svg(height, title, parts, width, "")


def charts(*pictures):
    return "\n".join(['<div class="charts">', *(f"<figure>{one}</figure>" for one in pictures), "</div>"])


def legend(*names):
    return '<div class="legend">' + "".join(f'<span><span class="dot {style}"></span>{html(name)}</span>' for style, name in names) + "</div>"


def link(address, name):
    return Html(f'<a href="{escape(address)}">{escape(name)}</a>')


def commit(revision, changed=False, words=ENGLISH):
    shown = link(f"{REPOSITORY}/commit/{revision}", revision[:7])
    return Html(words.changed.format(shown)) if changed else shown


def development(words, text):
    out = [f"<p>{text['development_text']}</p>"]
    own = [(name, NAMES[name]) for name in OWN]
    for system, path in chart.LOGS.items():
        entries = chart.lines(path)
        kept = [entry for entry in entries if entry["kept"]]
        if not kept:
            continue
        newest = kept[-1]
        out += [f"<h3>{system}</h3>", f"<h4>{text['newest']}</h4>",
                charts(*(picture(words.latest, 180, chart.latest_panel(newest, words, at, 10, 28)) for at in range(len(PANELS)))),
                f'<p class="note">{html(chart.where(newest, words))}</p>', details(text["numbers"], chart.latest_table(newest, words, table)),
                f"<h4>{text['developed']}</h4>", legend(*own, ("open", words.taken_back)),
                charts(*(picture(words.history, 200, chart.history_panel(entries, words, at, 50, 40)) for at in range(len(PANELS)))),
                f"<h4>{text['changes']}</h4>"]

        def changes(head, rows, numbers):
            rows = rows[::-1]
            return table(head, rows[:5], numbers, "changes") + (
                details(text["earlier"].format(len(rows) - 5), table(head, rows[5:], numbers, "changes")) if rows[5:] else "")

        out.append(chart.history_table(entries, words, changes))
    return out


def several_paths(words, text):
    entries = chart.lines(multipath.LOG)
    if not entries:
        return []
    entry, said = entries[-1], multipath.WORDS[words.mark]
    most = max(sum(line["rate"] for line in lines) for lines, _, _ in entry["networks"].values()) / 1e6
    pictures = []
    for network, runs in entry["samples"].items():
        title = said["networks"][network]
        parts = [chart.text(10, 20, title, "head")]
        for row, (name, samples) in enumerate(runs.items()):
            y = 30 + row * 24
            parts.append(chart.text(106, y + 13, multipath.SHOWN[name], "", "end"))
            failed = len(entry["failures"][network][name])
            if failed:
                parts.append(chart.text(424, y + 13, f"✗ {failed}/{failed + len(samples)}", "soft", "end"))
            if not samples:
                continue
            found = [multipath.speed(run) for run in samples]
            middle = median(found)
            long = middle / most * 216
            own = name.split()[0]
            note = f"{multipath.SHOWN[name]} {middle:.2f}{words.about.format(words.span.format(f'{min(found):.2f}', f'{max(found):.2f}'))} MB/s"
            parts += [chart.bar(114, y, long, own if own in OWN else "other", note), chart.text(122 + long, y + 13, f"{middle:.2f}", "soft")]
        pictures.append(picture(title, 36 + len(runs) * 24, parts))
    numbers = [line for title, head, rows in multipath.found(entry, words.mark)
               for line in (f"<h4>{html(title)}</h4>", table(head, rows, range(1, len(head)), "wide"))]
    return [f"<p>{text['multipath_text']}</p>", f'<p class="note">{html(multipath.where(entry, words.mark))}</p>',
            f"<p>{html(said['speed'])}</p>", charts(*pictures), details(text["numbers"], *numbers)]


def releases(words, text):
    out = [f"<p>{text['releases_text']}</p>"]
    for system, path in chart.RELEASES.items():
        for entry in chart.lines(path)[-1:]:
            high = chart.releases_height(entry)
            out += [f"<h3>{system}</h3>", charts(*(picture(words.releases, high, chart.releases_panel(entry, words, at, 10, 28)) for at in range(len(PANELS)))),
                    f'<p class="note">{html(chart.where(entry, words))}</p>', details(text["numbers"], chart.releases_table(entry, words, table))]
    return out


def beside(entry, panel, name, other):
    """By how many percent the median of a program is of that of another one in the same run."""
    medians = entry["bench"]["medians"].get(panel, {})
    return medians[name] / medians[other] * 100 if medians.get(name) and medians.get(other) else None


def marked(entry, panel, change):
    """Whether a change in percent is clearly larger than the noise."""
    return panel in NOISE and entry["bench"]["others_load"] <= chart.BUSY and abs(change) > CLEARLY * NOISE[panel]


def change_of(entry, panel, name):
    """The change in percent beside the version before and its text, with an arrow if it is marked."""
    now = beside(entry, panel, name, f"{name} before")
    if now is None:
        return None, "", ""
    change = now - 100
    if not marked(entry, panel, change):
        return change, f"{change:+.1f}%", ""
    return change, f"{'▼' if change < 0 else '▲'} {change:+.1f}%", "slower" if change < 0 else "faster"


def ci(entries, words, text):
    out = [f"<p>{text['ci_text']}</p>"]
    entries = [entry for entry in entries if "bench" in entry][-RUNS:]
    if not entries:
        return [*out, f"<p>{text['ci_none']}</p>"]
    ticks = [f"#{entry['number']}" for entry in entries]

    def run(entry):
        return link(f"{REPOSITORY}/actions/runs/{entry['run']}", f"#{entry['number']}")

    def panel(at, name, value, reference=None, band=0):
        """The points of a value for every run, whose text is its note."""
        title, series = words.panels[at][0], {library: [] for library in OWN}
        for library, points in series.items():
            for i, entry in enumerate(entries):
                if entry["bench"]["others_load"] > chart.BUSY:
                    continue
                number, shown = value(entry, name, library)
                if number is not None:
                    note = f"#{entry['number']} {entry['bench']['revision']}, {entry['bench']['machine']}: {NAMES[library]} {shown}"
                    points.append(Point(i, number, note))
        return picture(title, 200, chart.lines_panel(50, 40, title, ticks, series, reference=reference, band=band, joined=False, ends=False))

    def quinn(entry, name, library):
        ratio = beside(entry, name, library, "quinn")
        return ratio, f"{ratio or 0:.0f}% (Quinn {entry['bench']['versions']['quinn']['quinn']})"

    found, rows = [], []
    for entry in reversed(entries):
        bench, cells = entry["bench"], []
        for (name, _), (_, title, _) in zip(PANELS.items(), words.panels):
            shares = []
            for library in OWN:
                ratio, (change, shown, style) = beside(entry, name, library, "quinn"), change_of(entry, name, library)
                if ratio is None:
                    continue
                shown = f'<span class="{style}">{shown}</span>' if style else shown
                shares.append(f"{NAMES[library]} {ratio:.0f}%" + (f" ({shown})" if shown else ""))
                if style:
                    found.append(f"<li>{run(entry)} {commit(bench['revision'])} {html(title + words.about.format(NAMES[library]))} {shown}</li>")
            cells.append(Html("<br>".join(shares)))
        load = f"<strong>{text['busy']}</strong>" if bench["others_load"] > chart.BUSY else text["load"].format(bench["others_load"])
        rows.append([Html(f"{run(entry)}<br><span class=short>{html(bench['measured'][:10])}</span>"),
                     Html(commit(bench["revision"]) + (f"<br>{text['against'].format(commit(bench['before']))}" if bench["before"] else "")),
                     Html(f"{html(bench['machine'])}<br>{load}"), *cells])
    own = legend(*((name, NAMES[name]) for name in OWN))
    out += [f"<h3>{text['beside']}</h3>", f"<p>{text['beside_text']}</p>", own,
            charts(*(panel(at, name, quinn, reference=(100, "Quinn")) for at, name in enumerate(PANELS))),
            f"<h3>{text['change']}</h3>", f"<p>{text['change_text'].format(**NOISE, clearly=CLEARLY)}</p>", own,
            charts(*(panel(at, name, lambda *of: change_of(*of)[:2], band=NOISE[name]) for at, name in enumerate(PANELS) if name in NOISE)),
            *([f"<p>{text['marked']}</p><ul>", *found, "</ul>"] if found else [f"<p>{text['unmarked']}</p>"]),
            f"<h3>{text['runs']}</h3>", f'<p class="note">{text["runs_text"]}</p>']
    head = [*text["runs_head"], *(title for _, title, _ in words.panels)]
    numbers = range(3, 3 + len(PANELS))
    out.append(table(head, rows[:LISTED], numbers, "runs"))
    return out


def number(value):
    return f"{value:,.0f}" if abs(value) >= 100 else f"{value:.1f}" if abs(value) >= 10 else f"{value:.3g}"


def verdict(algorithm, scenario, metric, better, old, new):
    """The style of a change that is clearly larger than chance: "faster" for better and "slower" for worse, as in CI."""
    chance = CHANCE.get(algorithm, {}).get(metric)
    if isinstance(chance, dict):
        chance = chance.get(scenario, chance[None])
    # Both numbers have the error, so their difference has 1.4 times as much.
    if chance is None or abs(new - old) <= CLEARLY * 2**0.5 * chance:
        return ""
    gain = {"more": new - old, "less": old - new, "half": abs(old - 50) - abs(new - 50)}.get(better, 0)
    return "faster" if gain > 0 else "slower" if gain < 0 else ""


def congestion(entries, words, text):
    """The newest result of the simulation and its trend, or nothing while there is none."""
    # Of a commit that was measured more than once, one. Its numbers are the same.
    results = list({entry["congestion"]["revision"]: entry["congestion"] for entry in entries if "congestion" in entry}.values())[-COMMITS:]
    if not results:
        return []
    newest, local = results[-1], words.mark.replace(".", "_")

    def value(result, algorithm, scenario, metric):
        """Only from the scenario as it is now: with another rate, other seconds or other seeds it would be another question."""
        def question(one):
            return {key: its for key, its in one.items() if not key.startswith(("name", "about"))}

        there = next((one for one in result["scenarios"] if one["id"] == scenario["id"]), {})
        if question(there) != question(scenario):
            return None
        return result["results"].get(algorithm, {}).get(scenario["id"], {}).get(metric)

    order = [*(name for name in ALGORITHMS if name in newest["algorithms"]), *(name for name in newest["algorithms"] if name not in ALGORITHMS)]
    known = list(ALGORITHMS)[:len(COLOURS)]
    unjudged = [ALGORITHMS.get(name, name) for name in order if name not in CHANCE]
    styles = {name: f"a{known.index(name) if name in known else len(COLOURS)}" for name in order}
    shown = {name: ALGORITHMS.get(name, name) for name in order}
    colours = legend(*((styles[name], shown[name]) for name in order))

    def changed(at, algorithm, scenario, metric, better):
        """A number of a result with the one before it if they differ, and the style of the verdict."""
        new, old = (value(result, algorithm, scenario, metric) for result in (results[at], results[at - 1] if at else {"scenarios": []}))
        if new is None or old is None or number(old) == number(new):
            return new, "" if new is None else number(new), ""
        style = verdict(algorithm, scenario["id"], metric, better, old, new)
        was = html(text["was"].format(number(old), text["verdict"][style]))
        return new, Html(number(new) + (f'<span class="{style}">{was}</span>' if style else was)), style

    marks = [f"<li>{commit(results[at]['revision'])} {html(shown[name])}, {html(scenario[f'name{local}'])}, {html(about[f'name{local}'])}: {found}</li>"
             for at in reversed(range(len(results))) for name in order for scenario in newest["scenarios"] for metric, about in newest["metrics"].items()
             for _, found, style in [changed(at, name, scenario, metric, about["better"])] if style]
    out = [f"<p>{text['congestion_text'].format(commit=commit(newest['revision'], newest['changed'], words))}</p>",
           f"<p>{text['chance_text'].format(clearly=CLEARLY)}</p>",
           *([f"<p>{html(text['not_judged'].format(words.between.join(unjudged)))}</p>"] if unjudged else []),
           *([] if len(results) < 2 else [f"<p>{text['marked_commits']}</p><ul>", *marks, "</ul>"] if marks else [f"<p>{text['unmarked_commits']}</p>"]),
           details(text["scenarios"], table(text["scenarios_head"], [
               # The rate is in bytes per second.
               [one[f"name{local}"], one[f"about{local}"], f"{one['rate'] * 8 / 1e6:g}", str(one["rtt_ms"]), str(one["buffer_ms"]),
                f"{one['loss_permille'] / 10:g}", str(one["flows"])] for one in newest["scenarios"]], range(2, 7), "scenarios"))]
    for metric, about in newest["metrics"].items():
        rows, trends, half = [], [], about["better"] == "half"
        for scenario in newest["scenarios"]:
            now = {name: changed(len(results) - 1, name, scenario, metric, about["better"])[:2] for name in order}
            most = max((abs(one) for one, _ in now.values() if one is not None), default=None)
            if most is None:
                continue
            # The bars of what should be half end at 100%, so that a long one does not look like a good one.
            most, cells = 100 if half else most or 1, []
            for name, (one, found) in now.items():
                # A bar compares the algorithms, so one alone needs none. In pixels, because the columns differ in width.
                bar = f'<span class="meter {styles[name]}" style="width: {80 * abs(one) / most:.0f}px"></span>' if one is not None and len(order) > 1 else ""
                cells.append(Html(found + bar))
            rows.append([scenario[f"name{local}"], *cells])
            series = {}
            for at_name, name in enumerate(order):
                values = [(i, value(result, name, scenario, metric)) for i, result in enumerate(results)]
                values = [(i, one) for i, one in values if one is not None]
                # Points only where something changed, and at both ends.
                # Those without a colour share a style, so a number keeps their lines apart.
                series[f"{styles[name]} n{at_name}"] = [
                    Point(i, one, f"{results[i]['revision'][:7]} {shown[name]}: {number(one)} {about['unit']}"
                          if at in (0, len(values) - 1) or one != values[at - 1][1] else "") for at, (i, one) in enumerate(values)]
            title = scenario[f"name{local}"]
            trends.append(f"<figcaption>{html(title)}</figcaption>" + picture(title, 190, chart.lines_panel(
                50, 24, "", [result["revision"][:7] for result in results], series, unit="",
                reference=(50, "50%") if half else None, ends=False, closer=True)))
        if rows:
            name = about[f"name{local}"]
            unit = words.about.format(words.between.join(filter(None, [about["unit"], text["better"].get(about["better"])])))
            out += [f"<h3>{html(name)}<span class=note>{html(unit)}</span></h3>",
                    table([text["scenario"], *(Html(f'<span class="dot {styles[one]}"></span>{html(shown[one])}') for one in order)],
                          rows, range(1, 1 + len(order)), "wide")]
            if len(results) > 1:
                out.append(details(text["trend"].format(name), colours, f'<p class="note">{text["axes"]}</p>', charts(*trends)))
    return out


def page(words, entries, made):
    """The whole page in one language. `made` says when, from which commit and by which run."""
    text = TEXT[words.mark]
    sections = {"development": development(words, text), "multipath": several_paths(words, text), "releases": releases(words, text), "ci": ci(entries, words, text),
                "congestion": congestion(entries, words, text),
                "about": [f"<p>{text['about_text']}</p>", "<ul>", *(f"<li>{link(f'{REPOSITORY}/{path}', name)}</li>" for name, path in text["links"]), "</ul>"]}
    sections = {name: inside for name, inside in sections.items() if inside}
    by = text["by"].format(f"{REPOSITORY}/actions/runs/{escape(made['run'])}") if made["run"] else ""
    return "\n".join([
        f'<!doctype html>\n<html lang="{text["language"]}">\n<head>\n<meta charset="utf-8">\n<meta name="viewport" content="width=device-width, initial-scale=1">',
        f"<title>{text['title']}</title>\n<style>{STYLE}</style>\n</head>\n<body>\n<h1>{text['title']}</h1>\n<p>{text['lead']}</p>",
        f'<p class="note">{text["made"].format(when=made["when"], commit=commit(made["commit"], made["changed"], words), run=by)}</p>',
        "<nav>", *(f'<a href="#{name}">{text[name]}</a>' for name in sections),
        *(f'<a href="{name}{words.mark}.html">{compare.TEXT[words.mark][name]}</a>' for name in ("features", "interop")), text["other"], "</nav>",
        *(line for name, inside in sections.items() for line in [f'<section id="{name}">\n<h2>{text[name]}</h2>', *inside, "</section>"]),
        "</body>\n</html>\n"])


def build(folder, entries, made=None):
    made = made or {"when": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"), "commit": git("rev-parse", "HEAD").decode().strip(),
                    "changed": bool(git("status", "--porcelain", "bench")), "run": os.environ.get("GITHUB_RUN_ID")}
    folder.mkdir(parents=True, exist_ok=True)
    for words in ENGLISH, JAPANESE:
        for name, content in {f"index{words.mark}.html": page(words, entries, made), **compare.pages(words.mark, STYLE)}.items():
            (folder / name).write_text(content, encoding="utf-8", newline="\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    one = commands.add_parser("build")
    one.add_argument("--offline", action="store_true", help="without the history of CI")
    other = commands.add_parser("record")
    for command in one, other:
        command.add_argument("folder", type=Path)
    commands.add_parser("due")
    options = parser.parse_args()
    if options.command == "due":
        print("true" if congestion_due() else "false")
    elif options.command == "build":
        build(options.folder, [] if options.offline else history())
    else:
        record(entry_of(options.folder, int(os.environ["GITHUB_RUN_ID"]), int(os.environ["GITHUB_RUN_NUMBER"])))


if __name__ == "__main__":
    main()
