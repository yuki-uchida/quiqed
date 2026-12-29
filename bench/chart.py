"""Draws the log of bench.py: two charts and the tables between the marks in README.md and bench/README.md.

Computers differ, so the history shows each library beside Quinn, measured in the same rounds.
"""
import json
import re
from dataclasses import dataclass
from html import escape
from pathlib import Path
from statistics import median
from typing import Callable

BENCH = Path(__file__).resolve().parent
NAMES = {"rattle": "Rattle", "blood": "Blood", "quinn": "Quinn", "noq": "noq", "s2n-quic": "s2n-quic"}
OWN = ["rattle", "blood"]
START, END = "<!-- bench: python bench/bench.py draw -->", "<!-- /bench -->"


@dataclass
class Kind:
    title: str
    unit: str
    # What the processor time is given for, and how much of the amount that is.
    each: str
    share: float
    # How much of the amount one unit of the speed is.
    scale: float

    def speed(self, run):
        return run[0] / self.scale / max(run[1], 0.001)


KINDS = {
    "bulk": Kind("大きな転送", "MiB/秒", "GiB", 1 << 30, 1 << 20),
    "requests": Kind("小さな要求", "件/秒", "要求", 1, 1),
    "connections": Kind("新しい接続", "本/秒", "接続", 1, 1),
}


def cost(kind, runs, at):
    """Milliseconds of processor time of the server (2) or the client (3) for each GiB, request or connection."""
    return median(run[at] / run[0] * KINDS[kind].share * 1000 for run in runs)


def lightness(run):
    """MiB for each second of processor time, both ends together."""
    return run[0] / (1 << 20) / max(run[2] + run[3], 0.001)


# What a panel shows: its title, its unit, the kind of work and the value of one run. More is always better.
PANELS = [
    ("大きな転送の速さ", "MiB/秒", "bulk", KINDS["bulk"].speed),
    ("大きな転送の軽さ", "CPU 1秒あたりのMiB", "bulk", lightness),
    ("小さな要求の速さ", "件/秒、1件1,000バイト", "requests", KINDS["requests"].speed),
    ("新しい接続の速さ", "本/秒、1本ずつ順に", "connections", KINDS["connections"].speed),
]

STYLE = """
.back { fill: #ffffff } text { font-family: system-ui, 'Segoe UI', 'Yu Gothic UI', 'Hiragino Sans', sans-serif; fill: #191919; font-size: 13px }
.soft { fill: #666666; font-size: 12px } .head { font-weight: 600 } .grid { stroke: #e6e6e6 } .axis { stroke: #bdbdbd }
.reference { stroke: #666666; stroke-width: 1.5; stroke-dasharray: 6 4 } .ring { stroke: #ffffff; stroke-width: 2 }
.rattle { fill: #257de0 } .blood { fill: #f47230 } .other { fill: #b4b4b4 }
.line { fill: none; stroke-width: 2; stroke-linejoin: round; stroke-linecap: round }
.line.rattle, .open.rattle { stroke: #257de0 } .line.blood, .open.blood { stroke: #f47230 } .open { fill: #ffffff; stroke: #666666; stroke-width: 2 }
.line.rattle, .line.blood { fill: none } .open.rattle, .open.blood { fill: #ffffff }
@media (prefers-color-scheme: dark) {
.back { fill: #191919 } text { fill: #efefef } .soft { fill: #9c9c9c } .grid { stroke: #303030 } .axis { stroke: #555555 }
.reference, .open { stroke: #9c9c9c } .open { fill: #191919 } .ring { stroke: #191919 } .rattle { fill: #338ced } .blood { fill: #e76624 } .other { fill: #6e6e6e }
.line.rattle, .open.rattle { stroke: #338ced } .line.blood, .open.blood { stroke: #e76624 }
.line.rattle, .line.blood { fill: none } .open.rattle, .open.blood { fill: #191919 }
}"""
WIDTH, PANEL, GAP = 860, 400, 60


def text(x, y, value, style="", anchor="start"):
    return f'<text x="{x:.1f}" y="{y:.1f}" class="{style}" text-anchor="{anchor}">{escape(value)}</text>'


def svg(height, title, parts):
    return "\n".join([f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {WIDTH} {height}" width="{WIDTH}" height="{height}" role="img">',
                      f"<title>{escape(title)}</title>", f"<style>{STYLE}</style>",
                      f'<rect class="back" width="{WIDTH}" height="{height}"/>', *parts, "</svg>", ""])


def shown(value):
    return f"{value:,.0f}" if value >= 100 else f"{value:.1f}"


def values(entry, kind, value, name):
    return [value(run) for run in entry["samples"].get(kind, {}).get(name, [])]


def latest_chart(entry):
    parts = []
    for at, (title, unit, kind, value) in enumerate(PANELS):
        left, top = 10 + at % 2 * (PANEL + GAP - 20), 28 + at // 2 * 180
        parts += [text(left, top, title, "head"), text(left + 13 * len(title) + 12, top, unit, "soft")]
        middles = {name: median(values(entry, kind, value, name)) for name in NAMES if values(entry, kind, value, name)}
        for row, (name, middle) in enumerate(middles.items()):
            y, long = top + 14 + row * 26, middle / max(middles.values()) * (PANEL - 150)
            style = name if name in OWN else "other"
            low, high = min(values(entry, kind, value, name)), max(values(entry, kind, value, name))
            # Square where it starts and round where it ends.
            bar = f"M{left + 72} {y}h{max(0, long - 4):.1f}q4 0 4 4v8q0 4 -4 4h-{max(0, long - 4):.1f}z"
            parts += [text(left + 64, y + 13, NAMES[name], "", "end"),
                      f'<path class="{style}" d="{bar}"><title>{NAMES[name]} {shown(middle)}（{shown(low)}〜{shown(high)}）{unit}</title></path>',
                      text(left + 72 + long + 8, y + 13, shown(middle), "soft")]
        parts.append(f'<line class="axis" x1="{left + 72}" x2="{left + 72}" y1="{top + 10}" y2="{top + 14 + len(middles) * 26 - 6}"/>')
    return svg(366, "RattleとBloodと、ほかのQUICライブラリの速さ", parts)


def beside_quinn(entry, kind, value, name):
    ours, quinn = values(entry, kind, value, name), values(entry, kind, value, "quinn")
    return median(ours) / median(quinn) * 100 if ours and quinn else None


def effects(entry):
    """What the change did to the libraries it is about, where the runs before and after do not overlap."""
    names = OWN if entry["library"] == "both" else [entry["library"]]
    found = {}
    for title, _, kind, value in PANELS:
        moved = []
        for name in names:
            old, new = values(entry, kind, value, f"{name} before"), values(entry, kind, value, name)
            if old and new and (max(old) < min(new) or max(new) < min(old)):
                moved.append(f"{NAMES[name] + ' ' if len(names) > 1 else ''}{median(new) / median(old) - 1:+.0%}")
        # How light a transfer is matters by itself only if it did not get faster or slower.
        if moved and kind not in found:
            found[kind] = f"{title.replace('の速さ', '')} {' '.join(moved)}"
    compared = any(name.endswith("before") for name in entry["samples"]["bulk"])
    return "、".join(found.values()) or ("差は測れない" if compared else "")


def whose(entry):
    return "両方" if entry["library"] == "both" else NAMES[entry["library"]]


def nice(top):
    """A round step for about four lines up to `top`."""
    return next(step for step in (10, 20, 25, 50, 100, 200, 250, 500, 1000) if top / step <= 5)


LISTED = 14


def cut(value, width):
    """The start of a text that is about so many pixels wide."""
    out = 0
    for at, letter in enumerate(value):
        out += 13 if ord(letter) > 0x2000 else 7.2
        if out > width:
            return value[:at] + "…"
    return value


def history_chart(entries):
    parts = [text(10, 24, "Quinnを100%としたときの速さの移り変わり", "head")]
    for x, name in (570, "rattle"), (650, "blood"):
        parts += [f'<circle class="{name}" cx="{x}" cy="20" r="5"/>', text(x + 10, 24, NAMES[name])]
    parts += ['<circle class="open" cx="730" cy="20" r="4"/>', text(740, 24, "やめた変更", "soft")]
    height, wide = 130, PANEL - 90
    for at, (title, _, kind, value) in enumerate(PANELS):
        left, top = 50 + at % 2 * (PANEL + GAP - 30), 74 + at // 2 * 205
        points = {name: [(i, beside_quinn(entry, kind, value, name), entry) for i, entry in enumerate(entries)] for name in OWN}
        points = {name: [point for point in found if point[1] is not None] for name, found in points.items()}
        most = max([100, *(ratio for found in points.values() for _, ratio, _ in found)]) * 1.08
        step = nice(most)

        def x(i):
            return left + 14 + (i / max(1, len(entries) - 1)) * (wide - 28)

        def y(ratio):
            return top + height - ratio / most * height

        parts.append(text(left - 40, top - 14, title, "head"))
        for line in range(0, int(most) + 1, step):
            parts += [f'<line class="{"axis" if line == 0 else "grid"}" x1="{left}" x2="{left + wide}" y1="{y(line):.1f}" y2="{y(line):.1f}"/>',
                      text(left - 6, y(line) + 4, f"{line}%", "soft", "end")]
        parts += [f'<line class="reference" x1="{left}" x2="{left + wide}" y1="{y(100):.1f}" y2="{y(100):.1f}"/>',
                  text(left + wide + 6, y(100) + 4, "Quinn", "soft")]
        for i in range(0, len(entries), 1 + len(entries) // 16):
            parts.append(text(x(i), top + height + 17, str(i + 1), "soft", "middle"))
        ends = []
        for name, found in points.items():
            kept = [(i, ratio) for i, ratio, entry in found if entry["kept"]]
            if len(kept) > 1:
                parts.append(f'<polyline class="line {name}" points="{" ".join(f"{x(i):.1f},{y(ratio):.1f}" for i, ratio in kept)}"/>')
            for i, ratio, entry in found:
                if not entry["kept"] and entry["library"] not in (name, "both"):
                    continue
                note = f"<title>{i + 1}. {escape(entry['change'])}: {NAMES[name]} {ratio:.0f}%</title>"
                style = f'class="{name} ring" r="5"' if entry["kept"] else f'class="open {name}" r="4"'
                parts.append(f'<circle {style} cx="{x(i):.1f}" cy="{y(ratio):.1f}">{note}</circle>')
            if kept:
                ends.append([y(kept[-1][1]) + 4, f"{kept[-1][1]:.0f}%", name])
        # The last values stand beside their points, also when these are close to each other or to Quinn's line.
        taken = [y(100) + 4]
        for at_y, label, name in sorted(ends, key=lambda end: -abs(end[0] - taken[0])):
            while any(abs(at_y - other) < 14 for other in taken):
                at_y += 1 if at_y >= min(taken, key=lambda other: abs(at_y - other)) else -1
            taken.append(at_y)
            parts += [f'<circle class="{name}" cx="{left + wide + 10}" cy="{at_y - 4:.1f}" r="4"/>', text(left + wide + 18, at_y, label)]
    top = 74 + 2 * 205 - 12
    first = max(0, len(entries) - LISTED)
    parts.append(text(10, top, "変更（番号は横軸）" if not first else f"変更（番号は横軸、新しい{LISTED}件）", "head"))
    for row, entry in enumerate(entries[first:]):
        y_ = top + 24 + row * 22
        effect = effects(entry) if entry["kept"] else f"やめた。{effects(entry)}"
        parts += [text(28, y_, str(first + row + 1), "soft", "end"), text(40, y_, whose(entry), "soft"),
                  text(90, y_, cut(entry["change"], 430)), text(530, y_, cut(effect, 320), "soft")]
    return svg(top + 24 + len(entries[first:]) * 22, "QuinnにくらべたRattleとBloodの速さの移り変わりと、行った変更", parts)


def table(head, rows, numbers):
    line = "|" + "|".join("---:" if at in numbers else "---" for at in range(len(head))) + "|"
    return "\n".join(["| " + " | ".join(head) + " |", line, *("| " + " | ".join(row) + " |" for row in rows)])


def latest_table(entry):
    rows = []
    for title, unit, kind, value in PANELS:
        row = [f"{title}（{unit}）"]
        for name in NAMES:
            found = values(entry, kind, value, name)
            row.append(f"{shown(median(found))}<br>{shown(min(found))}〜{shown(max(found))}" if found else "")
        rows.append(row)
    return table(["中央値と範囲", *NAMES.values()], rows, range(1, 1 + len(NAMES)))


def history_table(entries):
    rows = []
    for at, entry in enumerate(entries):
        ratios = [" / ".join("" if ratio is None else f"{ratio:.0f}%" for ratio in (beside_quinn(entry, kind, value, name) for name in OWN))
                  for _, _, kind, value in PANELS]
        revision = entry["revision"] + ("から変更" if entry["changed"] else "")
        rows.append([str(at + 1), entry["measured"][:10], revision, whose(entry), entry["change"].replace("|", "\\|"),
                     effects(entry) if entry["kept"] else f"やめた。{effects(entry)}", *ratios])
    return table(["番号", "測った日", "版", "対象", "変更", "前との差", *(title for title, *_ in PANELS)], rows, [0, 6, 7, 8, 9])


def files(log):
    """Every drawn file and what belongs into it."""
    entries = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
    kept = [entry for entry in entries if entry["kept"]]
    if not kept:
        return {}
    last = kept[-1]
    out = {log.with_name(f"{log.stem}-latest.svg"): latest_chart(last), log.with_name(f"{log.stem}-history.svg"): history_chart(entries)}
    where = f"測った日 {last['measured'][:10]}、{last['machine']}。測っている間、ほかのプログラムがCPUの{last['others_load']:.0%}を使っていた。"
    tables = {BENCH.parent / "README.md": f"{latest_table(last)}\n\n{where}",
              BENCH / "README.md": f"{history_table(entries)}"}
    # Only the log of the computer on which the libraries are developed belongs into the text.
    for path, made in tables.items() if log == BENCH / "log.jsonl" else ():
        page = path.read_text(encoding="utf-8")
        assert page.count(START) == page.count(END) == 1, path
        out[path] = re.sub(f"{re.escape(START)}.*{re.escape(END)}", lambda _: f"{START}\n{made}\n{END}", page, flags=re.DOTALL)
    return out


def draw(log):
    for path, made in files(log).items():
        path.write_text(made, encoding="utf-8")


def outdated(log):
    return [path.name for path, made in files(log).items() if not path.exists() or path.read_text(encoding="utf-8") != made]
