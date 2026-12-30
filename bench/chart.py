"""Draws the logs of bench.py: the charts, and the tables between the marks in README.md and bench/README.md
and of their Japanese versions.

Every chart is drawn in English (log-latest.svg) and in Japanese (log-latest.ja.svg), as the pages that show them are named.
The load of a computer differs from day to day, so the history shows each library beside Quinn, measured in the same rounds.
Between computers even that differs, so a Mac has a log of its own.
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
# The logs of the computers on which the libraries are developed, by system. The first one is what the README shows.
LOGS = {"Windows": BENCH / "log.jsonl", "macOS": BENCH / "mac.jsonl"}
RELEASES = {"Windows": BENCH / "releases.jsonl", "macOS": BENCH / "mac-releases.jsonl"}
# The most of the computer that others may use during a sample.
BUSY = 0.3
# A table stands between two of these, by the log that it is made from.
MARKS = {"log": ("<!-- bench: python bench/bench.py draw -->", "<!-- /bench -->"),
         "systems": ("<!-- systems: python bench/bench.py draw -->", "<!-- /systems -->"),
         "releases": ("<!-- releases: python bench/bench.py releases --keep -->", "<!-- /releases -->")}


@dataclass
class Kind:
    # What the processor time is given for, and how much of the amount that is.
    each: str
    share: float
    # How much of the amount one unit of the speed is.
    scale: float

    def speed(self, run):
        return run[0] / self.scale / max(run[1], 0.001)


KINDS = {
    "bulk": Kind("GiB", 1 << 30, 1 << 20),
    "requests": Kind("request", 1, 1),
    "connections": Kind("connection", 1, 1),
}


def cost(kind, runs, at):
    """Milliseconds of processor time of the server (2) or the client (3) for each GiB, request or connection."""
    return median(run[at] / run[0] * KINDS[kind].share * 1000 for run in runs)


def lightness(run):
    """MiB for each second of processor time, both ends together."""
    return run[0] / (1 << 20) / max(run[2] + run[3], 0.001)


# What a panel shows: the kind of work and the value of one run. More is always better.
PANELS = {
    "bulk": ("bulk", KINDS["bulk"].speed),
    "efficiency": ("bulk", lightness),
    "requests": ("requests", KINDS["requests"].speed),
    "connections": ("connections", KINDS["connections"].speed),
}


@dataclass
class Words:
    """What the charts and tables say in one language."""
    # Between the name of a file and its ending.
    mark: str
    # The key of a log entry that says what was changed.
    change: str
    # For each panel its title, its title in the list of effects, and its unit.
    panels: list
    span: str
    about: str
    both: str
    reverted: str
    taken_back: str
    unmeasured: str
    between: str
    latest: str
    history: str
    history_head: str
    changes: str
    newest: str
    releases: str
    median: str
    where: str
    # The heads of the tables in bench/README.md, before those of the panels, and what a version is called that has changes.
    history_columns: list
    releases_columns: list
    systems_columns: list
    changed: str


ENGLISH = Words(
    mark="", change="change_en",
    panels=[("Large transfer", "Large transfer", "MiB/s"),
            ("Large transfer, efficiency", "Large transfer efficiency", "MiB per CPU second"),
            ("Small requests", "Small requests", "per second, 1,000 bytes each"),
            ("New connections", "New connections", "per second, one after another")],
    span="{}–{}", about=" ({})", both="both", reverted="Taken back. ", taken_back="taken back", unmeasured="No measurable difference", between="; ",
    latest="Speed of Rattle, Blood and other QUIC libraries",
    history="Speed of Rattle and Blood beside Quinn over time, and the changes made",
    history_head="Speed over time, with Quinn as 100%",
    changes="Changes (numbers as on the horizontal axis)", newest="Changes (numbers as on the horizontal axis, the newest {})",
    releases="Speed of other QUIC libraries by release", median="Median and range",
    where="Measured on {date}, {machine}. In three quarters of the samples other programs used {load:.0%} of the CPU or less.",
    history_columns=["Number", "Measured", "Version", "Library", "Change", "Effect"], releases_columns=["Library", "Version", "Released"],
    systems_columns=["Median, and beside Quinn", "System"],
    changed="{} with changes")
JAPANESE = Words(
    mark=".ja", change="change",
    panels=[("大きな転送の速さ", "大きな転送", "MiB/秒"),
            ("大きな転送の軽さ", "大きな転送の軽さ", "CPU 1秒あたりのMiB"),
            ("小さな要求の速さ", "小さな要求", "件/秒、1件1,000バイト"),
            ("新しい接続の速さ", "新しい接続", "本/秒、1本ずつ順に")],
    span="{}〜{}", about="（{}）", both="両方", reverted="やめた。", taken_back="やめた変更", unmeasured="差は測れない", between="、",
    latest="RattleとBloodと、ほかのQUICライブラリの速さ",
    history="QuinnにくらべたRattleとBloodの速さの移り変わりと、行った変更",
    history_head="Quinnを100%としたときの速さの移り変わり",
    changes="変更（番号は横軸）", newest="変更（番号は横軸、新しい{}件）",
    releases="ほかのQUICライブラリの、版ごとの速さ", median="中央値と範囲",
    where="測った日 {date}、{machine}。ほかのプログラムが使ったCPUは、測った回の4分の3で{load:.0%}以下だった。",
    history_columns=["番号", "測った日", "版", "対象", "変更", "前との差"], releases_columns=["ライブラリ", "版", "公開日"],
    systems_columns=["中央値と、Quinnとの比", "OS"],
    changed="{}から変更")

STYLE = """
.back { fill: #ffffff } text { font-family: system-ui, 'Segoe UI', 'Yu Gothic UI', 'Hiragino Sans', sans-serif; fill: #191919; font-size: 13px }
.soft { fill: #666666; font-size: 12px } .head { font-weight: 600 } .grid { stroke: #e6e6e6 } .axis { stroke: #bdbdbd }
.reference { stroke: #666666; stroke-width: 1.5; stroke-dasharray: 6 4 } .ring { stroke: #ffffff; stroke-width: 2 }
.rattle { fill: #257de0 } .blood { fill: #f47230 } .other { fill: #b4b4b4 } .newest { fill: #6b6b6b }
.line { fill: none; stroke-width: 2; stroke-linejoin: round; stroke-linecap: round }
.line.rattle, .open.rattle { stroke: #257de0 } .line.blood, .open.blood { stroke: #f47230 } .open { fill: #ffffff; stroke: #666666; stroke-width: 2 }
.line.rattle, .line.blood { fill: none } .open.rattle, .open.blood { fill: #ffffff }
@media (prefers-color-scheme: dark) {
.back { fill: #191919 } text { fill: #efefef } .soft { fill: #9c9c9c } .grid { stroke: #303030 } .axis { stroke: #555555 }
.reference, .open { stroke: #9c9c9c } .open { fill: #191919 } .ring { stroke: #191919 } .rattle { fill: #338ced } .blood { fill: #e76624 } .other { fill: #6e6e6e } .newest { fill: #b0b0b0 }
.line.rattle, .open.rattle { stroke: #338ced } .line.blood, .open.blood { stroke: #e76624 }
.line.rattle, .line.blood { fill: none } .open.rattle, .open.blood { fill: #191919 }
}"""
WIDTH, PANEL, GAP = 860, 400, 60


def text(x, y, value, style="", anchor="start"):
    return f'<text x="{x:.1f}" y="{y:.1f}" class="{style}" text-anchor="{anchor}">{escape(value)}</text>'


def svg(height, title, parts, width=WIDTH, style=f"<style>{STYLE}</style>"):
    return "\n".join([f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" width="{width}" height="{height}" role="img">',
                      f"<title>{escape(title)}</title>", style,
                      f'<rect class="back" width="{width}" height="{height}"/>', *parts, "</svg>", ""])


def long_as(value):
    """About how many pixels the text takes."""
    return sum(13 if ord(letter) > 0x2000 else 7.2 for letter in value)


def shown(value):
    return f"{value:,.0f}" if value >= 100 else f"{value:.1f}"


def values(entry, kind, value, name):
    return [value(run) for run in entry["samples"].get(kind, {}).get(name, [])]


def bar(x, y, long, style, note):
    """Square where it starts and round where it ends."""
    long = max(0, long - 4)
    return f'<path class="{style}" d="M{x} {y}h{long:.1f}q4 0 4 4v8q0 4 -4 4h-{long:.1f}z"><title>{escape(note)}</title></path>'


def moved(old, new):
    """How much faster the new runs are than the old ones, if the two do not overlap."""
    if old and new and (max(old) < min(new) or max(new) < min(old)):
        return f"{median(new) / median(old) - 1:+.0%}"
    return ""


def latest_panel(entry, words, at, left, top):
    """The speeds of all libraries in the panel with this number."""
    (kind, value), (title, _, unit) = list(PANELS.values())[at], words.panels[at]
    parts = [text(left, top, title, "head"), text(left + long_as(title) + 12, top, unit, "soft")]
    middles = {name: median(values(entry, kind, value, name)) for name in NAMES if values(entry, kind, value, name)}
    for row, (name, middle) in enumerate(middles.items()):
        y, long = top + 14 + row * 26, middle / max(middles.values()) * (PANEL - 150)
        style = name if name in OWN else "other"
        span = words.span.format(*(shown(end(values(entry, kind, value, name))) for end in (min, max)))
        parts += [text(left + 64, y + 13, NAMES[name], "", "end"),
                  bar(left + 72, y, long, style, f"{NAMES[name]} {shown(middle)}{words.about.format(span)} {unit}"),
                  text(left + 72 + long + 8, y + 13, shown(middle), "soft")]
    parts.append(f'<line class="axis" x1="{left + 72}" x2="{left + 72}" y1="{top + 10}" y2="{top + 14 + len(middles) * 26 - 6}"/>')
    return parts


def latest_chart(entry, words):
    return svg(366, words.latest, [part for at in range(len(PANELS))
                                   for part in latest_panel(entry, words, at, 10 + at % 2 * (PANEL + GAP - 20), 28 + at // 2 * 180)])


def beside_quinn(entry, kind, value, name):
    ours, quinn = values(entry, kind, value, name), values(entry, kind, value, "quinn")
    return median(ours) / median(quinn) * 100 if ours and quinn else None


def effects(entry, words):
    """What the change did to the libraries it is about, where the runs before and after do not overlap."""
    names = OWN if entry["library"] == "both" else [entry["library"]]
    found, seen = [], {}
    for (kind, value), (_, title, _) in zip(PANELS.values(), words.panels):
        changes = []
        for name in names:
            change = moved(values(entry, kind, value, f"{name} before"), values(entry, kind, value, name))
            # A faster transfer is lighter too. How light it is matters by itself only if it did not get faster.
            if change and seen.get((kind, name)) != change[0]:
                changes.append(f"{NAMES[name]} {change}" if len(names) > 1 else change)
                seen[kind, name] = change[0]
        if changes:
            found.append(f"{title} {' '.join(changes)}")
    compared = any(name.endswith("before") for name in entry["samples"]["bulk"])
    return ("" if entry["kept"] else words.reverted) + (words.between.join(found) or (words.unmeasured if compared else ""))


def whose(entry, words):
    return words.both if entry["library"] == "both" else NAMES[entry["library"]]


def nice(top):
    """A round step for about four lines up to `top`."""
    return next(step for power in range(-6, 13) for step in (10**power, 2 * 10**power, 2.5 * 10**power, 5 * 10**power) if top / step <= 5)


@dataclass
class Point:
    # Its place on the horizontal axis.
    at: int
    value: float
    note: str
    # Not on the line: a change that was taken back.
    kept: bool = True


def lines_panel(left, top, title, ticks, series, unit="%", reference=None, band=0, joined=True, ends=True, closer=False):
    """The points of each series over the places that `ticks` names. `reference` is a value with a line and a name of its own.
    With a `band`, what lies less than that from zero is shaded, and the axis goes as far down as up. With `closer`, the axis does not
    start at zero if all values are in its upper half, so that lines that are close together do not cover each other."""
    height, wide = 130, PANEL - 90
    most = max([band * 1.5, *([reference[0]] if reference else []), *(abs(point.value) for found in series.values() for point in found)]) * 1.08 or 1
    least, step = -most if band else 0, nice(2 * most if band else most)
    values = [*([reference[0]] if reference else []), *(point.value for found in series.values() for point in found)]
    if closer and values and min(values) > most / 2:
        # At least a tenth of the value from bottom to top, or the smallest change would look like a large one.
        span = max(max(values) - min(values), most / 10)
        step = nice(span)
        least, most = (max(values) - span) // step * step, max(values) + span * 0.08

    def x(i):
        return left + 14 + (i / max(1, len(ticks) - 1)) * (wide - 28)

    def y(value):
        return top + height - (value - least) / (most - least) * height

    parts = [text(left - 40, top - 14, title, "head")]
    if band:
        parts.append(f'<rect class="band" x="{left}" y="{y(band):.1f}" width="{wide}" height="{y(-band) - y(band):.1f}"/>')
    for line in range(round(least / step) if closer else int(least / step), int(most / step) + 1):
        at = y(line * step)
        parts += [f'<line class="{"axis" if line == 0 else "grid"}" x1="{left}" x2="{left + wide}" y1="{at:.1f}" y2="{at:.1f}"/>',
                  text(left - 6, at + 4, f"{line * step:{'+' if band and line else ''}.10g}{unit}", "soft", "end")]
    # Where names stand on the right.
    taken = []
    if reference:
        at = y(reference[0])
        parts += [f'<line class="reference" x1="{left}" x2="{left + wide}" y1="{at:.1f}" y2="{at:.1f}"/>',
                  text(left + wide + 6, at + 4, reference[1], "soft")]
        taken.append(at + 4)
    for i in range(0, len(ticks), 1 + len(ticks) // min(16, int(wide / (max(map(long_as, ticks)) + 4)))):
        parts.append(text(x(i), top + height + 17, ticks[i], "soft", "middle"))
    last = []
    for name, found in series.items():
        kept = [point for point in found if point.kept]
        if joined and len(kept) > 1:
            parts.append(f'<polyline class="line {name}" points="{" ".join(f"{x(point.at):.1f},{y(point.value):.1f}" for point in kept)}"/>')
        for point in found:
            if not point.note:
                continue
            style = f'class="{name} ring" r="5"' if point.kept else f'class="open {name}" r="4"'
            parts.append(f'<circle {style} cx="{x(point.at):.1f}" cy="{y(point.value):.1f}"><title>{escape(point.note)}</title></circle>')
        if kept and ends:
            last.append([y(kept[-1].value) + 4, f"{kept[-1].value:.0f}{unit}", name])
    # The last values stand beside their points. Where these are close to the line of the reference or to each other,
    # they move away from the line, the nearest one first.
    for at_y, label, name in sorted(last, key=lambda end: abs(end[0] - taken[0]) if reference else end[0]):
        away = 1 if not reference or at_y >= taken[0] else -1
        while any(abs(at_y - other) < 14 for other in taken):
            at_y += away
        taken.append(at_y)
        parts += [f'<circle class="{name}" cx="{left + wide + 10}" cy="{at_y - 4:.1f}" r="4"/>', text(left + wide + 18, at_y, label)]
    return parts


def history_panel(entries, words, at, left, top):
    """Rattle and Blood beside Quinn over the entries of a log, in the panel with this number."""
    (kind, value), (title, *_) = list(PANELS.values())[at], words.panels[at]
    series = {name: [] for name in OWN}
    for name, points in series.items():
        for i, entry in enumerate(entries):
            ratio = beside_quinn(entry, kind, value, name)
            if ratio is not None and (entry["kept"] or entry["library"] in (name, "both")):
                points.append(Point(i, ratio, f"{i + 1}. {entry[words.change]}: {NAMES[name]} {ratio:.0f}%", entry["kept"]))
    return lines_panel(left, top, title, [str(i + 1) for i in range(len(entries))], series, reference=(100, "Quinn"))


LISTED = 14


def folded(value, width):
    """The text in lines of about so many pixels, broken behind punctuation or between words where it can be.
    Only a word that is longer than a line is cut."""
    lines = []
    while value:
        out, end = 0, 0
        while end < len(value) and out <= width:
            out += 13 if ord(value[end]) > 0x2000 else 7.2
            end += 1
        if out > width:
            end -= 1
            fit = max(1, end)
            ends = [at for at in range(end // 2, end + 1) if value[at - 1] in "、。）" or value[at] == " "]
            while not ends and end > 0 and value[end - 1:end + 1].isascii() and value[end - 1:end + 1].isalnum():
                end -= 1
            end = (ends[-1] if ends else end) or fit
        lines.append(value[:end])
        value = value[end:].lstrip()
    return lines


def history_chart(entries, words):
    parts = [text(10, 24, words.history_head, "head")]
    for x, name in (570, "rattle"), (650, "blood"):
        parts += [f'<circle class="{name}" cx="{x}" cy="20" r="5"/>', text(x + 10, 24, NAMES[name])]
    parts += ['<circle class="open" cx="730" cy="20" r="4"/>', text(740, 24, words.taken_back, "soft")]
    for at in range(len(PANELS)):
        parts += history_panel(entries, words, at, 50 + at % 2 * (PANEL + GAP - 30), 74 + at // 2 * 205)
    top = 74 + 2 * 205 - 12
    first = max(0, len(entries) - LISTED)
    parts.append(text(10, top, words.newest.format(LISTED) if first else words.changes, "head"))
    y_ = top + 24
    for number, entry in enumerate(entries[first:], first + 1):
        parts += [text(28, y_, str(number), "soft", "end"), text(40, y_, whose(entry, words), "soft")]
        columns = [(90, "", folded(entry[words.change], 425)), (530, "soft", folded(effects(entry, words), 320))]
        parts += [text(x, y_ + at * 17, line, style) for x, style, lines in columns for at, line in enumerate(lines)]
        y_ += 22 + 17 * (max(1, *(len(lines) for _, _, lines in columns)) - 1)
    return svg(y_, words.history, parts)


def in_order(entry):
    """The measured releases as (library, version, the version before it), by library and age."""
    out = []
    for name, _ in sorted(entry["dates"].items(), key=lambda known: (list(NAMES).index(known[0].split()[0]), known[1])):
        library, version = name.split()
        out.append((library, version, out[-1][1] if out and out[-1][0] == library else None))
    return out


def releases_height(entry):
    return 60 + len(entry["dates"]) * 22 + len({name.split()[0] for name in entry["dates"]}) * 28


def releases_panel(entry, words, at, left, top):
    """The speeds of all releases in the panel with this number."""
    (kind, value), (title, _, unit) = list(PANELS.values())[at], words.panels[at]
    known = in_order(entry)
    parts = [text(left, top, title, "head"), text(left + long_as(title) + 12, top, unit, "soft")]
    most = max(median(values(entry, kind, value, f"{library} {version}")) for library, version, _ in known)
    y = top + 8
    for row, (library, version, older) in enumerate(known):
        if older is None:
            y += 20 if row == 0 else 28
            parts.append(text(left, y, NAMES[library]))
            y += 8
        found = values(entry, kind, value, f"{library} {version}")
        middle, change = median(found), moved(values(entry, kind, value, f"{library} {older}"), found)
        newest = row + 1 == len(known) or known[row + 1][0] != library
        long = middle / most * (PANEL - 210)
        note = f"{NAMES[library]} {version}{words.about.format(entry['dates'][f'{library} {version}'])} "
        note += f"{shown(middle)}{words.about.format(words.span.format(shown(min(found)), shown(max(found))))} {unit}"
        parts += [text(left + 64, y + 13, version, "soft", "end"), bar(left + 72, y, long, "newest" if newest else "other", note),
                  text(left + 80 + long, y + 13, shown(middle) + (words.about.format(change) if change else ""), "soft")]
        y += 22
    return parts


def releases_chart(entry, words):
    high = releases_height(entry)
    return svg(2 * high, words.releases, [part for at in range(len(PANELS))
                                          for part in releases_panel(entry, words, at, 10 + at % 2 * (PANEL + GAP - 20), 28 + at // 2 * high)])


def table(head, rows, numbers):
    """A table in Markdown. `numbers` are the columns that stand on the right."""
    line = "|" + "|".join("---:" if at in numbers else "---" for at in range(len(head))) + "|"
    return "\n".join(["| " + " | ".join(head) + " |", line, *("| " + " | ".join(cell.replace("|", "\\|") for cell in row) + " |" for row in rows)])


def latest_table(entry, words, table=table):
    rows = []
    for (kind, value), (title, _, unit) in zip(PANELS.values(), words.panels):
        row = [title + words.about.format(unit)]
        for name in NAMES:
            found = values(entry, kind, value, name)
            row.append(f"{shown(median(found))}<br>{words.span.format(shown(min(found)), shown(max(found)))}" if found else "")
        rows.append(row)
    return table([words.median, *NAMES.values()], rows, range(1, 1 + len(NAMES)))


def history_table(entries, words, table=table):
    rows = []
    for at, entry in enumerate(entries):
        ratios = [" / ".join("" if ratio is None else f"{ratio:.0f}%" for ratio in (beside_quinn(entry, kind, value, name) for name in OWN))
                  for kind, value in PANELS.values()]
        revision = words.changed.format(entry["revision"]) if entry["changed"] else entry["revision"]
        rows.append([str(at + 1), entry["measured"][:10], revision, whose(entry, words), entry[words.change],
                     effects(entry, words), *ratios])
    return table([*words.history_columns, *(title for title, *_ in words.panels)], rows, [0, 6, 7, 8, 9])


def releases_table(entry, words, table=table):
    rows = []
    for library, version, older in in_order(entry):
        row = [NAMES[library], version, entry["dates"][f"{library} {version}"]]
        for kind, value in PANELS.values():
            found = values(entry, kind, value, f"{library} {version}")
            change = moved(values(entry, kind, value, f"{library} {older}"), found)
            row.append(f"{shown(median(found))}{words.about.format(change) if change else ''}<br>{words.span.format(shown(min(found)), shown(max(found)))}")
        rows.append(row)
    return table([*words.releases_columns, *(title + words.about.format(unit) for title, _, unit in words.panels)], rows, range(3, 3 + len(PANELS)))


def systems_table(entries, words):
    """The newest measurement of each system. The part beside Quinn shows how far the picture differs."""
    rows = []
    for (kind, value), (title, _, unit) in zip(PANELS.values(), words.panels):
        for at, (system, entry) in enumerate(entries.items()):
            row = ["" if at else title + words.about.format(unit), system]
            for name in NAMES:
                found, ratio = values(entry, kind, value, name), beside_quinn(entry, kind, value, name)
                row.append((shown(median(found)) if found else "") + (f"<br>{ratio:.0f}%" if ratio else ""))
            rows.append(row)
    return table([*words.systems_columns, *NAMES.values()], rows, range(2, 2 + len(NAMES)))


def lines(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()] if path.exists() else []


def where(entry, words):
    return words.where.format(date=entry["measured"][:10], machine=entry["machine"], load=entry["others_load"])


def files():
    """Every drawn file and what belongs into it. The logs of all systems are drawn together, because the text compares them."""
    out, tables, newest = {}, {}, {}
    for system, path in LOGS.items():
        entries = lines(path)
        kept = [entry for entry in entries if entry["kept"]]
        if kept:
            newest[system] = kept[-1]
            for words in ENGLISH, JAPANESE:
                out[path.with_name(f"{path.stem}-latest{words.mark}.svg")] = latest_chart(kept[-1], words)
                out[path.with_name(f"{path.stem}-history{words.mark}.svg")] = history_chart(entries, words)
    for words in ENGLISH, JAPANESE:
        page = BENCH / f"README{words.mark}.md"
        if entry := newest.get("Windows"):
            tables[BENCH.parent / page.name, "log"] = f"{latest_table(entry, words)}\n\n{where(entry, words)}"
            tables[page, "log"] = history_table(lines(LOGS["Windows"]), words)
        tables[page, "systems"] = "\n\n".join([systems_table(newest, words), *(where(entry, words) for entry in newest.values())])
        for system, path in RELEASES.items():
            for entry in lines(path)[-1:]:
                out[path.with_name(f"{path.stem}{words.mark}.svg")] = releases_chart(entry, words)
                if system == "Windows":
                    tables[page, "releases"] = f"{releases_table(entry, words)}\n\n{where(entry, words)}"
    for (path, name), made in tables.items():
        start, end = MARKS[name]
        page = out.get(path) or path.read_text(encoding="utf-8")
        assert page.count(start) == page.count(end) == 1, (path, name)
        out[path] = re.sub(f"{re.escape(start)}.*{re.escape(end)}", lambda _: f"{start}\n{made}\n{end}", page, flags=re.DOTALL)
    return out


def draw():
    for path, made in files().items():
        path.write_text(made, encoding="utf-8")


def outdated():
    return [path.name for path, made in files().items() if not path.exists() or path.read_text(encoding="utf-8") != made]
