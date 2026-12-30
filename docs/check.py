"""python docs/check.py: every document is there in English (X.md) and Japanese (X.ja.md), in the same shape, and its links work.
The log of decisions has the same rows in both languages."""
import re
import subprocess
import sys
from itertools import zip_longest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
# Legal text, and files that only point to another one.
ONCE = {"THIRD-PARTY-NOTICES.md", "CLAUDE.md", ".claude/skills/tune-performance/SKILL.md", ".claude/skills/record-usage/SKILL.md",
        ".claude/skills/coderabbit-review/SKILL.md", ".claude/skills/model-first/SKILL.md", ".claude/skills/performance-report/SKILL.md"}


def shape(text):
    """What each line is, without what it says: headings, table rows with their columns, points of lists, lines of code."""
    code, found = False, []
    for number, line in enumerate(text.splitlines(), 1):
        if line.lstrip().startswith("```"):
            code = not code
            kind = line.strip()
        elif code:
            kind = "code"
        elif re.match(r"\s*\|", line):
            kind = "row with {} bars".format(len(re.findall(r"(?<!\\)\|", line)))
        elif mark := re.match(r"#+ |\s*(?:-|\d+\.) |!\[", line):
            kind = mark[0]
        elif line.strip():
            kind = "text"
        else:
            continue
        found.append((kind, number))
    return found


def anchors(text):
    heads = re.findall(r"^#+ (.+)$", re.sub(r"^\s*```.*?^\s*```", "", text, flags=re.DOTALL | re.MULTILINE), re.MULTILINE)
    return {re.sub(r"[^\w\- ]", "", head.lower()).replace(" ", "-") for head in heads}


def rows(name):
    """The time of every decision and how many columns its row has."""
    return [(row.split("\t")[0], row.count("\t")) for row in (ROOT / name).read_text(encoding="utf-8").splitlines()]


def wrong():
    for number, (english, japanese) in enumerate(zip_longest(rows("decisions.tsv"), rows("decisions.ja.tsv")), 1):
        if english != japanese:
            yield f"decisions.tsv:{number} is {english}, but decisions.ja.tsv:{number} is {japanese}"
            break
    listed = subprocess.run(["git", "ls-files", "-co", "--exclude-standard", "*.md"], cwd=ROOT, capture_output=True, text=True, check=True)
    pages = {name: (ROOT / name).read_text(encoding="utf-8") for name in listed.stdout.split() if (ROOT / name).exists()}
    for name, text in pages.items():
        japanese = name.endswith(".ja.md")
        other = name.replace(".ja.md", ".md") if japanese else name[:-3] + ".ja.md"
        if name not in ONCE and other not in pages:
            yield f"{name}: there is no {other}"
        elif not japanese and other in pages:
            ours, theirs = shape(text), shape(pages[other])
            for (kind, line), (kind_there, line_there) in zip(ours + [("the end", 0)], theirs + [("the end", 0)]):
                if kind != kind_there:
                    yield f"{name}:{line} is {kind!r}, but {other}:{line_there} is {kind_there!r}"
                    break
        for target, anchor in re.findall(r"\]\((?!https?:)([^)#]*)(?:#([^)]*))?\)", text):
            path = (ROOT / name).parent / target if target else ROOT / name
            if not path.exists():
                yield f"{name}: {target} is not there"
                continue
            linked = path.resolve().relative_to(ROOT).as_posix()
            if anchor and anchor not in anchors(pages[linked]):
                yield f"{name}: {target}#{anchor} is not there"
            # Only the pointer at the top leads to the other language.
            if linked in pages and linked not in ONCE and linked != other and linked.endswith(".ja.md") != japanese:
                yield f"{name}: {target} is in the other language"


if __name__ == "__main__":
    found = list(wrong())
    print("\n".join(found) or "every document is there in both languages, and every link works")
    sys.exit(bool(found))
