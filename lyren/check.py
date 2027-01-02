"""Lets the Lyren compiler prove the modules, lets it refuse planted mistakes, and asks the questions of spec/.

python lyren/check.py
"""
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from toolchain import WINDOWS, WORK, lyren

# A file, what to replace in it, and by what. The compiler has to refuse each.
MISTAKES = [
    ("big_endian.lyr", "8 * (size - 1)", "8 * size"),
    ("varint.lyr", "2 ≤ slice.len", "1 ≤ slice.len"),
    ("varint.lyr", "8 ≤ slice.len", "7 ≤ slice.len"),
    ("varint.lyr", "(xs[0] & 63) << 56", "xs[0] << 56"),
    ("packet_number.lyr", "d < 0x80 ", "d < 0x81 "),
    ("packet_number.lyr", "d < 0x80 ", "d < 0x7f "),
    ("packet_number.lyr", "d < 0x8000 ", "d < 0x8001 "),
    ("packet_number.lyr", "x + h ≤ e", "x + h < e"),
    ("packet_number.lyr", "e + h < x", "e + h + 1 < x"),
    ("packet_number.lyr", "x, x + 2 * h)", "x, x + h)"),
    ("packet_number.lyr", "x, x - 2 * h)", "x, x)"),
    ("packet_number.lyr", "+ u64 xs[2]", "+ u64 xs[3]"),
]


def check(folder, name):
    """What the compiler says against a module, or nothing."""
    done = subprocess.run([lyren(), "check", name], cwd=folder, capture_output=True, encoding="utf-8", errors="replace")
    return "" if done.returncode == 0 else done.stdout + done.stderr or f"exit {done.returncode}"


def main():
    if WINDOWS:
        print("Lyren has no compiler for Windows")
        sys.exit(3)
    failed = False
    modules = sorted(path.name for path in (ROOT / "lyren").glob("*.lyr") if not path.name.startswith("."))
    for name in modules:
        if said := check(ROOT / "lyren", name):
            print(f"{name} is refused\n{said}")
            failed = True
    WORK.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=WORK) as folder:
        for name, right, wrong in MISTAKES:
            copy = Path(folder) / "lyren"
            shutil.copytree(ROOT / "lyren", copy, ignore=shutil.ignore_patterns(".work"))
            text = (copy / name).read_text(encoding="utf-8")
            if right not in text:
                sys.exit(f"{name} has no {right!r} any more")
            (copy / name).write_text(text.replace(right, wrong, 1), encoding="utf-8")
            # N30: refuted. N31: not proved. N32: not proved within the limits of the search.
            if not re.search(r"\[N3[012]\]", said := check(copy, name)):
                print(f"{name} with {wrong!r} for {right!r} is not refused\n{said}")
                failed = True
            shutil.rmtree(copy)
    if not failed:
        print(f"{len(modules)} modules proved, {len(MISTAKES)} mistakes refused", flush=True)
    answers = subprocess.run([sys.executable, str(ROOT / "spec/check.py"), "lyren", "--only", "numbers"])
    sys.exit(failed or answers.returncode)


if __name__ == "__main__":
    main()
