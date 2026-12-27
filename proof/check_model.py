"""Check Rattle and Blood transition outputs against concrete AnTT equalities."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from itertools import islice
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PROOF = ROOT / "proof"
WORK = ROOT / ".work"

sys.path.insert(0, str(ROOT))
from bench import TOOLS, expected  # noqa: E402

ANTT = TOOLS / "antt-x86_64-windows" / "antt.exe"
STD = TOOLS / "antt-x86_64-windows" / "lib"

STATUSES = {0: "flying", 1: "lost", 2: "acked"}
EVENTS = {0: ("ack", "primary"), 1: ("ack", "secondary"),
          2: ("loss", "primary"), 3: ("loss", "secondary")}


def transitions(driver: Path) -> list[tuple[int, int, int, int, int]]:
    if not driver.is_file():
        raise ValueError(f"driver not found: {driver}")
    result = subprocess.run([str(driver)], cwd=driver.parent, capture_output=True,
                            text=True, timeout=10)
    if result.returncode:
        raise RuntimeError(f"{driver} exited {result.returncode}:\n{result.stderr}")
    lines = result.stdout.splitlines()
    if len(lines) != 49:
        raise ValueError(f"{driver}: expected 49 lines, got {len(lines)}")
    if not lines[0].isdigit():
        raise ValueError(f"{driver}: bad probe marker {lines[0]!r}")
    prefix = list(islice(expected(int(lines[0])), 13))
    if lines[:13] != prefix:
        raise ValueError(f"{driver}: probe or varint lines disagree with bench.py")
    rows = []
    for index, line in enumerate(lines[13:]):
        parts = line.split()
        if len(parts) != 2:
            raise ValueError(f"{driver}: malformed transition line {index + 14}: {line!r}")
        try:
            primary, secondary = (int(part) for part in parts)
        except ValueError as exc:
            raise ValueError(f"{driver}: non-numeric transition line {index + 14}: {line!r}") from exc
        if primary not in STATUSES or secondary not in STATUSES:
            raise ValueError(f"{driver}: out-of-range state on line {index + 14}: {line!r}")
        state, event = divmod(index, 4)
        x, y = divmod(state, 3)
        rows.append((x, y, event, primary, secondary))
    if len(rows) != 36:
        raise ValueError(f"{driver}: expected 36 transitions, got {len(rows)}")
    return rows


def equality(name: str, row: tuple[int, int, int, int, int], wrong: bool = False) -> str:
    x, y, event, observed_primary, observed_secondary = row
    op, path = EVENTS[event]
    lhs = f"{op} {path} (pair {STATUSES[x]} {STATUSES[y]})"
    if wrong:
        rhs = "pair lost flying"
    else:
        rhs = f"pair {STATUSES[observed_primary]} {STATUSES[observed_secondary]}"
    unfolding = "unfolding ack" if op == "ack" else "unfolding loss markLost"
    return f"{name} : {lhs} ≡ {rhs}\n{unfolding}\n{name} = refl\n"


def check_workspace(folder: Path, declarations: str) -> subprocess.CompletedProcess[str]:
    source_dir = folder / "src"
    source_dir.mkdir(parents=True)
    mount = Path(os.path.relpath(STD, folder)).as_posix()
    project = json.dumps({"name": "ledger", "mounts": {"std": mount}})
    (folder / "antt-project.json").write_bytes(project.encode("utf-8"))
    # The proofs in the other modules do not use this model and are checked with the project.
    lines = (PROOF / "src" / "Lib.antt").read_text(encoding="utf-8").splitlines()
    model = "\n".join(line for line in lines if not line.startswith("pub mod "))
    (source_dir / "Lib.antt").write_bytes((model + "\n" + declarations).encode("utf-8"))
    return subprocess.run([str(ANTT), "check", str(folder), "--no-cache"],
                          cwd=ROOT, capture_output=True, text=True, timeout=120)


def main() -> int:
    if len(sys.argv) != 3:
        print("usage: check_model.py RATTLE_DRIVER BLOOD_DRIVER", file=sys.stderr)
        return 2
    drivers = {"rattle": Path(sys.argv[1]).resolve(), "blood": Path(sys.argv[2]).resolve()}
    if not ANTT.is_file():
        print(f"AnTT not found: {ANTT}", file=sys.stderr)
        return 2
    WORK.mkdir(exist_ok=True)
    try:
        with tempfile.TemporaryDirectory(prefix="model-check-", dir=WORK) as temp:
            root = Path(temp)
            for language, driver in drivers.items():
                rows = transitions(driver)
                declarations = "".join(
                    equality(f"observed_{language}_{index}", row)
                    for index, row in enumerate(rows))
                result = check_workspace(root / language, declarations)
                if result.returncode:
                    print(f"{language} disagrees with the AnTT model:\n{result.stdout}{result.stderr}",
                          file=sys.stderr)
                    return 1
                print(f"{language}: 36 observed transitions accepted by AnTT")
            wrong = equality("deliberately_wrong_transition", (0, 0, 0, 2, 0), wrong=True)
            result = check_workspace(root / "wrong", wrong)
            if result.returncode != 1 or "TypeMismatch" not in result.stdout + result.stderr:
                print("deliberately wrong transition was not refused as a TypeMismatch:\n"
                      f"{result.stdout}{result.stderr}", file=sys.stderr)
                return 1
            print("deliberately wrong transition refused with TypeMismatch")
    except (OSError, RuntimeError, subprocess.SubprocessError, ValueError) as exc:
        print(f"check_model failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
