"""Builds a program of the Rattle version with rustc. It takes the place of Rattle's build.cmd on macOS, for which there
is no Rattle compiler yet.

python rattle/rustc.py SOURCE.rt PROGRAM [-O3]
"""
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from toolchain import copy_for_rustc


def main():
    source, program, *options = sys.argv[1:]
    source = Path(source).resolve()
    with tempfile.TemporaryDirectory() as folder:
        copy_for_rustc(source.parent, Path(folder))
        # Overflow is trapped, as Rattle does it.
        command = ["rustc", "--edition=2021", "-Adead_code", f"-Copt-level={3 if '-O3' in options else 1}",
                   "-Coverflow-checks=on", source.with_suffix(".rs").name, "-o", str(Path(program).resolve())]
        sys.exit(subprocess.run(command, cwd=folder).returncode)


if __name__ == "__main__":
    main()
