"""Check the common driver, independent proof, Blood tests and Rattle frame tests."""
import os
import shutil
import subprocess
import sys
import tempfile

from pathlib import Path
from bench import ROOT, WORK, RATTLE, TOOLS, build


def main():
    WORK.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=WORK) as td:
        for lang in ["rattle", "blood"]:
            folder = shutil.copytree(ROOT / lang, Path(td) / lang)
            build(folder, lang, 700001, os.environ)
            print(lang, "matches the independent reference")
        subprocess.run([sys.executable, ROOT / "proof/check_model.py",
                        Path(td) / "rattle/driver.exe", Path(td) / "blood/driver.exe"],
                       check=True)
    subprocess.run([TOOLS / "bin/blood.exe", "test"], cwd=ROOT / "blood", check=True,
                   env=dict(os.environ, BLOOD_NO_VERDICT_CACHE="1"))
    subprocess.run([TOOLS / "antt-x86_64-windows/antt.exe", "check", "proof", "--no-cache"], cwd=ROOT, check=True)
    subprocess.run([RATTLE / "build.cmd", "rattle/interop.rt", ".work/mp.exe"], cwd=ROOT, check=True)
    subprocess.run([WORK / "mp.exe"], check=True)


if __name__ == "__main__":
    main()
