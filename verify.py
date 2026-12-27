"""Run every check of the repository. Independent checks run at the same time."""
import concurrent.futures
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from bench import ROOT, WORK, RATTLE, TOOLS, build


def run(*command, cwd=ROOT, **env):
    done = subprocess.run([str(c) for c in command], cwd=cwd, env=dict(os.environ, **env),
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if done.returncode:
        raise RuntimeError(done.stdout.decode("utf-8", "replace")[-2000:])


def drivers_and_model():
    with tempfile.TemporaryDirectory(dir=WORK) as td:
        for lang in ["rattle", "blood"]:
            build(shutil.copytree(ROOT / lang, Path(td) / lang), lang, 700001, os.environ)
        run(sys.executable, "proof/check_model.py", Path(td) / "rattle/driver.exe", Path(td) / "blood/driver.exe")


def two_path_frames():
    run(RATTLE / "build.cmd", "rattle/interop.rt", ".work/mp.exe")
    run(WORK / "mp.exe")


CHECKS = {
    "drivers match the reference and the model": drivers_and_model,
    "Rattle modules": lambda: run(sys.executable, "check.py"),
    "Rattle two-path frames": two_path_frames,
    "Blood tests": lambda: run(TOOLS / "bin/blood.exe", "test", cwd=ROOT / "blood", BLOOD_NO_VERDICT_CACHE="1"),
    "AnTT proofs": lambda: run(TOOLS / "antt-x86_64-windows/antt.exe", "check", "proof", "--no-cache"),
    "receive model matches Rattle": lambda: run(sys.executable, "proof/check_receive.py"),
    "receive check finds a broken set": lambda: run(sys.executable, "proof/check_receive.py", "--mutate"),
    "send model matches Rattle": lambda: run(sys.executable, "proof/check_send.py"),
    "send check finds a broken buffer": lambda: run(sys.executable, "proof/check_send.py", "--mutate"),
    "packet number window matches Rattle": lambda: run(sys.executable, "proof/check_window.py"),
    "window check finds a broken window": lambda: run(sys.executable, "proof/check_window.py", "--mutate"),
    "flow control matches Rattle": lambda: run(sys.executable, "proof/check_credit.py"),
    "flow control check finds a broken limit": lambda: run(sys.executable, "proof/check_credit.py", "--mutate"),
    "congestion accounting matches Rattle": lambda: run(sys.executable, "proof/check_flight.py"),
    "congestion check finds a broken count": lambda: run(sys.executable, "proof/check_flight.py", "--mutate"),
    "Blood port matches Rattle": lambda: run(sys.executable, "compare_blood.py"),
    "Blood comparison finds a broken set": lambda: run(sys.executable, "compare_blood.py", "--mutate"),
}


def timed(check):
    start = time.perf_counter()
    try:
        check()
        return None, time.perf_counter() - start
    except Exception as error:
        return error, time.perf_counter() - start


def main():
    WORK.mkdir(exist_ok=True)
    failed = False
    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        for name, (error, seconds) in zip(CHECKS, pool.map(timed, CHECKS.values())):
            print(f"{'FAIL' if error else 'ok':4} {seconds:5.1f}s  {name}")
            if error:
                failed = True
                print(error)
    sys.exit(failed)


if __name__ == "__main__":
    main()
