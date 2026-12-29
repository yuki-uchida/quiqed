"""Times with several paths, measured with the simulated network on random networks.

python rattle/path_times.py [NETWORKS]    60 of them unless said otherwise
"""
import concurrent.futures
import math
import os
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import toolchain
from toolchain import ROOT, WORK


def main():
    count = int(sys.argv[1]) if len(sys.argv) > 1 else 60
    WORK.mkdir(exist_ok=True)
    exe = WORK / "path_times.exe"
    built = subprocess.run(
        [str(toolchain.RATTLE / "build.cmd"), "rattle/engine/path_times.rt", str(exe), "-O3"],
        cwd=ROOT, capture_output=True, text=True, errors="replace")
    if built.returncode:
        sys.exit(built.stdout[-4000:] + built.stderr[-4000:])

    def measure(number):
        result = subprocess.run([str(exe), str(number), str(number + 1)], capture_output=True, text=True)
        if result.returncode:
            sys.exit(f"network {number}: {result.stderr[-2000:]}")
        return [line.split() for line in result.stdout.splitlines()]

    with concurrent.futures.ThreadPoolExecutor(min(6, os.cpu_count() or 1)) as pool:
        lines = [line for found in pool.map(measure, range(count)) for line in found]

    def mean(values):
        """The geometric mean: half and twice the time even out."""
        return math.exp(sum(math.log(max(v, 1)) for v in values) / len(values))

    for tag, title in (("T", "a transfer"), ("C", "a transfer while one path goes silent")):
        print(f"{title}, percent of the time over the best path alone")
        print(f"{'bytes':>9}{'mean':>7}{'median':>8}{'90 %':>7}{'longest':>9}")
        for size in (20_000, 200_000, 2_000_000):
            # Times of a few ms say nothing.
            times = sorted(100 * int(t) / int(b) for kind, s, t, b in
                           (line for line in lines if line[0] in "TC") if kind == tag and int(s) == size and int(b) > 3)
            if times:
                print(f"{size:9}{mean(times):7.0f}{times[len(times) // 2]:8.0f}"
                      f"{times[len(times) * 9 // 10]:7.0f}{times[-1]:9.0f}")
    print("a frame every 33 ms: how long it takes to arrive, and the bytes sent in percent of the frames")
    print(f"{'frames':>22}{'mean ms':>9}{'95 % ms':>9}{'sent':>6}")
    for load, what in enumerate(("40 % of the widest", "80 % of the widest", "80 % of all")):
        found = [[int(v) for v in line[2:]] for line in lines if line[0] == "F" and int(line[1]) == load]
        print(f"{what:>22}{mean([f[0] for f in found]):9.0f}{mean([f[1] for f in found]):9.0f}"
              f"{sum(f[2] for f in found) / len(found):6.0f}")


if __name__ == "__main__":
    main()
