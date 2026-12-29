"""Shows in which functions the server and the client of a library spend their processor time.

python bench/hotspots.py {rattle|blood} [bulk|requests|connections] [--amount N] [--top 25]

Looks about every millisecond where each thread is, and counts the cycles that it ran since the last look. Time in a
system call counts for the function of ntdll that made it. Rattle writes no names into a program for Windows yet, so
its source is built with rustc here: the functions are the same, but how fast each one is differs from the real build.
"""
import argparse
import ctypes
import re
import subprocess
import sys
import tempfile
import time
from collections import Counter
from ctypes import wintypes
from pathlib import Path

BENCH = Path(__file__).resolve().parent
sys.path[:0] = [str(BENCH.parent), str(BENCH.parent / "interop")]
from bench import arguments, done
from run import Server, certificates
from toolchain import ROOT, TOOLS, WORK

AMOUNTS = {"bulk": 200 << 20, "requests": 40000, "connections": 500}
kernel, dbghelp = ctypes.WinDLL("kernel32", use_last_error=True), ctypes.WinDLL("dbghelp")
kernel.OpenThread.restype = kernel.CreateToolhelp32Snapshot.restype = wintypes.HANDLE


class ThreadEntry(ctypes.Structure):
    _fields_ = [(name, wintypes.DWORD) for name in ("size", "usage", "thread", "process", "base", "delta", "flags")]


class Symbol(ctypes.Structure):
    _fields_ = [("size", wintypes.ULONG), ("type", wintypes.ULONG), ("reserved", ctypes.c_uint64 * 2), ("index", wintypes.ULONG),
                ("length", wintypes.ULONG), ("base", ctypes.c_uint64), ("flags", wintypes.ULONG), ("value", ctypes.c_uint64),
                ("address", ctypes.c_uint64), ("register", wintypes.ULONG), ("scope", wintypes.ULONG), ("tag", wintypes.ULONG),
                ("name_length", wintypes.ULONG), ("max_name", wintypes.ULONG), ("name", ctypes.c_char * 1024)]


class Watched:
    """The threads of one process, and where they were seen."""

    def __init__(self, process):
        self.process, self.handle = process, wintypes.HANDLE(int(process._handle))
        self.threads, self.seen = {}, Counter()
        # A CONTEXT has to begin at a multiple of 16.
        self.room = ctypes.create_string_buffer(1232 + 16)
        self.context = (ctypes.addressof(self.room) + 15) & ~15
        self.find()

    def find(self):
        everything = kernel.CreateToolhelp32Snapshot(4, 0)
        entry = ThreadEntry(size=ctypes.sizeof(ThreadEntry))
        more = kernel.Thread32First(wintypes.HANDLE(everything), ctypes.byref(entry))
        while more:
            if entry.process == self.process.pid and entry.thread not in self.threads:
                # May be suspended, asked for its registers and asked for its times.
                handle = kernel.OpenThread(0x2 | 0x8 | 0x40, False, entry.thread)
                if handle:
                    self.threads[entry.thread] = [wintypes.HANDLE(handle), self.cycles(wintypes.HANDLE(handle))]
            more = kernel.Thread32Next(wintypes.HANDLE(everything), ctypes.byref(entry))
        kernel.CloseHandle(wintypes.HANDLE(everything))

    def cycles(self, thread):
        count = ctypes.c_uint64()
        kernel.QueryThreadCycleTime(thread, ctypes.byref(count))
        return count.value

    def look(self):
        for known in self.threads.values():
            thread, before = known
            now = self.cycles(thread)
            if now == before or kernel.SuspendThread(thread) == 0xFFFFFFFF:
                continue
            ctypes.c_uint32.from_address(self.context + 0x30).value = 0x100001
            if kernel.GetThreadContext(thread, ctypes.c_void_p(self.context)):
                self.seen[ctypes.c_uint64.from_address(self.context + 0xF8).value] += now - before
            kernel.ResumeThread(thread)
            known[1] = now

    def load(self, folder):
        """Reads the names of the functions, for which the process still has to run."""
        dbghelp.SymSetOptions(0x2 | 0x10)
        dbghelp.SymInitializeW(self.handle, str(folder), True)

    def names(self):
        found = Counter()
        for address, cycles in self.seen.items():
            symbol = Symbol(size=88, max_name=1000)
            ok = dbghelp.SymFromAddr(self.handle, ctypes.c_uint64(address), None, ctypes.byref(symbol))
            found[symbol.name.decode("utf-8", "replace") if ok else "?"] += cycles
        return found


def build(library, folder):
    exe = folder / "peer.exe"
    if library == "blood":
        done([TOOLS / "bin/blood.exe", "build", "quiqed.peer.main", "--release", "--symbols", "-o", exe], ROOT / "blood")
        return exe
    source = ROOT / "rattle"
    for path in source.rglob("*.rt"):
        copy = (folder / path.relative_to(source)).with_suffix(".rs")
        copy.parent.mkdir(parents=True, exist_ok=True)
        copy.write_text(path.read_text(encoding="utf-8").replace("#![dialect(Rust)]", "", 1), encoding="utf-8")
    done(["rustc", "--edition=2021", "-Adead_code", "-O", "-g", "-Coverflow-checks=on", "-Ctarget-cpu=x86-64-v3", "peer.rs", "-o", exe], folder)
    return exe


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("library", choices=["rattle", "blood"])
    parser.add_argument("kind", nargs="?", choices=AMOUNTS, default="bulk")
    parser.add_argument("--amount", type=int)
    parser.add_argument("--top", type=int, default=25)
    options = parser.parse_args()
    (WORK / "bench").mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=WORK / "bench", ignore_cleanup_errors=True) as folder:
        folder = Path(folder)
        certificates(folder)
        exe = build(options.library, folder)
        server = Server([str(exe)], folder / "p256.der", folder / "p256.key.der")
        command = [exe, "client", server.address, "localhost", folder / "root.der",
                   *arguments(options.kind, options.amount or AMOUNTS[options.kind])]
        client = subprocess.Popen([str(c) for c in command], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        watched = {"server": Watched(server.process), "client": Watched(client)}
        time.sleep(0.05)
        # Without it a sleep takes 16 ms. It holds for this process only.
        ctypes.WinDLL("winmm").timeBeginPeriod(1)
        for each in watched.values():
            each.load(folder)
        start, looks = time.perf_counter(), 0
        while client.poll() is None:
            for each in watched.values():
                if looks % 100 == 0:
                    each.find()
                each.look()
            looks += 1
            time.sleep(0.001)
        out, errors = client.communicate()
        server.close()
        print(f"{out.decode().strip()} {errors.decode().strip()}, {looks} looks in {time.perf_counter() - start:.1f} s")
        for end, each in watched.items():
            found = each.names()
            total = sum(found.values())
            print(f"\n{end}")
            for name, cycles in found.most_common(options.top):
                print(f"  {cycles / total:6.1%}  {re.sub(r'::h[0-9a-f]{16}$', '', name)}")


if __name__ == "__main__":
    main()
