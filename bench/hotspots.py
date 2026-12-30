"""Shows in which functions the server and the client of a library spend their processor time.

python bench/hotspots.py {rattle|blood} [bulk|requests|connections] [--amount N] [--top 25] [--lines]

Looks about every millisecond where each thread is, and counts the cycles that it ran since the last look, but not
more than LATE: after a late look nobody knows where the thread was meanwhile. Two runs should agree. Time in a
system call counts for the function of ntdll that made it. Rattle writes no names into a program for Windows yet, so
its source is built with rustc here, with the vectors that stable Rust does not have yet: the functions are the same,
but how fast each one is differs from the real build.
A function holds the time of those that the compiler built into it; --lines tells them apart.
"""
import argparse
import ctypes
import os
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
from toolchain import WINDOWS, ROOT, TOOLS, WORK, copy_for_rustc

if not WINDOWS:
    sys.exit("hotspots.py runs on Windows only so far")

# About three milliseconds.
LATE = 10_000_000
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


class Line(ctypes.Structure):
    _fields_ = [("size", wintypes.DWORD), ("key", ctypes.c_void_p), ("number", wintypes.DWORD), ("file", ctypes.c_char_p),
                ("address", ctypes.c_uint64)]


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
                self.seen[ctypes.c_uint64.from_address(self.context + 0xF8).value] += min(now - before, LATE)
            kernel.ResumeThread(thread)
            known[1] = now

    def load(self, folder):
        """Reads the names of the functions, for which the process still has to run."""
        dbghelp.SymSetOptions(0x2 | 0x10)
        dbghelp.SymInitializeW(self.handle, str(folder), True)

    def names(self, lines):
        found = Counter()
        for address, cycles in self.seen.items():
            symbol = Symbol(size=88, max_name=1000)
            ok = dbghelp.SymFromAddr(self.handle, ctypes.c_uint64(address), None, ctypes.byref(symbol))
            name = re.sub(r"::h[0-9a-f]{16}$", "", symbol.name.decode("utf-8", "replace")) if ok else "?"
            line, past = Line(size=ctypes.sizeof(Line)), wintypes.DWORD()
            if lines and dbghelp.SymGetLineFromAddr64(self.handle, ctypes.c_uint64(address), ctypes.byref(past), ctypes.byref(line)):
                name = f"{Path(line.file.decode('utf-8', 'replace')).name}:{line.number}  {name[:80]}"
            found[name] += cycles
        return found


def build(library, folder):
    exe = folder / "peer.exe"
    if library == "blood":
        done([TOOLS / "bin/blood.exe", "build", "quiqed.peer.main", "--release", "--symbols", "-o", exe], ROOT / "blood")
        return exe
    copy_for_rustc(ROOT / "rattle", folder)
    vectors = (ROOT / "rattle/crypto/lanes.rt").read_text(encoding="utf-8").replace("#![dialect(Rust)]", "", 1)
    (folder / "crypto/lanes.rs").write_text(vectors, encoding="utf-8")
    root = folder / "peer.rs"
    root.write_text("#![feature(portable_simd)]\n" + root.read_text(encoding="utf-8"), encoding="utf-8")
    os.environ["RUSTC_BOOTSTRAP"] = "1"
    done(["rustc", "--edition=2021", "-Adead_code", "-O", "-g", "-Coverflow-checks=on", "-Ctarget-cpu=x86-64-v3", "peer.rs", "-o", exe], folder)
    return exe


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("library", choices=["rattle", "blood"])
    parser.add_argument("kind", nargs="?", choices=AMOUNTS, default="bulk")
    parser.add_argument("--amount", type=int)
    parser.add_argument("--top", type=int, default=25)
    parser.add_argument("--lines", action="store_true")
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
        # Without these a sleep takes 16 ms, or longer on a busy computer. They hold for this process only.
        ctypes.WinDLL("winmm").timeBeginPeriod(1)
        kernel.SetPriorityClass(wintypes.HANDLE(-1), 0x80)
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
            found = each.names(options.lines)
            total = sum(found.values())
            print(f"\n{end}")
            for name, cycles in found.most_common(options.top):
                print(f"  {cycles / total:6.1%}  {name}")


if __name__ == "__main__":
    main()
