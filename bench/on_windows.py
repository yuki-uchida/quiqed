"""What bench.py asks Windows: the name of the processor and the time that it worked."""
import ctypes
import winreg
from ctypes import wintypes


def processor():
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"HARDWARE\DESCRIPTION\System\CentralProcessor\0") as key:
        name = winreg.QueryValueEx(key, "ProcessorNameString")[0]
    return name.replace("(R)", "").replace("(TM)", "").split(" CPU")[0].strip()


def seconds(*times):
    return sum(t.dwHighDateTime << 32 | t.dwLowDateTime for t in times) / 1e7


def process_time(process):
    """Seconds of processor time that a process has used on all its threads."""
    times = [wintypes.FILETIME() for _ in range(4)]
    if not ctypes.windll.kernel32.GetProcessTimes(wintypes.HANDLE(int(process._handle)), *map(ctypes.byref, times)):
        raise ctypes.WinError()
    return seconds(*times[2:])


def ended_time(process=None):
    """The same for a process that has ended, as the difference to what this gives before the process starts."""
    return process_time(process) if process else 0.0


def system_time():
    """Seconds that the processors of this computer were busy, and had in all."""
    idle, kernel, user = times = [wintypes.FILETIME() for _ in range(3)]
    ctypes.windll.kernel32.GetSystemTimes(*map(ctypes.byref, times))
    return seconds(kernel, user) - seconds(idle), seconds(kernel, user)
