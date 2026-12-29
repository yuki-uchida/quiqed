"""What bench.py asks macOS: the name of the processor and the time that it worked."""
import ctypes
import os
import resource
import subprocess

RUSAGE_INFO_V0 = 0
PROCESSOR_CPU_LOAD_INFO = 2
CPU_STATE_IDLE, CPU_STATE_MAX = 2, 4

system = ctypes.CDLL(None, use_errno=True)
HOST, TASK = system.mach_host_self(), ctypes.c_uint32.in_dll(system, "mach_task_self_")


class Rusage(ctypes.Structure):
    # struct rusage_info_v0
    _fields_ = [("uuid", ctypes.c_uint8 * 16), ("user", ctypes.c_uint64), ("system", ctypes.c_uint64), ("others", ctypes.c_uint64 * 8)]


def processor():
    return subprocess.run(["sysctl", "-n", "machdep.cpu.brand_string"], capture_output=True, text=True, check=True).stdout.strip()


def process_time(process):
    """Seconds of processor time that a process has used on all its threads."""
    used, unit = Rusage(), (ctypes.c_uint32 * 2)()
    if system.proc_pid_rusage(process.pid, RUSAGE_INFO_V0, ctypes.byref(used)):
        raise OSError(ctypes.get_errno(), "proc_pid_rusage")
    # These are ticks of the clock, not nanoseconds as elsewhere.
    system.mach_timebase_info(unit)
    return (used.user + used.system) * unit[0] / unit[1] / 1e9


def ended_time(process=None):
    """The same for a process that has ended, as the difference to what this gives before the process starts.
    macOS forgets a process when its parent knows that it ended, and keeps only the sum of all that did."""
    children = resource.getrusage(resource.RUSAGE_CHILDREN)
    return children.ru_utime + children.ru_stime


def system_time():
    """Seconds that the processors of this computer were busy, and had in all. host_statistics would be simpler, but
    it gives old numbers when it is asked more than a few times a second."""
    processors, count, ticks = ctypes.c_uint32(), ctypes.c_uint32(), ctypes.POINTER(ctypes.c_uint32)()
    if error := system.host_processor_info(HOST, PROCESSOR_CPU_LOAD_INFO, ctypes.byref(processors), ctypes.byref(ticks), ctypes.byref(count)):
        raise OSError(error, "host_processor_info")
    total, idle = sum(ticks[:count.value]), sum(ticks[CPU_STATE_IDLE:count.value:CPU_STATE_MAX])
    system.vm_deallocate(TASK, ctypes.cast(ticks, ctypes.c_void_p), ctypes.c_size_t(4 * count.value))
    rate = os.sysconf("SC_CLK_TCK")
    return (total - idle) / rate, total / rate
