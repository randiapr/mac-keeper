"""Direct macOS Mach / libproc ctypes bindings for low-overhead metrics."""

from __future__ import annotations

import ctypes
from dataclasses import dataclass
from functools import lru_cache

try:
    import pwd
except ImportError:  # Non-POSIX platforms (e.g. Windows)
    pwd = None  # type: ignore[assignment]

HOST_CPU_LOAD_INFO = 3
HOST_CPU_LOAD_INFO_COUNT = 4

PROC_PIDTASKALLINFO = 2
PROC_PIDT_SHORTBSDINFO = 13
RUSAGE_INFO_V4 = 4
PROC_PIDPATHINFO_MAXSIZE = 4096

# BSD process states (from <sys/proc.h>)
_BSD_STATUS_MAP = {
    1: "I",  # SIDL
    2: "R",  # SRUN
    3: "S",  # SSLEEP
    4: "T",  # SSTOP
    5: "Z",  # SZOMB
}


class MachTimebaseInfo(ctypes.Structure):
    _fields_ = [
        ("numer", ctypes.c_uint32),
        ("denom", ctypes.c_uint32),
    ]


class ProcBsdInfo(ctypes.Structure):
    _fields_ = [
        ("pbi_flags", ctypes.c_uint32),
        ("pbi_status", ctypes.c_uint32),
        ("pbi_xstatus", ctypes.c_uint32),
        ("pbi_pid", ctypes.c_uint32),
        ("pbi_ppid", ctypes.c_uint32),
        ("pbi_uid", ctypes.c_uint32),
        ("pbi_gid", ctypes.c_uint32),
        ("pbi_ruid", ctypes.c_uint32),
        ("pbi_rgid", ctypes.c_uint32),
        ("pbi_svuid", ctypes.c_uint32),
        ("pbi_svgid", ctypes.c_uint32),
        ("rfu_1", ctypes.c_uint32),
        ("pbi_comm", ctypes.c_char * 16),
        ("pbi_name", ctypes.c_char * 32),
        ("pbi_nfiles", ctypes.c_uint32),
        ("pbi_pgid", ctypes.c_uint32),
        ("pbi_pjobc", ctypes.c_uint32),
        ("e_tdev", ctypes.c_uint32),
        ("e_tpgid", ctypes.c_uint32),
        ("pbi_nice", ctypes.c_int32),
        ("pbi_start_tvsec", ctypes.c_uint64),
        ("pbi_start_tvusec", ctypes.c_uint64),
    ]


class ProcBsdShortInfo(ctypes.Structure):
    _fields_ = [
        ("pbsi_pid", ctypes.c_uint32),
        ("pbsi_ppid", ctypes.c_uint32),
        ("pbsi_pgid", ctypes.c_uint32),
        ("pbsi_status", ctypes.c_uint32),
        ("pbsi_comm", ctypes.c_char * 16),
        ("pbsi_flags", ctypes.c_uint32),
        ("pbsi_uid", ctypes.c_uint32),
        ("pbsi_gid", ctypes.c_uint32),
        ("pbsi_ruid", ctypes.c_uint32),
        ("pbsi_rgid", ctypes.c_uint32),
        ("pbsi_svuid", ctypes.c_uint32),
        ("pbsi_svgid", ctypes.c_uint32),
        ("pbsi_rfu", ctypes.c_uint32),
    ]


class ProcTaskInfo(ctypes.Structure):
    _fields_ = [
        ("pti_virtual_size", ctypes.c_uint64),
        ("pti_resident_size", ctypes.c_uint64),
        ("pti_total_user", ctypes.c_uint64),
        ("pti_total_system", ctypes.c_uint64),
        ("pti_threads_user", ctypes.c_uint64),
        ("pti_threads_system", ctypes.c_uint64),
        ("pti_policy", ctypes.c_int32),
        ("pti_faults", ctypes.c_int32),
        ("pti_pageins", ctypes.c_int32),
        ("pti_cow_faults", ctypes.c_int32),
        ("pti_messages_sent", ctypes.c_int32),
        ("pti_messages_received", ctypes.c_int32),
        ("pti_syscalls_mach", ctypes.c_int32),
        ("pti_syscalls_unix", ctypes.c_int32),
        ("pti_csw", ctypes.c_int32),
        ("pti_threadnum", ctypes.c_int32),
        ("pti_numrunning", ctypes.c_int32),
        ("pti_priority", ctypes.c_int32),
    ]


class ProcTaskAllInfo(ctypes.Structure):
    _fields_ = [
        ("pbsd", ProcBsdInfo),
        ("ptinfo", ProcTaskInfo),
    ]


class RusageInfoV4(ctypes.Structure):
    _fields_ = [
        ("ri_uuid", ctypes.c_uint8 * 16),
        ("ri_user_time", ctypes.c_uint64),
        ("ri_system_time", ctypes.c_uint64),
        ("ri_pkg_idle_wkups", ctypes.c_uint64),
        ("ri_interrupt_wkups", ctypes.c_uint64),
        ("ri_pageins", ctypes.c_uint64),
        ("ri_wired_size", ctypes.c_uint64),
        ("ri_resident_size", ctypes.c_uint64),
        ("ri_phys_footprint", ctypes.c_uint64),
        ("ri_proc_start_abstime", ctypes.c_uint64),
        ("ri_proc_exit_abstime", ctypes.c_uint64),
        ("ri_child_user_time", ctypes.c_uint64),
        ("ri_child_system_time", ctypes.c_uint64),
        ("ri_child_pkg_idle_wkups", ctypes.c_uint64),
        ("ri_child_interrupt_wkups", ctypes.c_uint64),
        ("ri_child_pageins", ctypes.c_uint64),
        ("ri_child_elapsed_abstime", ctypes.c_uint64),
        ("ri_diskio_bytesread", ctypes.c_uint64),
        ("ri_diskio_byteswritten", ctypes.c_uint64),
        ("ri_cpu_time_qos_default", ctypes.c_uint64),
        ("ri_cpu_time_qos_maintenance", ctypes.c_uint64),
        ("ri_cpu_time_qos_background", ctypes.c_uint64),
        ("ri_cpu_time_qos_utility", ctypes.c_uint64),
        ("ri_cpu_time_qos_legacy", ctypes.c_uint64),
        ("ri_cpu_time_qos_user_initiated", ctypes.c_uint64),
        ("ri_cpu_time_qos_user_interactive", ctypes.c_uint64),
        ("ri_billed_system_time", ctypes.c_uint64),
        ("ri_serviced_system_time", ctypes.c_uint64),
        ("ri_logical_writes", ctypes.c_uint64),
        ("ri_lifetime_max_phys_footprint", ctypes.c_uint64),
        ("ri_instructions", ctypes.c_uint64),
        ("ri_cycles", ctypes.c_uint64),
        ("ri_billed_energy", ctypes.c_uint64),
        ("ri_serviced_energy", ctypes.c_uint64),
        ("ri_interval_max_phys_footprint", ctypes.c_uint64),
        ("ri_runnable_time", ctypes.c_uint64),
    ]


@dataclass
class NativeProcessDetail:
    """Per-process details obtained via libproc."""

    pid: int
    ppid: int = 0
    uid: int = 0
    user: str = ""
    name: str = ""
    executable_path: str = ""
    state: str = ""
    rss_bytes: int = 0
    phys_footprint_bytes: int = 0
    cpu_time_seconds: float = 0.0
    threads: int = 0
    open_files: int = 0
    start_time: float = 0.0
    disk_bytes_read: int = 0
    disk_bytes_written: int = 0
    has_task_info: bool = False


class _LibSystem:
    """Lazily loaded macOS libSystem.B.dylib wrapper."""

    def __init__(self) -> None:
        self.available = False
        self._lib: ctypes.CDLL | None = None
        self._timebase_scale: float = 1e-9  # mach_absolute_time -> seconds
        try:
            lib = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
            lib.mach_host_self.restype = ctypes.c_uint32
            lib.host_statistics.argtypes = [
                ctypes.c_uint32,
                ctypes.c_int,
                ctypes.c_void_p,
                ctypes.POINTER(ctypes.c_uint32),
            ]
            lib.host_statistics.restype = ctypes.c_int

            lib.mach_timebase_info.argtypes = [ctypes.POINTER(MachTimebaseInfo)]
            lib.mach_timebase_info.restype = ctypes.c_int

            lib.proc_listallpids.argtypes = [ctypes.c_void_p, ctypes.c_int]
            lib.proc_listallpids.restype = ctypes.c_int

            lib.proc_pidinfo.argtypes = [
                ctypes.c_int,
                ctypes.c_int,
                ctypes.c_uint64,
                ctypes.c_void_p,
                ctypes.c_int,
            ]
            lib.proc_pidinfo.restype = ctypes.c_int

            lib.proc_pid_rusage.argtypes = [
                ctypes.c_int,
                ctypes.c_int,
                ctypes.c_void_p,
            ]
            lib.proc_pid_rusage.restype = ctypes.c_int

            lib.proc_pidpath.argtypes = [
                ctypes.c_int,
                ctypes.c_void_p,
                ctypes.c_uint32,
            ]
            lib.proc_pidpath.restype = ctypes.c_int

            tb = MachTimebaseInfo()
            if lib.mach_timebase_info(ctypes.byref(tb)) == 0 and tb.denom > 0:
                self._timebase_scale = (tb.numer / tb.denom) * 1e-9

            self._lib = lib
            self.available = True
        except (OSError, AttributeError):
            self.available = False

    def get_cpu_ticks(self) -> tuple[int, int, int, int] | None:
        """Return (user, system, idle, nice) CPU ticks from Mach host_statistics."""
        if not self.available or self._lib is None:
            return None
        host = self._lib.mach_host_self()
        ticks = (ctypes.c_uint32 * HOST_CPU_LOAD_INFO_COUNT)()
        count = ctypes.c_uint32(HOST_CPU_LOAD_INFO_COUNT)
        kr = self._lib.host_statistics(
            host, HOST_CPU_LOAD_INFO, ctypes.byref(ticks), ctypes.byref(count)
        )
        if kr != 0:
            return None
        # CPU_STATE_USER=0, CPU_STATE_SYSTEM=1, CPU_STATE_IDLE=2, CPU_STATE_NICE=3
        return int(ticks[0]), int(ticks[1]), int(ticks[2]), int(ticks[3])

    def list_all_pids(self) -> list[int]:
        """Return all active PIDs on the host."""
        if not self.available or self._lib is None:
            return []
        count_hint = self._lib.proc_listallpids(None, 0)
        if count_hint <= 0:
            return []
        capacity = max(count_hint + 128, 1024)
        buf = (ctypes.c_int * capacity)()
        actual = self._lib.proc_listallpids(buf, ctypes.sizeof(buf))
        if actual <= 0:
            return []
        return [int(buf[i]) for i in range(min(actual, capacity)) if buf[i] > 0]

    def get_pid_path(self, pid: int) -> str:
        """Return full executable path for a PID, or empty string if inaccessible."""
        if not self.available or self._lib is None:
            return ""
        buf = ctypes.create_string_buffer(PROC_PIDPATHINFO_MAXSIZE)
        ret = self._lib.proc_pidpath(pid, buf, PROC_PIDPATHINFO_MAXSIZE)
        if ret <= 0:
            return ""
        return buf.value.decode("utf-8", errors="replace")

    def get_process_detail(self, pid: int) -> NativeProcessDetail | None:
        """Inspect a PID using libproc (taskallinfo + rusage + pidpath)."""
        if not self.available or self._lib is None:
            return None

        detail = NativeProcessDetail(pid=pid)
        task_all = ProcTaskAllInfo()
        size = ctypes.sizeof(task_all)
        ret = self._lib.proc_pidinfo(
            pid, PROC_PIDTASKALLINFO, 0, ctypes.byref(task_all), size
        )
        if ret == size:
            bsd = task_all.pbsd
            ti = task_all.ptinfo
            detail.ppid = int(bsd.pbi_ppid)
            detail.uid = int(bsd.pbi_uid)
            detail.user = uid_to_username(detail.uid)
            raw_name = bsd.pbi_name.decode("utf-8", errors="replace").strip("\x00")
            raw_comm = bsd.pbi_comm.decode("utf-8", errors="replace").strip("\x00")
            detail.name = raw_name or raw_comm
            detail.state = _BSD_STATUS_MAP.get(int(bsd.pbi_status), "")
            detail.rss_bytes = int(ti.pti_resident_size)
            detail.cpu_time_seconds = (
                int(ti.pti_total_user) + int(ti.pti_total_system)
            ) * self._timebase_scale
            detail.threads = int(ti.pti_threadnum)
            detail.open_files = int(bsd.pbi_nfiles)
            detail.start_time = float(bsd.pbi_start_tvsec) + (
                float(bsd.pbi_start_tvusec) * 1e-6
            )
            detail.has_task_info = True
        else:
            short_info = ProcBsdShortInfo()
            short_size = ctypes.sizeof(short_info)
            sret = self._lib.proc_pidinfo(
                pid, PROC_PIDT_SHORTBSDINFO, 0, ctypes.byref(short_info), short_size
            )
            if sret != short_size:
                return None
            detail.ppid = int(short_info.pbsi_ppid)
            detail.uid = int(short_info.pbsi_uid)
            detail.user = uid_to_username(detail.uid)
            detail.name = short_info.pbsi_comm.decode("utf-8", errors="replace").strip("\x00")
            detail.state = _BSD_STATUS_MAP.get(int(short_info.pbsi_status), "")

        rusage = RusageInfoV4()
        if self._lib.proc_pid_rusage(pid, RUSAGE_INFO_V4, ctypes.byref(rusage)) == 0:
            detail.phys_footprint_bytes = int(rusage.ri_phys_footprint)
            if detail.rss_bytes == 0:
                detail.rss_bytes = int(rusage.ri_resident_size)
            detail.disk_bytes_read = int(rusage.ri_diskio_bytesread)
            detail.disk_bytes_written = int(rusage.ri_diskio_byteswritten)
            if not detail.has_task_info:
                detail.cpu_time_seconds = (
                    int(rusage.ri_user_time) + int(rusage.ri_system_time)
                ) * self._timebase_scale

        detail.executable_path = self.get_pid_path(pid)
        if not detail.name and detail.executable_path:
            detail.name = detail.executable_path.rsplit("/", 1)[-1]
        return detail


@lru_cache(maxsize=256)
def uid_to_username(uid: int) -> str:
    """Resolve a numeric UID to a macOS username."""
    if pwd is None:
        return str(uid)
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return str(uid)


_NATIVE = _LibSystem()


def get_native() -> _LibSystem:
    """Return the singleton macOS native libSystem binding."""
    return _NATIVE
