"""System-wide CPU, memory, and host metadata collector for macOS."""

from __future__ import annotations

import os
import platform
import re
import socket
import subprocess
from dataclasses import dataclass

from mac_keeper.collectors.macos_native import get_native

_PAGE_SIZE_RE = re.compile(r"page size of (\d+) bytes")
_VM_STAT_LINE_RE = re.compile(r'^"?([^":]+)"?:\s+(\d+)\.?$')


@dataclass
class HostHardwareInfo:
    hostname: str
    macos_version: str
    cpu_model: str
    cpu_cores: int
    memory_total_bytes: int


@dataclass
class MemoryBreakdown:
    total_bytes: int
    used_bytes: int
    active_bytes: int
    wired_bytes: int
    compressed_bytes: int
    free_bytes: int
    percent: float


def parse_vm_stat_output(output: str, total_memory_bytes: int) -> MemoryBreakdown:
    """Parse `vm_stat` output into macOS Activity Monitor-style memory metrics."""
    page_size = 16384
    match = _PAGE_SIZE_RE.search(output)
    if match:
        page_size = int(match.group(1))

    pages: dict[str, int] = {}
    for line in output.splitlines():
        m = _VM_STAT_LINE_RE.match(line.strip())
        if m:
            key = m.group(1).strip().lower()
            pages[key] = int(m.group(2))

    active = pages.get("pages active", 0) * page_size
    wired = pages.get("pages wired down", 0) * page_size
    compressed = pages.get("pages occupied by compressor", 0) * page_size
    free = pages.get("pages free", 0) * page_size
    speculative = pages.get("pages speculative", 0) * page_size
    inactive = pages.get("pages inactive", 0) * page_size

    # Activity Monitor's "Memory Used" closely matches App (active - purgeable) + Wired + Compressed.
    purgeable = pages.get("pages purgeable", 0) * page_size
    used = max(0, (active - min(active, purgeable)) + wired + compressed)
    if total_memory_bytes > 0:
        used = min(used, total_memory_bytes)
        percent = (used / total_memory_bytes) * 100.0
    else:
        inferred_total = active + wired + compressed + free + speculative + inactive
        total_memory_bytes = inferred_total
        percent = (used / inferred_total * 100.0) if inferred_total > 0 else 0.0

    return MemoryBreakdown(
        total_bytes=total_memory_bytes,
        used_bytes=used,
        active_bytes=active,
        wired_bytes=wired,
        compressed_bytes=compressed,
        free_bytes=free + speculative,
        percent=percent,
    )


class SystemCollector:
    """Collects host hardware metadata, system CPU %, and memory breakdown."""

    def __init__(self) -> None:
        self._native = get_native()
        self._host_info: HostHardwareInfo | None = None
        self._prev_cpu_ticks: tuple[int, int, int, int] | None = None

    def get_host_info(self) -> HostHardwareInfo:
        if self._host_info is not None:
            return self._host_info

        hostname = socket.gethostname()
        macos_ver = platform.mac_ver()[0] or self._sysctl("kern.osproductversion") or platform.release()
        cpu_model = self._sysctl("machdep.cpu.brand_string") or platform.processor() or "Apple Silicon"
        cores_str = self._sysctl("hw.ncpu")
        cpu_cores = int(cores_str) if cores_str.isdigit() else (os.cpu_count() or 1)
        mem_str = self._sysctl("hw.memsize")
        mem_total = int(mem_str) if mem_str.isdigit() else 0

        self._host_info = HostHardwareInfo(
            hostname=hostname,
            macos_version=macos_ver,
            cpu_model=cpu_model,
            cpu_cores=max(1, cpu_cores),
            memory_total_bytes=mem_total,
        )
        return self._host_info

    def collect_cpu_usage(self) -> tuple[float, float, float, float]:
        """Return (user_pct, system_pct, idle_pct, total_pct)."""
        ticks = self._native.get_cpu_ticks()
        if ticks is None:
            return 0.0, 0.0, 100.0, 0.0

        if self._prev_cpu_ticks is None:
            self._prev_cpu_ticks = ticks
            # Initial sample before a delta exists: compute overall ratio since boot
            user, sys_t, idle, nice = ticks
            total = user + sys_t + idle + nice
            if total <= 0:
                return 0.0, 0.0, 100.0, 0.0
            user_pct = ((user + nice) / total) * 100.0
            sys_pct = (sys_t / total) * 100.0
            idle_pct = (idle / total) * 100.0
            return user_pct, sys_pct, idle_pct, min(100.0, user_pct + sys_pct)

        prev_user, prev_sys, prev_idle, prev_nice = self._prev_cpu_ticks
        self._prev_cpu_ticks = ticks
        d_user = max(0, ticks[0] - prev_user)
        d_sys = max(0, ticks[1] - prev_sys)
        d_idle = max(0, ticks[2] - prev_idle)
        d_nice = max(0, ticks[3] - prev_nice)
        d_total = d_user + d_sys + d_idle + d_nice
        if d_total <= 0:
            return 0.0, 0.0, 100.0, 0.0

        user_pct = ((d_user + d_nice) / d_total) * 100.0
        sys_pct = (d_sys / d_total) * 100.0
        idle_pct = (d_idle / d_total) * 100.0
        total_pct = min(100.0, max(0.0, user_pct + sys_pct))
        return user_pct, sys_pct, idle_pct, total_pct

    def collect_memory(self) -> MemoryBreakdown:
        """Collect system memory breakdown via `vm_stat`."""
        host = self.get_host_info()
        try:
            proc = subprocess.run(
                ["/usr/bin/vm_stat"],
                capture_output=True,
                text=True,
                timeout=3,
                check=False,
            )
            if proc.returncode == 0 and proc.stdout:
                return parse_vm_stat_output(proc.stdout, host.memory_total_bytes)
        except (OSError, subprocess.SubprocessError):
            pass

        return MemoryBreakdown(
            total_bytes=host.memory_total_bytes,
            used_bytes=0,
            active_bytes=0,
            wired_bytes=0,
            compressed_bytes=0,
            free_bytes=host.memory_total_bytes,
            percent=0.0,
        )

    @staticmethod
    def _sysctl(key: str) -> str:
        try:
            proc = subprocess.run(
                ["/usr/sbin/sysctl", "-n", key],
                capture_output=True,
                text=True,
                timeout=2,
                check=False,
            )
            if proc.returncode == 0:
                return proc.stdout.strip()
        except (OSError, subprocess.SubprocessError):
            pass
        return ""
