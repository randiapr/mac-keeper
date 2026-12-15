"""macOS process collector combining `ps` and native `libproc` APIs."""

from __future__ import annotations

import os
import subprocess

from mac_keeper.collectors.macos_native import get_native
from mac_keeper.models import ProcessMetrics


def parse_ps_time(raw: str) -> float:
    """Parse BSD `ps` cputime format (`MM:SS.cc`, `H:MM:SS`, `D-HH:MM:SS`) into seconds."""
    text = raw.strip()
    if not text:
        return 0.0
    days = 0
    if "-" in text:
        day_part, text = text.split("-", 1)
        try:
            days = int(day_part)
        except ValueError:
            days = 0

    parts = text.split(":")
    try:
        if len(parts) == 2:
            minutes = int(parts[0])
            seconds = float(parts[1])
            return days * 86400 + minutes * 60 + seconds
        if len(parts) == 3:
            hours = int(parts[0])
            minutes = int(parts[1])
            seconds = float(parts[2])
            return days * 86400 + hours * 3600 + minutes * 60 + seconds
    except ValueError:
        return 0.0
    return 0.0


def _extract_process_name(command: str, pid: int) -> str:
    """Extract a readable process name from a macOS `ps` command line."""
    if not command:
        return f"pid-{pid}"
    # Handle macOS .app bundle executable paths that contain spaces:
    # e.g. "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome --flag"
    marker = ".app/Contents/MacOS/"
    idx = command.find(marker)
    if idx != -1:
        after = command[idx + len(marker) :]
        # Stop at first CLI flag (space followed by '-')
        flag_idx = after.find(" -")
        exe_name = after[:flag_idx] if flag_idx != -1 else after
        exe_name = exe_name.strip()
        if exe_name:
            return exe_name

    exe_token = command.split(None, 1)[0]
    return os.path.basename(exe_token) or f"pid-{pid}"


def parse_ps_output(output: str) -> dict[int, ProcessMetrics]:
    """Parse `ps -axo pid=,ppid=,user=,%cpu=,%mem=,rss=,state=,time=,command=` output."""
    processes: dict[int, ProcessMetrics] = {}
    for line in output.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        parts = stripped.split(None, 8)
        if len(parts) < 9:
            continue
        try:
            pid = int(parts[0])
            ppid = int(parts[1])
            user = parts[2]
            cpu_pct = float(parts[3])
            mem_pct = float(parts[4])
            rss_kb = int(parts[5])
            state = parts[6]
            cpu_time = parse_ps_time(parts[7])
            command = parts[8].strip()
        except ValueError:
            continue

        name = _extract_process_name(command, pid)
        processes[pid] = ProcessMetrics(
            pid=pid,
            ppid=ppid,
            name=name,
            command=command,
            user=user,
            state=state,
            cpu_percent=cpu_pct,
            cpu_time_seconds=cpu_time,
            memory_percent=mem_pct,
            memory_rss_bytes=rss_kb * 1024,
        )
    return processes


class ProcessCollector:
    """Collects all running processes using `ps` enriched with macOS `libproc`."""

    def __init__(self) -> None:
        self._native = get_native()

    def collect(self, total_memory_bytes: int = 0) -> list[ProcessMetrics]:
        """Collect all running processes with CPU, memory, threads, and disk I/O."""
        by_pid = self._collect_via_ps()
        used_ps = bool(by_pid)

        if self._native.available:
            pids = list(by_pid.keys()) if used_ps else self._native.list_all_pids()
            for pid in pids:
                detail = self._native.get_process_detail(pid)
                if detail is None:
                    continue

                proc = by_pid.get(pid)
                if proc is None:
                    proc = ProcessMetrics(
                        pid=pid,
                        ppid=detail.ppid,
                        name=detail.name or f"pid-{pid}",
                        command=detail.executable_path or detail.name,
                        executable_path=detail.executable_path,
                        user=detail.user,
                        state=detail.state,
                        cpu_time_seconds=detail.cpu_time_seconds,
                        memory_rss_bytes=detail.rss_bytes,
                    )
                    by_pid[pid] = proc

                if detail.executable_path:
                    proc.executable_path = detail.executable_path
                    if not proc.command:
                        proc.command = detail.executable_path
                    # Always prefer full executable basename (handles spaces in .app paths)
                    proc.name = os.path.basename(detail.executable_path) or proc.name
                elif detail.name and (not proc.name or proc.name.startswith("pid-")):
                    proc.name = detail.name

                if detail.phys_footprint_bytes > 0:
                    proc.memory_footprint_bytes = detail.phys_footprint_bytes
                if detail.rss_bytes > 0 and proc.memory_rss_bytes == 0:
                    proc.memory_rss_bytes = detail.rss_bytes
                if detail.threads > 0:
                    proc.threads = detail.threads
                if detail.open_files > 0:
                    proc.open_files = detail.open_files
                if detail.start_time > 0:
                    proc.start_time = detail.start_time
                if detail.cpu_time_seconds > proc.cpu_time_seconds:
                    proc.cpu_time_seconds = detail.cpu_time_seconds
                proc.disk_bytes_read = detail.disk_bytes_read
                proc.disk_bytes_written = detail.disk_bytes_written

                if total_memory_bytes > 0:
                    effective = proc.effective_memory_bytes
                    if effective > 0:
                        proc.memory_percent = (effective / total_memory_bytes) * 100.0

        return list(by_pid.values())

    @staticmethod
    def _collect_via_ps() -> dict[int, ProcessMetrics]:
        cmd = [
            "/bin/ps",
            "-axo",
            "pid=,ppid=,user=,%cpu=,%mem=,rss=,state=,time=,command=",
        ]
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=4,
                check=False,
            )
            if proc.returncode == 0 and proc.stdout:
                return parse_ps_output(proc.stdout)
        except (OSError, subprocess.SubprocessError):
            pass
        return {}
