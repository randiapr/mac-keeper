"""macOS process collector combining `ps` and native `libproc` APIs."""

from __future__ import annotations

from dataclasses import dataclass, field
from functools import lru_cache
import os
import subprocess

from mac_keeper.collectors.macos_native import get_native
from mac_keeper.models import ProcessMetrics


@dataclass
class ProcessCollectionResult:
    """Detailed process collection result with per-source PID sets for reconciliation."""

    processes: list[ProcessMetrics]
    ps_pids: set[int] = field(default_factory=set)
    libproc_pids: set[int] = field(default_factory=set)
    ps_available: bool = True
    libproc_available: bool = False


@dataclass(frozen=True)
class CodeSignatureInfo:
    """Parsed macOS code signature metadata for an executable path."""

    signed: bool
    status: str  # "apple" | "signed" | "adhoc" | "unsigned" | "unavailable"
    identifier: str = ""
    team_id: str = ""
    authority: str = ""
    summary: str = ""


def parse_codesign_output(output: str, returncode: int) -> CodeSignatureInfo:
    """Parse `/usr/bin/codesign -dv --verbose=2 <path>` stderr/stdout into CodeSignatureInfo."""
    text = output.strip()
    lower = text.lower()
    if returncode != 0:
        if "not signed at all" in lower:
            return CodeSignatureInfo(
                signed=False,
                status="unsigned",
                summary="Unsigned binary",
            )
        reason = text.splitlines()[0].strip() if text else f"codesign exit {returncode}"
        return CodeSignatureInfo(
            signed=False,
            status="unavailable",
            summary=reason,
        )

    identifier = ""
    team_id = ""
    authorities: list[str] = []
    is_adhoc = False

    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("Identifier="):
            identifier = stripped.split("=", 1)[1].strip()
        elif stripped.startswith("TeamIdentifier="):
            val = stripped.split("=", 1)[1].strip()
            if val and val.lower() != "not set":
                team_id = val
        elif stripped.startswith("Authority="):
            auth = stripped.split("=", 1)[1].strip()
            if auth:
                authorities.append(auth)
        elif stripped.startswith("Signature=") and "adhoc" in stripped.lower():
            is_adhoc = True

    primary_authority = authorities[0] if authorities else ""
    if is_adhoc or (not primary_authority and identifier):
        summary = f"Ad-hoc signed ({identifier})" if identifier else "Ad-hoc signed"
        return CodeSignatureInfo(
            signed=True,
            status="adhoc",
            identifier=identifier,
            team_id=team_id,
            authority=primary_authority,
            summary=summary,
        )

    is_apple = any("apple" in a.lower() for a in authorities) or identifier.startswith("com.apple.")
    if is_apple:
        label = primary_authority or "Apple Software"
        summary = f"Apple signed ({label})"
        return CodeSignatureInfo(
            signed=True,
            status="apple",
            identifier=identifier,
            team_id=team_id,
            authority=primary_authority,
            summary=summary,
        )

    if primary_authority:
        team_part = f" [{team_id}]" if team_id else ""
        return CodeSignatureInfo(
            signed=True,
            status="signed",
            identifier=identifier,
            team_id=team_id,
            authority=primary_authority,
            summary=f"Signed: {primary_authority}{team_part}",
        )

    return CodeSignatureInfo(
        signed=False,
        status="unavailable",
        identifier=identifier,
        team_id=team_id,
        summary="Signature details unavailable",
    )


@lru_cache(maxsize=512)
def _inspect_codesign_cached(path: str, mtime_ns: int, size: int) -> CodeSignatureInfo:
    del mtime_ns, size
    try:
        proc = subprocess.run(
            ["/usr/bin/codesign", "-dv", "--verbose=2", path],
            capture_output=True,
            text=True,
            timeout=2.0,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return CodeSignatureInfo(
            signed=False,
            status="unavailable",
            summary=f"codesign unavailable: {exc}",
        )
    combined = "\n".join(part for part in (proc.stderr, proc.stdout) if part)
    return parse_codesign_output(combined, proc.returncode)


def inspect_code_signature(executable_path: str) -> CodeSignatureInfo:
    """Inspect and cache macOS code signature metadata for an executable path."""
    if not executable_path:
        return CodeSignatureInfo(
            signed=False,
            status="unavailable",
            summary="Executable path unavailable",
        )
    try:
        st = os.stat(executable_path)
    except OSError:
        return CodeSignatureInfo(
            signed=False,
            status="unavailable",
            summary="Executable not found on disk (deleted or inaccessible)",
        )
    return _inspect_codesign_cached(executable_path, st.st_mtime_ns, st.st_size)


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
    """Collects all running processes using `ps` cross-checked and enriched with macOS `libproc`."""

    def __init__(self) -> None:
        self._native = get_native()

    def collect(self, total_memory_bytes: int = 0) -> list[ProcessMetrics]:
        """Collect all running processes with CPU, memory, threads, and disk I/O."""
        return self.collect_detailed(total_memory_bytes=total_memory_bytes).processes

    def collect_detailed(self, total_memory_bytes: int = 0) -> ProcessCollectionResult:
        """Collect all running processes from both `ps` and `libproc` for cross-source verification."""
        by_pid = self._collect_via_ps()
        ps_pids = set(by_pid.keys())
        ps_available = bool(by_pid)
        for proc in by_pid.values():
            proc.sources = ["ps"]

        libproc_pids: set[int] = set()
        if self._native.available:
            libproc_pids = set(self._native.list_all_pids())
            all_pids = ps_pids | libproc_pids
            for pid in all_pids:
                in_libproc = pid in libproc_pids
                detail = self._native.get_process_detail(pid)
                proc = by_pid.get(pid)
                if detail is None:
                    if proc is not None and in_libproc and "libproc" not in proc.sources:
                        proc.sources.append("libproc")
                    if proc is not None:
                        proc.visibility = "limited"
                    continue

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
                        sources=["libproc"],
                    )
                    by_pid[pid] = proc
                elif in_libproc and "libproc" not in proc.sources:
                    proc.sources.append("libproc")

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
                proc.visibility = "full" if detail.has_task_info else "limited"

                if total_memory_bytes > 0:
                    effective = proc.effective_memory_bytes
                    if effective > 0:
                        proc.memory_percent = (effective / total_memory_bytes) * 100.0

        return ProcessCollectionResult(
            processes=list(by_pid.values()),
            ps_pids=ps_pids,
            libproc_pids=libproc_pids,
            ps_available=ps_available,
            libproc_available=self._native.available,
        )

    @staticmethod
    def probe_pid_via_ps(pid: int, timeout: float = 1.0) -> bool:
        """Targeted `/bin/ps -p <pid>` probe to confirm whether a live PID is visible to `ps`."""
        try:
            proc = subprocess.run(
                ["/bin/ps", "-p", str(pid), "-o", "pid="],
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
            if proc.returncode != 0:
                return False
            for line in proc.stdout.splitlines():
                if line.strip() == str(pid):
                    return True
        except (OSError, subprocess.SubprocessError):
            pass
        return False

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
