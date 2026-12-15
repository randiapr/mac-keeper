"""Background watcher capturing short-lived (ephemeral) macOS processes between polls.

Supports two backends:
1. `libproc`: Unprivileged fast PID-delta polling (~150 ms cadence) using direct
   `proc_listallpids()` + `get_process_detail()` syscalls (zero fork/exec overhead).
2. `eslogger`: Privileged macOS Endpoint Security CLI (`/usr/bin/eslogger exec exit`)
   when running as `root` with Full Disk Access, automatically falling back to `libproc`
   if unavailable or denied.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from datetime import datetime, timezone
import json
import os
import subprocess
import threading
import time
from typing import Any

from mac_keeper.collectors.macos_native import get_native, uid_to_username
from mac_keeper.models import EphemeralProcess

ESLOGGER_PATH = "/usr/bin/eslogger"


def _now_iso() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def parse_eslogger_event(line: str) -> dict[str, Any] | None:
    """Parse a single JSON line emitted by `/usr/bin/eslogger exec exit`.

    Returns normalized dict with keys:
      event_type ("exec" | "exit"), pid, ppid, executable_path, name, user, timestamp
    or None if the line cannot be parsed or is not an exec/exit event.
    """
    raw = line.strip()
    if not raw or not raw.startswith("{"):
        return None
    try:
        obj = json.loads(raw)
    except json.JSONDecodeError:
        return None
    if not isinstance(obj, dict):
        return None

    event_obj = obj.get("event")
    if not isinstance(event_obj, dict):
        return None

    proc_info = obj.get("process") if isinstance(obj.get("process"), dict) else {}
    timestamp = str(obj.get("time") or "")

    if "exec" in event_obj and isinstance(event_obj["exec"], dict):
        target = event_obj["exec"].get("target")
        if not isinstance(target, dict):
            target = proc_info
        event_type = "exec"
    elif "exit" in event_obj:
        target = proc_info
        event_type = "exit"
    else:
        return None

    audit_token = target.get("audit_token") if isinstance(target.get("audit_token"), dict) else {}
    pid_raw = audit_token.get("pid", target.get("pid", 0))
    ppid_raw = target.get("ppid", proc_info.get("ppid", 0))
    uid_raw = audit_token.get("euid", audit_token.get("ruid", -1))

    try:
        pid = int(pid_raw)
    except (TypeError, ValueError):
        return None
    if pid <= 0:
        return None

    try:
        ppid = int(ppid_raw)
    except (TypeError, ValueError):
        ppid = 0

    exe_obj = target.get("executable") if isinstance(target.get("executable"), dict) else {}
    executable_path = str(exe_obj.get("path") or "")
    name = os.path.basename(executable_path) if executable_path else f"pid-{pid}"
    user = ""
    try:
        uid_int = int(uid_raw)
        if uid_int >= 0:
            user = uid_to_username(uid_int)
    except (TypeError, ValueError):
        pass

    return {
        "event_type": event_type,
        "pid": pid,
        "ppid": ppid,
        "executable_path": executable_path,
        "name": name,
        "user": user,
        "timestamp": timestamp or _now_iso(),
    }


@dataclass
class _TrackedProc:
    pid: int
    ppid: int
    name: str
    executable_path: str
    user: str
    first_seen_mono: float
    first_seen_iso: str
    source: str
    disk_bytes_read: int = 0
    disk_bytes_written: int = 0


class EphemeralProcessWatcher:
    """Lightweight background watcher for processes that spawn and exit between polls."""

    def __init__(
        self,
        *,
        interval: float = 0.15,
        use_eslogger: bool = False,
        exclude_self: bool = True,
        native: Any | None = None,
        max_buffer: int = 500,
    ) -> None:
        self._interval = max(0.05, float(interval))
        self._request_eslogger = bool(use_eslogger)
        self._exclude_self = bool(exclude_self)
        self._native = native if native is not None else get_native()
        self._self_pid = os.getpid()

        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._eslogger_proc: subprocess.Popen[str] | None = None
        self._buffer: deque[EphemeralProcess] = deque(maxlen=max_buffer)

        self.mode: str = "off"
        self.fallback_reason: str = ""

    def start(self) -> str:
        """Start the background watcher and return active mode (`eslogger`, `libproc`, or `off`)."""
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return self.mode
            self._stop_event.clear()
            self.fallback_reason = ""

            if self._request_eslogger:
                if self._try_start_eslogger():
                    self.mode = "eslogger"
                    self._thread = threading.Thread(
                        target=self._eslogger_loop,
                        name="mac-keeper-eslogger",
                        daemon=True,
                    )
                    self._thread.start()
                    return self.mode

            if self._native is not None and getattr(self._native, "available", False):
                self.mode = "libproc"
                self._thread = threading.Thread(
                    target=self._libproc_loop,
                    name="mac-keeper-ephemeral",
                    daemon=True,
                )
                self._thread.start()
                return self.mode

            self.mode = "off"
            return self.mode

    def stop(self) -> None:
        """Stop the background watcher and terminate any child `eslogger` subprocess."""
        self._stop_event.set()
        proc: subprocess.Popen[str] | None = None
        thread: threading.Thread | None = None
        with self._lock:
            proc = self._eslogger_proc
            self._eslogger_proc = None
            thread = self._thread
            self._thread = None
            self.mode = "off"

        if proc is not None:
            try:
                proc.terminate()
                proc.wait(timeout=1.5)
            except (OSError, subprocess.SubprocessError):
                try:
                    proc.kill()
                except OSError:
                    pass

        if thread is not None and thread.is_alive():
            thread.join(timeout=1.5)

    def drain_since_last_poll(self) -> list[EphemeralProcess]:
        """Return and clear all ephemeral processes captured since the previous poll."""
        with self._lock:
            items = list(self._buffer)
            self._buffer.clear()
            return items

    def record_ephemeral(self, item: EphemeralProcess) -> None:
        """Thread-safely append an observed ephemeral process."""
        with self._lock:
            self._buffer.append(item)

    def _try_start_eslogger(self) -> bool:
        if hasattr(os, "geteuid") and os.geteuid() != 0:
            self.fallback_reason = "eslogger requires root (sudo); using libproc watcher."
            return False
        if not os.path.exists(ESLOGGER_PATH):
            self.fallback_reason = "eslogger binary not found; using libproc watcher."
            return False
        try:
            proc = subprocess.Popen(
                [ESLOGGER_PATH, "exec", "exit"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                bufsize=1,
            )
        except OSError as exc:
            self.fallback_reason = f"eslogger failed to launch ({exc}); using libproc watcher."
            return False

        # Give eslogger a brief moment to fail immediately if Full Disk Access is denied
        time.sleep(0.12)
        if proc.poll() is not None:
            err = ""
            if proc.stderr is not None:
                try:
                    err = proc.stderr.read().strip().splitlines()[0]
                except (OSError, IndexError):
                    err = ""
            reason = err or f"exit code {proc.returncode}"
            self.fallback_reason = (
                f"eslogger unavailable ({reason} — grant Full Disk Access to Terminal/Python); "
                "using libproc watcher."
            )
            return False

        self._eslogger_proc = proc
        return True

    def _eslogger_loop(self) -> None:
        tracked: dict[int, _TrackedProc] = {}
        proc = self._eslogger_proc
        if proc is None or proc.stdout is None:
            return

        try:
            for line in proc.stdout:
                if self._stop_event.is_set():
                    break
                parsed = parse_eslogger_event(line)
                if parsed is None:
                    continue
                pid = int(parsed["pid"])
                ppid = int(parsed["ppid"])
                if self._exclude_self and (pid == self._self_pid or ppid == self._self_pid):
                    continue
                if proc is not None and pid == proc.pid:
                    continue

                now_mono = time.monotonic()
                if parsed["event_type"] == "exec":
                    tracked[pid] = _TrackedProc(
                        pid=pid,
                        ppid=ppid,
                        name=str(parsed["name"]),
                        executable_path=str(parsed["executable_path"]),
                        user=str(parsed["user"]),
                        first_seen_mono=now_mono,
                        first_seen_iso=str(parsed["timestamp"]),
                        source="eslogger",
                    )
                elif parsed["event_type"] == "exit":
                    seen = tracked.pop(pid, None)
                    if seen is not None:
                        duration = max(0.0, now_mono - seen.first_seen_mono)
                        self.record_ephemeral(
                            EphemeralProcess(
                                pid=seen.pid,
                                ppid=seen.ppid,
                                name=seen.name or str(parsed["name"]),
                                executable_path=seen.executable_path or str(parsed["executable_path"]),
                                user=seen.user or str(parsed["user"]),
                                first_seen=seen.first_seen_iso,
                                last_seen=str(parsed["timestamp"]),
                                duration_seconds=duration,
                                source="eslogger",
                            )
                        )
        except OSError:
            pass

        # If eslogger exited unexpectedly while still running, fall back seamlessly to libproc
        if not self._stop_event.is_set() and self._native is not None and getattr(self._native, "available", False):
            with self._lock:
                self.mode = "libproc"
                if not self.fallback_reason:
                    self.fallback_reason = "eslogger stopped unexpectedly; switched to libproc watcher."
            self._libproc_loop()

    def _libproc_loop(self) -> None:
        baseline_pids = set(self._native.list_all_pids())
        tracked: dict[int, _TrackedProc] = {}
        known_excluded: set[int] = {self._self_pid} if self._exclude_self else set()

        while not self._stop_event.wait(self._interval):
            try:
                current_pids = set(self._native.list_all_pids())
            except Exception:
                continue

            now_mono = time.monotonic()
            now_iso = _now_iso()

            # Inspect newly appeared PIDs immediately while they are alive
            new_pids = current_pids - baseline_pids - set(tracked.keys())
            for pid in new_pids:
                if pid <= 0 or pid in known_excluded:
                    continue
                detail = self._native.get_process_detail(pid)
                if detail is None:
                    continue
                if self._exclude_self and (
                    pid == self._self_pid
                    or detail.ppid == self._self_pid
                    or detail.ppid in known_excluded
                ):
                    known_excluded.add(pid)
                    continue
                name = (
                    os.path.basename(detail.executable_path)
                    if detail.executable_path
                    else (detail.name or f"pid-{pid}")
                )
                tracked[pid] = _TrackedProc(
                    pid=pid,
                    ppid=detail.ppid,
                    name=name,
                    executable_path=detail.executable_path,
                    user=detail.user,
                    first_seen_mono=now_mono,
                    first_seen_iso=now_iso,
                    source="libproc_watcher",
                    disk_bytes_read=detail.disk_bytes_read,
                    disk_bytes_written=detail.disk_bytes_written,
                )

            # Any tracked newly-born PID that already disappeared is recorded as ephemeral
            exited_tracked = [pid for pid in tracked if pid not in current_pids]
            for pid in exited_tracked:
                seen = tracked.pop(pid)
                duration = max(0.0, now_mono - seen.first_seen_mono)
                self.record_ephemeral(
                    EphemeralProcess(
                        pid=seen.pid,
                        ppid=seen.ppid,
                        name=seen.name,
                        executable_path=seen.executable_path,
                        user=seen.user,
                        first_seen=seen.first_seen_iso,
                        last_seen=now_iso,
                        duration_seconds=duration,
                        source=seen.source,
                        disk_bytes_read=seen.disk_bytes_read,
                        disk_bytes_written=seen.disk_bytes_written,
                    )
                )

            # Promote long-running tracked PIDs into baseline after 10s so tracked stays tiny
            stale_promoted = [
                pid for pid, seen in tracked.items() if (now_mono - seen.first_seen_mono) > 10.0
            ]
            for pid in stale_promoted:
                tracked.pop(pid, None)
                baseline_pids.add(pid)

            # Prune exited baseline PIDs so recycled PID numbers are caught fresh
            baseline_pids &= current_pids
            known_excluded &= current_pids
            if self._exclude_self:
                known_excluded.add(self._self_pid)
