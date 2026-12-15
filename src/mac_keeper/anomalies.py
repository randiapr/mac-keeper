"""Pure anomaly detection, masquerading checks, host reconciliation, and policy evaluation."""

from __future__ import annotations

from collections.abc import Callable, Sequence
import fnmatch
import os

from mac_keeper.formatting import format_percent, format_rate
from mac_keeper.models import (
    EphemeralProcess,
    InterfaceStats,
    ProcessMetrics,
    ProcessRule,
    SecurityAnomaly,
)

SELF_SPOOF_NAMES = frozenset({"mac-keeper", "mac_keeper", "mac keeper"})
SUSPICIOUS_TEMP_PREFIXES = ("/tmp/", "/private/tmp/", "/var/tmp/", "/private/var/tmp/")
SYSTEM_IMPERSONATION_PREFIXES = ("/usr/", "/sbin/", "/bin/", "/System/")
VIRTUAL_INTERFACE_PREFIXES = (
    "lo",
    "utun",
    "awdl",
    "llw",
    "bridge",
    "gif",
    "stf",
    "anpi",
    "ap",
    "vmenet",
    "feth",
    "pktap",
    "ipsec",
    "XHC",
)

# Hard integrity / tampering alerts that whitelisting must NEVER silence
HARD_ANOMALY_CODES = frozenset(
    {
        "pid_hidden_from_ps",
        "pid_hidden_from_libproc",
        "net_only_pid",
        "self_name_spoof",
        "argv_spoofing",
        "deleted_executable",
        "blacklisted_process",
    }
)


def is_pid_alive(pid: int) -> bool:
    """Return True if `pid` currently exists in the kernel (`PermissionError` still means alive)."""
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except PermissionError:
        return True
    except ProcessLookupError:
        return False
    except OSError:
        return False


def match_process_rule(
    proc_name: str,
    executable_path: str,
    command: str,
    rule: ProcessRule,
) -> bool:
    """Return True if a process matches a whitelist/blacklist `ProcessRule`."""
    pattern = rule.pattern.strip()
    if not pattern:
        return False

    match_type = (rule.match_type or "name").strip().lower()
    pat_lower = pattern.lower()
    name_lower = (proc_name or "").strip().lower()
    exe_path = (executable_path or "").strip()
    exe_lower = exe_path.lower()
    exe_base_lower = os.path.basename(exe_path).lower() if exe_path else ""
    cmd_lower = (command or "").strip().lower()
    has_wildcard = ("*" in pattern) or ("?" in pattern)

    if match_type == "name":
        if has_wildcard:
            return fnmatch.fnmatch(name_lower, pat_lower) or (
                bool(exe_base_lower) and fnmatch.fnmatch(exe_base_lower, pat_lower)
            )
        return name_lower == pat_lower or (bool(exe_base_lower) and exe_base_lower == pat_lower)

    if match_type == "path":
        if not exe_path:
            return False
        if has_wildcard:
            return fnmatch.fnmatch(exe_path, pattern) or fnmatch.fnmatch(exe_lower, pat_lower)
        return os.path.normpath(exe_path) == os.path.normpath(pattern)

    if match_type == "command":
        target = cmd_lower or exe_lower or name_lower
        if not target:
            return False
        if has_wildcard:
            return fnmatch.fnmatch(target, pat_lower)
        return pat_lower in target

    if match_type == "glob":
        candidates = [c for c in (name_lower, exe_lower, cmd_lower) if c]
        return any(fnmatch.fnmatch(c, pat_lower) for c in candidates)

    return name_lower == pat_lower


def evaluate_process_policy(
    proc_name: str,
    executable_path: str,
    command: str,
    whitelist: Sequence[ProcessRule],
    blacklist: Sequence[ProcessRule],
) -> tuple[str, ProcessRule | None]:
    """Classify a process against SurrealDB whitelist & blacklist rules.

    Security-first precedence: blacklist always wins over whitelist.
    Returns `(policy_status, matched_rule)` where `policy_status` is
    `"blacklisted"`, `"whitelisted"`, or `"unlisted"`.
    """
    for rule in blacklist:
        if match_process_rule(proc_name, executable_path, command, rule):
            return "blacklisted", rule
    for rule in whitelist:
        if match_process_rule(proc_name, executable_path, command, rule):
            return "whitelisted", rule
    return "unlisted", None


def detect_self_name_spoof(
    proc: ProcessMetrics,
    *,
    detected_at: str = "",
) -> SecurityAnomaly | None:
    """Flag an unrelated process that names itself `mac-keeper` to exploit naive self-exclusion."""
    candidates = {proc.name.strip().lower()}
    if proc.executable_path:
        candidates.add(os.path.basename(proc.executable_path).strip().lower())
    if proc.command:
        first = proc.command.split(None, 1)[0].lstrip("-")
        candidates.add(os.path.basename(first).strip().lower())

    matched = candidates & SELF_SPOOF_NAMES
    if not matched:
        return None
    spoof_token = sorted(matched)[0]
    return SecurityAnomaly(
        code="self_name_spoof",
        severity="high",
        title="Process impersonating mac-keeper name",
        detail=(
            f"Unrelated PID {proc.pid} ({proc.user or 'unknown'}) matches monitor name "
            f"'{spoof_token}' (process: '{proc.name}', path: {proc.executable_path or 'unavailable'})."
        ),
        pid=proc.pid,
        process_name=proc.name,
        detected_at=detected_at,
    )


def detect_argv_spoofing(
    proc: ProcessMetrics,
    *,
    detected_at: str = "",
    realpath_resolver: Callable[[str], str] = os.path.realpath,
    path_exists: Callable[[str], bool] = os.path.exists,
) -> SecurityAnomaly | None:
    """Detect when `ps` command (`argv[0]`) disagrees with kernel-verified `proc_pidpath()`."""
    exe_path = (proc.executable_path or "").strip()
    command = (proc.command or "").strip()
    if not exe_path or not command:
        return None

    # Exact executable path prefix (cleanly handles `.app` paths containing spaces)
    if command == exe_path or command.startswith(exe_path + " "):
        return None

    exe_base = os.path.basename(exe_path)
    exe_base_lower = exe_base.lower()

    # Handle macOS .app bundle executable paths with spaces
    marker = ".app/Contents/MacOS/"
    if marker in command and marker in exe_path:
        cmd_after = command.split(marker, 1)[1]
        if cmd_after == exe_base or cmd_after.startswith(exe_base + " "):
            return None

    cmd_first = command.split(None, 1)[0]
    cmd_clean = cmd_first.lstrip("-")  # login shells like -zsh, -bash
    cmd_base = os.path.basename(cmd_clean)
    cmd_base_lower = cmd_base.lower()

    if not cmd_base_lower:
        return None
    if cmd_base_lower == exe_base_lower:
        return None

    # Allow symlinks (e.g. `.venv/bin/python` -> `.../python3.12`)
    if cmd_clean.startswith("/") and path_exists(cmd_clean):
        try:
            if realpath_resolver(cmd_clean) == realpath_resolver(exe_path):
                return None
        except OSError:
            pass

    # Allow relative/unqualified versioned interpreter names (e.g. `python3` -> `python3.12`)
    if "/" not in cmd_clean and exe_base_lower.startswith(cmd_base_lower):
        return None

    # Allow benign Apple SIP-protected `/System/` XPC helper display titles
    # (e.g. `Core Audio Driver Service`) unless argv[0] claims a different absolute path
    if exe_path.startswith("/System/") and not cmd_clean.startswith("/"):
        return None

    impersonates_system = (
        cmd_clean.startswith(SYSTEM_IMPERSONATION_PREFIXES) or cmd_base_lower in SELF_SPOOF_NAMES
    )
    severity = "high" if impersonates_system else "warning"
    return SecurityAnomaly(
        code="argv_spoofing",
        severity=severity,
        title="Process argv[0] disagrees with executable path",
        detail=(
            f"PID {proc.pid} reports argv[0]='{cmd_first}' in ps, but kernel path is '{exe_path}'."
        ),
        pid=proc.pid,
        process_name=proc.name or exe_base,
        detected_at=detected_at,
    )


def _is_path_deleted(path: str) -> bool:
    """Return True only when `os.stat` confirms the file does not exist (not on EACCES/EPERM)."""
    try:
        os.stat(path)
        return False
    except (FileNotFoundError, NotADirectoryError):
        return True
    except OSError:
        # PermissionError / EACCES / EPERM means inaccessible, NOT deleted
        return False


def detect_deleted_executable(
    proc: ProcessMetrics,
    *,
    detected_at: str = "",
    path_exists: Callable[[str], bool] | None = None,
) -> SecurityAnomaly | None:
    """Detect a running process whose on-disk executable has been unlinked/deleted."""
    exe_path = (proc.executable_path or "").strip()
    if not exe_path:
        return None
    if path_exists is not None:
        if path_exists(exe_path):
            return None
    elif not _is_path_deleted(exe_path):
        return None
    return SecurityAnomaly(
        code="deleted_executable",
        severity="high",
        title="Running process with deleted executable on disk",
        detail=f"PID {proc.pid} ({proc.name}) executable '{exe_path}' no longer exists on disk.",
        pid=proc.pid,
        process_name=proc.name,
        detected_at=detected_at,
    )


def detect_suspicious_exec_path(
    proc: ProcessMetrics,
    *,
    detected_at: str = "",
) -> SecurityAnomaly | None:
    """Flag processes running directly out of volatile temporary directories."""
    exe_path = (proc.executable_path or "").strip()
    if not exe_path or not exe_path.startswith(SUSPICIOUS_TEMP_PREFIXES):
        return None
    # Soft path heuristic can be suppressed by an explicit whitelist entry
    if proc.policy_status == "whitelisted":
        return None

    has_net = (
        proc.net_bytes_in > 0
        or proc.net_bytes_out > 0
        or proc.net_in_rate_bps > 0
        or proc.net_out_rate_bps > 0
        or proc.net_connections_count > 0
    )
    severity = "high" if has_net else "warning"
    net_note = " with active network activity" if has_net else ""
    return SecurityAnomaly(
        code="suspicious_exec_path",
        severity=severity,
        title=f"Executable running from temporary directory{net_note}",
        detail=f"PID {proc.pid} ({proc.name}, user {proc.user or 'unknown'}) runs from '{exe_path}'.",
        pid=proc.pid,
        process_name=proc.name,
        detected_at=detected_at,
    )


def detect_cross_source_discrepancies(
    *,
    ps_pids: set[int],
    libproc_pids: set[int],
    nettop_pids: set[int],
    lsof_pids: set[int],
    excluded_pids: set[int],
    procs_by_pid: dict[int, ProcessMetrics],
    nettop_names: dict[int, str],
    ps_available: bool,
    libproc_available: bool,
    is_alive_fn: Callable[[int], bool] = is_pid_alive,
    confirm_ps_fn: Callable[[int], bool] | None = None,
    confirm_libproc_fn: Callable[[int], bool] | None = None,
    detected_at: str = "",
) -> tuple[list[SecurityAnomaly], list[EphemeralProcess]]:
    """Cross-check PIDs across `ps`, `libproc`, `nettop`, and `lsof` with liveness verification.

    Distinguishes genuine view-hiding discrepancies (live PID still missing on targeted re-check)
    from benign timing races (PID already exited -> recorded as `EphemeralProcess`).
    """
    anomalies: list[SecurityAnomaly] = []
    race_ephemerals: list[EphemeralProcess] = []

    other_pids = (libproc_pids | nettop_pids | lsof_pids) - excluded_pids
    if ps_available:
        missing_from_ps = sorted(pid for pid in (other_pids - ps_pids) if pid > 0)
        for pid in missing_from_ps:
            proc = procs_by_pid.get(pid)
            proc_name = (
                proc.name
                if proc is not None and proc.name
                else nettop_names.get(pid, f"pid-{pid}")
            )
            if not is_alive_fn(pid):
                race_ephemerals.append(
                    EphemeralProcess(
                        pid=pid,
                        ppid=proc.ppid if proc else 0,
                        name=proc_name,
                        executable_path=proc.executable_path if proc else "",
                        user=proc.user if proc else "",
                        first_seen=detected_at,
                        last_seen=detected_at,
                        duration_seconds=0.0,
                        source="poll_race",
                    )
                )
                continue

            if confirm_ps_fn is not None and confirm_ps_fn(pid):
                # Appeared between initial `ps` and later collectors (newly spawned, now visible)
                continue

            observed_in = [
                src
                for src, sset in (
                    ("libproc", libproc_pids),
                    ("nettop", nettop_pids),
                    ("lsof", lsof_pids),
                )
                if pid in sset
            ]
            if libproc_available and pid not in libproc_pids:
                anomalies.append(
                    SecurityAnomaly(
                        code="net_only_pid",
                        severity="high",
                        title="Live PID seen in network tools but missing from ps & libproc",
                        detail=(
                            f"PID {pid} ({proc_name}) is alive and visible in "
                            f"{', '.join(observed_in)} but hidden from both /bin/ps and libproc."
                        ),
                        pid=pid,
                        process_name=proc_name,
                        detected_at=detected_at,
                    )
                )
            else:
                anomalies.append(
                    SecurityAnomaly(
                        code="pid_hidden_from_ps",
                        severity="high",
                        title="Live PID hidden from /bin/ps",
                        detail=(
                            f"PID {pid} ({proc_name}) is alive and visible in "
                            f"{', '.join(observed_in)}, yet absent from /bin/ps even on targeted re-check."
                        ),
                        pid=pid,
                        process_name=proc_name,
                        detected_at=detected_at,
                    )
                )

    if ps_available and libproc_available:
        missing_from_libproc = sorted(pid for pid in (ps_pids - libproc_pids - excluded_pids) if pid > 0)
        for pid in missing_from_libproc:
            if not is_alive_fn(pid):
                continue
            if confirm_libproc_fn is not None and confirm_libproc_fn(pid):
                continue
            proc = procs_by_pid.get(pid)
            proc_name = proc.name if proc and proc.name else f"pid-{pid}"
            anomalies.append(
                SecurityAnomaly(
                    code="pid_hidden_from_libproc",
                    severity="high",
                    title="Live PID missing from libproc proc_listallpids",
                    detail=(
                        f"PID {pid} ({proc_name}) is alive and visible in /bin/ps, "
                        "but absent from libproc proc_listallpids()."
                    ),
                    pid=pid,
                    process_name=proc_name,
                    detected_at=detected_at,
                )
            )

    return anomalies, race_ephemerals


def detect_ephemeral_burst(
    ephemerals: Sequence[EphemeralProcess],
    *,
    threshold: int = 25,
    detected_at: str = "",
) -> SecurityAnomaly | None:
    """Alert if an unusually large burst of short-lived processes exited in a single poll interval."""
    count = len(ephemerals)
    if count < threshold:
        return None
    sample_names = sorted({e.name for e in ephemerals if e.name})[:5]
    sample_txt = ", ".join(sample_names) if sample_names else "various"
    return SecurityAnomaly(
        code="ephemeral_burst",
        severity="warning",
        title=f"Burst of {count} short-lived processes between polls",
        detail=f"{count} ephemeral processes spawned and exited since last poll (e.g. {sample_txt}).",
        pid=None,
        process_name="",
        detected_at=detected_at,
    )


def is_physical_interface(name: str) -> bool:
    """Return True if a macOS interface is a physical external NIC (excluding loopback/VPN/virtual)."""
    return bool(name) and not name.startswith(VIRTUAL_INTERFACE_PREFIXES)


class HostDiscrepancyTracker:
    """Tracks sustained host-vs-process CPU and network rate gaps with multi-poll hysteresis.

    Helps surface indirect evidence of hidden, kernel-level, or rapid ephemeral activity
    without triggering false alarms on transient 1-poll jitter.
    """

    def __init__(
        self,
        *,
        required_streak: int = 3,
        net_min_unaccounted_bps: float = 256.0 * 1024.0,
        net_min_share: float = 0.45,
        cpu_min_host_percent: float = 30.0,
        cpu_min_gap_percent: float = 25.0,
    ) -> None:
        self._required_streak = max(1, int(required_streak))
        self._net_min_unaccounted_bps = float(net_min_unaccounted_bps)
        self._net_min_share = float(net_min_share)
        self._cpu_min_host_percent = float(cpu_min_host_percent)
        self._cpu_min_gap_percent = float(cpu_min_gap_percent)
        self._net_streak = 0
        self._cpu_streak = 0

    def evaluate(
        self,
        *,
        dt: float,
        interfaces: Sequence[InterfaceStats],
        processes: Sequence[ProcessMetrics],
        per_process_net_available: bool,
        host_cpu_total_percent: float,
        cpu_cores: int,
        detected_at: str = "",
    ) -> tuple[list[SecurityAnomaly], float, float, float]:
        """Compute unaccounted rates and return `(anomalies, unacc_net_in, unacc_net_out, unacc_cpu)`."""
        anomalies: list[SecurityAnomaly] = []

        # 1. Physical external interface rates vs summed visible per-process nettop rates
        phys_in = sum(i.in_rate_bps for i in interfaces if is_physical_interface(i.name))
        phys_out = sum(i.out_rate_bps for i in interfaces if is_physical_interface(i.name))
        proc_in = sum(p.net_in_rate_bps for p in processes)
        proc_out = sum(p.net_out_rate_bps for p in processes)

        unacc_in = max(0.0, phys_in - proc_in) if (per_process_net_available and dt > 0.05) else 0.0
        unacc_out = max(0.0, phys_out - proc_out) if (per_process_net_available and dt > 0.05) else 0.0
        phys_total = phys_in + phys_out
        unacc_total = unacc_in + unacc_out

        if (
            per_process_net_available
            and dt > 0.05
            and phys_total > 0.0
            and unacc_total >= self._net_min_unaccounted_bps
            and (unacc_total / phys_total) >= self._net_min_share
        ):
            self._net_streak += 1
            if self._net_streak >= self._required_streak:
                anomalies.append(
                    SecurityAnomaly(
                        code="unaccounted_network_io",
                        severity="warning",
                        title="Sustained unaccounted host network traffic",
                        detail=(
                            f"Physical interfaces report ↓{format_rate(phys_in)} / ↑{format_rate(phys_out)}, "
                            f"while visible processes account for ↓{format_rate(proc_in)} / ↑{format_rate(proc_out)} "
                            f"(unaccounted ↓{format_rate(unacc_in)} / ↑{format_rate(unacc_out)} across "
                            f"{self._net_streak} consecutive polls; may indicate kernel/VPN, ephemeral, or hidden traffic)."
                        ),
                        detected_at=detected_at,
                    )
                )
        else:
            self._net_streak = 0

        # 2. Host Mach CPU % vs summed visible process CPU % normalized by core count
        cores = max(1, int(cpu_cores))
        visible_cpu_pct = min(100.0, sum(max(0.0, p.cpu_percent) for p in processes) / cores)
        unacc_cpu = max(0.0, host_cpu_total_percent - visible_cpu_pct) if dt > 0.05 else 0.0

        if (
            dt > 0.05
            and host_cpu_total_percent >= self._cpu_min_host_percent
            and unacc_cpu >= self._cpu_min_gap_percent
            and visible_cpu_pct < (host_cpu_total_percent * 0.5)
        ):
            self._cpu_streak += 1
            if self._cpu_streak >= self._required_streak:
                anomalies.append(
                    SecurityAnomaly(
                        code="unaccounted_cpu_usage",
                        severity="warning",
                        title="Sustained unaccounted host CPU usage",
                        detail=(
                            f"Host CPU is {format_percent(host_cpu_total_percent)} while visible processes "
                            f"sum to {format_percent(visible_cpu_pct)} across {cores} cores "
                            f"({format_percent(unacc_cpu)} unexplained for {self._cpu_streak} polls)."
                        ),
                        detected_at=detected_at,
                    )
                )
        else:
            self._cpu_streak = 0

        return anomalies, unacc_in, unacc_out, unacc_cpu
