"""Unified system monitor combining process, network, disk, policy, and anomaly detection."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from datetime import datetime, timezone
import os
import signal
import threading
import time

from mac_keeper.anomalies import (
    HostDiscrepancyTracker,
    detect_argv_spoofing,
    detect_cross_source_discrepancies,
    detect_deleted_executable,
    detect_ephemeral_burst,
    detect_self_name_spoof,
    detect_suspicious_exec_path,
    evaluate_process_policy,
    is_pid_alive,
)
from mac_keeper.collectors.ephemeral import EphemeralProcessWatcher
from mac_keeper.collectors.macos_native import get_native
from mac_keeper.collectors.network import NetworkCollector
from mac_keeper.collectors.process import (
    CodeSignatureInfo,
    ProcessCollector,
    inspect_code_signature,
)
from mac_keeper.collectors.system import SystemCollector
from mac_keeper.models import (
    EphemeralProcess,
    NetworkConnection,
    ProcessMetrics,
    ProcessRule,
    SecurityAnomaly,
    SystemMetrics,
    SystemSnapshot,
)


def is_mac_keeper_process(proc: ProcessMetrics, self_pid: int, parent_pid: int) -> bool:
    """Return True only for `self_pid`, direct children, or verified launcher `parent_pid`.

    Deliberately does NOT exclude arbitrary processes by name alone so a process named
    `mac-keeper` cannot hide itself via name spoofing.
    """
    if proc.pid == self_pid or proc.ppid == self_pid:
        return True
    cmd_lower = (proc.command or "").lower()
    if proc.pid == parent_pid and ("mac-keeper" in cmd_lower or "mac_keeper" in cmd_lower):
        return True
    return False


def compute_excluded_pids(
    processes: Sequence[ProcessMetrics],
    self_pid: int,
    parent_pid: int,
) -> set[int]:
    """Return the PID set belonging to mac-keeper itself, its descendant helpers, and launcher."""
    excluded: set[int] = {self_pid}
    by_pid = {p.pid: p for p in processes}

    # Include verified launcher parent (e.g. `uv run mac-keeper` or `sudo mac-keeper`)
    parent_proc = by_pid.get(parent_pid)
    if parent_proc is not None and is_mac_keeper_process(parent_proc, self_pid, parent_pid):
        excluded.add(parent_pid)

    # Walk multi-hop descendants (children, grandchildren like subprocess helpers)
    changed = True
    while changed:
        changed = False
        for proc in processes:
            if proc.pid not in excluded and proc.ppid in excluded and proc.ppid != parent_pid:
                excluded.add(proc.pid)
                changed = True

    return excluded


class SystemMonitor:
    """Stateful sampler computing live I/O rates, cross-source reconciliation, and anomalies."""

    def __init__(
        self,
        *,
        exclude_self: bool = True,
        enable_ephemeral_watcher: bool = False,
        use_eslogger: bool = False,
        policy_provider: Callable[[], tuple[Sequence[ProcessRule], Sequence[ProcessRule]]] | None = None,
    ) -> None:
        self._lock = threading.Lock()
        self._exclude_self = exclude_self
        self._enable_ephemeral_watcher = enable_ephemeral_watcher
        self._use_eslogger = use_eslogger
        self._policy_provider = policy_provider
        self._whitelist: list[ProcessRule] = []
        self._blacklist: list[ProcessRule] = []

        self._native = get_native()
        self._system_collector = SystemCollector()
        self._process_collector = ProcessCollector()
        self._network_collector = NetworkCollector()
        self._discrepancy_tracker = HostDiscrepancyTracker()
        self._ephemeral_watcher: EphemeralProcessWatcher | None = None

        self._prev_time: float | None = None
        # pid -> (net_in, net_out, disk_r, disk_w, cpu_time)
        self._prev_proc_counters: dict[int, tuple[int, int, int, int, float]] = {}
        # interface name -> (bytes_in, bytes_out)
        self._prev_iface_counters: dict[str, tuple[int, int]] = {}
        self._snapshot_seq = 0

        if self._enable_ephemeral_watcher:
            self.start_watcher()

    def start_watcher(self) -> str:
        """Start the background ephemeral process watcher if not already running."""
        with self._lock:
            if self._ephemeral_watcher is None:
                self._ephemeral_watcher = EphemeralProcessWatcher(
                    use_eslogger=self._use_eslogger,
                    exclude_self=self._exclude_self,
                    native=self._native,
                )
            watcher = self._ephemeral_watcher
        return watcher.start()

    def stop_watcher(self) -> None:
        """Stop the background ephemeral process watcher cleanly."""
        with self._lock:
            watcher = self._ephemeral_watcher
        if watcher is not None:
            watcher.stop()

    def close(self) -> None:
        """Release background watcher resources."""
        self.stop_watcher()

    def __enter__(self) -> SystemMonitor:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def set_policy_lists(
        self,
        whitelist: Sequence[ProcessRule],
        blacklist: Sequence[ProcessRule],
    ) -> None:
        """Update in-memory whitelist and blacklist rules used on each poll."""
        with self._lock:
            self._whitelist = list(whitelist)
            self._blacklist = list(blacklist)

    def _active_policy_lists(self) -> tuple[list[ProcessRule], list[ProcessRule]]:
        if self._policy_provider is not None:
            try:
                wl, bl = self._policy_provider()
                return list(wl), list(bl)
            except Exception:
                pass
        with self._lock:
            return list(self._whitelist), list(self._blacklist)

    @property
    def watcher_mode(self) -> str:
        with self._lock:
            watcher = self._ephemeral_watcher
        return watcher.mode if watcher is not None else "off"

    @property
    def watcher_fallback_reason(self) -> str:
        with self._lock:
            watcher = self._ephemeral_watcher
        return watcher.fallback_reason if watcher is not None else ""

    def poll(
        self,
        *,
        include_connection_counts: bool = False,
        include_process_connections: bool = False,
        label: str = "",
    ) -> SystemSnapshot:
        """Capture a complete point-in-time snapshot of the Mac with anomaly & policy checks."""
        now_mono = time.monotonic()
        captured_at = datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")
        is_root = hasattr(os, "geteuid") and os.geteuid() == 0

        host_info = self._system_collector.get_host_info()
        cpu_user, cpu_sys, cpu_idle, cpu_total = self._system_collector.collect_cpu_usage()
        mem = self._system_collector.collect_memory()

        proc_result = self._process_collector.collect_detailed(
            total_memory_bytes=host_info.memory_total_bytes
        )
        net_result = self._network_collector.collect_per_process_io()
        interfaces = self._network_collector.collect_interfaces()
        conn_counts = (
            self._network_collector.collect_connection_counts()
            if include_connection_counts or include_process_connections
            else {}
        )

        all_processes = list(proc_result.processes)
        by_pid: dict[int, ProcessMetrics] = {p.pid: p for p in all_processes}

        # Exclude self, multi-hop descendants (including spawned ps/nettop/lsof/eslogger), and launcher
        excluded_pids: set[int] = set()
        if self._exclude_self:
            self_pid = os.getpid()
            parent_pid = os.getppid()
            excluded_pids = compute_excluded_pids(all_processes, self_pid, parent_pid)

        # Synthesize ProcessMetrics for PIDs observed in nettop or lsof that weren't in ProcessCollector
        nettop_pids = set(net_result.by_pid.keys())
        lsof_pids = set(conn_counts.keys())
        net_extra_pids = (nettop_pids | lsof_pids) - set(by_pid.keys()) - excluded_pids
        for pid in sorted(net_extra_pids):
            if pid <= 0:
                continue
            detail = self._native.get_process_detail(pid) if self._native.available else None
            if detail is not None and self._exclude_self and detail.ppid in excluded_pids:
                excluded_pids.add(pid)
                continue
            net_name = net_result.names_by_pid.get(pid, "")
            sources: list[str] = []
            if pid in nettop_pids:
                sources.append("nettop")
            if pid in lsof_pids:
                sources.append("lsof")
            if detail is not None:
                sources.append("libproc")

            exe_path = detail.executable_path if detail is not None else ""
            proc_name = (
                os.path.basename(exe_path)
                if exe_path
                else ((detail.name if detail else "") or net_name or f"pid-{pid}")
            )
            synth = ProcessMetrics(
                pid=pid,
                ppid=detail.ppid if detail else 0,
                name=proc_name,
                command=exe_path or net_name or proc_name,
                executable_path=exe_path,
                user=detail.user if detail else "",
                state=detail.state if detail else "",
                cpu_time_seconds=detail.cpu_time_seconds if detail else 0.0,
                memory_rss_bytes=detail.rss_bytes if detail else 0,
                memory_footprint_bytes=detail.phys_footprint_bytes if detail else 0,
                threads=detail.threads if detail else 0,
                open_files=detail.open_files if detail else 0,
                start_time=detail.start_time if detail else 0.0,
                disk_bytes_read=detail.disk_bytes_read if detail else 0,
                disk_bytes_written=detail.disk_bytes_written if detail else 0,
                sources=sources,
                visibility="net_only",
            )
            by_pid[pid] = synth
            all_processes.append(synth)

        processes = [p for p in all_processes if p.pid not in excluded_pids]
        visible_by_pid = {p.pid: p for p in processes}

        # Attach nettop & lsof data and provenance tags
        for proc in processes:
            if proc.pid in net_result.by_pid:
                proc.net_bytes_in, proc.net_bytes_out = net_result.by_pid[proc.pid]
                if "nettop" not in proc.sources:
                    proc.sources.append("nettop")
            if proc.pid in conn_counts:
                proc.net_connections_count = conn_counts[proc.pid]
                if "lsof" not in proc.sources:
                    proc.sources.append("lsof")

        with self._lock:
            dt = (now_mono - self._prev_time) if self._prev_time is not None else 0.0
            prev_procs = self._prev_proc_counters
            prev_ifaces = self._prev_iface_counters

            next_procs: dict[int, tuple[int, int, int, int, float]] = {}
            total_threads = 0
            for proc in processes:
                total_threads += proc.threads

                prev = prev_procs.get(proc.pid)
                if prev is not None and dt > 0.05:
                    p_nin, p_nout, p_dr, p_dw, p_cpu = prev
                    proc.net_in_rate_bps = max(0, proc.net_bytes_in - p_nin) / dt
                    proc.net_out_rate_bps = max(0, proc.net_bytes_out - p_nout) / dt
                    proc.disk_read_rate_bps = max(0, proc.disk_bytes_read - p_dr) / dt
                    proc.disk_write_rate_bps = max(0, proc.disk_bytes_written - p_dw) / dt
                    # Fallback CPU % from libproc CPU time delta if `ps` was unavailable
                    if proc.cpu_percent == 0.0 and proc.cpu_time_seconds > p_cpu:
                        proc.cpu_percent = min(
                            host_info.cpu_cores * 100.0,
                            ((proc.cpu_time_seconds - p_cpu) / dt) * 100.0,
                        )

                next_procs[proc.pid] = (
                    proc.net_bytes_in,
                    proc.net_bytes_out,
                    proc.disk_bytes_read,
                    proc.disk_bytes_written,
                    proc.cpu_time_seconds,
                )

            next_ifaces: dict[str, tuple[int, int]] = {}
            total_net_in = 0
            total_net_out = 0
            total_net_in_rate = 0.0
            total_net_out_rate = 0.0
            for iface in interfaces:
                prev_if = prev_ifaces.get(iface.name)
                if prev_if is not None and dt > 0.05:
                    iface.in_rate_bps = max(0, iface.bytes_in - prev_if[0]) / dt
                    iface.out_rate_bps = max(0, iface.bytes_out - prev_if[1]) / dt
                next_ifaces[iface.name] = (iface.bytes_in, iface.bytes_out)
                # Exclude loopback from system external bandwidth totals unless it's the only interface
                if not iface.name.startswith("lo"):
                    total_net_in += iface.bytes_in
                    total_net_out += iface.bytes_out
                    total_net_in_rate += iface.in_rate_bps
                    total_net_out_rate += iface.out_rate_bps

            if total_net_in == 0 and total_net_out == 0 and interfaces:
                for iface in interfaces:
                    total_net_in += iface.bytes_in
                    total_net_out += iface.bytes_out
                    total_net_in_rate += iface.in_rate_bps
                    total_net_out_rate += iface.out_rate_bps

            self._prev_time = now_mono
            self._prev_proc_counters = next_procs
            self._prev_iface_counters = next_ifaces
            self._snapshot_seq += 1
            snap_id = datetime.now().strftime("snap_%Y%m%d_%H%M%S") + f"_{self._snapshot_seq:03d}"

            host_anomalies, unacc_net_in, unacc_net_out, unacc_cpu = (
                self._discrepancy_tracker.evaluate(
                    dt=dt,
                    interfaces=interfaces,
                    processes=processes,
                    per_process_net_available=net_result.available,
                    host_cpu_total_percent=cpu_total,
                    cpu_cores=host_info.cpu_cores,
                    detected_at=captured_at,
                )
            )

        # Optionally attach detailed socket lists for processes with active connections
        if include_process_connections:
            for proc in processes:
                if proc.net_connections_count > 0 or proc.net_bytes_in > 0 or proc.net_bytes_out > 0:
                    proc.connections = self._network_collector.collect_process_connections(
                        proc.pid, timeout=2.0
                    )
                    if proc.connections and proc.net_connections_count == 0:
                        proc.net_connections_count = len(proc.connections)

        # Evaluate SurrealDB whitelist / blacklist policy on every visible process
        whitelist, blacklist = self._active_policy_lists()
        anomalies: list[SecurityAnomaly] = list(host_anomalies)
        whitelisted_count = 0
        blacklisted_count = 0
        unlisted_count = 0
        limited_visibility_count = 0

        for proc in processes:
            if proc.visibility != "full":
                limited_visibility_count += 1
            status, matched_rule = evaluate_process_policy(
                proc.name, proc.executable_path, proc.command, whitelist, blacklist
            )
            proc.policy_status = status
            proc.policy_rule = matched_rule.pattern if matched_rule is not None else ""
            if status == "whitelisted":
                whitelisted_count += 1
            elif status == "blacklisted":
                blacklisted_count += 1
                note = f" ({matched_rule.note})" if matched_rule and matched_rule.note else ""
                anomalies.append(
                    SecurityAnomaly(
                        code="blacklisted_process",
                        severity="high",
                        title=f"Blacklisted process running: {proc.name}",
                        detail=(
                            f"PID {proc.pid} ({proc.user or 'unknown'}) matched blacklist rule "
                            f"'{proc.policy_rule}'{note} (path: {proc.executable_path or 'unavailable'})."
                        ),
                        pid=proc.pid,
                        process_name=proc.name,
                        detected_at=captured_at,
                    )
                )
            else:
                unlisted_count += 1

            # Masquerading & binary integrity checks
            for check_anomaly in (
                detect_self_name_spoof(proc, detected_at=captured_at)
                if self._exclude_self
                else None,
                detect_argv_spoofing(proc, detected_at=captured_at),
                detect_deleted_executable(proc, detected_at=captured_at),
                detect_suspicious_exec_path(proc, detected_at=captured_at),
            ):
                if check_anomaly is not None:
                    anomalies.append(check_anomaly)

        # Cross-source PID reconciliation with targeted liveness confirmation
        def _confirm_libproc(pid: int) -> bool:
            if not self._native.available:
                return True
            return pid in set(self._native.list_all_pids())

        cross_anomalies, race_ephemerals = detect_cross_source_discrepancies(
            ps_pids=proc_result.ps_pids,
            libproc_pids=proc_result.libproc_pids,
            nettop_pids=nettop_pids,
            lsof_pids=lsof_pids,
            excluded_pids=excluded_pids,
            procs_by_pid=visible_by_pid,
            nettop_names=net_result.names_by_pid,
            ps_available=proc_result.ps_available,
            libproc_available=proc_result.libproc_available,
            is_alive_fn=is_pid_alive,
            confirm_ps_fn=ProcessCollector.probe_pid_via_ps,
            confirm_libproc_fn=_confirm_libproc,
            detected_at=captured_at,
        )
        anomalies.extend(cross_anomalies)

        # Collect ephemeral processes from background watcher + poll race captures
        ephemerals: list[EphemeralProcess] = []
        if self._ephemeral_watcher is not None:
            ephemerals.extend(self._ephemeral_watcher.drain_since_last_poll())
        seen_ephemeral_pids = {e.pid for e in ephemerals}
        for r_eph in race_ephemerals:
            if r_eph.pid not in seen_ephemeral_pids:
                ephemerals.append(r_eph)
                seen_ephemeral_pids.add(r_eph.pid)

        burst_anomaly = detect_ephemeral_burst(ephemerals, detected_at=captured_at)
        if burst_anomaly is not None:
            anomalies.append(burst_anomaly)

        # Attach anomaly codes back to individual ProcessMetrics rows
        for anomaly in anomalies:
            if anomaly.pid is not None and anomaly.pid in visible_by_pid:
                proc = visible_by_pid[anomaly.pid]
                if anomaly.code not in proc.anomaly_codes:
                    proc.anomaly_codes.append(anomaly.code)

        # Sort anomalies by severity (high -> warning -> info)
        severity_rank = {"high": 0, "warning": 1, "info": 2}
        anomalies.sort(key=lambda a: (severity_rank.get(a.severity, 3), a.code, a.pid or 0))

        # Build honest visibility notice
        visibility_notice = self._build_visibility_notice(
            is_root=is_root,
            limited_count=limited_visibility_count,
            fallback_reason=self.watcher_fallback_reason,
        )

        system = SystemMetrics(
            hostname=host_info.hostname,
            macos_version=host_info.macos_version,
            cpu_model=host_info.cpu_model,
            cpu_cores=host_info.cpu_cores,
            cpu_user_percent=cpu_user,
            cpu_system_percent=cpu_sys,
            cpu_idle_percent=cpu_idle,
            cpu_total_percent=cpu_total,
            memory_total_bytes=mem.total_bytes,
            memory_used_bytes=mem.used_bytes,
            memory_active_bytes=mem.active_bytes,
            memory_wired_bytes=mem.wired_bytes,
            memory_compressed_bytes=mem.compressed_bytes,
            memory_free_bytes=mem.free_bytes,
            memory_percent=mem.percent,
            net_total_bytes_in=total_net_in,
            net_total_bytes_out=total_net_out,
            net_in_rate_bps=total_net_in_rate,
            net_out_rate_bps=total_net_out_rate,
            per_process_net_available=net_result.available,
            net_notice=net_result.notice,
            process_count=len(processes),
            thread_count=total_threads,
            interfaces=interfaces,
            is_root=is_root,
            limited_visibility_count=limited_visibility_count,
            visibility_notice=visibility_notice,
            ephemeral_watcher_mode=self.watcher_mode,
            anomaly_count=len(anomalies),
            blacklisted_count=blacklisted_count,
            whitelisted_count=whitelisted_count,
            unlisted_count=unlisted_count,
            unaccounted_net_in_rate_bps=unacc_net_in,
            unaccounted_net_out_rate_bps=unacc_net_out,
            unaccounted_cpu_percent=unacc_cpu,
        )

        return SystemSnapshot(
            snapshot_id=snap_id,
            captured_at=captured_at,
            label=label,
            system=system,
            processes=processes,
            anomalies=anomalies,
            ephemeral_processes=ephemerals,
        )

    @staticmethod
    def _build_visibility_notice(
        *,
        is_root: bool,
        limited_count: int,
        fallback_reason: str,
    ) -> str:
        parts: list[str] = []
        if is_root:
            if limited_count > 0:
                parts.append(f"Root mode active ({limited_count} protected process(es) with limited task info).")
            if fallback_reason:
                parts.append(fallback_reason)
        else:
            if limited_count > 0:
                parts.append(
                    f"Non-root mode: {limited_count} process(es) have limited telemetry and lsof is scoped "
                    "to current user. Run with --sudo for full visibility."
                )
            else:
                parts.append(
                    "Non-root mode: lsof is scoped to current user. Run with --sudo for full visibility."
                )
            if fallback_reason:
                parts.append(fallback_reason)
        return " ".join(parts)

    def inspect_process_connections(self, pid: int) -> list[NetworkConnection]:
        """Fetch live network connections for a single PID (for Inspector panel)."""
        return self._network_collector.collect_process_connections(pid)

    @staticmethod
    def inspect_process_signature(executable_path: str) -> CodeSignatureInfo:
        """Inspect macOS code signature metadata for a process executable path."""
        return inspect_code_signature(executable_path)

    @staticmethod
    def send_signal(pid: int, *, force: bool = False) -> tuple[bool, str]:
        """Send SIGTERM (or SIGKILL if force=True) to a process."""
        if pid <= 1 or pid == os.getpid():
            return False, f"Refusing to signal protected PID {pid}."
        sig = getattr(signal, "SIGKILL", signal.SIGTERM) if force else signal.SIGTERM
        try:
            os.kill(pid, sig)
            action = "Force Quit (SIGKILL)" if force else "Quit (SIGTERM)"
            return True, f"Sent {action} to PID {pid}."
        except ProcessLookupError:
            return False, f"Process {pid} no longer exists."
        except PermissionError:
            return False, f"Permission denied to signal PID {pid}."
        except OSError as exc:
            return False, f"Failed to signal PID {pid}: {exc}"
