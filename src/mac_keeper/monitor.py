"""Unified system monitor combining process, network, disk, and rate calculations."""

from __future__ import annotations

import os
import signal
import threading
import time
from datetime import datetime, timezone

from mac_keeper.collectors.network import NetworkCollector
from mac_keeper.collectors.process import ProcessCollector
from mac_keeper.collectors.system import SystemCollector
from mac_keeper.models import (
    InterfaceStats,
    NetworkConnection,
    ProcessMetrics,
    SystemMetrics,
    SystemSnapshot,
)


def is_mac_keeper_process(proc: ProcessMetrics, self_pid: int, parent_pid: int) -> bool:
    """Return True if a process belongs to mac-keeper itself or its own helper/launcher."""
    if proc.pid == self_pid or proc.ppid == self_pid:
        return True
    name_lower = proc.name.lower()
    cmd_lower = proc.command.lower()
    if name_lower in {"mac-keeper", "mac_keeper", "mac keeper"}:
        return True
    if proc.pid == parent_pid and ("mac-keeper" in cmd_lower or "mac_keeper" in cmd_lower):
        return True
    return False


class SystemMonitor:
    """Stateful sampler that computes live incoming/outgoing rates and snapshots."""

    def __init__(self, *, exclude_self: bool = True) -> None:
        self._lock = threading.Lock()
        self._exclude_self = exclude_self
        self._system_collector = SystemCollector()
        self._process_collector = ProcessCollector()
        self._network_collector = NetworkCollector()

        self._prev_time: float | None = None
        # pid -> (net_in, net_out, disk_r, disk_w, cpu_time)
        self._prev_proc_counters: dict[int, tuple[int, int, int, int, float]] = {}
        # interface name -> (bytes_in, bytes_out)
        self._prev_iface_counters: dict[str, tuple[int, int]] = {}
        self._snapshot_seq = 0

    def poll(
        self,
        *,
        include_connection_counts: bool = False,
        include_process_connections: bool = False,
        label: str = "",
    ) -> SystemSnapshot:
        """Capture a complete point-in-time snapshot of the Mac."""
        now_mono = time.monotonic()
        captured_at = datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")

        host_info = self._system_collector.get_host_info()
        cpu_user, cpu_sys, cpu_idle, cpu_total = self._system_collector.collect_cpu_usage()
        mem = self._system_collector.collect_memory()

        processes = self._process_collector.collect(total_memory_bytes=host_info.memory_total_bytes)
        if self._exclude_self:
            self_pid = os.getpid()
            parent_pid = os.getppid()
            processes = [
                p for p in processes if not is_mac_keeper_process(p, self_pid, parent_pid)
            ]
        net_result = self._network_collector.collect_per_process_io()
        interfaces = self._network_collector.collect_interfaces()
        conn_counts = (
            self._network_collector.collect_connection_counts()
            if include_connection_counts or include_process_connections
            else {}
        )

        with self._lock:
            dt = (now_mono - self._prev_time) if self._prev_time is not None else 0.0
            prev_procs = self._prev_proc_counters
            prev_ifaces = self._prev_iface_counters

            next_procs: dict[int, tuple[int, int, int, int, float]] = {}
            total_threads = 0
            for proc in processes:
                total_threads += proc.threads
                if proc.pid in net_result.by_pid:
                    proc.net_bytes_in, proc.net_bytes_out = net_result.by_pid[proc.pid]
                if proc.pid in conn_counts:
                    proc.net_connections_count = conn_counts[proc.pid]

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

        # Optionally attach detailed socket lists for processes with active connections
        if include_process_connections:
            for proc in processes:
                if proc.net_connections_count > 0 or proc.net_bytes_in > 0 or proc.net_bytes_out > 0:
                    proc.connections = self._network_collector.collect_process_connections(
                        proc.pid, timeout=2.0
                    )
                    if proc.connections and proc.net_connections_count == 0:
                        proc.net_connections_count = len(proc.connections)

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
        )

        return SystemSnapshot(
            snapshot_id=snap_id,
            captured_at=captured_at,
            label=label,
            system=system,
            processes=processes,
        )

    def inspect_process_connections(self, pid: int) -> list[NetworkConnection]:
        """Fetch live network connections for a single PID (for Inspector panel)."""
        return self._network_collector.collect_process_connections(pid)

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
