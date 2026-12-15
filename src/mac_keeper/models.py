"""Data models for system metrics, processes, network I/O, and snapshots."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass
class ProcessRule:
    """A whitelist or blacklist rule stored in SurrealDB (`process_whitelist` / `process_blacklist`)."""

    rule_id: str
    list_type: str  # "whitelist" | "blacklist"
    pattern: str
    match_type: str = "name"  # "name" | "path" | "command" | "glob"
    note: str = ""
    created_at: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ProcessRule:
        return cls(
            rule_id=str(data.get("rule_id", "")),
            list_type=str(data.get("list_type", "whitelist")),
            pattern=str(data.get("pattern", "")),
            match_type=str(data.get("match_type", "name")),
            note=str(data.get("note", "")),
            created_at=str(data.get("created_at", "")),
        )


@dataclass
class SecurityAnomaly:
    """A process visibility, integrity, policy, or host-reconciliation finding."""

    code: str
    severity: str  # "high" | "warning" | "info"
    title: str
    detail: str
    pid: int | None = None
    process_name: str = ""
    detected_at: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> SecurityAnomaly:
        raw_pid = data.get("pid")
        pid_val = int(raw_pid) if raw_pid is not None and str(raw_pid).lstrip("-").isdigit() else None
        return cls(
            code=str(data.get("code", "")),
            severity=str(data.get("severity", "info")),
            title=str(data.get("title", "")),
            detail=str(data.get("detail", "")),
            pid=pid_val,
            process_name=str(data.get("process_name", "")),
            detected_at=str(data.get("detected_at", "")),
        )


@dataclass
class EphemeralProcess:
    """A short-lived process observed spawning and exiting between poll ticks."""

    pid: int
    ppid: int = 0
    name: str = ""
    executable_path: str = ""
    user: str = ""
    first_seen: str = ""
    last_seen: str = ""
    duration_seconds: float = 0.0
    source: str = "libproc_watcher"  # "libproc_watcher" | "eslogger" | "poll_race"
    disk_bytes_read: int = 0
    disk_bytes_written: int = 0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> EphemeralProcess:
        return cls(
            pid=int(data.get("pid", 0)),
            ppid=int(data.get("ppid", 0)),
            name=str(data.get("name", "")),
            executable_path=str(data.get("executable_path", "")),
            user=str(data.get("user", "")),
            first_seen=str(data.get("first_seen", "")),
            last_seen=str(data.get("last_seen", "")),
            duration_seconds=float(data.get("duration_seconds", 0.0)),
            source=str(data.get("source", "libproc_watcher")),
            disk_bytes_read=int(data.get("disk_bytes_read", 0)),
            disk_bytes_written=int(data.get("disk_bytes_written", 0)),
        )


@dataclass
class NetworkConnection:
    """A single open network socket for a process."""

    protocol: str
    local_address: str
    remote_address: str
    state: str = ""
    bytes_in: int = 0
    bytes_out: int = 0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> NetworkConnection:
        return cls(
            protocol=str(data.get("protocol", "")),
            local_address=str(data.get("local_address", "")),
            remote_address=str(data.get("remote_address", "")),
            state=str(data.get("state", "")),
            bytes_in=int(data.get("bytes_in", 0)),
            bytes_out=int(data.get("bytes_out", 0)),
        )


@dataclass
class ProcessMetrics:
    """Point-in-time metrics for a single running macOS process."""

    pid: int
    ppid: int = 0
    name: str = ""
    command: str = ""
    executable_path: str = ""
    user: str = ""
    state: str = ""
    cpu_percent: float = 0.0
    cpu_time_seconds: float = 0.0
    memory_percent: float = 0.0
    memory_rss_bytes: int = 0
    memory_footprint_bytes: int = 0
    threads: int = 0
    open_files: int = 0
    start_time: float = 0.0

    # Network incoming / outgoing data
    net_bytes_in: int = 0
    net_bytes_out: int = 0
    net_in_rate_bps: float = 0.0
    net_out_rate_bps: float = 0.0
    net_connections_count: int = 0
    connections: list[NetworkConnection] = field(default_factory=list)

    # Disk incoming (read) / outgoing (write) data
    disk_bytes_read: int = 0
    disk_bytes_written: int = 0
    disk_read_rate_bps: float = 0.0
    disk_write_rate_bps: float = 0.0

    # Visibility, cross-source provenance, anomalies, and whitelist/blacklist policy
    sources: list[str] = field(default_factory=list)
    visibility: str = "full"  # "full" | "limited" | "net_only"
    anomaly_codes: list[str] = field(default_factory=list)
    policy_status: str = "unlisted"  # "whitelisted" | "blacklisted" | "unlisted"
    policy_rule: str = ""

    @property
    def effective_memory_bytes(self) -> int:
        """Return Activity Monitor-style memory footprint when available, else RSS."""
        return self.memory_footprint_bytes if self.memory_footprint_bytes > 0 else self.memory_rss_bytes

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["effective_memory_bytes"] = self.effective_memory_bytes
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ProcessMetrics:
        raw_conns = data.get("connections") or []
        return cls(
            pid=int(data.get("pid", 0)),
            ppid=int(data.get("ppid", 0)),
            name=str(data.get("name", "")),
            command=str(data.get("command", "")),
            executable_path=str(data.get("executable_path", "")),
            user=str(data.get("user", "")),
            state=str(data.get("state", "")),
            cpu_percent=float(data.get("cpu_percent", 0.0)),
            cpu_time_seconds=float(data.get("cpu_time_seconds", 0.0)),
            memory_percent=float(data.get("memory_percent", 0.0)),
            memory_rss_bytes=int(data.get("memory_rss_bytes", 0)),
            memory_footprint_bytes=int(data.get("memory_footprint_bytes", 0)),
            threads=int(data.get("threads", 0)),
            open_files=int(data.get("open_files", 0)),
            start_time=float(data.get("start_time", 0.0)),
            net_bytes_in=int(data.get("net_bytes_in", 0)),
            net_bytes_out=int(data.get("net_bytes_out", 0)),
            net_in_rate_bps=float(data.get("net_in_rate_bps", 0.0)),
            net_out_rate_bps=float(data.get("net_out_rate_bps", 0.0)),
            net_connections_count=int(data.get("net_connections_count", 0)),
            connections=[NetworkConnection.from_dict(c) for c in raw_conns if isinstance(c, dict)],
            disk_bytes_read=int(data.get("disk_bytes_read", 0)),
            disk_bytes_written=int(data.get("disk_bytes_written", 0)),
            disk_read_rate_bps=float(data.get("disk_read_rate_bps", 0.0)),
            disk_write_rate_bps=float(data.get("disk_write_rate_bps", 0.0)),
            sources=[str(s) for s in (data.get("sources") or [])],
            visibility=str(data.get("visibility", "full")),
            anomaly_codes=[str(c) for c in (data.get("anomaly_codes") or [])],
            policy_status=str(data.get("policy_status", "unlisted")),
            policy_rule=str(data.get("policy_rule", "")),
        )


@dataclass
class InterfaceStats:
    """Cumulative and live throughput for a network interface."""

    name: str
    bytes_in: int = 0
    bytes_out: int = 0
    packets_in: int = 0
    packets_out: int = 0
    in_rate_bps: float = 0.0
    out_rate_bps: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> InterfaceStats:
        return cls(
            name=str(data.get("name", "")),
            bytes_in=int(data.get("bytes_in", 0)),
            bytes_out=int(data.get("bytes_out", 0)),
            packets_in=int(data.get("packets_in", 0)),
            packets_out=int(data.get("packets_out", 0)),
            in_rate_bps=float(data.get("in_rate_bps", 0.0)),
            out_rate_bps=float(data.get("out_rate_bps", 0.0)),
        )


@dataclass
class SystemMetrics:
    """System-wide CPU, memory, and network summary."""

    hostname: str = ""
    macos_version: str = ""
    cpu_model: str = ""
    cpu_cores: int = 1
    cpu_user_percent: float = 0.0
    cpu_system_percent: float = 0.0
    cpu_idle_percent: float = 100.0
    cpu_total_percent: float = 0.0

    memory_total_bytes: int = 0
    memory_used_bytes: int = 0
    memory_active_bytes: int = 0
    memory_wired_bytes: int = 0
    memory_compressed_bytes: int = 0
    memory_free_bytes: int = 0
    memory_percent: float = 0.0

    net_total_bytes_in: int = 0
    net_total_bytes_out: int = 0
    net_in_rate_bps: float = 0.0
    net_out_rate_bps: float = 0.0
    per_process_net_available: bool = True
    net_notice: str = ""

    process_count: int = 0
    thread_count: int = 0
    interfaces: list[InterfaceStats] = field(default_factory=list)

    # Visibility, privileges, ephemeral watcher, policy counts, and host reconciliation
    is_root: bool = False
    limited_visibility_count: int = 0
    visibility_notice: str = ""
    ephemeral_watcher_mode: str = "off"  # "off" | "libproc" | "eslogger"
    anomaly_count: int = 0
    blacklisted_count: int = 0
    whitelisted_count: int = 0
    unlisted_count: int = 0
    unaccounted_net_in_rate_bps: float = 0.0
    unaccounted_net_out_rate_bps: float = 0.0
    unaccounted_cpu_percent: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> SystemMetrics:
        raw_ifaces = data.get("interfaces") or []
        return cls(
            hostname=str(data.get("hostname", "")),
            macos_version=str(data.get("macos_version", "")),
            cpu_model=str(data.get("cpu_model", "")),
            cpu_cores=int(data.get("cpu_cores", 1)),
            cpu_user_percent=float(data.get("cpu_user_percent", 0.0)),
            cpu_system_percent=float(data.get("cpu_system_percent", 0.0)),
            cpu_idle_percent=float(data.get("cpu_idle_percent", 100.0)),
            cpu_total_percent=float(data.get("cpu_total_percent", 0.0)),
            memory_total_bytes=int(data.get("memory_total_bytes", 0)),
            memory_used_bytes=int(data.get("memory_used_bytes", 0)),
            memory_active_bytes=int(data.get("memory_active_bytes", 0)),
            memory_wired_bytes=int(data.get("memory_wired_bytes", 0)),
            memory_compressed_bytes=int(data.get("memory_compressed_bytes", 0)),
            memory_free_bytes=int(data.get("memory_free_bytes", 0)),
            memory_percent=float(data.get("memory_percent", 0.0)),
            net_total_bytes_in=int(data.get("net_total_bytes_in", 0)),
            net_total_bytes_out=int(data.get("net_total_bytes_out", 0)),
            net_in_rate_bps=float(data.get("net_in_rate_bps", 0.0)),
            net_out_rate_bps=float(data.get("net_out_rate_bps", 0.0)),
            per_process_net_available=bool(data.get("per_process_net_available", True)),
            net_notice=str(data.get("net_notice", "")),
            process_count=int(data.get("process_count", 0)),
            thread_count=int(data.get("thread_count", 0)),
            interfaces=[InterfaceStats.from_dict(i) for i in raw_ifaces if isinstance(i, dict)],
            is_root=bool(data.get("is_root", False)),
            limited_visibility_count=int(data.get("limited_visibility_count", 0)),
            visibility_notice=str(data.get("visibility_notice", "")),
            ephemeral_watcher_mode=str(data.get("ephemeral_watcher_mode", "off")),
            anomaly_count=int(data.get("anomaly_count", 0)),
            blacklisted_count=int(data.get("blacklisted_count", 0)),
            whitelisted_count=int(data.get("whitelisted_count", 0)),
            unlisted_count=int(data.get("unlisted_count", 0)),
            unaccounted_net_in_rate_bps=float(data.get("unaccounted_net_in_rate_bps", 0.0)),
            unaccounted_net_out_rate_bps=float(data.get("unaccounted_net_out_rate_bps", 0.0)),
            unaccounted_cpu_percent=float(data.get("unaccounted_cpu_percent", 0.0)),
        )


@dataclass
class SystemSnapshot:
    """Complete snapshot of all running processes and system I/O at a point in time."""

    snapshot_id: str
    captured_at: str
    label: str = ""
    system: SystemMetrics = field(default_factory=SystemMetrics)
    processes: list[ProcessMetrics] = field(default_factory=list)
    anomalies: list[SecurityAnomaly] = field(default_factory=list)
    ephemeral_processes: list[EphemeralProcess] = field(default_factory=list)
    schema_version: int = 1

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "snapshot_id": self.snapshot_id,
            "captured_at": self.captured_at,
            "label": self.label,
            "system": self.system.to_dict(),
            "processes": [p.to_dict() for p in self.processes],
            "anomalies": [a.to_dict() for a in self.anomalies],
            "ephemeral_processes": [e.to_dict() for e in self.ephemeral_processes],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> SystemSnapshot:
        return cls(
            snapshot_id=str(data.get("snapshot_id", "")),
            captured_at=str(data.get("captured_at", "")),
            label=str(data.get("label", "")),
            system=SystemMetrics.from_dict(data.get("system") or {}),
            processes=[
                ProcessMetrics.from_dict(p)
                for p in (data.get("processes") or [])
                if isinstance(p, dict)
            ],
            anomalies=[
                SecurityAnomaly.from_dict(a)
                for a in (data.get("anomalies") or [])
                if isinstance(a, dict)
            ],
            ephemeral_processes=[
                EphemeralProcess.from_dict(e)
                for e in (data.get("ephemeral_processes") or [])
                if isinstance(e, dict)
            ],
            schema_version=int(data.get("schema_version", 1)),
        )


@dataclass
class ProcessDelta:
    """Comparison of a process between two snapshots."""

    pid: int
    name: str
    user: str
    status: str  # "running", "new", "exited"
    cpu_delta: float = 0.0
    memory_delta_bytes: int = 0
    net_in_delta_bytes: int = 0
    net_out_delta_bytes: int = 0
    disk_read_delta_bytes: int = 0
    disk_write_delta_bytes: int = 0
    before_memory_bytes: int = 0
    after_memory_bytes: int = 0
    before_net_in_bytes: int = 0
    after_net_in_bytes: int = 0
    before_net_out_bytes: int = 0
    after_net_out_bytes: int = 0
    executable_path: str = ""
    command: str = ""
    policy_status: str = "unlisted"  # "whitelisted" | "blacklisted" | "unlisted"
    policy_rule: str = ""
    anomaly_codes: list[str] = field(default_factory=list)


@dataclass
class SnapshotDiff:
    """Diff report between two snapshots (baseline -> target or baseline -> live)."""

    baseline_id: str
    baseline_time: str
    target_id: str
    target_time: str
    started_count: int
    exited_count: int
    persisted_count: int
    total_net_in_delta_bytes: int
    total_net_out_delta_bytes: int
    total_memory_delta_bytes: int
    deltas: list[ProcessDelta] = field(default_factory=list)
    is_live_comparison: bool = False
    whitelisted_count: int = 0
    blacklisted_count: int = 0
    unlisted_count: int = 0
    new_unlisted_count: int = 0
    policy_violations: list[SecurityAnomaly] = field(default_factory=list)
