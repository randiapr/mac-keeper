"""Snapshot persistence (embedded SurrealDB + SurrealKV), export, and diff comparison."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
import csv
import json
from dataclasses import dataclass
from pathlib import Path
import threading
import time
from typing import Any

from mac_keeper.formatting import format_bytes, format_cpu_time, format_percent, format_rate
from mac_keeper.models import ProcessDelta, SnapshotDiff, SystemSnapshot

DEFAULT_SNAPSHOT_DIR = Path.home() / ".mac-keeper" / "snapshots"
SURREAL_SUBDIR = "surrealkv"
SURREAL_NAMESPACE = "mac_keeper"
SURREAL_DATABASE = "snapshots"
SURREAL_TABLE = "snapshot"
_SURREALKV_MARKERS = ("manifest", "wal", "sstables", "LOCK")


def _is_surrealkv_dir(path: Path) -> bool:
    """Return True if `path` is already an on-disk SurrealKV database directory."""
    if not path.is_dir():
        return False
    return any((path / marker).exists() for marker in _SURREALKV_MARKERS)


def _normalize_snapshot_id(ref: str) -> str:
    """Normalize a snapshot identifier (stripping optional `snapshot:` table prefix)."""
    cleaned = ref.strip()
    prefix = f"{SURREAL_TABLE}:"
    if cleaned.startswith(prefix):
        cleaned = cleaned[len(prefix) :]
    return cleaned


def _extract_query_rows(result: Any) -> list[dict[str, Any]]:
    """Unwrap rows from `Surreal.query(...).execute()`."""
    if not isinstance(result, list):
        return []
    if result and isinstance(result[0], list):
        return [row for row in result[0] if isinstance(row, dict)]
    return [row for row in result if isinstance(row, dict)]


def _import_surrealdb() -> tuple[Any, Any]:
    """Lazily import SurrealDB SDK classes with a clear installation message on failure."""
    try:
        from surrealdb import RecordID, Surreal
    except ImportError as exc:
        raise RuntimeError(
            "SurrealDB embedded storage requires `surrealdb[embedded]`. "
            "Install it with: uv sync  (or pip install 'surrealdb[embedded]>=3.0.0')"
        ) from exc
    return Surreal, RecordID


@dataclass
class SnapshotSummary:
    """Lightweight metadata for listing saved snapshots without loading full payload."""

    snapshot_id: str
    captured_at: str
    label: str
    process_count: int
    net_total_in_bytes: int
    net_total_out_bytes: int
    memory_percent: float
    cpu_percent: float
    path: Path | None = None


class SnapshotStore:
    """Manages saving, listing, loading, comparing, and deleting snapshots in SurrealKV."""

    def __init__(
        self,
        directory: Path | None = None,
        *,
        namespace: str = SURREAL_NAMESPACE,
        database: str = SURREAL_DATABASE,
    ) -> None:
        self.directory = Path(directory) if directory is not None else DEFAULT_SNAPSHOT_DIR
        self.db_path = (
            self.directory
            if _is_surrealkv_dir(self.directory)
            else self.directory / SURREAL_SUBDIR
        )
        self.namespace = namespace
        self.database = database
        self._lock = threading.RLock()
        self._schema_initialized = False
        self._migrated_legacy = False

    @property
    def db_url(self) -> str:
        """Embedded SurrealDB SurrealKV connection URL for this store."""
        return f"surrealkv://{self.db_path.resolve().as_posix()}"

    def ensure_dir(self) -> Path:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        return self.db_path

    def close(self) -> None:
        """Release resources (connections are opened and closed per operation)."""

    def __enter__(self) -> SnapshotStore:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    @contextmanager
    def _connect(self) -> Iterator[Any]:
        """Open a short-lived embedded SurrealKV connection and always close it cleanly."""
        Surreal, _ = _import_surrealdb()
        self.ensure_dir()

        db: Any = None
        last_exc: Exception | None = None
        for delay in (0.0, 0.05, 0.15, 0.3):
            if delay > 0:
                time.sleep(delay)
            try:
                db = Surreal(self.db_url)
                db.use(self.namespace, self.database)
                break
            except Exception as exc:
                last_exc = exc
                if db is not None:
                    try:
                        db.close()
                    except Exception:
                        pass
                    db = None
                if "already locked" not in str(exc).lower():
                    raise

        if db is None:
            raise RuntimeError(
                f"Could not open SurrealKV database at {self.db_path}: {last_exc}"
            ) from last_exc

        try:
            if not self._schema_initialized:
                db.query(
                    f"DEFINE TABLE IF NOT EXISTS {SURREAL_TABLE} SCHEMALESS; "
                    f"DEFINE INDEX IF NOT EXISTS idx_snapshot_captured_at "
                    f"ON TABLE {SURREAL_TABLE} FIELDS captured_at;"
                ).execute()
                self._schema_initialized = True
            yield db
        finally:
            try:
                db.close()
            except Exception:
                pass

    def _maybe_migrate_legacy_json(self) -> None:
        """One-time migration of legacy `*.json` snapshot files into a new SurrealKV store."""
        if self._migrated_legacy:
            return
        self._migrated_legacy = True
        if self.db_path == self.directory or self.db_path.exists() or not self.directory.exists():
            return

        legacy_files = sorted(self.directory.glob("*.json"))
        if not legacy_files:
            return

        snapshots: list[SystemSnapshot] = []
        for path in legacy_files:
            try:
                with path.open("r", encoding="utf-8") as fh:
                    raw = json.load(fh)
                if not isinstance(raw, dict):
                    continue
                snap = SystemSnapshot.from_dict(raw)
                if not snap.snapshot_id:
                    snap.snapshot_id = path.stem
                snapshots.append(snap)
            except (OSError, json.JSONDecodeError, ValueError):
                continue

        if not snapshots:
            return

        _, RecordID = _import_surrealdb()
        with self._connect() as db:
            for snap in snapshots:
                payload = self._snapshot_record_payload(snap, snap.snapshot_id)
                db.upsert(RecordID(SURREAL_TABLE, snap.snapshot_id), payload)

    @staticmethod
    def _snapshot_record_payload(snapshot: SystemSnapshot, snapshot_id: str) -> dict[str, Any]:
        payload = snapshot.to_dict()
        payload["snapshot_id"] = snapshot_id
        payload["process_count"] = len(snapshot.processes)
        return payload

    def save(self, snapshot: SystemSnapshot, snapshot_id: str | None = None) -> str:
        """Persist a snapshot record into the embedded SurrealKV database."""
        sid = _normalize_snapshot_id(snapshot_id or snapshot.snapshot_id)
        if not sid:
            raise ValueError("Snapshot must have a non-empty snapshot_id.")

        _, RecordID = _import_surrealdb()
        payload = self._snapshot_record_payload(snapshot, sid)
        with self._lock:
            self._maybe_migrate_legacy_json()
            with self._connect() as db:
                db.upsert(RecordID(SURREAL_TABLE, sid), payload)
        return sid

    def import_json_file(self, path: Path) -> str:
        """Import a JSON snapshot file from disk into the embedded SurrealKV database."""
        with path.open("r", encoding="utf-8") as fh:
            raw = json.load(fh)
        snap = SystemSnapshot.from_dict(raw)
        if not snap.snapshot_id:
            snap.snapshot_id = path.stem
        return self.save(snap)

    def load(self, ref: str | Path) -> SystemSnapshot:
        """Load a snapshot by ID from SurrealKV (or from a JSON file path if provided)."""
        if isinstance(ref, Path):
            if ref.is_file():
                with ref.open("r", encoding="utf-8") as fh:
                    raw = json.load(fh)
                return SystemSnapshot.from_dict(raw)
            sid = _normalize_snapshot_id(ref.stem)
        else:
            sid = _normalize_snapshot_id(ref)

        _, RecordID = _import_surrealdb()
        with self._lock:
            self._maybe_migrate_legacy_json()
            if not self.db_path.exists():
                raise KeyError(f"Snapshot '{sid}' not found in SurrealKV store.")
            with self._connect() as db:
                record = db.select(RecordID(SURREAL_TABLE, sid)).execute()

        if not isinstance(record, dict):
            raise KeyError(f"Snapshot '{sid}' not found in SurrealKV store.")
        return SystemSnapshot.from_dict(record)

    def delete(self, ref: str | Path) -> bool:
        """Remove a saved snapshot from SurrealKV (or delete a JSON file if a file Path is given)."""
        if isinstance(ref, Path) and ref.is_file():
            ref.unlink()
            return True

        sid = _normalize_snapshot_id(ref.stem if isinstance(ref, Path) else ref)
        _, RecordID = _import_surrealdb()
        with self._lock:
            self._maybe_migrate_legacy_json()
            if not self.db_path.exists():
                return False
            with self._connect() as db:
                deleted = db.delete(RecordID(SURREAL_TABLE, sid)).execute()
        return deleted is not None

    def list_snapshots(
        self,
        *,
        limit: int | None = None,
        label_filter: str = "",
    ) -> list[SnapshotSummary]:
        """List saved snapshots ordered newest-first via a SurrealQL projection query."""
        with self._lock:
            self._maybe_migrate_legacy_json()
            if not self.db_path.exists():
                return []

            params: dict[str, Any] = {}
            where_clause = ""
            cleaned_filter = label_filter.strip().lower()
            if cleaned_filter:
                where_clause = ' WHERE string::contains(string::lowercase(label ?? ""), $label_query)'
                params["label_query"] = cleaned_filter

            limit_clause = ""
            if limit is not None and limit > 0:
                limit_clause = " LIMIT $limit"
                params["limit"] = int(limit)

            sql = (
                "SELECT "
                "snapshot_id, "
                "captured_at, "
                "label, "
                "process_count, "
                "system.net_total_bytes_in AS net_total_in_bytes, "
                "system.net_total_bytes_out AS net_total_out_bytes, "
                "system.memory_percent AS memory_percent, "
                "system.cpu_total_percent AS cpu_percent "
                f"FROM {SURREAL_TABLE}"
                f"{where_clause} "
                "ORDER BY captured_at DESC, snapshot_id DESC"
                f"{limit_clause};"
            )
            with self._connect() as db:
                rows = _extract_query_rows(db.query(sql, params or None).execute())

        summaries: list[SnapshotSummary] = []
        for row in rows:
            sid = str(row.get("snapshot_id") or "")
            if not sid:
                continue
            summaries.append(
                SnapshotSummary(
                    snapshot_id=sid,
                    captured_at=str(row.get("captured_at") or ""),
                    label=str(row.get("label") or ""),
                    process_count=int(row.get("process_count") or 0),
                    net_total_in_bytes=int(row.get("net_total_in_bytes") or 0),
                    net_total_out_bytes=int(row.get("net_total_out_bytes") or 0),
                    memory_percent=float(row.get("memory_percent") or 0.0),
                    cpu_percent=float(row.get("cpu_percent") or 0.0),
                    path=self.db_path,
                )
            )
        return summaries

    def compare(self, baseline_id: str, target_id: str) -> SnapshotDiff:
        """Fetch two snapshots from SurrealKV in a single query and return their diff."""
        base_sid = _normalize_snapshot_id(baseline_id)
        targ_sid = _normalize_snapshot_id(target_id)

        with self._lock:
            self._maybe_migrate_legacy_json()
            if not self.db_path.exists():
                raise KeyError(
                    f"Cannot compare '{base_sid}' → '{targ_sid}': SurrealKV store does not exist yet."
                )
            sql = (
                f'SELECT * FROM [type::record("{SURREAL_TABLE}", $baseline), '
                f'type::record("{SURREAL_TABLE}", $target)];'
            )
            with self._connect() as db:
                rows = _extract_query_rows(
                    db.query(sql, {"baseline": base_sid, "target": targ_sid}).execute()
                )

        by_id: dict[str, dict[str, Any]] = {}
        for row in rows:
            sid = str(row.get("snapshot_id") or "")
            if sid:
                by_id[sid] = row

        if base_sid not in by_id:
            raise KeyError(f"Baseline snapshot '{base_sid}' not found in SurrealKV store.")
        if targ_sid not in by_id:
            raise KeyError(f"Target snapshot '{targ_sid}' not found in SurrealKV store.")

        baseline = SystemSnapshot.from_dict(by_id[base_sid])
        target = SystemSnapshot.from_dict(by_id[targ_sid])
        return compare_snapshots(baseline, target)


def export_snapshot_json(snapshot: SystemSnapshot, path: Path) -> Path:
    """Export a snapshot to any user-selected JSON path."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as fh:
        json.dump(snapshot.to_dict(), fh, indent=2)
    return path


def export_snapshot_csv(snapshot: SystemSnapshot, path: Path) -> Path:
    """Export all processes and incoming/outgoing data in a snapshot to CSV."""
    path.parent.mkdir(parents=True, exist_ok=True)
    headers = [
        "pid",
        "ppid",
        "name",
        "user",
        "state",
        "cpu_percent",
        "cpu_time_seconds",
        "memory_bytes",
        "memory_percent",
        "threads",
        "open_files",
        "net_bytes_in",
        "net_bytes_out",
        "net_in_rate_bps",
        "net_out_rate_bps",
        "net_connections_count",
        "disk_bytes_read",
        "disk_bytes_written",
        "disk_read_rate_bps",
        "disk_write_rate_bps",
        "executable_path",
        "command",
    ]
    with path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(headers)
        for p in sorted(
            snapshot.processes,
            key=lambda x: (x.net_bytes_in + x.net_bytes_out, x.effective_memory_bytes),
            reverse=True,
        ):
            writer.writerow(
                [
                    p.pid,
                    p.ppid,
                    p.name,
                    p.user,
                    p.state,
                    f"{p.cpu_percent:.2f}",
                    f"{p.cpu_time_seconds:.2f}",
                    p.effective_memory_bytes,
                    f"{p.memory_percent:.2f}",
                    p.threads,
                    p.open_files,
                    p.net_bytes_in,
                    p.net_bytes_out,
                    f"{p.net_in_rate_bps:.2f}",
                    f"{p.net_out_rate_bps:.2f}",
                    p.net_connections_count,
                    p.disk_bytes_read,
                    p.disk_bytes_written,
                    f"{p.disk_read_rate_bps:.2f}",
                    f"{p.disk_write_rate_bps:.2f}",
                    p.executable_path,
                    p.command,
                ]
            )
    return path


def export_snapshot_markdown(snapshot: SystemSnapshot, path: Path) -> Path:
    """Export a clean Markdown summary report of the snapshot."""
    path.parent.mkdir(parents=True, exist_ok=True)
    sys_m = snapshot.system
    lines = [
        f"# mac-keeper Snapshot Report (`{snapshot.snapshot_id}`)",
        "",
        f"- **Captured At**: {snapshot.captured_at}",
        f"- **Label**: {snapshot.label or '(none)'}",
        f"- **Host**: {sys_m.hostname} (macOS {sys_m.macos_version}, {sys_m.cpu_model}, {sys_m.cpu_cores} cores)",
        f"- **CPU**: {format_percent(sys_m.cpu_total_percent)} (User {format_percent(sys_m.cpu_user_percent)}, System {format_percent(sys_m.cpu_system_percent)})",
        f"- **Memory**: {format_bytes(sys_m.memory_used_bytes)} / {format_bytes(sys_m.memory_total_bytes)} ({format_percent(sys_m.memory_percent)})",
        f"- **Network**: In {format_rate(sys_m.net_in_rate_bps)} (Total {format_bytes(sys_m.net_total_bytes_in)}) | Out {format_rate(sys_m.net_out_rate_bps)} (Total {format_bytes(sys_m.net_total_bytes_out)})",
        f"- **Processes**: {len(snapshot.processes)} ({sys_m.thread_count} threads)",
        "",
        "## Top Processes by Network In/Out",
        "",
        "| PID | Process | User | Net In | Net Out | In Rate | Out Rate | Memory | CPU % |",
        "|---:|---|---|---:|---:|---:|---:|---:|---:|",
    ]
    top_net = sorted(
        snapshot.processes,
        key=lambda p: (p.net_bytes_in + p.net_bytes_out, p.net_in_rate_bps + p.net_out_rate_bps),
        reverse=True,
    )[:25]
    for p in top_net:
        lines.append(
            f"| {p.pid} | {p.name} | {p.user} | {format_bytes(p.net_bytes_in)} | "
            f"{format_bytes(p.net_bytes_out)} | {format_rate(p.net_in_rate_bps)} | "
            f"{format_rate(p.net_out_rate_bps)} | {format_bytes(p.effective_memory_bytes)} | "
            f"{format_percent(p.cpu_percent)} |"
        )

    lines.extend(
        [
            "",
            "## Top Processes by Memory",
            "",
            "| PID | Process | User | Memory | CPU % | CPU Time | Disk Read | Disk Write |",
            "|---:|---|---|---:|---:|---:|---:|---:|",
        ]
    )
    top_mem = sorted(
        snapshot.processes,
        key=lambda p: p.effective_memory_bytes,
        reverse=True,
    )[:25]
    for p in top_mem:
        lines.append(
            f"| {p.pid} | {p.name} | {p.user} | {format_bytes(p.effective_memory_bytes)} | "
            f"{format_percent(p.cpu_percent)} | {format_cpu_time(p.cpu_time_seconds)} | "
            f"{format_bytes(p.disk_bytes_read)} | {format_bytes(p.disk_bytes_written)} |"
        )

    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def compare_snapshots(baseline: SystemSnapshot, target: SystemSnapshot) -> SnapshotDiff:
    """Compute a diff between an earlier baseline snapshot and a later target snapshot."""
    base_map = {p.pid: p for p in baseline.processes}
    targ_map = {p.pid: p for p in target.processes}

    deltas: list[ProcessDelta] = []
    started = 0
    exited = 0
    persisted = 0
    total_net_in = 0
    total_net_out = 0
    total_mem_delta = 0

    all_pids = set(base_map.keys()) | set(targ_map.keys())
    for pid in all_pids:
        b = base_map.get(pid)
        t = targ_map.get(pid)

        if b is None and t is not None:
            started += 1
            mem_after = t.effective_memory_bytes
            total_net_in += t.net_bytes_in
            total_net_out += t.net_bytes_out
            total_mem_delta += mem_after
            deltas.append(
                ProcessDelta(
                    pid=pid,
                    name=t.name,
                    user=t.user,
                    status="new",
                    cpu_delta=t.cpu_percent,
                    memory_delta_bytes=mem_after,
                    net_in_delta_bytes=t.net_bytes_in,
                    net_out_delta_bytes=t.net_bytes_out,
                    disk_read_delta_bytes=t.disk_bytes_read,
                    disk_write_delta_bytes=t.disk_bytes_written,
                    before_memory_bytes=0,
                    after_memory_bytes=mem_after,
                    before_net_in_bytes=0,
                    after_net_in_bytes=t.net_bytes_in,
                    before_net_out_bytes=0,
                    after_net_out_bytes=t.net_bytes_out,
                )
            )
        elif b is not None and t is None:
            exited += 1
            mem_before = b.effective_memory_bytes
            total_mem_delta -= mem_before
            deltas.append(
                ProcessDelta(
                    pid=pid,
                    name=b.name,
                    user=b.user,
                    status="exited",
                    cpu_delta=-b.cpu_percent,
                    memory_delta_bytes=-mem_before,
                    net_in_delta_bytes=0,
                    net_out_delta_bytes=0,
                    disk_read_delta_bytes=0,
                    disk_write_delta_bytes=0,
                    before_memory_bytes=mem_before,
                    after_memory_bytes=0,
                    before_net_in_bytes=b.net_bytes_in,
                    after_net_in_bytes=0,
                    before_net_out_bytes=b.net_bytes_out,
                    after_net_out_bytes=0,
                )
            )
        elif b is not None and t is not None:
            persisted += 1
            mem_before = b.effective_memory_bytes
            mem_after = t.effective_memory_bytes
            mem_delta = mem_after - mem_before
            net_in_delta = max(0, t.net_bytes_in - b.net_bytes_in)
            net_out_delta = max(0, t.net_bytes_out - b.net_bytes_out)
            disk_r_delta = max(0, t.disk_bytes_read - b.disk_bytes_read)
            disk_w_delta = max(0, t.disk_bytes_written - b.disk_bytes_written)

            total_net_in += net_in_delta
            total_net_out += net_out_delta
            total_mem_delta += mem_delta
            deltas.append(
                ProcessDelta(
                    pid=pid,
                    name=t.name or b.name,
                    user=t.user or b.user,
                    status="running",
                    cpu_delta=t.cpu_percent - b.cpu_percent,
                    memory_delta_bytes=mem_delta,
                    net_in_delta_bytes=net_in_delta,
                    net_out_delta_bytes=net_out_delta,
                    disk_read_delta_bytes=disk_r_delta,
                    disk_write_delta_bytes=disk_w_delta,
                    before_memory_bytes=mem_before,
                    after_memory_bytes=mem_after,
                    before_net_in_bytes=b.net_bytes_in,
                    after_net_in_bytes=t.net_bytes_in,
                    before_net_out_bytes=b.net_bytes_out,
                    after_net_out_bytes=t.net_bytes_out,
                )
            )

    deltas.sort(
        key=lambda d: (
            d.net_in_delta_bytes + d.net_out_delta_bytes,
            abs(d.memory_delta_bytes),
            d.status != "running",
        ),
        reverse=True,
    )

    return SnapshotDiff(
        baseline_id=baseline.snapshot_id,
        baseline_time=baseline.captured_at,
        target_id=target.snapshot_id,
        target_time=target.captured_at,
        started_count=started,
        exited_count=exited,
        persisted_count=persisted,
        total_net_in_delta_bytes=total_net_in,
        total_net_out_delta_bytes=total_net_out,
        total_memory_delta_bytes=total_mem_delta,
        deltas=deltas,
    )
