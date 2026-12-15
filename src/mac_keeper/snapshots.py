"""Snapshot persistence (embedded SurrealDB + SurrealKV), policy tables, export, and diffing."""

from __future__ import annotations

from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
import csv
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import threading
import time
from typing import Any

try:
    import pwd
except ImportError:  # Non-POSIX platforms
    pwd = None  # type: ignore[assignment]

from mac_keeper.anomalies import evaluate_process_policy
from mac_keeper.formatting import format_bytes, format_cpu_time, format_percent, format_rate
from mac_keeper.models import (
    ProcessDelta,
    ProcessRule,
    SecurityAnomaly,
    SnapshotDiff,
    SystemSnapshot,
)

DEFAULT_SNAPSHOT_DIR = Path.home() / ".mac-keeper" / "snapshots"
SURREAL_SUBDIR = "surrealkv"
SURREAL_NAMESPACE = "mac_keeper"
SURREAL_DATABASE = "snapshots"
SURREAL_TABLE = "snapshot"
SURREAL_WHITELIST_TABLE = "process_whitelist"
SURREAL_BLACKLIST_TABLE = "process_blacklist"
VALID_LIST_TYPES = frozenset({"whitelist", "blacklist"})
VALID_MATCH_TYPES = frozenset({"name", "path", "command", "glob"})
_SURREALKV_MARKERS = ("manifest", "wal", "sstables", "LOCK")


def resolve_default_snapshot_dir(
    *,
    env: Mapping[str, str] | None = None,
    euid: int | None = None,
    getpwnam: Callable[[str], Any] | None = None,
) -> Path:
    """Resolve the default snapshot directory, preserving the invoking user's home under `sudo`."""
    environ = env if env is not None else os.environ
    effective_uid = (
        euid if euid is not None else (os.geteuid() if hasattr(os, "geteuid") else -1)
    )
    sudo_user = (environ.get("SUDO_USER") or "").strip()
    if effective_uid == 0 and sudo_user and sudo_user != "root":
        lookup = getpwnam if getpwnam is not None else (pwd.getpwnam if pwd is not None else None)
        if lookup is not None:
            try:
                pw_entry = lookup(sudo_user)
                pw_dir = getattr(pw_entry, "pw_dir", "")
                if pw_dir:
                    return Path(pw_dir) / ".mac-keeper" / "snapshots"
            except KeyError:
                pass
    return DEFAULT_SNAPSHOT_DIR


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


def _table_for_list_type(list_type: str) -> str:
    lt = list_type.strip().lower()
    if lt == "whitelist":
        return SURREAL_WHITELIST_TABLE
    if lt == "blacklist":
        return SURREAL_BLACKLIST_TABLE
    raise ValueError(f"Unsupported list_type '{list_type}'. Must be 'whitelist' or 'blacklist'.")


def _normalize_rule_id(ref: str, table: str) -> str:
    cleaned = ref.strip()
    prefix = f"{table}:"
    if cleaned.startswith(prefix):
        cleaned = cleaned[len(prefix) :]
    return cleaned


def _make_rule_id(match_type: str, pattern: str) -> str:
    digest = hashlib.sha1(f"{match_type.lower()}:{pattern.strip().lower()}".encode("utf-8")).hexdigest()[:16]
    return f"r_{digest}"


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
    anomaly_count: int = 0
    blacklisted_count: int = 0


class SnapshotStore:
    """Manages snapshots and process whitelist/blacklist rules in embedded SurrealKV."""

    def __init__(
        self,
        directory: Path | None = None,
        *,
        namespace: str = SURREAL_NAMESPACE,
        database: str = SURREAL_DATABASE,
    ) -> None:
        self.directory = Path(directory) if directory is not None else resolve_default_snapshot_dir()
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

    def _restore_sudo_ownership(self) -> None:
        """When running under `sudo`, restore SurrealKV directory ownership to `SUDO_UID:SUDO_GID`."""
        if not hasattr(os, "geteuid") or os.geteuid() != 0:
            return
        uid_str = os.environ.get("SUDO_UID", "").strip()
        gid_str = os.environ.get("SUDO_GID", "").strip()
        if not (uid_str.isdigit() and gid_str.isdigit()):
            return
        sudo_uid, sudo_gid = int(uid_str), int(gid_str)
        if sudo_uid <= 0:
            return

        targets = [self.directory, self.db_path]
        for target in targets:
            if not target.exists():
                continue
            try:
                st = target.stat()
                if st.st_uid == 0:
                    os.chown(target, sudo_uid, sudo_gid)
            except OSError:
                pass

        if self.db_path.is_dir():
            for root_dir, dirnames, filenames in os.walk(self.db_path):
                for entry in (*dirnames, *filenames):
                    full = Path(root_dir) / entry
                    try:
                        if full.stat().st_uid == 0:
                            os.chown(full, sudo_uid, sudo_gid)
                    except OSError:
                        pass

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
                    f"ON TABLE {SURREAL_TABLE} FIELDS captured_at; "
                    f"DEFINE TABLE IF NOT EXISTS {SURREAL_WHITELIST_TABLE} SCHEMALESS; "
                    f"DEFINE INDEX IF NOT EXISTS idx_whitelist_pattern "
                    f"ON TABLE {SURREAL_WHITELIST_TABLE} FIELDS pattern; "
                    f"DEFINE TABLE IF NOT EXISTS {SURREAL_BLACKLIST_TABLE} SCHEMALESS; "
                    f"DEFINE INDEX IF NOT EXISTS idx_blacklist_pattern "
                    f"ON TABLE {SURREAL_BLACKLIST_TABLE} FIELDS pattern;"
                ).execute()
                self._schema_initialized = True
            yield db
        finally:
            try:
                db.close()
            except Exception:
                pass
            self._restore_sudo_ownership()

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
                "system.cpu_total_percent AS cpu_percent, "
                "(system.anomaly_count ?? 0) AS anomaly_count, "
                "(system.blacklisted_count ?? 0) AS blacklisted_count "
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
                    anomaly_count=int(row.get("anomaly_count") or 0),
                    blacklisted_count=int(row.get("blacklisted_count") or 0),
                )
            )
        return summaries

    # ------------------------------------------------------------------
    # SurrealDB Process Whitelist & Blacklist Tables
    # ------------------------------------------------------------------

    @staticmethod
    def _query_rules_on_db(db: Any, list_type: str) -> list[ProcessRule]:
        table = _table_for_list_type(list_type)
        rows = _extract_query_rows(
            db.query(f"SELECT * FROM {table} ORDER BY created_at DESC, rule_id ASC;").execute()
        )
        rules: list[ProcessRule] = []
        for row in rows:
            rule = ProcessRule.from_dict(row)
            if not rule.list_type:
                rule.list_type = list_type
            if rule.pattern:
                rules.append(rule)
        return rules

    def add_process_rule(
        self,
        list_type: str,
        pattern: str,
        *,
        match_type: str = "name",
        note: str = "",
        rule_id: str | None = None,
    ) -> ProcessRule:
        """Insert or update a rule in `process_whitelist` or `process_blacklist`."""
        lt = list_type.strip().lower()
        table = _table_for_list_type(lt)
        mt = match_type.strip().lower()
        if mt not in VALID_MATCH_TYPES:
            raise ValueError(
                f"Unsupported match_type '{match_type}'. Choose from: {', '.join(sorted(VALID_MATCH_TYPES))}."
            )
        cleaned_pattern = pattern.strip()
        if not cleaned_pattern:
            raise ValueError("Process rule pattern must not be empty.")

        rid = _normalize_rule_id(rule_id, table) if rule_id else _make_rule_id(mt, cleaned_pattern)
        now_iso = datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")
        rule = ProcessRule(
            rule_id=rid,
            list_type=lt,
            pattern=cleaned_pattern,
            match_type=mt,
            note=note.strip(),
            created_at=now_iso,
        )

        _, RecordID = _import_surrealdb()
        with self._lock:
            with self._connect() as db:
                db.upsert(RecordID(table, rid), rule.to_dict())
        return rule

    def remove_process_rule(self, list_type: str, rule_id: str) -> bool:
        """Delete a rule from `process_whitelist` or `process_blacklist` by ID."""
        table = _table_for_list_type(list_type)
        rid = _normalize_rule_id(rule_id, table)
        if not rid:
            return False

        _, RecordID = _import_surrealdb()
        with self._lock:
            if not self.db_path.exists():
                return False
            with self._connect() as db:
                deleted = db.delete(RecordID(table, rid)).execute()
        return deleted is not None

    def list_process_rules(self, list_type: str | None = None) -> list[ProcessRule]:
        """List saved rules from `process_whitelist`, `process_blacklist`, or both."""
        with self._lock:
            if not self.db_path.exists():
                return []
            with self._connect() as db:
                if list_type is not None:
                    return self._query_rules_on_db(db, list_type)
                bl = self._query_rules_on_db(db, "blacklist")
                wl = self._query_rules_on_db(db, "whitelist")
                return bl + wl

    def get_policy_lists(self) -> tuple[list[ProcessRule], list[ProcessRule]]:
        """Load `(whitelist, blacklist)` from SurrealKV in a single connection."""
        with self._lock:
            if not self.db_path.exists():
                return [], []
            with self._connect() as db:
                wl = self._query_rules_on_db(db, "whitelist")
                bl = self._query_rules_on_db(db, "blacklist")
                return wl, bl

    def seed_whitelist_from_snapshot(
        self,
        snapshot_id: str,
        *,
        match_type: str = "path",
        note: str = "",
    ) -> int:
        """Populate `process_whitelist` idempotently from all processes in a saved snapshot."""
        snap = self.load(snapshot_id)
        mt = match_type.strip().lower()
        if mt not in VALID_MATCH_TYPES:
            raise ValueError(f"Unsupported match_type '{match_type}'.")

        now_iso = datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")
        rule_note = note.strip() or f"Seeded from {snap.snapshot_id}"
        rules_by_id: dict[str, ProcessRule] = {}

        for proc in snap.processes:
            if mt == "path" and proc.executable_path:
                eff_mt = "path"
                pat = proc.executable_path.strip()
            elif mt == "command" and proc.command:
                eff_mt = "command"
                pat = proc.command.strip()
            else:
                eff_mt = "name"
                pat = (proc.name or "").strip()
            if not pat:
                continue
            rid = _make_rule_id(eff_mt, pat)
            if rid not in rules_by_id:
                rules_by_id[rid] = ProcessRule(
                    rule_id=rid,
                    list_type="whitelist",
                    pattern=pat,
                    match_type=eff_mt,
                    note=rule_note,
                    created_at=now_iso,
                )

        if not rules_by_id:
            return 0

        _, RecordID = _import_surrealdb()
        with self._lock:
            with self._connect() as db:
                for rid, rule in rules_by_id.items():
                    db.upsert(RecordID(SURREAL_WHITELIST_TABLE, rid), rule.to_dict())
        return len(rules_by_id)

    # ------------------------------------------------------------------
    # Snapshot-vs-Snapshot and Snapshot-vs-Live Comparisons
    # ------------------------------------------------------------------

    def compare(
        self,
        baseline_id: str,
        target_id: str,
        *,
        validate_policy: bool = True,
    ) -> SnapshotDiff:
        """Fetch two snapshots (and policy lists) from SurrealKV and return their validated diff."""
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
                whitelist = self._query_rules_on_db(db, "whitelist") if validate_policy else []
                blacklist = self._query_rules_on_db(db, "blacklist") if validate_policy else []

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
        return compare_snapshots(
            baseline,
            target,
            whitelist=whitelist,
            blacklist=blacklist,
            is_live_comparison=False,
        )

    def compare_against_live(
        self,
        baseline_id: str,
        live_snapshot: SystemSnapshot,
        *,
        validate_policy: bool = True,
    ) -> SnapshotDiff:
        """Compare a saved baseline snapshot against a live snapshot, validated by policy tables."""
        base_sid = _normalize_snapshot_id(baseline_id)
        _, RecordID = _import_surrealdb()

        with self._lock:
            self._maybe_migrate_legacy_json()
            if not self.db_path.exists():
                raise KeyError(
                    f"Cannot compare '{base_sid}' → LIVE: SurrealKV store does not exist yet."
                )
            with self._connect() as db:
                record = db.select(RecordID(SURREAL_TABLE, base_sid)).execute()
                whitelist = self._query_rules_on_db(db, "whitelist") if validate_policy else []
                blacklist = self._query_rules_on_db(db, "blacklist") if validate_policy else []

        if not isinstance(record, dict):
            raise KeyError(f"Baseline snapshot '{base_sid}' not found in SurrealKV store.")

        baseline = SystemSnapshot.from_dict(record)
        return compare_snapshots(
            baseline,
            live_snapshot,
            whitelist=whitelist,
            blacklist=blacklist,
            is_live_comparison=True,
        )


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
        "visibility",
        "sources",
        "policy_status",
        "anomaly_codes",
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
                    p.visibility,
                    ",".join(p.sources),
                    p.policy_status,
                    ",".join(p.anomaly_codes),
                    p.executable_path,
                    p.command,
                ]
            )
    return path


def export_snapshot_markdown(snapshot: SystemSnapshot, path: Path) -> Path:
    """Export a clean Markdown summary report of the snapshot."""
    path.parent.mkdir(parents=True, exist_ok=True)
    sys_m = snapshot.system
    priv_txt = "Root (sudo)" if sys_m.is_root else f"Non-root ({sys_m.limited_visibility_count} limited-visibility processes)"
    lines = [
        f"# mac-keeper Snapshot Report (`{snapshot.snapshot_id}`)",
        "",
        f"- **Captured At**: {snapshot.captured_at}",
        f"- **Label**: {snapshot.label or '(none)'}",
        f"- **Host**: {sys_m.hostname} (macOS {sys_m.macos_version}, {sys_m.cpu_model}, {sys_m.cpu_cores} cores)",
        f"- **Privilege & Visibility**: {priv_txt} | Ephemeral Watcher: `{sys_m.ephemeral_watcher_mode}`",
        f"- **Policy Summary**: Whitelisted {sys_m.whitelisted_count} | Blacklisted {sys_m.blacklisted_count} | Unlisted {sys_m.unlisted_count} | Anomalies {len(snapshot.anomalies)}",
        f"- **CPU**: {format_percent(sys_m.cpu_total_percent)} (User {format_percent(sys_m.cpu_user_percent)}, System {format_percent(sys_m.cpu_system_percent)})",
        f"- **Memory**: {format_bytes(sys_m.memory_used_bytes)} / {format_bytes(sys_m.memory_total_bytes)} ({format_percent(sys_m.memory_percent)})",
        f"- **Network**: In {format_rate(sys_m.net_in_rate_bps)} (Total {format_bytes(sys_m.net_total_bytes_in)}) | Out {format_rate(sys_m.net_out_rate_bps)} (Total {format_bytes(sys_m.net_total_bytes_out)})",
        f"- **Processes**: {len(snapshot.processes)} ({sys_m.thread_count} threads)",
    ]

    if snapshot.anomalies:
        lines.extend(
            [
                "",
                "## Security & Visibility Anomalies",
                "",
                "| Severity | Code | PID | Process | Detail |",
                "|---|---|---:|---|---|",
            ]
        )
        for a in snapshot.anomalies:
            pid_txt = str(a.pid) if a.pid is not None else "-"
            lines.append(
                f"| {a.severity.upper()} | `{a.code}` | {pid_txt} | {a.process_name or '-'} | {a.detail} |"
            )

    if snapshot.ephemeral_processes:
        lines.extend(
            [
                "",
                "## Ephemeral Processes Captured",
                "",
                "| PID | PPID | Process | User | Duration | Source | Executable Path |",
                "|---:|---:|---|---|---:|---|---|",
            ]
        )
        for e in snapshot.ephemeral_processes[:50]:
            lines.append(
                f"| {e.pid} | {e.ppid} | {e.name} | {e.user or '-'} | {e.duration_seconds:.2f}s | "
                f"`{e.source}` | {e.executable_path or '-'} |"
            )

    lines.extend(
        [
            "",
            "## Top Processes by Network In/Out",
            "",
            "| PID | Process | User | Policy | Net In | Net Out | In Rate | Out Rate | Memory | CPU % |",
            "|---:|---|---|---|---:|---:|---:|---:|---:|---:|",
        ]
    )
    top_net = sorted(
        snapshot.processes,
        key=lambda p: (p.net_bytes_in + p.net_bytes_out, p.net_in_rate_bps + p.net_out_rate_bps),
        reverse=True,
    )[:25]
    for p in top_net:
        lines.append(
            f"| {p.pid} | {p.name} | {p.user} | {p.policy_status} | {format_bytes(p.net_bytes_in)} | "
            f"{format_bytes(p.net_bytes_out)} | {format_rate(p.net_in_rate_bps)} | "
            f"{format_rate(p.net_out_rate_bps)} | {format_bytes(p.effective_memory_bytes)} | "
            f"{format_percent(p.cpu_percent)} |"
        )

    lines.extend(
        [
            "",
            "## Top Processes by Memory",
            "",
            "| PID | Process | User | Policy | Memory | CPU % | CPU Time | Disk Read | Disk Write |",
            "|---:|---|---|---|---:|---:|---:|---:|---:|",
        ]
    )
    top_mem = sorted(
        snapshot.processes,
        key=lambda p: p.effective_memory_bytes,
        reverse=True,
    )[:25]
    for p in top_mem:
        lines.append(
            f"| {p.pid} | {p.name} | {p.user} | {p.policy_status} | {format_bytes(p.effective_memory_bytes)} | "
            f"{format_percent(p.cpu_percent)} | {format_cpu_time(p.cpu_time_seconds)} | "
            f"{format_bytes(p.disk_bytes_read)} | {format_bytes(p.disk_bytes_written)} |"
        )

    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def compare_snapshots(
    baseline: SystemSnapshot,
    target: SystemSnapshot,
    *,
    whitelist: Sequence[ProcessRule] | None = None,
    blacklist: Sequence[ProcessRule] | None = None,
    is_live_comparison: bool = False,
) -> SnapshotDiff:
    """Compute a diff between an earlier baseline snapshot and a target (or live) snapshot,
    validating every process against optional whitelist & blacklist rules."""
    wl = list(whitelist) if whitelist else []
    bl = list(blacklist) if blacklist else []
    has_policy = bool(wl or bl)
    has_whitelist = bool(wl)

    base_map = {p.pid: p for p in baseline.processes}
    targ_map = {p.pid: p for p in target.processes}

    deltas: list[ProcessDelta] = []
    policy_violations: list[SecurityAnomaly] = []
    started = 0
    exited = 0
    persisted = 0
    total_net_in = 0
    total_net_out = 0
    total_mem_delta = 0
    whitelisted_count = 0
    blacklisted_count = 0
    unlisted_count = 0
    new_unlisted_count = 0

    all_pids = set(base_map.keys()) | set(targ_map.keys())
    for pid in all_pids:
        b = base_map.get(pid)
        t = targ_map.get(pid)
        ref_proc = t if t is not None else b
        assert ref_proc is not None

        if has_policy:
            policy_status, matched_rule = evaluate_process_policy(
                ref_proc.name, ref_proc.executable_path, ref_proc.command, wl, bl
            )
            policy_rule = matched_rule.pattern if matched_rule is not None else ""
        else:
            policy_status = ref_proc.policy_status or "unlisted"
            policy_rule = ref_proc.policy_rule
            matched_rule = None

        anomaly_codes = list(ref_proc.anomaly_codes)

        if t is not None:
            if policy_status == "whitelisted":
                whitelisted_count += 1
            elif policy_status == "blacklisted":
                blacklisted_count += 1
                if "blacklisted_process" not in anomaly_codes:
                    anomaly_codes.append("blacklisted_process")
                note = f" ({matched_rule.note})" if matched_rule and matched_rule.note else ""
                policy_violations.append(
                    SecurityAnomaly(
                        code="blacklisted_process",
                        severity="high",
                        title=f"Blacklisted process in {'live state' if is_live_comparison else 'target snapshot'}: {t.name}",
                        detail=(
                            f"PID {pid} ({t.user or 'unknown'}) matched blacklist rule "
                            f"'{policy_rule}'{note} (status: {'new' if b is None else 'running'})."
                        ),
                        pid=pid,
                        process_name=t.name,
                        detected_at=target.captured_at,
                    )
                )
            else:
                unlisted_count += 1

        if b is None and t is not None:
            started += 1
            if policy_status == "unlisted":
                new_unlisted_count += 1
                if has_whitelist:
                    if "unlisted_new_process" not in anomaly_codes:
                        anomaly_codes.append("unlisted_new_process")
                    policy_violations.append(
                        SecurityAnomaly(
                            code="unlisted_new_process",
                            severity="warning",
                            title=f"New unlisted process not in whitelist: {t.name}",
                            detail=(
                                f"PID {pid} ({t.user or 'unknown'}) appeared since baseline '{baseline.snapshot_id}' "
                                f"and is not in process_whitelist (path: {t.executable_path or 'unavailable'})."
                            ),
                            pid=pid,
                            process_name=t.name,
                            detected_at=target.captured_at,
                        )
                    )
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
                    executable_path=t.executable_path,
                    command=t.command,
                    policy_status=policy_status,
                    policy_rule=policy_rule,
                    anomaly_codes=anomaly_codes,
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
                    executable_path=b.executable_path,
                    command=b.command,
                    policy_status=policy_status,
                    policy_rule=policy_rule,
                    anomaly_codes=anomaly_codes,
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
                    executable_path=t.executable_path or b.executable_path,
                    command=t.command or b.command,
                    policy_status=policy_status,
                    policy_rule=policy_rule,
                    anomaly_codes=anomaly_codes,
                )
            )

    deltas.sort(
        key=lambda d: (
            d.policy_status == "blacklisted",
            d.status == "new" and d.policy_status == "unlisted" and has_whitelist,
            d.net_in_delta_bytes + d.net_out_delta_bytes,
            abs(d.memory_delta_bytes),
            d.status != "running",
        ),
        reverse=True,
    )
    severity_rank = {"high": 0, "warning": 1, "info": 2}
    policy_violations.sort(key=lambda a: (severity_rank.get(a.severity, 3), a.pid or 0))

    return SnapshotDiff(
        baseline_id=baseline.snapshot_id,
        baseline_time=baseline.captured_at,
        target_id="LIVE" if is_live_comparison else target.snapshot_id,
        target_time=target.captured_at,
        started_count=started,
        exited_count=exited,
        persisted_count=persisted,
        total_net_in_delta_bytes=total_net_in,
        total_net_out_delta_bytes=total_net_out,
        total_memory_delta_bytes=total_mem_delta,
        deltas=deltas,
        is_live_comparison=is_live_comparison,
        whitelisted_count=whitelisted_count,
        blacklisted_count=blacklisted_count,
        unlisted_count=unlisted_count,
        new_unlisted_count=new_unlisted_count,
        policy_violations=policy_violations,
    )
