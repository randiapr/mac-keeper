"""Snapshots management tab and two-snapshot Diff comparison window."""

from __future__ import annotations

from pathlib import Path
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from typing import Callable

from mac_keeper.formatting import format_bytes, format_percent
from mac_keeper.models import SnapshotDiff, SystemSnapshot
from mac_keeper.snapshots import (
    SnapshotStore,
    SnapshotSummary,
    export_snapshot_csv,
    export_snapshot_json,
    export_snapshot_markdown,
)
from mac_keeper.ui.theme import COLORS, FONT_FAMILY, MONO_FAMILY
from mac_keeper.ui.widgets import ColumnSpec, SortableTable


class SnapshotDiffWindow(tk.Toplevel):
    """Window displaying process & incoming/outgoing data deltas between two snapshots."""

    def __init__(self, parent: tk.Misc, diff: SnapshotDiff) -> None:
        super().__init__(parent)
        self._diff = diff
        self.title(f"Snapshot Diff — {diff.baseline_id} → {diff.target_id}")
        self.geometry("1020x600")
        self.minsize(780, 460)
        self.configure(bg=COLORS["bg"])
        self._filter_var = tk.StringVar(value="All")
        self._search_var = tk.StringVar(value="")
        self._build_ui()
        self._apply_filter()

    def _build_ui(self) -> None:
        header = tk.Frame(self, bg=COLORS["surface"], padx=14, pady=10)
        header.pack(fill=tk.X)

        tk.Label(
            header,
            text=f"Baseline: {self._diff.baseline_id} ({self._diff.baseline_time})   →   Target: {self._diff.target_id} ({self._diff.target_time})",
            bg=COLORS["surface"],
            fg=COLORS["text"],
            font=(FONT_FAMILY, 11, "bold"),
            anchor="w",
        ).pack(fill=tk.X)

        summary = (
            f"New: +{self._diff.started_count}   |   "
            f"Exited: -{self._diff.exited_count}   |   "
            f"Persisted: {self._diff.persisted_count}   |   "
            f"Δ Net In: {format_bytes(self._diff.total_net_in_delta_bytes, signed=True)}   |   "
            f"Δ Net Out: {format_bytes(self._diff.total_net_out_delta_bytes, signed=True)}   |   "
            f"Δ Memory: {format_bytes(self._diff.total_memory_delta_bytes, signed=True)}"
        )
        tk.Label(
            header,
            text=summary,
            bg=COLORS["surface"],
            fg=COLORS["green"],
            font=(MONO_FAMILY, 10),
            anchor="w",
        ).pack(fill=tk.X, pady=(4, 0))

        bar = tk.Frame(self, bg=COLORS["bg"], padx=12, pady=8)
        bar.pack(fill=tk.X)

        tk.Label(bar, text="Filter:", bg=COLORS["bg"], fg=COLORS["text_muted"]).pack(side=tk.LEFT)
        combo = ttk.Combobox(
            bar,
            textvariable=self._filter_var,
            values=("All", "Network Activity", "New Processes", "Exited Processes", "Memory Growth"),
            state="readonly",
            width=18,
        )
        combo.pack(side=tk.LEFT, padx=(6, 14))
        combo.bind("<<ComboboxSelected>>", lambda _e: self._apply_filter())

        tk.Label(bar, text="Search:", bg=COLORS["bg"], fg=COLORS["text_muted"]).pack(side=tk.LEFT)
        entry = ttk.Entry(bar, textvariable=self._search_var, width=28)
        entry.pack(side=tk.LEFT, padx=(6, 0))
        self._search_var.trace_add("write", lambda *_: self._apply_filter())

        self._table = SortableTable(
            self,
            columns=[
                ColumnSpec("status", "Status", 80, anchor="w"),
                ColumnSpec("pid", "PID", 70, anchor="e"),
                ColumnSpec("name", "Process Name", 210, anchor="w", stretch=True),
                ColumnSpec("user", "User", 110, anchor="w"),
                ColumnSpec("net_in", "Δ Net In", 105, anchor="e"),
                ColumnSpec("net_out", "Δ Net Out", 105, anchor="e"),
                ColumnSpec("mem_delta", "Δ Memory", 105, anchor="e"),
                ColumnSpec("disk_r", "Δ Disk Read", 100, anchor="e"),
                ColumnSpec("disk_w", "Δ Disk Write", 100, anchor="e"),
                ColumnSpec("cpu_delta", "Δ CPU %", 85, anchor="e"),
            ],
            default_sort=("net_in", True),
        )
        self._table.pack(fill=tk.BOTH, expand=True, padx=12, pady=(0, 12))

    def _apply_filter(self) -> None:
        mode = self._filter_var.get()
        query = self._search_var.get().strip().lower()
        rows = []
        for d in self._diff.deltas:
            if mode == "Network Activity" and (d.net_in_delta_bytes + d.net_out_delta_bytes) <= 0:
                continue
            if mode == "New Processes" and d.status != "new":
                continue
            if mode == "Exited Processes" and d.status != "exited":
                continue
            if mode == "Memory Growth" and d.memory_delta_bytes <= 0:
                continue
            if query and query not in d.name.lower() and query not in str(d.pid) and query not in d.user.lower():
                continue

            tags: tuple[str, ...] = ()
            if d.status == "new":
                tags = ("new_proc",)
            elif d.status == "exited":
                tags = ("exited_proc",)
            elif (d.net_in_delta_bytes + d.net_out_delta_bytes) > 0:
                tags = ("net_active",)

            rows.append(
                (
                    f"diff_{d.status}_{d.pid}",
                    (
                        d.status.upper(),
                        d.pid,
                        d.name,
                        d.user,
                        format_bytes(d.net_in_delta_bytes, signed=True),
                        format_bytes(d.net_out_delta_bytes, signed=True),
                        format_bytes(d.memory_delta_bytes, signed=True),
                        format_bytes(d.disk_read_delta_bytes, signed=True),
                        format_bytes(d.disk_write_delta_bytes, signed=True),
                        format_percent(d.cpu_delta, signed=True),
                    ),
                    {
                        "status": d.status,
                        "pid": d.pid,
                        "name": d.name,
                        "user": d.user,
                        "net_in": d.net_in_delta_bytes,
                        "net_out": d.net_out_delta_bytes,
                        "mem_delta": d.memory_delta_bytes,
                        "disk_r": d.disk_read_delta_bytes,
                        "disk_w": d.disk_write_delta_bytes,
                        "cpu_delta": d.cpu_delta,
                    },
                    tags,
                )
            )
        self._table.set_rows(rows)


class SnapshotsPanel(tk.Frame):
    """Tab panel for taking, browsing, opening, exporting, and comparing snapshots."""

    def __init__(
        self,
        parent: tk.Widget,
        store: SnapshotStore,
        on_take_snapshot: Callable[[str, bool], None],
        on_open_snapshot: Callable[[SystemSnapshot], None],
    ) -> None:
        super().__init__(parent, bg=COLORS["bg"])
        self._store = store
        self._on_take_snapshot = on_take_snapshot
        self._on_open_snapshot = on_open_snapshot
        self._summaries: dict[str, SnapshotSummary] = {}

        self._label_var = tk.StringVar(value="")
        self._include_sockets_var = tk.BooleanVar(value=False)
        self._baseline_var = tk.StringVar(value="")
        self._target_var = tk.StringVar(value="")

        self._build_ui()
        self.refresh_list()

    def _build_ui(self) -> None:
        # Top capture controls
        capture_bar = tk.Frame(
            self,
            bg=COLORS["surface"],
            highlightbackground=COLORS["border"],
            highlightthickness=1,
            padx=12,
            pady=10,
        )
        capture_bar.pack(fill=tk.X, padx=8, pady=(8, 6))

        tk.Label(
            capture_bar,
            text="Snapshot Label (optional):",
            bg=COLORS["surface"],
            fg=COLORS["text_muted"],
        ).pack(side=tk.LEFT)
        ttk.Entry(capture_bar, textvariable=self._label_var, width=24).pack(
            side=tk.LEFT, padx=(6, 12)
        )

        cb = tk.Checkbutton(
            capture_bar,
            text="Include per-process socket details (slower)",
            variable=self._include_sockets_var,
            bg=COLORS["surface"],
            fg=COLORS["text"],
            selectcolor=COLORS["bg"],
            activebackground=COLORS["surface"],
            activeforeground=COLORS["text"],
            highlightthickness=0,
        )
        cb.pack(side=tk.LEFT, padx=(0, 12))

        ttk.Button(
            capture_bar,
            text="Capture Snapshot Now",
            style="Primary.TButton",
            command=self._handle_capture,
        ).pack(side=tk.LEFT)

        tk.Label(
            capture_bar,
            text=f"SurrealKV: {self._store.db_path}",
            bg=COLORS["surface"],
            fg=COLORS["text_muted"],
            font=(MONO_FAMILY, 9),
        ).pack(side=tk.RIGHT)

        # Saved snapshots table
        self._table = SortableTable(
            self,
            columns=[
                ColumnSpec("id", "Snapshot ID", 200, anchor="w"),
                ColumnSpec("time", "Captured At", 170, anchor="w"),
                ColumnSpec("label", "Label", 160, anchor="w", stretch=True),
                ColumnSpec("procs", "Processes", 85, anchor="e"),
                ColumnSpec("cpu", "CPU %", 75, anchor="e"),
                ColumnSpec("mem", "Memory %", 85, anchor="e"),
                ColumnSpec("net_in", "System Net In", 110, anchor="e"),
                ColumnSpec("net_out", "System Net Out", 110, anchor="e"),
            ],
            default_sort=("time", True),
            on_double_click=self._open_by_id,
        )
        self._table.pack(fill=tk.BOTH, expand=True, padx=8, pady=4)

        # Actions & Diff comparison bar
        actions = tk.Frame(self, bg=COLORS["bg"], padx=8, pady=8)
        actions.pack(fill=tk.X)

        ttk.Button(actions, text="View in Table", command=self._open_selected).pack(
            side=tk.LEFT, padx=(0, 6)
        )
        ttk.Button(actions, text="Export JSON", command=lambda: self._export_selected("json")).pack(
            side=tk.LEFT, padx=(0, 6)
        )
        ttk.Button(actions, text="Export CSV", command=lambda: self._export_selected("csv")).pack(
            side=tk.LEFT, padx=(0, 6)
        )
        ttk.Button(
            actions, text="Export Markdown", command=lambda: self._export_selected("md")
        ).pack(side=tk.LEFT, padx=(0, 6))
        ttk.Button(actions, text="Delete", style="Danger.TButton", command=self._delete_selected).pack(
            side=tk.LEFT, padx=(0, 14)
        )

        # Compare two snapshots controls
        diff_box = tk.Frame(actions, bg=COLORS["bg"])
        diff_box.pack(side=tk.RIGHT)

        tk.Label(diff_box, text="Compare:", bg=COLORS["bg"], fg=COLORS["text_muted"]).pack(
            side=tk.LEFT, padx=(0, 4)
        )
        self._base_combo = ttk.Combobox(
            diff_box, textvariable=self._baseline_var, state="readonly", width=22
        )
        self._base_combo.pack(side=tk.LEFT, padx=(0, 4))
        tk.Label(diff_box, text="→", bg=COLORS["bg"], fg=COLORS["text_muted"]).pack(side=tk.LEFT)
        self._target_combo = ttk.Combobox(
            diff_box, textvariable=self._target_var, state="readonly", width=22
        )
        self._target_combo.pack(side=tk.LEFT, padx=(4, 6))
        ttk.Button(diff_box, text="Diff Snapshots", command=self._compare_selected).pack(
            side=tk.LEFT
        )

    def refresh_list(self) -> None:
        summaries = self._store.list_snapshots()
        self._summaries = {s.snapshot_id: s for s in summaries}
        rows = []
        ids = []
        for s in summaries:
            ids.append(s.snapshot_id)
            rows.append(
                (
                    s.snapshot_id,
                    (
                        s.snapshot_id,
                        s.captured_at,
                        s.label or "-",
                        s.process_count,
                        format_percent(s.cpu_percent),
                        format_percent(s.memory_percent),
                        format_bytes(s.net_total_in_bytes),
                        format_bytes(s.net_total_out_bytes),
                    ),
                    {
                        "id": s.snapshot_id,
                        "time": s.captured_at,
                        "label": s.label,
                        "procs": s.process_count,
                        "cpu": s.cpu_percent,
                        "mem": s.memory_percent,
                        "net_in": s.net_total_in_bytes,
                        "net_out": s.net_total_out_bytes,
                    },
                    (),
                )
            )
        self._table.set_rows(rows)
        self._base_combo["values"] = ids
        self._target_combo["values"] = ids
        if len(ids) >= 2:
            if self._target_var.get() not in ids:
                self._target_var.set(ids[0])
            if self._baseline_var.get() not in ids:
                self._baseline_var.set(ids[1])
        elif len(ids) == 1:
            self._target_var.set(ids[0])
            self._baseline_var.set(ids[0])

    def _handle_capture(self) -> None:
        label = self._label_var.get().strip()
        include_sockets = bool(self._include_sockets_var.get())
        self._label_var.set("")
        self._on_take_snapshot(label, include_sockets)

    def _open_selected(self) -> None:
        sid = self._table.get_selected_iid()
        if not sid:
            messagebox.showinfo("Select Snapshot", "Select a snapshot from the list first.", parent=self)
            return
        self._open_by_id(sid)

    def _open_by_id(self, sid: str) -> None:
        if sid not in self._summaries:
            return
        try:
            snap = self._store.load(sid)
        except Exception as exc:
            messagebox.showerror("Load Failed", f"Could not load snapshot: {exc}", parent=self)
            return
        self._on_open_snapshot(snap)

    def _export_selected(self, fmt: str) -> None:
        sid = self._table.get_selected_iid()
        if not sid or sid not in self._summaries:
            messagebox.showinfo("Select Snapshot", "Select a snapshot to export.", parent=self)
            return
        summary = self._summaries[sid]
        ext_map = {
            "json": (".json", [("JSON files", "*.json")]),
            "csv": (".csv", [("CSV files", "*.csv")]),
            "md": (".md", [("Markdown files", "*.md")]),
        }
        ext, filetypes = ext_map[fmt]
        target = filedialog.asksaveasfilename(
            parent=self,
            title=f"Export Snapshot as {fmt.upper()}",
            initialfile=f"{summary.snapshot_id}{ext}",
            defaultextension=ext,
            filetypes=filetypes,
        )
        if not target:
            return
        try:
            snap = self._store.load(summary.snapshot_id)
            out_path = Path(target)
            if fmt == "json":
                export_snapshot_json(snap, out_path)
            elif fmt == "csv":
                export_snapshot_csv(snap, out_path)
            else:
                export_snapshot_markdown(snap, out_path)
            messagebox.showinfo("Exported", f"Saved snapshot to:\n{out_path}", parent=self)
        except Exception as exc:
            messagebox.showerror("Export Failed", str(exc), parent=self)

    def _delete_selected(self) -> None:
        sid = self._table.get_selected_iid()
        if not sid or sid not in self._summaries:
            return
        summary = self._summaries[sid]
        if not messagebox.askyesno(
            "Delete Snapshot",
            f"Permanently delete snapshot '{sid}'?",
            parent=self,
        ):
            return
        try:
            self._store.delete(summary.snapshot_id)
            self.refresh_list()
        except Exception as exc:
            messagebox.showerror("Delete Failed", str(exc), parent=self)

    def _compare_selected(self) -> None:
        base_id = self._baseline_var.get()
        targ_id = self._target_var.get()
        if not base_id or not targ_id or base_id not in self._summaries or targ_id not in self._summaries:
            messagebox.showinfo(
                "Select Two Snapshots",
                "Take at least two snapshots and pick Baseline → Target to compare.",
                parent=self,
            )
            return
        try:
            diff = self._store.compare(base_id, targ_id)
        except Exception as exc:
            messagebox.showerror("Comparison Failed", str(exc), parent=self)
            return
        SnapshotDiffWindow(self.winfo_toplevel(), diff)
