"""Main Tkinter Activity Monitor window for mac-keeper."""

from __future__ import annotations

from collections import deque
import getpass
import os
from pathlib import Path
import queue
import sys
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from mac_keeper.formatting import (
    describe_state,
    format_bytes,
    format_cpu_time,
    format_percent,
    format_rate,
)
from mac_keeper.models import EphemeralProcess, ProcessMetrics, ProcessRule, SystemSnapshot
from mac_keeper.monitor import SystemMonitor
from mac_keeper.snapshots import (
    SnapshotStore,
    export_snapshot_csv,
    export_snapshot_json,
    export_snapshot_markdown,
)
from mac_keeper.ui.icons import TOOLBAR_ICON_PNG, apply_window_icon, load_photo_image
from mac_keeper.ui.inspector import ProcessInspectorWindow
from mac_keeper.ui.snapshot_views import SnapshotDiffWindow, SnapshotsPanel
from mac_keeper.ui.theme import COLORS, FONT_FAMILY, MONO_FAMILY, configure_styles
from mac_keeper.ui.widgets import ColumnSpec, SortableTable, SparklineCard


class MacKeeperApp:
    """macOS Activity Monitor-style Tkinter application with snapshot & I/O tracking."""

    def __init__(
        self,
        root: tk.Tk,
        *,
        snapshot_dir: Path | None = None,
        refresh_seconds: float = 2.0,
        exclude_self: bool = True,
        enable_ephemeral_watcher: bool = True,
        use_eslogger: bool = False,
    ) -> None:
        self.root = root
        self.root.title("Mac Keeper — macOS Activity, I/O & Audit Monitor")
        self.root.geometry("1280x820")
        self.root.minsize(980, 620)
        configure_styles(self.root)
        self._app_icon = apply_window_icon(self.root)
        self._toolbar_icon = load_photo_image(TOOLBAR_ICON_PNG, master=self.root)

        self._store = SnapshotStore(snapshot_dir)
        self._policy_lock = threading.Lock()
        self._cached_policy: tuple[list[ProcessRule], list[ProcessRule]] | None = None
        self._monitor = SystemMonitor(
            exclude_self=exclude_self,
            enable_ephemeral_watcher=enable_ephemeral_watcher,
            use_eslogger=use_eslogger,
            policy_provider=self._get_cached_policy,
        )
        self._current_user = os.environ.get("SUDO_USER") or getpass.getuser()

        self._poll_interval = max(1.0, float(refresh_seconds))
        self._paused = False
        self._stop_event = threading.Event()
        self._wake_event = threading.Event()
        self._result_queue: queue.Queue[tuple[str, object]] = queue.Queue()

        self._live_snapshot: SystemSnapshot | None = None
        self._viewing_snapshot: SystemSnapshot | None = None
        self._displayed_procs: dict[int, ProcessMetrics] = {}
        self._recent_ephemerals: deque[EphemeralProcess] = deque(maxlen=250)
        self._rules_by_iid: dict[str, ProcessRule] = {}

        # UI state variables
        self._search_var = tk.StringVar(value="")
        self._filter_var = tk.StringVar(value="All Processes")
        self._interval_var = tk.StringVar(value=f"{int(self._poll_interval)}s")
        self._status_var = tk.StringVar(value="Starting macOS telemetry collectors...")
        self._rule_list_var = tk.StringVar(value="whitelist")
        self._rule_match_var = tk.StringVar(value="name")
        self._rule_pattern_var = tk.StringVar(value="")
        self._rule_note_var = tk.StringVar(value="")

        self._tables: dict[str, SortableTable] = {}
        self._build_ui()
        self._bind_shortcuts()
        self._refresh_policy_rules_table()

        # Start background polling thread
        self._worker = threading.Thread(target=self._poll_loop, daemon=True)
        self._worker.start()

        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        self.root.after(150, self._drain_queue)

    def _get_cached_policy(self) -> tuple[list[ProcessRule], list[ProcessRule]]:
        with self._policy_lock:
            if self._cached_policy is not None:
                return self._cached_policy
        wl, bl = self._store.get_policy_lists()
        with self._policy_lock:
            self._cached_policy = (wl, bl)
            return self._cached_policy

    def _invalidate_policy_cache(self) -> None:
        with self._policy_lock:
            self._cached_policy = None
        self._refresh_policy_rules_table()
        self._trigger_immediate_poll()

    def _build_ui(self) -> None:
        # 1. Top Toolbar
        toolbar = tk.Frame(
            self.root,
            bg=COLORS["surface"],
            highlightbackground=COLORS["border"],
            highlightthickness=1,
            padx=12,
            pady=8,
        )
        toolbar.pack(fill=tk.X)

        left = tk.Frame(toolbar, bg=COLORS["surface"])
        left.pack(side=tk.LEFT)

        if self._toolbar_icon is not None:
            tk.Label(
                left,
                image=self._toolbar_icon,
                bg=COLORS["surface"],
            ).pack(side=tk.LEFT, padx=(0, 8))

        tk.Label(
            left,
            text="Mac Keeper",
            bg=COLORS["surface"],
            fg=COLORS["text"],
            font=(FONT_FAMILY, 14, "bold"),
        ).pack(side=tk.LEFT)

        self._host_lbl = tk.Label(
            left,
            text="  ·  Detecting Mac...",
            bg=COLORS["surface"],
            fg=COLORS["text_muted"],
            font=(FONT_FAMILY, 11),
        )
        self._host_lbl.pack(side=tk.LEFT, padx=(4, 14))

        ttk.Button(
            left,
            text="Take Snapshot",
            style="Primary.TButton",
            command=lambda: self._capture_snapshot_async("", False),
        ).pack(side=tk.LEFT, padx=(0, 6))

        ttk.Button(
            left,
            text="Export Current...",
            command=self._export_active_snapshot,
        ).pack(side=tk.LEFT, padx=(0, 6))

        self._pause_btn = ttk.Button(left, text="Pause", command=self._toggle_pause)
        self._pause_btn.pack(side=tk.LEFT, padx=(0, 6))

        ttk.Button(left, text="Refresh", command=self._trigger_immediate_poll).pack(
            side=tk.LEFT, padx=(0, 10)
        )

        # Right side controls: Refresh Rate, Preset Filter, Search
        right = tk.Frame(toolbar, bg=COLORS["surface"])
        right.pack(side=tk.RIGHT)

        tk.Label(right, text="Rate:", bg=COLORS["surface"], fg=COLORS["text_muted"]).pack(
            side=tk.LEFT
        )
        rate_cb = ttk.Combobox(
            right,
            textvariable=self._interval_var,
            values=("1s", "2s", "5s", "10s"),
            state="readonly",
            width=5,
        )
        rate_cb.pack(side=tk.LEFT, padx=(4, 10))
        rate_cb.bind("<<ComboboxSelected>>", self._on_interval_change)

        filter_cb = ttk.Combobox(
            right,
            textvariable=self._filter_var,
            values=(
                "All Processes",
                "My Processes",
                "Active Network",
                "High CPU (>1%)",
                "Anomalies Only",
                "Blacklisted",
                "Unlisted",
                "Limited Visibility",
            ),
            state="readonly",
            width=18,
        )
        filter_cb.pack(side=tk.LEFT, padx=(0, 10))
        filter_cb.bind("<<ComboboxSelected>>", lambda _e: self._refresh_tables())

        tk.Label(right, text="Search:", bg=COLORS["surface"], fg=COLORS["text_muted"]).pack(
            side=tk.LEFT
        )
        self._search_entry = ttk.Entry(right, textvariable=self._search_var, width=22)
        self._search_entry.pack(side=tk.LEFT, padx=(4, 0))
        self._search_var.trace_add("write", lambda *_: self._refresh_tables())

        # 2. Banner (hidden by default; shown for frozen snapshot viewing or permissions note)
        self._banner = tk.Frame(self.root, bg=COLORS["banner_bg"], padx=12, pady=6)
        self._banner_lbl = tk.Label(
            self._banner,
            text="",
            bg=COLORS["banner_bg"],
            fg=COLORS["text"],
            font=(FONT_FAMILY, 10, "bold"),
            anchor="w",
        )
        self._banner_lbl.pack(side=tk.LEFT, fill=tk.X, expand=True)
        self._banner_btn = ttk.Button(
            self._banner, text="Return to Live", command=self._return_to_live
        )
        self._banner_btn.pack(side=tk.RIGHT)

        # 3. Metric Summary Cards with Sparklines
        cards_row = tk.Frame(self.root, bg=COLORS["bg"], padx=10, pady=8)
        cards_row.pack(fill=tk.X)
        for idx in range(4):
            cards_row.columnconfigure(idx, weight=1, uniform="cards")

        self._cpu_card = SparklineCard(
            cards_row, "CPU Usage", COLORS["cyan"], fixed_max=100.0
        )
        self._cpu_card.grid(row=0, column=0, sticky="nsew", padx=(0, 6))

        self._mem_card = SparklineCard(
            cards_row, "Memory Pressure", COLORS["purple"], fixed_max=100.0
        )
        self._mem_card.grid(row=0, column=1, sticky="nsew", padx=3)

        self._net_card = SparklineCard(
            cards_row, "Network In / Out", COLORS["green"], secondary_color=COLORS["orange"]
        )
        self._net_card.grid(row=0, column=2, sticky="nsew", padx=3)

        self._disk_card = SparklineCard(
            cards_row, "Processes & Disk I/O", COLORS["accent"], secondary_color=COLORS["orange"]
        )
        self._disk_card.grid(row=0, column=3, sticky="nsew", padx=(6, 0))

        # 4. Main Activity Monitor Tabs
        self._notebook = ttk.Notebook(self.root)
        self._notebook.pack(fill=tk.BOTH, expand=True, padx=10, pady=(0, 6))

        self._tables["overview"] = self._add_process_tab(
            "Overview",
            columns=[
                ColumnSpec("pid", "PID", 68, anchor="e"),
                ColumnSpec("name", "Process Name", 220, anchor="w", stretch=True),
                ColumnSpec("user", "User", 110, anchor="w"),
                ColumnSpec("cpu", "CPU %", 72, anchor="e"),
                ColumnSpec("mem", "Memory", 92, anchor="e"),
                ColumnSpec("net_in", "Net In", 92, anchor="e"),
                ColumnSpec("net_out", "Net Out", 92, anchor="e"),
                ColumnSpec("net_in_rate", "In / s", 88, anchor="e"),
                ColumnSpec("net_out_rate", "Out / s", 88, anchor="e"),
                ColumnSpec("disk_r", "Disk Read", 92, anchor="e"),
                ColumnSpec("disk_w", "Disk Write", 92, anchor="e"),
            ],
            default_sort=("mem", True),
        )

        self._tables["cpu"] = self._add_process_tab(
            "CPU",
            columns=[
                ColumnSpec("pid", "PID", 72, anchor="e"),
                ColumnSpec("name", "Process Name", 260, anchor="w", stretch=True),
                ColumnSpec("user", "User", 120, anchor="w"),
                ColumnSpec("cpu", "CPU %", 90, anchor="e"),
                ColumnSpec("cpu_time", "CPU Time", 100, anchor="e"),
                ColumnSpec("threads", "Threads", 80, anchor="e"),
                ColumnSpec("state", "State", 110, anchor="w"),
            ],
            default_sort=("cpu", True),
        )

        self._tables["memory"] = self._add_process_tab(
            "Memory",
            columns=[
                ColumnSpec("pid", "PID", 72, anchor="e"),
                ColumnSpec("name", "Process Name", 260, anchor="w", stretch=True),
                ColumnSpec("user", "User", 120, anchor="w"),
                ColumnSpec("mem", "Memory", 110, anchor="e"),
                ColumnSpec("mem_pct", "% Mem", 80, anchor="e"),
                ColumnSpec("rss", "Real (RSS)", 110, anchor="e"),
                ColumnSpec("threads", "Threads", 80, anchor="e"),
                ColumnSpec("files", "Open Files", 90, anchor="e"),
            ],
            default_sort=("mem", True),
        )

        self._tables["network"] = self._add_process_tab(
            "Network (In/Out)",
            columns=[
                ColumnSpec("pid", "PID", 72, anchor="e"),
                ColumnSpec("name", "Process Name", 240, anchor="w", stretch=True),
                ColumnSpec("user", "User", 115, anchor="w"),
                ColumnSpec("net_in", "Received (In)", 115, anchor="e"),
                ColumnSpec("net_out", "Sent (Out)", 115, anchor="e"),
                ColumnSpec("net_in_rate", "In Rate", 105, anchor="e"),
                ColumnSpec("net_out_rate", "Out Rate", 105, anchor="e"),
                ColumnSpec("net_total", "Total I/O", 115, anchor="e"),
            ],
            default_sort=("net_total", True),
        )

        self._tables["disk"] = self._add_process_tab(
            "Disk (Read/Write)",
            columns=[
                ColumnSpec("pid", "PID", 72, anchor="e"),
                ColumnSpec("name", "Process Name", 250, anchor="w", stretch=True),
                ColumnSpec("user", "User", 115, anchor="w"),
                ColumnSpec("disk_r", "Bytes Read", 115, anchor="e"),
                ColumnSpec("disk_w", "Bytes Written", 115, anchor="e"),
                ColumnSpec("disk_r_rate", "Read / s", 105, anchor="e"),
                ColumnSpec("disk_w_rate", "Write / s", 105, anchor="e"),
            ],
            default_sort=("disk_w", True),
        )

        # Interfaces tab
        self._iface_table = SortableTable(
            self._notebook,
            columns=[
                ColumnSpec("name", "Interface", 120, anchor="w", stretch=True),
                ColumnSpec("in_bytes", "Total In", 130, anchor="e"),
                ColumnSpec("out_bytes", "Total Out", 130, anchor="e"),
                ColumnSpec("in_rate", "In Rate", 120, anchor="e"),
                ColumnSpec("out_rate", "Out Rate", 120, anchor="e"),
                ColumnSpec("pkts_in", "Packets In", 120, anchor="e"),
                ColumnSpec("pkts_out", "Packets Out", 120, anchor="e"),
            ],
            default_sort=("in_bytes", True),
        )
        self._notebook.add(self._iface_table, text="Interfaces")

        # Snapshots management tab
        self._snapshots_panel = SnapshotsPanel(
            self._notebook,
            store=self._store,
            on_take_snapshot=self._capture_snapshot_async,
            on_open_snapshot=self._open_historical_snapshot,
            on_compare_to_live=self._compare_snapshot_to_live,
            on_policy_changed=self._invalidate_policy_cache,
        )
        self._notebook.add(self._snapshots_panel, text="Snapshots")

        # Audit, Alerts & Policy Manager tab
        self._audit_tab = self._build_audit_tab()
        self._notebook.add(self._audit_tab, text="Audit & Alerts")

        # 5. Bottom Action & Status Bar
        bottom = tk.Frame(
            self.root,
            bg=COLORS["surface"],
            highlightbackground=COLORS["border"],
            highlightthickness=1,
            padx=12,
            pady=6,
        )
        bottom.pack(fill=tk.X)

        ttk.Button(bottom, text="Inspect Process", command=self._inspect_selected).pack(
            side=tk.LEFT, padx=(0, 6)
        )
        ttk.Button(bottom, text="Quit (SIGTERM)", command=lambda: self._signal_selected(False)).pack(
            side=tk.LEFT, padx=(0, 6)
        )
        ttk.Button(
            bottom,
            text="Force Quit (SIGKILL)",
            style="Danger.TButton",
            command=lambda: self._signal_selected(True),
        ).pack(side=tk.LEFT, padx=(0, 12))

        tk.Label(
            bottom,
            textvariable=self._status_var,
            bg=COLORS["surface"],
            fg=COLORS["text_muted"],
            font=(MONO_FAMILY, 10),
            anchor="e",
        ).pack(side=tk.RIGHT, fill=tk.X, expand=True)

    def _add_process_tab(
        self,
        title: str,
        columns: list[ColumnSpec],
        default_sort: tuple[str, bool],
    ) -> SortableTable:
        table = SortableTable(
            self._notebook,
            columns=columns,
            default_sort=default_sort,
            on_double_click=self._inspect_by_iid,
            context_menu_builder=self._build_process_context_menu,
        )
        self._notebook.add(table, text=title)
        return table

    def _build_audit_tab(self) -> tk.Frame:
        container = tk.Frame(self._notebook, bg=COLORS["bg"])

        # Top privilege, watcher & discrepancy summary bar
        summary = tk.Frame(
            container,
            bg=COLORS["surface"],
            highlightbackground=COLORS["border"],
            highlightthickness=1,
            padx=12,
            pady=8,
        )
        summary.pack(fill=tk.X, padx=8, pady=(8, 6))

        top_row = tk.Frame(summary, bg=COLORS["surface"])
        top_row.pack(fill=tk.X)

        self._priv_lbl = tk.Label(
            top_row,
            text="Privilege: Detecting...",
            bg=COLORS["surface"],
            fg=COLORS["text"],
            font=(FONT_FAMILY, 11, "bold"),
            anchor="w",
        )
        self._priv_lbl.pack(side=tk.LEFT)

        self._copy_sudo_btn = ttk.Button(
            top_row,
            text="Copy sudo Command",
            command=self._copy_sudo_command,
        )
        self._copy_sudo_btn.pack(side=tk.RIGHT)

        self._audit_meta_lbl = tk.Label(
            summary,
            text="Waiting for telemetry...",
            bg=COLORS["surface"],
            fg=COLORS["text_muted"],
            font=(MONO_FAMILY, 10),
            anchor="w",
        )
        self._audit_meta_lbl.pack(fill=tk.X, pady=(4, 0))

        # Inner notebook for Active Anomalies, Ephemeral Processes, and SurrealDB Policy Manager
        self._audit_notebook = ttk.Notebook(container)
        self._audit_notebook.pack(fill=tk.BOTH, expand=True, padx=8, pady=(0, 8))

        self._anomalies_table = SortableTable(
            self._audit_notebook,
            columns=[
                ColumnSpec("severity", "Severity", 84, anchor="w"),
                ColumnSpec("code", "Code", 165, anchor="w"),
                ColumnSpec("pid", "PID", 72, anchor="e"),
                ColumnSpec("process", "Process", 170, anchor="w"),
                ColumnSpec("detail", "Detail", 460, anchor="w", stretch=True),
            ],
            default_sort=("severity", False),
            on_double_click=self._inspect_anomaly_row,
        )
        self._audit_notebook.add(self._anomalies_table, text="Active Anomalies")

        ephemeral_frame = tk.Frame(self._audit_notebook, bg=COLORS["bg"])
        eph_bar = tk.Frame(ephemeral_frame, bg=COLORS["bg"], padx=6, pady=6)
        eph_bar.pack(fill=tk.X)
        self._eph_info_lbl = tk.Label(
            eph_bar,
            text="Short-lived processes captured between poll intervals",
            bg=COLORS["bg"],
            fg=COLORS["text_muted"],
            font=(FONT_FAMILY, 10),
        )
        self._eph_info_lbl.pack(side=tk.LEFT)
        ttk.Button(eph_bar, text="Clear History", command=self._clear_ephemerals).pack(side=tk.RIGHT)

        self._ephemerals_table = SortableTable(
            ephemeral_frame,
            columns=[
                ColumnSpec("last_seen", "Last Seen", 165, anchor="w"),
                ColumnSpec("pid", "PID", 70, anchor="e"),
                ColumnSpec("ppid", "PPID", 70, anchor="e"),
                ColumnSpec("name", "Process", 160, anchor="w"),
                ColumnSpec("user", "User", 105, anchor="w"),
                ColumnSpec("duration", "Duration", 82, anchor="e"),
                ColumnSpec("source", "Watcher", 110, anchor="w"),
                ColumnSpec("path", "Executable Path", 320, anchor="w", stretch=True),
            ],
            default_sort=("last_seen", True),
        )
        self._ephemerals_table.pack(fill=tk.BOTH, expand=True)
        self._audit_notebook.add(ephemeral_frame, text="Ephemeral Processes")

        # Whitelist & Blacklist Policy Manager (SurrealDB tables)
        policy_frame = tk.Frame(self._audit_notebook, bg=COLORS["bg"])
        form = tk.Frame(
            policy_frame,
            bg=COLORS["surface"],
            highlightbackground=COLORS["border"],
            highlightthickness=1,
            padx=10,
            pady=8,
        )
        form.pack(fill=tk.X, padx=4, pady=6)

        tk.Label(form, text="List:", bg=COLORS["surface"], fg=COLORS["text_muted"]).pack(side=tk.LEFT)
        ttk.Combobox(
            form,
            textvariable=self._rule_list_var,
            values=("whitelist", "blacklist"),
            state="readonly",
            width=10,
        ).pack(side=tk.LEFT, padx=(4, 10))

        tk.Label(form, text="Match:", bg=COLORS["surface"], fg=COLORS["text_muted"]).pack(side=tk.LEFT)
        ttk.Combobox(
            form,
            textvariable=self._rule_match_var,
            values=("name", "path", "command", "glob"),
            state="readonly",
            width=9,
        ).pack(side=tk.LEFT, padx=(4, 10))

        tk.Label(form, text="Pattern:", bg=COLORS["surface"], fg=COLORS["text_muted"]).pack(side=tk.LEFT)
        ttk.Entry(form, textvariable=self._rule_pattern_var, width=26).pack(side=tk.LEFT, padx=(4, 10))

        tk.Label(form, text="Note:", bg=COLORS["surface"], fg=COLORS["text_muted"]).pack(side=tk.LEFT)
        ttk.Entry(form, textvariable=self._rule_note_var, width=20).pack(side=tk.LEFT, padx=(4, 10))

        ttk.Button(form, text="Add Rule", style="Primary.TButton", command=self._add_policy_rule_from_form).pack(
            side=tk.LEFT, padx=(0, 6)
        )
        ttk.Button(form, text="Remove Selected", style="Danger.TButton", command=self._remove_selected_rule).pack(
            side=tk.LEFT, padx=(0, 6)
        )
        ttk.Button(form, text="Refresh", command=self._refresh_policy_rules_table).pack(side=tk.LEFT)

        self._policy_table = SortableTable(
            policy_frame,
            columns=[
                ColumnSpec("list", "SurrealDB Table", 130, anchor="w"),
                ColumnSpec("match", "Match Type", 90, anchor="w"),
                ColumnSpec("pattern", "Pattern", 290, anchor="w", stretch=True),
                ColumnSpec("note", "Note", 220, anchor="w"),
                ColumnSpec("created", "Created At", 165, anchor="w"),
                ColumnSpec("rule_id", "Rule ID", 140, anchor="w"),
            ],
            default_sort=("list", False),
        )
        self._policy_table.pack(fill=tk.BOTH, expand=True, padx=4, pady=(0, 4))
        self._audit_notebook.add(policy_frame, text="Whitelist / Blacklist")

        return container

    def _bind_shortcuts(self) -> None:
        self.root.bind("<Command-s>", lambda _e: self._capture_snapshot_async("", False))
        self.root.bind("<Control-s>", lambda _e: self._capture_snapshot_async("", False))
        self.root.bind("<Command-f>", lambda _e: self._search_entry.focus_set())
        self.root.bind("<Control-f>", lambda _e: self._search_entry.focus_set())
        self.root.bind("<Command-r>", lambda _e: self._trigger_immediate_poll())
        self.root.bind("<F5>", lambda _e: self._trigger_immediate_poll())

    def _poll_loop(self) -> None:
        while not self._stop_event.is_set():
            if not self._paused:
                try:
                    snap = self._monitor.poll()
                    self._result_queue.put(("live", snap))
                except Exception as exc:
                    self._result_queue.put(("error", str(exc)))
            self._wake_event.wait(timeout=self._poll_interval)
            self._wake_event.clear()

    def _drain_queue(self) -> None:
        try:
            while True:
                kind, payload = self._result_queue.get_nowait()
                if kind == "live" and isinstance(payload, SystemSnapshot):
                    self._handle_live_snapshot(payload)
                elif kind == "saved_snapshot" and isinstance(payload, tuple):
                    snap, saved_id = payload
                    self._snapshots_panel.refresh_list()
                    self._status_var.set(
                        f"Snapshot saved: {saved_id} ({len(snap.processes)} processes) in SurrealKV"
                    )
                elif kind == "error":
                    self._status_var.set(f"Collector warning: {payload}")
        except queue.Empty:
            pass

        if not self._stop_event.is_set():
            self.root.after(150, self._drain_queue)

    def _handle_live_snapshot(self, snap: SystemSnapshot) -> None:
        self._live_snapshot = snap
        for eph in snap.ephemeral_processes:
            self._recent_ephemerals.appendleft(eph)
        sys_m = snap.system
        self._host_lbl.configure(
            text=f"  ·  {sys_m.cpu_model} ({sys_m.cpu_cores} cores)  ·  macOS {sys_m.macos_version}"
        )

        # Update summary cards when in live mode
        if self._viewing_snapshot is None:
            self._update_cards(snap)
            self._refresh_tables()
            self._update_audit_views(snap)
            self._update_banner()
            priv_txt = "Root" if sys_m.is_root else f"Non-root ({sys_m.limited_visibility_count} limited)"
            alerts_txt = f" · {len(snap.anomalies)} alert(s)" if snap.anomalies else ""
            self._status_var.set(
                f"Live ({priv_txt}) · {len(snap.processes)} processes · {sys_m.thread_count} threads"
                f"{alerts_txt} · Updated {snap.captured_at}"
            )

    def _update_cards(self, snap: SystemSnapshot) -> None:
        s = snap.system
        self._cpu_card.push(
            format_percent(s.cpu_total_percent),
            f"User {format_percent(s.cpu_user_percent)}  ·  Sys {format_percent(s.cpu_system_percent)}",
            s.cpu_total_percent,
            badge=f"{s.cpu_cores} cores",
        )
        self._mem_card.push(
            f"{format_bytes(s.memory_used_bytes)} / {format_bytes(s.memory_total_bytes)}",
            f"Wired {format_bytes(s.memory_wired_bytes)}  ·  Compressed {format_bytes(s.memory_compressed_bytes)}",
            s.memory_percent,
            badge=format_percent(s.memory_percent),
        )
        self._net_card.push(
            f"↓ {format_rate(s.net_in_rate_bps)}   ↑ {format_rate(s.net_out_rate_bps)}",
            f"Total In {format_bytes(s.net_total_bytes_in)}  ·  Out {format_bytes(s.net_total_bytes_out)}",
            s.net_in_rate_bps,
            s.net_out_rate_bps,
            badge="↓In ↑Out",
        )
        disk_r_rate = sum(p.disk_read_rate_bps for p in snap.processes)
        disk_w_rate = sum(p.disk_write_rate_bps for p in snap.processes)
        self._disk_card.push(
            f"{s.process_count} procs",
            f"Disk R {format_rate(disk_r_rate)}  ·  W {format_rate(disk_w_rate)}",
            disk_r_rate,
            disk_w_rate,
            badge=f"{s.thread_count} thr",
        )

    def _active_snapshot(self) -> SystemSnapshot | None:
        return self._viewing_snapshot or self._live_snapshot

    def _refresh_tables(self) -> None:
        snap = self._active_snapshot()
        if snap is None:
            return

        query = self._search_var.get().strip().lower()
        preset = self._filter_var.get()

        filtered: list[ProcessMetrics] = []
        for p in snap.processes:
            if preset == "My Processes" and p.user != self._current_user:
                continue
            if preset == "Active Network" and (
                p.net_bytes_in <= 0
                and p.net_bytes_out <= 0
                and p.net_in_rate_bps <= 0
                and p.net_out_rate_bps <= 0
            ):
                continue
            if preset == "High CPU (>1%)" and p.cpu_percent <= 1.0:
                continue
            if preset == "Anomalies Only" and not p.anomaly_codes:
                continue
            if preset == "Blacklisted" and p.policy_status != "blacklisted":
                continue
            if preset == "Unlisted" and p.policy_status != "unlisted":
                continue
            if preset == "Limited Visibility" and p.visibility == "full":
                continue
            if query:
                if (
                    query not in p.name.lower()
                    and query not in str(p.pid)
                    and query not in p.user.lower()
                    and query not in p.command.lower()
                    and query not in p.policy_status.lower()
                ):
                    continue
            filtered.append(p)

        self._displayed_procs = {p.pid: p for p in filtered}

        ov_rows = []
        cpu_rows = []
        mem_rows = []
        net_rows = []
        disk_rows = []

        for p in filtered:
            iid = str(p.pid)
            eff_mem = p.effective_memory_bytes
            net_total = p.net_bytes_in + p.net_bytes_out

            tags: list[str] = []
            if p.policy_status == "blacklisted" or any(
                c in ("pid_hidden_from_ps", "pid_hidden_from_libproc", "net_only_pid", "self_name_spoof", "deleted_executable")
                for c in p.anomaly_codes
            ):
                tags.append("anomaly_high")
            elif p.anomaly_codes:
                tags.append("anomaly_warn")
            elif p.net_in_rate_bps > 1024 or p.net_out_rate_bps > 1024:
                tags.append("net_active")
            elif p.cpu_percent >= 50.0:
                tags.append("high_cpu")
            tag_tuple = tuple(tags)

            ov_rows.append(
                (
                    iid,
                    (
                        p.pid,
                        p.name,
                        p.user,
                        format_percent(p.cpu_percent),
                        format_bytes(eff_mem),
                        format_bytes(p.net_bytes_in),
                        format_bytes(p.net_bytes_out),
                        format_rate(p.net_in_rate_bps),
                        format_rate(p.net_out_rate_bps),
                        format_bytes(p.disk_bytes_read),
                        format_bytes(p.disk_bytes_written),
                    ),
                    {
                        "pid": p.pid,
                        "name": p.name,
                        "user": p.user,
                        "cpu": p.cpu_percent,
                        "mem": eff_mem,
                        "net_in": p.net_bytes_in,
                        "net_out": p.net_bytes_out,
                        "net_in_rate": p.net_in_rate_bps,
                        "net_out_rate": p.net_out_rate_bps,
                        "disk_r": p.disk_bytes_read,
                        "disk_w": p.disk_bytes_written,
                    },
                    tag_tuple,
                )
            )

            cpu_rows.append(
                (
                    iid,
                    (
                        p.pid,
                        p.name,
                        p.user,
                        format_percent(p.cpu_percent),
                        format_cpu_time(p.cpu_time_seconds),
                        p.threads,
                        describe_state(p.state),
                    ),
                    {
                        "pid": p.pid,
                        "name": p.name,
                        "user": p.user,
                        "cpu": p.cpu_percent,
                        "cpu_time": p.cpu_time_seconds,
                        "threads": p.threads,
                        "state": describe_state(p.state),
                    },
                    tag_tuple,
                )
            )

            mem_rows.append(
                (
                    iid,
                    (
                        p.pid,
                        p.name,
                        p.user,
                        format_bytes(eff_mem),
                        format_percent(p.memory_percent),
                        format_bytes(p.memory_rss_bytes),
                        p.threads,
                        p.open_files,
                    ),
                    {
                        "pid": p.pid,
                        "name": p.name,
                        "user": p.user,
                        "mem": eff_mem,
                        "mem_pct": p.memory_percent,
                        "rss": p.memory_rss_bytes,
                        "threads": p.threads,
                        "files": p.open_files,
                    },
                    tag_tuple,
                )
            )

            net_rows.append(
                (
                    iid,
                    (
                        p.pid,
                        p.name,
                        p.user,
                        format_bytes(p.net_bytes_in),
                        format_bytes(p.net_bytes_out),
                        format_rate(p.net_in_rate_bps),
                        format_rate(p.net_out_rate_bps),
                        format_bytes(net_total),
                    ),
                    {
                        "pid": p.pid,
                        "name": p.name,
                        "user": p.user,
                        "net_in": p.net_bytes_in,
                        "net_out": p.net_bytes_out,
                        "net_in_rate": p.net_in_rate_bps,
                        "net_out_rate": p.net_out_rate_bps,
                        "net_total": net_total,
                    },
                    tag_tuple,
                )
            )

            disk_rows.append(
                (
                    iid,
                    (
                        p.pid,
                        p.name,
                        p.user,
                        format_bytes(p.disk_bytes_read),
                        format_bytes(p.disk_bytes_written),
                        format_rate(p.disk_read_rate_bps),
                        format_rate(p.disk_write_rate_bps),
                    ),
                    {
                        "pid": p.pid,
                        "name": p.name,
                        "user": p.user,
                        "disk_r": p.disk_bytes_read,
                        "disk_w": p.disk_bytes_written,
                        "disk_r_rate": p.disk_read_rate_bps,
                        "disk_w_rate": p.disk_write_rate_bps,
                    },
                    tag_tuple,
                )
            )

        self._tables["overview"].set_rows(ov_rows)
        self._tables["cpu"].set_rows(cpu_rows)
        self._tables["memory"].set_rows(mem_rows)
        self._tables["network"].set_rows(net_rows)
        self._tables["disk"].set_rows(disk_rows)

        iface_rows = []
        for iface in snap.system.interfaces:
            iface_rows.append(
                (
                    iface.name,
                    (
                        iface.name,
                        format_bytes(iface.bytes_in),
                        format_bytes(iface.bytes_out),
                        format_rate(iface.in_rate_bps),
                        format_rate(iface.out_rate_bps),
                        f"{iface.packets_in:,}",
                        f"{iface.packets_out:,}",
                    ),
                    {
                        "name": iface.name,
                        "in_bytes": iface.bytes_in,
                        "out_bytes": iface.bytes_out,
                        "in_rate": iface.in_rate_bps,
                        "out_rate": iface.out_rate_bps,
                        "pkts_in": iface.packets_in,
                        "pkts_out": iface.packets_out,
                    },
                    ("net_active",) if (iface.in_rate_bps > 0 or iface.out_rate_bps > 0) else (),
                )
            )
        self._iface_table.set_rows(iface_rows)

    def _update_audit_views(self, snap: SystemSnapshot) -> None:
        s = snap.system
        if s.is_root:
            self._priv_lbl.configure(
                text="Privilege: Root / sudo Active (Full Telemetry & System-Wide Visibility)",
                fg=COLORS["green"],
            )
            self._copy_sudo_btn.pack_forget()
        else:
            self._priv_lbl.configure(
                text=f"Privilege: Non-root ({s.limited_visibility_count} process(es) with limited visibility)",
                fg=COLORS["orange"],
            )
            if not self._copy_sudo_btn.winfo_ismapped():
                self._copy_sudo_btn.pack(side=tk.RIGHT)

        meta = (
            f"Watcher: {s.ephemeral_watcher_mode}   |   "
            f"Policy: {s.blacklisted_count} blacklisted · {s.whitelisted_count} whitelisted · {s.unlisted_count} unlisted   |   "
            f"Unaccounted Host Δ: Net ↓{format_rate(s.unaccounted_net_in_rate_bps)} ↑{format_rate(s.unaccounted_net_out_rate_bps)} · "
            f"CPU {format_percent(s.unaccounted_cpu_percent)}"
        )
        if s.visibility_notice:
            meta += f"\n{s.visibility_notice}"
        self._audit_meta_lbl.configure(text=meta)

        alert_count = len(snap.anomalies)
        tab_title = f"Audit & Alerts ({alert_count})" if alert_count > 0 else "Audit & Alerts"
        self._notebook.tab(self._audit_tab, text=tab_title)

        sev_rank = {"high": 0, "warning": 1, "info": 2}
        anom_rows = []
        for idx, a in enumerate(snap.anomalies):
            tags: tuple[str, ...] = ()
            if a.severity == "high":
                tags = ("anomaly_high",)
            elif a.severity == "warning":
                tags = ("anomaly_warn",)
            iid = f"anom_{a.pid}" if a.pid is not None else f"anom_host_{idx}"
            # Ensure unique iid if multiple anomalies share a PID
            if any(r[0] == iid for r in anom_rows):
                iid = f"{iid}_{idx}"
            anom_rows.append(
                (
                    iid,
                    (
                        a.severity.upper(),
                        a.code,
                        str(a.pid) if a.pid is not None else "-",
                        a.process_name or "-",
                        a.detail,
                    ),
                    {
                        "severity": sev_rank.get(a.severity, 3),
                        "code": a.code,
                        "pid": a.pid or 0,
                        "process": a.process_name,
                        "detail": a.detail,
                    },
                    tags,
                )
            )
        self._anomalies_table.set_rows(anom_rows)

        eph_source = (
            list(snap.ephemeral_processes)
            if self._viewing_snapshot is not None
            else list(self._recent_ephemerals)
        )
        self._eph_info_lbl.configure(
            text=f"{len(eph_source)} short-lived process(es) captured (watcher: {s.ephemeral_watcher_mode})"
        )
        eph_rows = []
        for idx, e in enumerate(eph_source):
            eph_rows.append(
                (
                    f"eph_{e.pid}_{idx}",
                    (
                        e.last_seen or e.first_seen or "-",
                        e.pid,
                        e.ppid,
                        e.name or f"pid-{e.pid}",
                        e.user or "-",
                        f"{e.duration_seconds:.2f}s",
                        e.source,
                        e.executable_path or "-",
                    ),
                    {
                        "last_seen": e.last_seen or e.first_seen,
                        "pid": e.pid,
                        "ppid": e.ppid,
                        "name": e.name,
                        "user": e.user,
                        "duration": e.duration_seconds,
                        "source": e.source,
                        "path": e.executable_path,
                    },
                    (),
                )
            )
        self._ephemerals_table.set_rows(eph_rows)

    def _refresh_policy_rules_table(self) -> None:
        try:
            rules = self._store.list_process_rules()
        except Exception:
            rules = []
        self._rules_by_iid = {}
        rows = []
        for r in rules:
            table_label = "process_blacklist" if r.list_type == "blacklist" else "process_whitelist"
            iid = f"{r.list_type}:{r.rule_id}"
            self._rules_by_iid[iid] = r
            tags = ("anomaly_high",) if r.list_type == "blacklist" else ("whitelisted",)
            rows.append(
                (
                    iid,
                    (
                        table_label,
                        r.match_type,
                        r.pattern,
                        r.note or "-",
                        r.created_at or "-",
                        r.rule_id,
                    ),
                    {
                        "list": table_label,
                        "match": r.match_type,
                        "pattern": r.pattern,
                        "note": r.note,
                        "created": r.created_at,
                        "rule_id": r.rule_id,
                    },
                    tags,
                )
            )
        self._policy_table.set_rows(rows)

    def _add_policy_rule_from_form(self) -> None:
        list_type = self._rule_list_var.get().strip().lower()
        match_type = self._rule_match_var.get().strip().lower()
        pattern = self._rule_pattern_var.get().strip()
        note = self._rule_note_var.get().strip()
        if not pattern:
            messagebox.showinfo("Pattern Required", "Enter a process name, path, or glob pattern.", parent=self.root)
            return
        try:
            rule = self._store.add_process_rule(list_type, pattern, match_type=match_type, note=note)
            self._rule_pattern_var.set("")
            self._rule_note_var.set("")
            self._invalidate_policy_cache()
            self._status_var.set(f"Added {list_type} rule ({rule.match_type}): {rule.pattern}")
        except Exception as exc:
            messagebox.showerror("Failed to Add Rule", str(exc), parent=self.root)

    def _remove_selected_rule(self) -> None:
        iid = self._policy_table.get_selected_iid()
        if not iid or iid not in self._rules_by_iid:
            messagebox.showinfo("Select Rule", "Select a rule from the table to remove.", parent=self.root)
            return
        rule = self._rules_by_iid[iid]
        try:
            self._store.remove_process_rule(rule.list_type, rule.rule_id)
            self._invalidate_policy_cache()
            self._status_var.set(f"Removed {rule.list_type} rule: {rule.pattern}")
        except Exception as exc:
            messagebox.showerror("Failed to Remove Rule", str(exc), parent=self.root)

    def _clear_ephemerals(self) -> None:
        self._recent_ephemerals.clear()
        self._ephemerals_table.set_rows([])
        self._eph_info_lbl.configure(text="0 short-lived processes in history")

    def _copy_sudo_command(self) -> None:
        cmd = f"sudo {sys.executable} -m mac_keeper --snapshot-dir {self._store.directory}"
        self._copy_text(cmd)
        self._status_var.set("Copied sudo launch command to clipboard.")

    def _inspect_anomaly_row(self, iid: str) -> None:
        if not iid.startswith("anom_") or iid.startswith("anom_host_"):
            return
        parts = iid.split("_")
        if len(parts) >= 2 and parts[1].isdigit():
            self._inspect_by_iid(parts[1])

    def _compare_snapshot_to_live(self, baseline_id: str) -> None:
        if self._live_snapshot is None:
            messagebox.showinfo("No Live Sample", "Wait for the first live poll before comparing.", parent=self.root)
            return
        live_snap = self._live_snapshot
        try:
            diff = self._store.compare_against_live(baseline_id, live_snap, validate_policy=True)
        except Exception as exc:
            messagebox.showerror("Live Comparison Failed", str(exc), parent=self.root)
            return
        SnapshotDiffWindow(
            self.root,
            diff,
            store=self._store,
            on_policy_changed=self._invalidate_policy_cache,
            on_recompute_diff=lambda: self._store.compare_against_live(
                baseline_id,
                self._live_snapshot or live_snap,
                validate_policy=True,
            ),
        )

    def _update_banner(self) -> None:
        if self._viewing_snapshot is not None:
            s = self._viewing_snapshot
            label_txt = f" ({s.label})" if s.label else ""
            self._banner.configure(bg=COLORS["banner_bg"])
            self._banner_lbl.configure(
                bg=COLORS["banner_bg"],
                text=f"SNAPSHOT VIEW: {s.snapshot_id}{label_txt}  ·  Captured {s.captured_at}  ·  {len(s.processes)} processes",
            )
            self._banner_btn.configure(text="Return to Live", command=self._return_to_live)
            self._banner_btn.pack(side=tk.RIGHT)
            if not self._banner.winfo_ismapped():
                self._banner.pack(fill=tk.X, after=self.root.winfo_children()[0])
            return

        if self._live_snapshot is not None:
            high_alerts = [a for a in self._live_snapshot.anomalies if a.severity == "high"]
            if high_alerts:
                top = high_alerts[0]
                self._banner.configure(bg=COLORS["alert_bg"])
                self._banner_lbl.configure(
                    bg=COLORS["alert_bg"],
                    text=f"SECURITY ALERT ({len(high_alerts)} high): {top.title} — {top.detail}",
                )
                self._banner_btn.configure(
                    text="View Audit Tab",
                    command=lambda: self._notebook.select(self._audit_tab),
                )
                self._banner_btn.pack(side=tk.RIGHT)
                if not self._banner.winfo_ismapped():
                    self._banner.pack(fill=tk.X, after=self.root.winfo_children()[0])
                return

            if not self._live_snapshot.system.per_process_net_available:
                notice = self._live_snapshot.system.net_notice
                self._banner.configure(bg=COLORS["warn_bg"])
                self._banner_lbl.configure(bg=COLORS["warn_bg"], text=f"Notice: {notice}")
                self._banner_btn.pack_forget()
                if not self._banner.winfo_ismapped():
                    self._banner.pack(fill=tk.X, after=self.root.winfo_children()[0])
                return

        if self._banner.winfo_ismapped():
            self._banner.pack_forget()

    def _capture_snapshot_async(self, label: str, include_sockets: bool) -> None:
        self._status_var.set("Capturing full system & I/O snapshot...")

        def worker() -> None:
            try:
                snap = self._monitor.poll(
                    include_connection_counts=True,
                    include_process_connections=include_sockets,
                    label=label,
                )
                saved_id = self._store.save(snap)
                self._result_queue.put(("saved_snapshot", (snap, saved_id)))
            except Exception as exc:
                self._result_queue.put(("error", f"Snapshot failed: {exc}"))

        threading.Thread(target=worker, daemon=True).start()

    def _open_historical_snapshot(self, snap: SystemSnapshot) -> None:
        self._viewing_snapshot = snap
        self._update_cards(snap)
        self._refresh_tables()
        self._update_audit_views(snap)
        self._update_banner()
        self._notebook.select(0)
        self._status_var.set(f"Viewing snapshot {snap.snapshot_id} ({len(snap.processes)} processes)")

    def _return_to_live(self) -> None:
        self._viewing_snapshot = None
        if self._live_snapshot:
            self._update_cards(self._live_snapshot)
            self._refresh_tables()
            self._update_audit_views(self._live_snapshot)
        self._update_banner()
        self._trigger_immediate_poll()

    def _export_active_snapshot(self) -> None:
        snap = self._active_snapshot()
        if snap is None:
            messagebox.showinfo("No Data", "Wait for the first sample before exporting.", parent=self)
            return
        target = filedialog.asksaveasfilename(
            parent=self.root,
            title="Export Snapshot",
            initialfile=f"{snap.snapshot_id}.json",
            defaultextension=".json",
            filetypes=[
                ("JSON Snapshot", "*.json"),
                ("CSV Table", "*.csv"),
                ("Markdown Report", "*.md"),
            ],
        )
        if not target:
            return
        out = Path(target)
        try:
            suffix = out.suffix.lower()
            if suffix == ".csv":
                export_snapshot_csv(snap, out)
            elif suffix == ".md":
                export_snapshot_markdown(snap, out)
            else:
                export_snapshot_json(snap, out)
            self._status_var.set(f"Exported snapshot to {out}")
        except Exception as exc:
            messagebox.showerror("Export Failed", str(exc), parent=self)

    def _toggle_pause(self) -> None:
        self._paused = not self._paused
        self._pause_btn.configure(text="Resume" if self._paused else "Pause")
        if not self._paused:
            self._trigger_immediate_poll()
        else:
            self._status_var.set("Live updates paused.")

    def _trigger_immediate_poll(self) -> None:
        self._wake_event.set()

    def _on_interval_change(self, _event: object) -> None:
        raw = self._interval_var.get().rstrip("s")
        try:
            self._poll_interval = max(1.0, float(raw))
            self._wake_event.set()
        except ValueError:
            pass

    def _current_selected_pid(self) -> int | None:
        current_tab = self._notebook.select()
        for table in self._tables.values():
            if str(table) == current_tab:
                iid = table.get_selected_iid()
                if iid and iid.isdigit():
                    return int(iid)
        return None

    def _inspect_selected(self) -> None:
        pid = self._current_selected_pid()
        if pid is None:
            messagebox.showinfo("Select Process", "Select a process row to inspect.", parent=self.root)
            return
        self._inspect_by_iid(str(pid))

    def _inspect_by_iid(self, iid: str) -> None:
        if not iid.isdigit():
            return
        pid = int(iid)
        proc = self._displayed_procs.get(pid)
        if proc is None:
            return
        ProcessInspectorWindow(
            self.root,
            process=proc,
            fetch_connections=self._monitor.inspect_process_connections,
            on_signal=self._send_signal,
            is_historical=self._viewing_snapshot is not None,
            fetch_signature=self._monitor.inspect_process_signature,
        )

    def _build_process_context_menu(self, menu: tk.Menu, iid: str) -> None:
        if not iid.isdigit():
            return
        pid = int(iid)
        proc = self._displayed_procs.get(pid)
        if proc is None:
            return
        menu.add_command(label=f"Inspect {proc.name} ({pid})", command=lambda: self._inspect_by_iid(iid))
        menu.add_command(label="Copy PID", command=lambda: self._copy_text(str(pid)))
        menu.add_command(
            label="Copy Command",
            command=lambda: self._copy_text(proc.command or proc.executable_path or proc.name),
        )
        menu.add_separator()
        menu.add_command(
            label=f"Add '{proc.name}' to Whitelist",
            command=lambda: self._quick_add_policy_rule("whitelist", proc.name, "name"),
        )
        if proc.executable_path:
            menu.add_command(
                label="Add Executable Path to Whitelist",
                command=lambda: self._quick_add_policy_rule("whitelist", proc.executable_path, "path"),
            )
        menu.add_command(
            label=f"Add '{proc.name}' to Blacklist",
            command=lambda: self._quick_add_policy_rule("blacklist", proc.name, "name"),
        )
        if proc.executable_path:
            menu.add_command(
                label="Add Executable Path to Blacklist",
                command=lambda: self._quick_add_policy_rule("blacklist", proc.executable_path, "path"),
            )
        if self._viewing_snapshot is None:
            menu.add_separator()
            menu.add_command(
                label="Quit (SIGTERM)",
                command=lambda: self._confirm_and_signal(proc, force=False),
            )
            menu.add_command(
                label="Force Quit (SIGKILL)",
                command=lambda: self._confirm_and_signal(proc, force=True),
            )

    def _quick_add_policy_rule(self, list_type: str, pattern: str, match_type: str) -> None:
        try:
            self._store.add_process_rule(list_type, pattern, match_type=match_type)
            self._invalidate_policy_cache()
            self._status_var.set(f"Added to {list_type} ({match_type}): {pattern}")
        except Exception as exc:
            messagebox.showerror("Policy Update Failed", str(exc), parent=self.root)

    def _copy_text(self, text: str) -> None:
        self.root.clipboard_clear()
        self.root.clipboard_append(text)
        self._status_var.set("Copied to clipboard.")

    def _signal_selected(self, force: bool) -> None:
        if self._viewing_snapshot is not None:
            messagebox.showinfo(
                "Snapshot Mode",
                "Return to Live mode to signal running processes.",
                parent=self.root,
            )
            return
        pid = self._current_selected_pid()
        if pid is None or pid not in self._displayed_procs:
            messagebox.showinfo("Select Process", "Select a process row first.", parent=self.root)
            return
        self._confirm_and_signal(self._displayed_procs[pid], force=force)

    def _confirm_and_signal(self, proc: ProcessMetrics, *, force: bool) -> None:
        action = "Force Quit (SIGKILL)" if force else "Quit (SIGTERM)"
        if not messagebox.askyesno(
            f"Confirm {action}",
            f"Send {action} to '{proc.name}' (PID {proc.pid})?",
            parent=self.root,
        ):
            return
        ok, msg = self._send_signal(proc.pid, force)
        self._status_var.set(msg)
        if not ok:
            messagebox.showerror("Signal Failed", msg, parent=self.root)
        else:
            self._trigger_immediate_poll()

    def _send_signal(self, pid: int, force: bool) -> tuple[bool, str]:
        return self._monitor.send_signal(pid, force=force)

    def _on_close(self) -> None:
        self._stop_event.set()
        self._wake_event.set()
        self._monitor.close()
        self._store.close()
        self.root.destroy()


def launch_gui(
    *,
    snapshot_dir: Path | None = None,
    refresh_seconds: float = 2.0,
    exclude_self: bool = True,
    enable_ephemeral_watcher: bool = True,
    use_eslogger: bool = False,
) -> None:
    """Launch the mac-keeper Tkinter Activity Monitor window."""
    root = tk.Tk()
    MacKeeperApp(
        root,
        snapshot_dir=snapshot_dir,
        refresh_seconds=refresh_seconds,
        exclude_self=exclude_self,
        enable_ephemeral_watcher=enable_ephemeral_watcher,
        use_eslogger=use_eslogger,
    )
    root.mainloop()
