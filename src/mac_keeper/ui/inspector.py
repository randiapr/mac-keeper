"""Process Inspector dialog showing full metadata, I/O totals, and live sockets."""

from __future__ import annotations

import threading
import tkinter as tk
from tkinter import messagebox, ttk
from typing import Callable

from mac_keeper.collectors.process import CodeSignatureInfo, inspect_code_signature
from mac_keeper.formatting import (
    describe_state,
    format_bytes,
    format_cpu_time,
    format_percent,
    format_rate,
    format_timestamp,
)
from mac_keeper.models import NetworkConnection, ProcessMetrics
from mac_keeper.ui.theme import COLORS, FONT_FAMILY, MONO_FAMILY
from mac_keeper.ui.widgets import ColumnSpec, SortableTable


class ProcessInspectorWindow(tk.Toplevel):
    """Detailed process inspector window (similar to Activity Monitor's Inspect)."""

    def __init__(
        self,
        parent: tk.Misc,
        process: ProcessMetrics,
        fetch_connections: Callable[[int], list[NetworkConnection]],
        on_signal: Callable[[int, bool], tuple[bool, str]],
        is_historical: bool = False,
        fetch_signature: Callable[[str], CodeSignatureInfo] | None = None,
    ) -> None:
        super().__init__(parent)
        self._process = process
        self._fetch_connections = fetch_connections
        self._on_signal = on_signal
        self._is_historical = is_historical
        self._fetch_signature = fetch_signature or inspect_code_signature

        self.title(f"Inspect — {process.name} (PID {process.pid})")
        self.geometry("780x620")
        self.minsize(660, 500)
        self.configure(bg=COLORS["bg"])

        self._build_ui()
        self._populate_metrics(process)
        if process.connections:
            self._populate_connections(process.connections)
        if not is_historical:
            self._refresh_connections_async()
        self._refresh_signature_async()

    def _build_ui(self) -> None:
        top = tk.Frame(self, bg=COLORS["surface"], padx=14, pady=10)
        top.pack(fill=tk.X)

        self._title_lbl = tk.Label(
            top,
            text=f"{self._process.name}  (PID {self._process.pid})",
            bg=COLORS["surface"],
            fg=COLORS["text"],
            font=(FONT_FAMILY, 14, "bold"),
            anchor="w",
        )
        self._title_lbl.pack(side=tk.LEFT, fill=tk.X, expand=True)

        btn_frame = tk.Frame(top, bg=COLORS["surface"])
        btn_frame.pack(side=tk.RIGHT)

        ttk.Button(btn_frame, text="Copy Command", command=self._copy_command).pack(
            side=tk.LEFT, padx=(0, 6)
        )
        if not self._is_historical:
            ttk.Button(
                btn_frame,
                text="Refresh Sockets",
                command=self._refresh_connections_async,
            ).pack(side=tk.LEFT, padx=(0, 6))
            ttk.Button(
                btn_frame,
                text="Quit",
                command=lambda: self._confirm_signal(force=False),
            ).pack(side=tk.LEFT, padx=(0, 6))
            ttk.Button(
                btn_frame,
                text="Force Quit",
                style="Danger.TButton",
                command=lambda: self._confirm_signal(force=True),
            ).pack(side=tk.LEFT)

        body = tk.Frame(self, bg=COLORS["bg"], padx=14, pady=10)
        body.pack(fill=tk.BOTH, expand=True)

        # Key-value metadata grid
        grid_frame = tk.Frame(
            body,
            bg=COLORS["surface"],
            highlightbackground=COLORS["border"],
            highlightthickness=1,
            padx=12,
            pady=10,
        )
        grid_frame.pack(fill=tk.X)

        self._field_labels: dict[str, tk.Label] = {}
        fields = [
            ("pid", "PID"),
            ("ppid", "Parent PID"),
            ("user", "User"),
            ("state", "State"),
            ("cpu", "CPU Usage"),
            ("cpu_time", "CPU Time"),
            ("memory", "Memory (Footprint)"),
            ("rss", "Resident (RSS)"),
            ("threads", "Threads"),
            ("open_files", "Open Files"),
            ("net_in", "Network Incoming"),
            ("net_out", "Network Outgoing"),
            ("disk_read", "Disk Read"),
            ("disk_write", "Disk Written"),
            ("started", "Started At"),
            ("conns", "Connections"),
            ("visibility", "Visibility"),
            ("sources", "Observed By"),
            ("policy", "Policy Status"),
            ("signature", "Code Signature"),
            ("anomalies", "Anomaly Flags"),
        ]
        for idx, (key, caption) in enumerate(fields):
            r = idx // 2
            c = (idx % 2) * 2
            tk.Label(
                grid_frame,
                text=f"{caption}:",
                bg=COLORS["surface"],
                fg=COLORS["text_muted"],
                font=(FONT_FAMILY, 10),
                anchor="w",
                width=18,
            ).grid(row=r, column=c, sticky="w", padx=(0, 4), pady=2)
            val_lbl = tk.Label(
                grid_frame,
                text="-",
                bg=COLORS["surface"],
                fg=COLORS["text"],
                font=(MONO_FAMILY, 10),
                anchor="w",
            )
            val_lbl.grid(row=r, column=c + 1, sticky="ew", padx=(0, 18), pady=2)
            self._field_labels[key] = val_lbl
        grid_frame.columnconfigure(1, weight=1)
        grid_frame.columnconfigure(3, weight=1)

        # Executable / Command box
        cmd_frame = tk.Frame(body, bg=COLORS["bg"])
        cmd_frame.pack(fill=tk.X, pady=(10, 6))
        tk.Label(
            cmd_frame,
            text="EXECUTABLE / COMMAND",
            bg=COLORS["bg"],
            fg=COLORS["text_muted"],
            font=(FONT_FAMILY, 9, "bold"),
            anchor="w",
        ).pack(fill=tk.X)
        self._cmd_text = tk.Text(
            cmd_frame,
            height=3,
            wrap="word",
            bg=COLORS["surface"],
            fg=COLORS["text"],
            font=(MONO_FAMILY, 10),
            relief="flat",
            highlightbackground=COLORS["border"],
            highlightthickness=1,
            padx=8,
            pady=6,
        )
        self._cmd_text.pack(fill=tk.X, pady=(3, 0))

        # Open Network Connections table
        conn_hdr = tk.Frame(body, bg=COLORS["bg"])
        conn_hdr.pack(fill=tk.X, pady=(8, 4))
        tk.Label(
            conn_hdr,
            text="OPEN NETWORK CONNECTIONS (IN / OUT)",
            bg=COLORS["bg"],
            fg=COLORS["text_muted"],
            font=(FONT_FAMILY, 9, "bold"),
            anchor="w",
        ).pack(side=tk.LEFT)
        self._conn_status_lbl = tk.Label(
            conn_hdr,
            text="Loading..." if not self._is_historical else "Snapshot data",
            bg=COLORS["bg"],
            fg=COLORS["text_muted"],
            font=(FONT_FAMILY, 10),
            anchor="e",
        )
        self._conn_status_lbl.pack(side=tk.RIGHT)

        self._conn_table = SortableTable(
            body,
            columns=[
                ColumnSpec("proto", "Proto", 70, anchor="w"),
                ColumnSpec("local", "Local Endpoint", 190, anchor="w", stretch=True),
                ColumnSpec("remote", "Remote Endpoint", 210, anchor="w", stretch=True),
                ColumnSpec("state", "State", 100, anchor="w"),
                ColumnSpec("in", "Bytes In", 90, anchor="e"),
                ColumnSpec("out", "Bytes Out", 90, anchor="e"),
            ],
            default_sort=("in", True),
        )
        self._conn_table.pack(fill=tk.BOTH, expand=True)

    def _populate_metrics(self, p: ProcessMetrics) -> None:
        self._field_labels["pid"].configure(text=str(p.pid))
        self._field_labels["ppid"].configure(text=str(p.ppid))
        self._field_labels["user"].configure(text=p.user or "-")
        self._field_labels["state"].configure(text=describe_state(p.state))
        self._field_labels["cpu"].configure(text=format_percent(p.cpu_percent))
        self._field_labels["cpu_time"].configure(text=format_cpu_time(p.cpu_time_seconds))
        self._field_labels["memory"].configure(
            text=f"{format_bytes(p.effective_memory_bytes)} ({format_percent(p.memory_percent)})"
        )
        self._field_labels["rss"].configure(text=format_bytes(p.memory_rss_bytes))
        self._field_labels["threads"].configure(text=str(p.threads))
        self._field_labels["open_files"].configure(text=str(p.open_files))
        self._field_labels["net_in"].configure(
            text=f"{format_bytes(p.net_bytes_in)}  ({format_rate(p.net_in_rate_bps)})",
            fg=COLORS["green"] if p.net_bytes_in > 0 else COLORS["text"],
        )
        self._field_labels["net_out"].configure(
            text=f"{format_bytes(p.net_bytes_out)}  ({format_rate(p.net_out_rate_bps)})",
            fg=COLORS["orange"] if p.net_bytes_out > 0 else COLORS["text"],
        )
        self._field_labels["disk_read"].configure(
            text=f"{format_bytes(p.disk_bytes_read)}  ({format_rate(p.disk_read_rate_bps)})"
        )
        self._field_labels["disk_write"].configure(
            text=f"{format_bytes(p.disk_bytes_written)}  ({format_rate(p.disk_write_rate_bps)})"
        )
        self._field_labels["started"].configure(text=format_timestamp(p.start_time))
        self._field_labels["conns"].configure(text=str(p.net_connections_count))
        self._field_labels["visibility"].configure(
            text=p.visibility or "full",
            fg=COLORS["orange"] if p.visibility != "full" else COLORS["green"],
        )
        self._field_labels["sources"].configure(text=", ".join(p.sources) if p.sources else "-")
        policy_txt = (p.policy_status or "unlisted").upper()
        if p.policy_rule:
            policy_txt += f" ({p.policy_rule})"
        policy_fg = (
            COLORS["red"]
            if p.policy_status == "blacklisted"
            else (COLORS["green"] if p.policy_status == "whitelisted" else COLORS["text_muted"])
        )
        self._field_labels["policy"].configure(text=policy_txt, fg=policy_fg)
        self._field_labels["signature"].configure(
            text="Checking..." if p.executable_path else "Unavailable (no path)",
            fg=COLORS["text_muted"],
        )
        if p.anomaly_codes:
            self._field_labels["anomalies"].configure(
                text=", ".join(p.anomaly_codes),
                fg=COLORS["red"],
            )
        else:
            self._field_labels["anomalies"].configure(text="None", fg=COLORS["green"])

        self._cmd_text.configure(state="normal")
        self._cmd_text.delete("1.0", tk.END)
        lines = []
        if p.executable_path:
            lines.append(f"Path: {p.executable_path}")
        if p.command and p.command != p.executable_path:
            lines.append(f"Cmd:  {p.command}")
        self._cmd_text.insert("1.0", "\n".join(lines) or "(unavailable)")
        self._cmd_text.configure(state="disabled")

    def _populate_connections(self, connections: list[NetworkConnection]) -> None:
        rows = []
        for idx, c in enumerate(connections):
            tags = ("net_active",) if (c.bytes_in > 0 or c.bytes_out > 0) else ()
            rows.append(
                (
                    f"conn_{idx}",
                    (
                        c.protocol,
                        c.local_address,
                        c.remote_address,
                        c.state or "-",
                        format_bytes(c.bytes_in),
                        format_bytes(c.bytes_out),
                    ),
                    {
                        "proto": c.protocol,
                        "local": c.local_address,
                        "remote": c.remote_address,
                        "state": c.state,
                        "in": c.bytes_in,
                        "out": c.bytes_out,
                    },
                    tags,
                )
            )
        self._conn_table.set_rows(rows)
        self._field_labels["conns"].configure(text=str(len(connections)))
        self._conn_status_lbl.configure(
            text=f"{len(connections)} socket(s) found"
            if connections
            else "No active IP sockets visible for this process"
        )

    def _refresh_connections_async(self) -> None:
        self._conn_status_lbl.configure(text="Querying sockets...")
        pid = self._process.pid

        def worker() -> None:
            conns = self._fetch_connections(pid)
            try:
                self.after(0, lambda: self._safe_apply_connections(conns))
            except tk.TclError:
                pass

        threading.Thread(target=worker, daemon=True).start()

    def _safe_apply_connections(self, conns: list[NetworkConnection]) -> None:
        if self.winfo_exists():
            self._populate_connections(conns)

    def _refresh_signature_async(self) -> None:
        exe_path = self._process.executable_path
        if not exe_path:
            return

        def worker() -> None:
            info = self._fetch_signature(exe_path)
            try:
                self.after(0, lambda: self._safe_apply_signature(info))
            except tk.TclError:
                pass

        threading.Thread(target=worker, daemon=True).start()

    def _safe_apply_signature(self, info: CodeSignatureInfo) -> None:
        if not self.winfo_exists():
            return
        color = {
            "apple": COLORS["green"],
            "signed": COLORS["cyan"],
            "adhoc": COLORS["orange"],
            "unsigned": COLORS["red"],
        }.get(info.status, COLORS["text_muted"])
        self._field_labels["signature"].configure(text=info.summary or info.status, fg=color)

    def _copy_command(self) -> None:
        text = self._process.command or self._process.executable_path or self._process.name
        self.clipboard_clear()
        self.clipboard_append(text)
        self._conn_status_lbl.configure(text="Copied command to clipboard.")

    def _confirm_signal(self, *, force: bool) -> None:
        label = "Force Quit (SIGKILL)" if force else "Quit (SIGTERM)"
        ok = messagebox.askyesno(
            f"Confirm {label}",
            f"Send {label} to '{self._process.name}' (PID {self._process.pid})?",
            parent=self,
        )
        if not ok:
            return
        success, msg = self._on_signal(self._process.pid, force)
        if success:
            messagebox.showinfo("Signal Sent", msg, parent=self)
        else:
            messagebox.showerror("Action Failed", msg, parent=self)
