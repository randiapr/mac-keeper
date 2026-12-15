"""Reusable Tkinter widgets: Sparkline metric cards and sortable ProcessTable."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from typing import Any, Callable
import tkinter as tk
from tkinter import ttk

from mac_keeper.ui.theme import COLORS, FONT_FAMILY, MONO_FAMILY


class SparklineCard(tk.Frame):
    """Compact metric card with headline, subtitle, and live rolling sparkline graph."""

    def __init__(
        self,
        parent: tk.Widget,
        title: str,
        primary_color: str,
        secondary_color: str | None = None,
        max_points: int = 45,
        fixed_max: float | None = None,
    ) -> None:
        super().__init__(
            parent,
            bg=COLORS["surface"],
            highlightbackground=COLORS["border"],
            highlightthickness=1,
            padx=12,
            pady=8,
        )
        self._primary_color = primary_color
        self._secondary_color = secondary_color
        self._fixed_max = fixed_max
        self._series1: deque[float] = deque([0.0] * max_points, maxlen=max_points)
        self._series2: deque[float] | None = (
            deque([0.0] * max_points, maxlen=max_points) if secondary_color else None
        )

        header = tk.Frame(self, bg=COLORS["surface"])
        header.pack(fill=tk.X)

        self._title_lbl = tk.Label(
            header,
            text=title.upper(),
            bg=COLORS["surface"],
            fg=COLORS["text_muted"],
            font=(FONT_FAMILY, 9, "bold"),
            anchor="w",
        )
        self._title_lbl.pack(side=tk.LEFT)

        self._badge_lbl = tk.Label(
            header,
            text="",
            bg=COLORS["surface"],
            fg=primary_color,
            font=(MONO_FAMILY, 9),
            anchor="e",
        )
        self._badge_lbl.pack(side=tk.RIGHT)

        self._value_lbl = tk.Label(
            self,
            text="--",
            bg=COLORS["surface"],
            fg=COLORS["text"],
            font=(FONT_FAMILY, 16, "bold"),
            anchor="w",
        )
        self._value_lbl.pack(fill=tk.X, pady=(2, 0))

        self._sub_lbl = tk.Label(
            self,
            text="",
            bg=COLORS["surface"],
            fg=COLORS["text_muted"],
            font=(FONT_FAMILY, 10),
            anchor="w",
        )
        self._sub_lbl.pack(fill=tk.X, pady=(1, 4))

        self._canvas = tk.Canvas(
            self,
            height=38,
            bg=COLORS["bg"],
            highlightthickness=0,
        )
        self._canvas.pack(fill=tk.X, expand=True)
        self._canvas.bind("<Configure>", lambda _e: self._redraw())

    def push(
        self,
        value_text: str,
        subtitle: str,
        point1: float,
        point2: float | None = None,
        badge: str = "",
    ) -> None:
        self._value_lbl.configure(text=value_text)
        self._sub_lbl.configure(text=subtitle)
        self._badge_lbl.configure(text=badge)
        self._series1.append(max(0.0, float(point1)))
        if self._series2 is not None and point2 is not None:
            self._series2.append(max(0.0, float(point2)))
        self._redraw()

    def _redraw(self) -> None:
        c = self._canvas
        c.delete("all")
        w = max(c.winfo_width(), 60)
        h = max(c.winfo_height(), 28)

        # Subtle horizontal gridlines
        for frac in (0.25, 0.5, 0.75):
            y = int(h * frac)
            c.create_line(0, y, w, y, fill=COLORS["border"], dash=(2, 4))

        max_val = self._fixed_max
        if max_val is None:
            peak = max(self._series1) if self._series1 else 0.0
            if self._series2:
                peak = max(peak, max(self._series2))
            max_val = max(peak * 1.15, 1.0)

        self._draw_series(c, self._series1, w, h, max_val, self._primary_color)
        if self._series2 is not None and self._secondary_color:
            self._draw_series(c, self._series2, w, h, max_val, self._secondary_color)

    @staticmethod
    def _draw_series(
        canvas: tk.Canvas,
        series: deque[float],
        width: int,
        height: int,
        max_val: float,
        color: str,
    ) -> None:
        n = len(series)
        if n < 2:
            return
        coords: list[float] = []
        step = width / (n - 1)
        pad_top = 3
        usable_h = max(1, height - pad_top - 2)
        for i, val in enumerate(series):
            x = i * step
            ratio = min(1.0, max(0.0, val / max_val))
            y = height - 2 - (ratio * usable_h)
            coords.extend((x, y))
        canvas.create_line(*coords, fill=color, width=2, smooth=False)


@dataclass(frozen=True)
class ColumnSpec:
    key: str
    heading: str
    width: int
    anchor: str = "e"
    stretch: bool = False


class SortableTable(tk.Frame):
    """Sortable ttk.Treeview wrapper that preserves selection and scroll across updates."""

    def __init__(
        self,
        parent: tk.Widget,
        columns: list[ColumnSpec],
        default_sort: tuple[str, bool] | None = None,
        on_double_click: Callable[[str], None] | None = None,
        on_select: Callable[[str | None], None] | None = None,
        context_menu_builder: Callable[[tk.Menu, str], None] | None = None,
    ) -> None:
        super().__init__(parent, bg=COLORS["bg"])
        self._columns = columns
        self._col_map = {c.key: c for c in columns}
        self._sort_key = default_sort[0] if default_sort else columns[0].key
        self._sort_desc = default_sort[1] if default_sort else True
        self._on_double_click = on_double_click
        self._on_select = on_select
        self._context_menu_builder = context_menu_builder
        self._rows_cache: list[tuple[str, tuple[Any, ...], dict[str, Any], tuple[str, ...]]] = []

        col_ids = [c.key for c in columns]
        self.tree = ttk.Treeview(
            self,
            columns=col_ids,
            show="headings",
            selectmode="browse",
        )

        for col in columns:
            self.tree.heading(
                col.key,
                text=col.heading,
                anchor=col.anchor,
                command=lambda k=col.key: self.toggle_sort(k),
            )
            self.tree.column(
                col.key,
                width=col.width,
                minwidth=48,
                anchor=col.anchor,
                stretch=col.stretch,
            )

        self.tree.tag_configure("even", background=COLORS["row_even"])
        self.tree.tag_configure("odd", background=COLORS["row_odd"])
        self.tree.tag_configure("net_active", foreground=COLORS["green"])
        self.tree.tag_configure("high_cpu", foreground=COLORS["orange"])
        self.tree.tag_configure("new_proc", foreground=COLORS["green"])
        self.tree.tag_configure("exited_proc", foreground=COLORS["red"])
        self.tree.tag_configure("anomaly_high", foreground=COLORS["red"])
        self.tree.tag_configure("anomaly_warn", foreground=COLORS["orange"])
        self.tree.tag_configure("whitelisted", foreground=COLORS["green"])
        self.tree.tag_configure("limited_vis", foreground=COLORS["text_muted"])

        y_scroll = ttk.Scrollbar(self, orient=tk.VERTICAL, command=self.tree.yview)
        x_scroll = ttk.Scrollbar(self, orient=tk.HORIZONTAL, command=self.tree.xview)
        self.tree.configure(yscrollcommand=y_scroll.set, xscrollcommand=x_scroll.set)

        self.tree.grid(row=0, column=0, sticky="nsew")
        y_scroll.grid(row=0, column=1, sticky="ns")
        x_scroll.grid(row=1, column=0, sticky="ew")
        self.rowconfigure(0, weight=1)
        self.columnconfigure(0, weight=1)

        self.tree.bind("<Double-1>", self._handle_double_click)
        self.tree.bind("<<TreeviewSelect>>", self._handle_select)
        # macOS right-click can be Button-2 or Control-Button-1
        self.tree.bind("<Button-2>", self._handle_right_click)
        self.tree.bind("<Button-3>", self._handle_right_click)
        self.tree.bind("<Control-Button-1>", self._handle_right_click)

        self._update_heading_indicators()

    def toggle_sort(self, key: str) -> None:
        if self._sort_key == key:
            self._sort_desc = not self._sort_desc
        else:
            self._sort_key = key
            col = self._col_map.get(key)
            # Default alphabetical ascending for left-aligned text columns, descending for numbers
            self._sort_desc = (col.anchor != "w") if col else True
        self._update_heading_indicators()
        self._render_rows()

    def _update_heading_indicators(self) -> None:
        for col in self._columns:
            arrow = ""
            if col.key == self._sort_key:
                arrow = " ▼" if self._sort_desc else " ▲"
            self.tree.heading(col.key, text=f"{col.heading}{arrow}")

    def set_rows(
        self,
        rows: list[tuple[str, tuple[Any, ...], dict[str, Any], tuple[str, ...]]],
    ) -> None:
        """Update table rows.

        Each row tuple is: (iid, display_values, sort_values_dict, extra_tags)
        """
        self._rows_cache = rows
        self._render_rows()

    def _render_rows(self) -> None:
        selected = self.tree.selection()
        selected_id = selected[0] if selected else None
        y_first, _ = self.tree.yview()

        sort_key = self._sort_key
        sorted_rows = sorted(
            self._rows_cache,
            key=lambda r: _safe_sort_val(r[2].get(sort_key)),
            reverse=self._sort_desc,
        )

        self.tree.delete(*self.tree.get_children())
        for idx, (iid, display_vals, _sort_vals, extra_tags) in enumerate(sorted_rows):
            stripe = "even" if idx % 2 == 0 else "odd"
            tags = (stripe, *extra_tags)
            self.tree.insert("", tk.END, iid=iid, values=display_vals, tags=tags)

        if selected_id and self.tree.exists(selected_id):
            self.tree.selection_set(selected_id)
            self.tree.focus(selected_id)
        try:
            self.tree.yview_moveto(y_first)
        except tk.TclError:
            pass

    def get_selected_iid(self) -> str | None:
        sel = self.tree.selection()
        return sel[0] if sel else None

    def _handle_double_click(self, event: tk.Event[Any]) -> None:
        iid = self.tree.identify_row(event.y)
        if iid and self._on_double_click:
            self._on_double_click(iid)

    def _handle_select(self, _event: tk.Event[Any]) -> None:
        if self._on_select:
            self._on_select(self.get_selected_iid())

    def _handle_right_click(self, event: tk.Event[Any]) -> None:
        if not self._context_menu_builder:
            return
        iid = self.tree.identify_row(event.y)
        if not iid:
            return
        self.tree.selection_set(iid)
        self.tree.focus(iid)
        menu = tk.Menu(
            self,
            tearoff=0,
            bg=COLORS["surface_alt"],
            fg=COLORS["text"],
            activebackground=COLORS["accent"],
            activeforeground="#0E1117",
        )
        self._context_menu_builder(menu, iid)
        try:
            menu.tk_popup(event.x_root, event.y_root)
        finally:
            menu.grab_release()


def _safe_sort_val(val: Any) -> Any:
    if isinstance(val, str):
        return val.lower()
    if val is None:
        return 0
    return val
