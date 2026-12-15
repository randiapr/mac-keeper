"""Dark macOS Activity Monitor theme and ttk styling."""

from __future__ import annotations

import tkinter as tk
from tkinter import ttk

COLORS = {
    "bg": "#16181D",
    "surface": "#1E2128",
    "surface_alt": "#242832",
    "border": "#2E3340",
    "text": "#ECEFF4",
    "text_muted": "#9AA4B2",
    "accent": "#4C9AFF",
    "accent_hover": "#69ACFF",
    "green": "#34D399",      # Incoming data / healthy / whitelisted
    "orange": "#FB923C",     # Outgoing data / warning
    "yellow": "#FBBF24",     # Info / caution
    "purple": "#A78BFA",     # Memory
    "cyan": "#38BDF8",       # CPU
    "red": "#F87171",        # High CPU / force quit / exited / anomaly high
    "row_even": "#1B1E24",
    "row_odd": "#20242C",
    "row_select": "#2A4365",
    "banner_bg": "#23324A",
    "warn_bg": "#3A2A1B",
    "alert_bg": "#4A1D24",
}

FONT_FAMILY = "SF Pro Text"
MONO_FAMILY = "Menlo"


def configure_styles(root: tk.Tk) -> ttk.Style:
    """Apply consistent dark theme across ttk widgets (Tk 8.5 and Tk 9.0 safe)."""
    style = ttk.Style(root)
    try:
        style.theme_use("clam")
    except tk.TclError:
        pass

    root.configure(bg=COLORS["bg"])

    style.configure(
        ".",
        background=COLORS["bg"],
        foreground=COLORS["text"],
        fieldbackground=COLORS["surface"],
        bordercolor=COLORS["border"],
        font=(FONT_FAMILY, 11),
    )

    style.configure("TFrame", background=COLORS["bg"])
    style.configure("Surface.TFrame", background=COLORS["surface"])
    style.configure("TLabel", background=COLORS["bg"], foreground=COLORS["text"])
    style.configure("Muted.TLabel", background=COLORS["bg"], foreground=COLORS["text_muted"])
    style.configure("Surface.TLabel", background=COLORS["surface"], foreground=COLORS["text"])

    style.configure(
        "TButton",
        background=COLORS["surface_alt"],
        foreground=COLORS["text"],
        bordercolor=COLORS["border"],
        padding=(10, 5),
        relief="flat",
    )
    style.map(
        "TButton",
        background=[("active", "#313746"), ("pressed", "#3B4254")],
        foreground=[("disabled", COLORS["text_muted"])],
    )

    style.configure(
        "Primary.TButton",
        background=COLORS["accent"],
        foreground="#0E1117",
        bordercolor=COLORS["accent"],
        padding=(12, 5),
        font=(FONT_FAMILY, 11, "bold"),
    )
    style.map(
        "Primary.TButton",
        background=[("active", COLORS["accent_hover"]), ("pressed", "#3B82F6")],
    )

    style.configure(
        "Danger.TButton",
        background="#5B2327",
        foreground="#FECACA",
        bordercolor="#7F1D1D",
        padding=(10, 5),
    )
    style.map(
        "Danger.TButton",
        background=[("active", "#7F1D1D"), ("pressed", "#991B1B")],
    )

    style.configure(
        "TEntry",
        fieldbackground=COLORS["surface"],
        foreground=COLORS["text"],
        insertcolor=COLORS["text"],
        bordercolor=COLORS["border"],
        padding=(6, 4),
    )

    style.configure(
        "TCombobox",
        fieldbackground=COLORS["surface"],
        background=COLORS["surface_alt"],
        foreground=COLORS["text"],
        arrowcolor=COLORS["text"],
        bordercolor=COLORS["border"],
        padding=(4, 3),
    )
    style.map(
        "TCombobox",
        fieldbackground=[("readonly", COLORS["surface"])],
        foreground=[("readonly", COLORS["text"])],
        selectbackground=[("readonly", COLORS["surface"])],
        selectforeground=[("readonly", COLORS["text"])],
    )

    style.configure(
        "TNotebook",
        background=COLORS["bg"],
        borderwidth=0,
        tabmargins=(2, 4, 2, 0),
    )
    style.configure(
        "TNotebook.Tab",
        background=COLORS["surface"],
        foreground=COLORS["text_muted"],
        padding=(14, 6),
        borderwidth=0,
        font=(FONT_FAMILY, 11),
    )
    style.map(
        "TNotebook.Tab",
        background=[("selected", COLORS["surface_alt"]), ("active", "#262B36")],
        foreground=[("selected", COLORS["text"]), ("active", COLORS["text"])],
    )

    style.configure(
        "Treeview",
        background=COLORS["row_even"],
        fieldbackground=COLORS["row_even"],
        foreground=COLORS["text"],
        borderwidth=0,
        rowheight=24,
        font=(FONT_FAMILY, 11),
    )
    style.map(
        "Treeview",
        background=[("selected", COLORS["row_select"])],
        foreground=[("selected", "#FFFFFF")],
    )
    style.configure(
        "Treeview.Heading",
        background=COLORS["surface_alt"],
        foreground=COLORS["text"],
        bordercolor=COLORS["border"],
        relief="flat",
        padding=(6, 5),
        font=(FONT_FAMILY, 10, "bold"),
    )
    style.map(
        "Treeview.Heading",
        background=[("active", "#323847")],
    )

    style.configure(
        "Vertical.TScrollbar",
        background=COLORS["surface_alt"],
        troughcolor=COLORS["bg"],
        bordercolor=COLORS["bg"],
        arrowcolor=COLORS["text_muted"],
    )
    style.configure(
        "Horizontal.TScrollbar",
        background=COLORS["surface_alt"],
        troughcolor=COLORS["bg"],
        bordercolor=COLORS["bg"],
        arrowcolor=COLORS["text_muted"],
    )
    return style
