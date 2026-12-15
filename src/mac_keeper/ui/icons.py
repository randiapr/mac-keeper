"""Application icon asset resolution and Tkinter PhotoImage loading."""

from __future__ import annotations

from importlib import resources
from pathlib import Path
import sys
import tkinter as tk

APP_ICON_ICNS = "mac-keeper.icns"
APP_ICON_PNG = "mac-keeper.png"
TOOLBAR_ICON_PNG = "mac-keeper-24.png"


def get_asset_path(filename: str) -> Path | None:
    """Resolve a packaged asset file path across source, wheel, and PyInstaller builds."""
    try:
        candidate = resources.files("mac_keeper.assets").joinpath(filename)
        if candidate.is_file():
            return Path(str(candidate))
    except (FileNotFoundError, ModuleNotFoundError, TypeError, OSError):
        pass

    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        bundled = Path(meipass) / "mac_keeper" / "assets" / filename
        if bundled.is_file():
            return bundled

    fallback = Path(__file__).resolve().parents[1] / "assets" / filename
    if fallback.is_file():
        return fallback
    return None


def load_photo_image(filename: str, *, master: tk.Misc | None = None) -> tk.PhotoImage | None:
    """Load a packaged PNG icon as a Tk PhotoImage, returning None if unsupported/missing."""
    path = get_asset_path(filename)
    if path is None:
        return None
    try:
        return tk.PhotoImage(file=str(path), master=master)
    except (tk.TclError, OSError):
        return None


def apply_window_icon(root: tk.Tk) -> tk.PhotoImage | None:
    """Apply the mac-keeper application icon to the Tk root and child Toplevel windows.

    Returns the PhotoImage reference so the caller can retain it against garbage collection.
    """
    icon = load_photo_image(APP_ICON_PNG, master=root)
    if icon is None:
        return None
    try:
        root.iconphoto(True, icon)
    except tk.TclError:
        return None
    return icon
