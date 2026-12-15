"""Human-readable formatting helpers for bytes, rates, durations, and states."""

from __future__ import annotations

from datetime import datetime


def format_bytes(num_bytes: int | float, *, signed: bool = False) -> str:
    """Format a byte count using binary-friendly human units (B, KB, MB, GB, TB)."""
    sign = ""
    value = float(num_bytes)
    if value < 0:
        sign = "-"
        value = abs(value)
    elif signed and value > 0:
        sign = "+"

    units = ("B", "KB", "MB", "GB", "TB", "PB")
    idx = 0
    while value >= 1024.0 and idx < len(units) - 1:
        value /= 1024.0
        idx += 1

    if idx == 0:
        return f"{sign}{int(round(value))} B"
    if value >= 100:
        return f"{sign}{value:.0f} {units[idx]}"
    if value >= 10:
        return f"{sign}{value:.1f} {units[idx]}"
    return f"{sign}{value:.2f} {units[idx]}"


def format_rate(bytes_per_sec: float) -> str:
    """Format a byte/sec rate string."""
    if bytes_per_sec <= 0.5:
        return "0 B/s"
    return f"{format_bytes(bytes_per_sec)}/s"


def format_percent(value: float, *, signed: bool = False) -> str:
    """Format a percentage with 1 decimal place."""
    if signed and value > 0:
        return f"+{value:.1f}%"
    return f"{value:.1f}%"


def format_cpu_time(seconds: float) -> str:
    """Format cumulative CPU seconds as H:MM:SS or M:SS.t."""
    if seconds < 0:
        seconds = 0.0
    total_sec = int(seconds)
    hours, rem = divmod(total_sec, 3600)
    minutes, secs = divmod(rem, 60)
    if hours > 0:
        return f"{hours}:{minutes:02d}:{secs:02d}"
    tenths = int((seconds - total_sec) * 10)
    return f"{minutes}:{secs:02d}.{tenths}"


def format_timestamp(epoch: float) -> str:
    """Format a POSIX epoch timestamp to local date/time string."""
    if epoch <= 0:
        return "-"
    try:
        return datetime.fromtimestamp(epoch).strftime("%Y-%m-%d %H:%M:%S")
    except (OverflowError, OSError, ValueError):
        return "-"


def describe_state(raw_state: str) -> str:
    """Map macOS BSD process state letters into readable labels."""
    if not raw_state:
        return "Unknown"
    code = raw_state[0].upper()
    mapping = {
        "R": "Running",
        "S": "Sleeping",
        "I": "Idle",
        "T": "Stopped",
        "U": "Uninterruptible",
        "Z": "Zombie",
    }
    return mapping.get(code, raw_state)


def parse_human_bytes(text: str) -> int:
    """Parse exact integer or human-readable byte string (e.g. '12.5 MiB', '4096')."""
    cleaned = text.strip()
    if not cleaned:
        return 0
    try:
        return int(cleaned)
    except ValueError:
        pass

    multipliers = {
        "B": 1,
        "K": 1024,
        "KB": 1000,
        "KIB": 1024,
        "M": 1024**2,
        "MB": 1000**2,
        "MIB": 1024**2,
        "G": 1024**3,
        "GB": 1000**3,
        "GIB": 1024**3,
        "T": 1024**4,
        "TB": 1000**4,
        "TIB": 1024**4,
    }
    parts = cleaned.split()
    if len(parts) == 2:
        num_str, unit = parts[0], parts[1].upper()
        mult = multipliers.get(unit)
        if mult is not None:
            try:
                return int(float(num_str) * mult)
            except ValueError:
                return 0

    # Handle glued unit like "12MiB" or "4.5KB"
    idx = 0
    while idx < len(cleaned) and (cleaned[idx].isdigit() or cleaned[idx] in ".-"):
        idx += 1
    if 0 < idx < len(cleaned):
        num_str = cleaned[:idx]
        unit = cleaned[idx:].strip().upper()
        mult = multipliers.get(unit)
        if mult is not None:
            try:
                return int(float(num_str) * mult)
            except ValueError:
                return 0
    return 0
