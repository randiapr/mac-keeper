"""CLI entry point for mac-keeper (GUI Activity Monitor + headless snapshot mode)."""

from __future__ import annotations

import argparse
from pathlib import Path
import sys
import time

from mac_keeper.formatting import format_bytes, format_percent
from mac_keeper.monitor import SystemMonitor
from mac_keeper.snapshots import (
    DEFAULT_SNAPSHOT_DIR,
    SnapshotStore,
    export_snapshot_csv,
    export_snapshot_json,
    export_snapshot_markdown,
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mac-keeper",
        description="macOS Activity Monitor-style process & network I/O watcher with Tkinter UI.",
    )
    parser.add_argument(
        "--snapshot",
        action="store_true",
        help="Capture a single headless snapshot and exit without launching the UI.",
    )
    parser.add_argument(
        "--sample-delay",
        type=float,
        default=1.0,
        help="Seconds between warm-up and final poll in --snapshot mode so live rates are populated (default: 1.0).",
    )
    parser.add_argument(
        "--label",
        default="",
        help="Optional label for a captured snapshot.",
    )
    parser.add_argument(
        "--include-sockets",
        action="store_true",
        help="Include per-process open socket lists in --snapshot mode.",
    )
    parser.add_argument(
        "--format",
        choices=("json", "csv", "md"),
        default="json",
        help="Output format when --output is given in --snapshot mode (default: json).",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Custom file path for --snapshot output (otherwise saved under --snapshot-dir).",
    )
    parser.add_argument(
        "--snapshot-dir",
        type=Path,
        default=DEFAULT_SNAPSHOT_DIR,
        help=f"Directory for the SurrealKV snapshot database (default: {DEFAULT_SNAPSHOT_DIR}).",
    )
    parser.add_argument(
        "--list-snapshots",
        action="store_true",
        help="List snapshots stored in the embedded SurrealKV database and exit.",
    )
    parser.add_argument(
        "--compare",
        nargs=2,
        metavar=("BASELINE_ID", "TARGET_ID"),
        default=None,
        help="Compare two snapshots stored in the SurrealKV database and exit.",
    )
    parser.add_argument(
        "--interval",
        type=float,
        default=2.0,
        help="GUI live refresh interval in seconds (default: 2.0).",
    )
    return parser


def run_headless_snapshot(args: argparse.Namespace) -> int:
    monitor = SystemMonitor()
    # First poll establishes baseline counters for rate calculations
    monitor.poll()
    if args.sample_delay > 0:
        time.sleep(args.sample_delay)

    snap = monitor.poll(
        include_connection_counts=True,
        include_process_connections=bool(args.include_sockets),
        label=args.label,
    )

    if args.output is not None:
        out_path: Path = args.output
        fmt = args.format
        if out_path.suffix.lower() == ".csv":
            fmt = "csv"
        elif out_path.suffix.lower() == ".md":
            fmt = "md"

        if fmt == "csv":
            export_snapshot_csv(snap, out_path)
        elif fmt == "md":
            export_snapshot_markdown(snap, out_path)
        else:
            export_snapshot_json(snap, out_path)
        saved_location = str(out_path)
    else:
        with SnapshotStore(args.snapshot_dir) as store:
            saved_id = store.save(snap)
            saved_location = f"{store.db_url} (record snapshot:{saved_id})"

    s = snap.system
    print(f"Snapshot captured: {snap.snapshot_id}")
    print(f"Saved to:          {saved_location}")
    print(f"Processes:         {len(snap.processes)} ({s.thread_count} threads)")
    print(
        f"CPU / Memory:      {format_percent(s.cpu_total_percent)} CPU | "
        f"{format_bytes(s.memory_used_bytes)} / {format_bytes(s.memory_total_bytes)} ({format_percent(s.memory_percent)})"
    )
    print(
        f"System Net I/O:    In {format_bytes(s.net_total_bytes_in)} | "
        f"Out {format_bytes(s.net_total_bytes_out)}"
    )
    if not s.per_process_net_available and s.net_notice:
        print(f"Notice:            {s.net_notice}", file=sys.stderr)
    return 0


def run_list_snapshots(args: argparse.Namespace) -> int:
    with SnapshotStore(args.snapshot_dir) as store:
        summaries = store.list_snapshots()
        print(f"SurrealKV store: {store.db_url}")
    if not summaries:
        print("No snapshots stored yet.")
        return 0

    print(f"{'SNAPSHOT ID':<26} {'CAPTURED AT':<26} {'PROCS':>6} {'CPU':>7} {'MEM':>7}  LABEL")
    for s in summaries:
        label = s.label or "-"
        print(
            f"{s.snapshot_id:<26} {s.captured_at:<26} {s.process_count:>6} "
            f"{format_percent(s.cpu_percent):>7} {format_percent(s.memory_percent):>7}  {label}"
        )
    return 0


def run_compare_snapshots(args: argparse.Namespace) -> int:
    baseline_id, target_id = args.compare
    with SnapshotStore(args.snapshot_dir) as store:
        try:
            diff = store.compare(baseline_id, target_id)
        except KeyError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1

    print(f"Snapshot Diff: {diff.baseline_id} ({diff.baseline_time}) -> {diff.target_id} ({diff.target_time})")
    print(
        f"Processes:     +{diff.started_count} new | -{diff.exited_count} exited | "
        f"{diff.persisted_count} persisted"
    )
    print(
        f"Total Deltas:  Net In {format_bytes(diff.total_net_in_delta_bytes, signed=True)} | "
        f"Net Out {format_bytes(diff.total_net_out_delta_bytes, signed=True)} | "
        f"Memory {format_bytes(diff.total_memory_delta_bytes, signed=True)}"
    )
    top = diff.deltas[:20]
    if top:
        print("")
        print(
            f"{'STATUS':<8} {'PID':>7} {'PROCESS':<24} {'Δ NET IN':>12} "
            f"{'Δ NET OUT':>12} {'Δ MEMORY':>12} {'Δ CPU':>8}"
        )
        for d in top:
            name = (d.name[:23] + "…") if len(d.name) > 24 else d.name
            print(
                f"{d.status.upper():<8} {d.pid:>7} {name:<24} "
                f"{format_bytes(d.net_in_delta_bytes, signed=True):>12} "
                f"{format_bytes(d.net_out_delta_bytes, signed=True):>12} "
                f"{format_bytes(d.memory_delta_bytes, signed=True):>12} "
                f"{format_percent(d.cpu_delta, signed=True):>8}"
            )
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.list_snapshots:
        return run_list_snapshots(args)

    if args.compare:
        return run_compare_snapshots(args)

    if args.snapshot:
        return run_headless_snapshot(args)

    from mac_keeper.ui.app import launch_gui

    launch_gui(snapshot_dir=args.snapshot_dir, refresh_seconds=args.interval)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
