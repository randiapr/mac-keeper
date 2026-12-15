"""CLI entry point for mac-keeper (GUI Activity Monitor + headless snapshot, audit & policy CLI)."""

from __future__ import annotations

import argparse
from collections.abc import Sequence
import os
from pathlib import Path
import sys
import time

from mac_keeper.formatting import format_bytes, format_percent
from mac_keeper.models import SnapshotDiff
from mac_keeper.monitor import SystemMonitor
from mac_keeper.snapshots import (
    SnapshotStore,
    export_snapshot_csv,
    export_snapshot_json,
    export_snapshot_markdown,
    resolve_default_snapshot_dir,
)

SUDO_BINARY = "/usr/bin/sudo"


def build_sudo_reexec_argv(
    raw_argv: Sequence[str],
    *,
    python_executable: str,
    snapshot_dir: Path,
) -> list[str]:
    """Build `/usr/bin/sudo` re-exec argv preserving user flags and snapshot directory."""
    forwarded: list[str] = []
    has_snapshot_dir = False
    i = 0
    args_list = list(raw_argv)
    while i < len(args_list):
        tok = args_list[i]
        if tok == "--sudo":
            i += 1
            continue
        if tok == "--snapshot-dir" or tok.startswith("--snapshot-dir="):
            has_snapshot_dir = True
        forwarded.append(tok)
        i += 1

    if not has_snapshot_dir:
        forwarded.extend(["--snapshot-dir", str(snapshot_dir)])

    return [SUDO_BINARY, "--", python_executable, "-m", "mac_keeper", *forwarded]


def resolve_use_eslogger(args: argparse.Namespace, *, is_root: bool) -> bool:
    """Resolve whether `/usr/bin/eslogger` should be enabled for ephemeral process tracking."""
    if getattr(args, "no_eslogger", False):
        return False
    if getattr(args, "eslogger", False):
        return True
    return bool(is_root)


def build_parser() -> argparse.ArgumentParser:
    default_dir = resolve_default_snapshot_dir()
    parser = argparse.ArgumentParser(
        prog="mac-keeper",
        description="macOS Activity Monitor-style process, I/O & security audit watcher with Tkinter UI.",
    )
    parser.add_argument(
        "--sudo",
        action="store_true",
        help="Re-launch mac-keeper with /usr/bin/sudo for full root telemetry & eslogger access.",
    )
    parser.add_argument(
        "--include-self",
        action="store_true",
        help="Include mac-keeper itself and its helper subprocesses in process tables/snapshots.",
    )
    parser.add_argument(
        "--eslogger",
        action="store_true",
        help="Enable /usr/bin/eslogger for ephemeral process tracking (requires root + Full Disk Access; auto-enabled under sudo).",
    )
    parser.add_argument(
        "--no-eslogger",
        action="store_true",
        help="Disable /usr/bin/eslogger even when running as root (use libproc watcher instead).",
    )
    parser.add_argument(
        "--no-ephemeral-watcher",
        action="store_true",
        help="Disable background ephemeral process watching.",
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
        help="Seconds between warm-up and final poll in --snapshot / --compare-live mode (default: 1.0).",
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
        default=default_dir,
        help=f"Directory for the SurrealKV snapshot & policy database (default: {default_dir}).",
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
        help="Compare two snapshots stored in SurrealKV (validated against whitelist/blacklist).",
    )
    parser.add_argument(
        "--compare-live",
        metavar="BASELINE_ID",
        default=None,
        help="Compare a saved baseline snapshot against current LIVE processes (validated against whitelist/blacklist).",
    )
    parser.add_argument(
        "--fail-on-blacklist",
        action="store_true",
        help="Exit with code 2 if any blacklisted process is detected in --snapshot, --compare, or --compare-live.",
    )
    parser.add_argument(
        "--list-rules",
        action="store_true",
        help="List all process whitelist and blacklist rules stored in SurrealKV and exit.",
    )
    parser.add_argument(
        "--whitelist-add",
        metavar="PATTERN",
        default=None,
        help="Add a rule to SurrealDB `process_whitelist` and exit.",
    )
    parser.add_argument(
        "--blacklist-add",
        metavar="PATTERN",
        default=None,
        help="Add a rule to SurrealDB `process_blacklist` and exit.",
    )
    parser.add_argument(
        "--whitelist-remove",
        metavar="RULE_ID",
        default=None,
        help="Remove a rule by ID from SurrealDB `process_whitelist` and exit.",
    )
    parser.add_argument(
        "--blacklist-remove",
        metavar="RULE_ID",
        default=None,
        help="Remove a rule by ID from SurrealDB `process_blacklist` and exit.",
    )
    parser.add_argument(
        "--match-type",
        choices=("name", "path", "command", "glob"),
        default="name",
        help="Rule match type for --whitelist-add / --blacklist-add (default: name).",
    )
    parser.add_argument(
        "--rule-note",
        default="",
        help="Optional description/note for a newly added whitelist/blacklist rule.",
    )
    parser.add_argument(
        "--whitelist-from-snapshot",
        metavar="SNAPSHOT_ID",
        default=None,
        help="Seed SurrealDB `process_whitelist` from all processes in a saved snapshot and exit.",
    )
    parser.add_argument(
        "--interval",
        type=float,
        default=2.0,
        help="GUI live refresh interval in seconds (default: 2.0).",
    )
    return parser


def _print_diff_report(diff: SnapshotDiff) -> None:
    mode_tag = " [LIVE]" if diff.is_live_comparison else ""
    print(
        f"Snapshot Diff{mode_tag}: {diff.baseline_id} ({diff.baseline_time}) -> "
        f"{diff.target_id} ({diff.target_time})"
    )
    print(
        f"Processes:     +{diff.started_count} new | -{diff.exited_count} exited | "
        f"{diff.persisted_count} persisted"
    )
    print(
        f"Policy Check:  {diff.blacklisted_count} blacklisted | "
        f"{diff.new_unlisted_count} new unlisted | "
        f"{diff.whitelisted_count} whitelisted | {diff.unlisted_count} unlisted"
    )
    print(
        f"Total Deltas:  Net In {format_bytes(diff.total_net_in_delta_bytes, signed=True)} | "
        f"Net Out {format_bytes(diff.total_net_out_delta_bytes, signed=True)} | "
        f"Memory {format_bytes(diff.total_memory_delta_bytes, signed=True)}"
    )
    if diff.policy_violations:
        print("")
        print(f"Policy Violations ({len(diff.policy_violations)}):")
        for v in diff.policy_violations[:25]:
            print(f"  [{v.severity.upper()}] {v.code}: {v.detail}")

    top = diff.deltas[:25]
    if top:
        print("")
        print(
            f"{'STATUS':<8} {'POLICY':<11} {'PID':>7} {'PROCESS':<24} {'Δ NET IN':>12} "
            f"{'Δ NET OUT':>12} {'Δ MEMORY':>12} {'Δ CPU':>8}"
        )
        for d in top:
            name = (d.name[:23] + "…") if len(d.name) > 24 else d.name
            print(
                f"{d.status.upper():<8} {d.policy_status.upper():<11} {d.pid:>7} {name:<24} "
                f"{format_bytes(d.net_in_delta_bytes, signed=True):>12} "
                f"{format_bytes(d.net_out_delta_bytes, signed=True):>12} "
                f"{format_bytes(d.memory_delta_bytes, signed=True):>12} "
                f"{format_percent(d.cpu_delta, signed=True):>8}"
            )


def run_policy_command(args: argparse.Namespace) -> int:
    with SnapshotStore(args.snapshot_dir) as store:
        if args.whitelist_add:
            rule = store.add_process_rule(
                "whitelist",
                args.whitelist_add,
                match_type=args.match_type,
                note=args.rule_note,
            )
            print(f"Added whitelist rule {rule.rule_id} ({rule.match_type}): {rule.pattern}")
            return 0

        if args.blacklist_add:
            rule = store.add_process_rule(
                "blacklist",
                args.blacklist_add,
                match_type=args.match_type,
                note=args.rule_note,
            )
            print(f"Added blacklist rule {rule.rule_id} ({rule.match_type}): {rule.pattern}")
            return 0

        if args.whitelist_remove:
            removed = store.remove_process_rule("whitelist", args.whitelist_remove)
            if removed:
                print(f"Removed whitelist rule: {args.whitelist_remove}")
                return 0
            print(f"Whitelist rule not found: {args.whitelist_remove}", file=sys.stderr)
            return 1

        if args.blacklist_remove:
            removed = store.remove_process_rule("blacklist", args.blacklist_remove)
            if removed:
                print(f"Removed blacklist rule: {args.blacklist_remove}")
                return 0
            print(f"Blacklist rule not found: {args.blacklist_remove}", file=sys.stderr)
            return 1

        if args.whitelist_from_snapshot:
            try:
                count = store.seed_whitelist_from_snapshot(
                    args.whitelist_from_snapshot,
                    match_type="path" if args.match_type == "name" else args.match_type,
                    note=args.rule_note,
                )
            except KeyError as exc:
                print(f"Error: {exc}", file=sys.stderr)
                return 1
            print(
                f"Seeded {count} whitelist rule(s) into process_whitelist from snapshot "
                f"'{args.whitelist_from_snapshot}'."
            )
            return 0

        if args.list_rules:
            rules = store.list_process_rules()
            print(f"SurrealKV store: {store.db_url}")
            if not rules:
                print("No whitelist or blacklist rules stored yet.")
                return 0
            print(f"{'LIST':<10} {'RULE ID':<18} {'MATCH':<8} {'PATTERN':<36} NOTE")
            for r in rules:
                pat = (r.pattern[:35] + "…") if len(r.pattern) > 36 else r.pattern
                print(f"{r.list_type.upper():<10} {r.rule_id:<18} {r.match_type:<8} {pat:<36} {r.note or '-'}")
            return 0
    return 0


def run_headless_snapshot(args: argparse.Namespace) -> int:
    is_root = hasattr(os, "geteuid") and os.geteuid() == 0
    use_eslogger = resolve_use_eslogger(args, is_root=is_root)
    enable_watcher = not args.no_ephemeral_watcher

    with SnapshotStore(args.snapshot_dir) as store:
        wl, bl = store.get_policy_lists()

    with SystemMonitor(
        exclude_self=not args.include_self,
        enable_ephemeral_watcher=enable_watcher,
        use_eslogger=use_eslogger,
    ) as monitor:
        monitor.set_policy_lists(wl, bl)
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
    priv_label = "Root (sudo)" if s.is_root else f"Non-root ({s.limited_visibility_count} limited)"
    print(f"Snapshot captured: {snap.snapshot_id}")
    print(f"Saved to:          {saved_location}")
    print(f"Privilege / Watch: {priv_label} | ephemeral watcher: {s.ephemeral_watcher_mode}")
    print(f"Processes:         {len(snap.processes)} ({s.thread_count} threads) | Ephemeral: {len(snap.ephemeral_processes)}")
    print(
        f"Policy Check:      {s.blacklisted_count} blacklisted | "
        f"{s.whitelisted_count} whitelisted | {s.unlisted_count} unlisted | "
        f"Anomalies: {len(snap.anomalies)}"
    )
    print(
        f"CPU / Memory:      {format_percent(s.cpu_total_percent)} CPU | "
        f"{format_bytes(s.memory_used_bytes)} / {format_bytes(s.memory_total_bytes)} ({format_percent(s.memory_percent)})"
    )
    print(
        f"System Net I/O:    In {format_bytes(s.net_total_bytes_in)} | "
        f"Out {format_bytes(s.net_total_bytes_out)}"
    )
    if snap.anomalies:
        print("")
        print(f"Detected Anomalies ({len(snap.anomalies)}):")
        for a in snap.anomalies[:25]:
            print(f"  [{a.severity.upper()}] {a.code}: {a.detail}")
    if s.visibility_notice:
        print(f"Visibility:        {s.visibility_notice}", file=sys.stderr)
    if not s.per_process_net_available and s.net_notice:
        print(f"Notice:            {s.net_notice}", file=sys.stderr)

    if args.fail_on_blacklist and s.blacklisted_count > 0:
        return 2
    return 0


def run_list_snapshots(args: argparse.Namespace) -> int:
    with SnapshotStore(args.snapshot_dir) as store:
        summaries = store.list_snapshots()
        print(f"SurrealKV store: {store.db_url}")
    if not summaries:
        print("No snapshots stored yet.")
        return 0

    print(f"{'SNAPSHOT ID':<26} {'CAPTURED AT':<26} {'PROCS':>6} {'ALERTS':>6} {'CPU':>7} {'MEM':>7}  LABEL")
    for s in summaries:
        label = s.label or "-"
        print(
            f"{s.snapshot_id:<26} {s.captured_at:<26} {s.process_count:>6} {s.anomaly_count:>6} "
            f"{format_percent(s.cpu_percent):>7} {format_percent(s.memory_percent):>7}  {label}"
        )
    return 0


def run_compare_snapshots(args: argparse.Namespace) -> int:
    baseline_id, target_id = args.compare
    with SnapshotStore(args.snapshot_dir) as store:
        try:
            diff = store.compare(baseline_id, target_id, validate_policy=True)
        except KeyError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1

    _print_diff_report(diff)
    if args.fail_on_blacklist and diff.blacklisted_count > 0:
        return 2
    return 0


def run_compare_live(args: argparse.Namespace) -> int:
    baseline_id = args.compare_live
    is_root = hasattr(os, "geteuid") and os.geteuid() == 0
    use_eslogger = resolve_use_eslogger(args, is_root=is_root)
    enable_watcher = not args.no_ephemeral_watcher

    with SnapshotStore(args.snapshot_dir) as store:
        wl, bl = store.get_policy_lists()

    with SystemMonitor(
        exclude_self=not args.include_self,
        enable_ephemeral_watcher=enable_watcher,
        use_eslogger=use_eslogger,
    ) as monitor:
        monitor.set_policy_lists(wl, bl)
        monitor.poll()
        if args.sample_delay > 0:
            time.sleep(args.sample_delay)
        live_snap = monitor.poll(include_connection_counts=True)

    with SnapshotStore(args.snapshot_dir) as store:
        try:
            diff = store.compare_against_live(baseline_id, live_snap, validate_policy=True)
        except KeyError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1

    _print_diff_report(diff)
    if live_snap.anomalies:
        print("")
        print(f"Live Security Anomalies ({len(live_snap.anomalies)}):")
        for a in live_snap.anomalies[:20]:
            print(f"  [{a.severity.upper()}] {a.code}: {a.detail}")

    if args.fail_on_blacklist and diff.blacklisted_count > 0:
        return 2
    return 0


def main(argv: list[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:]) if argv is None else list(argv)
    parser = build_parser()
    args = parser.parse_args(raw_argv)

    is_root = hasattr(os, "geteuid") and os.geteuid() == 0
    if args.sudo and not is_root:
        if not os.path.exists(SUDO_BINARY):
            print(f"Error: {SUDO_BINARY} not found.", file=sys.stderr)
            return 1
        sudo_argv = build_sudo_reexec_argv(
            raw_argv,
            python_executable=sys.executable,
            snapshot_dir=args.snapshot_dir,
        )
        os.execv(SUDO_BINARY, sudo_argv)

    if any(
        (
            args.list_rules,
            args.whitelist_add,
            args.blacklist_add,
            args.whitelist_remove,
            args.blacklist_remove,
            args.whitelist_from_snapshot,
        )
    ):
        return run_policy_command(args)

    if args.list_snapshots:
        return run_list_snapshots(args)

    if args.compare:
        return run_compare_snapshots(args)

    if args.compare_live:
        return run_compare_live(args)

    if args.snapshot:
        return run_headless_snapshot(args)

    from mac_keeper.ui.app import launch_gui

    launch_gui(
        snapshot_dir=args.snapshot_dir,
        refresh_seconds=args.interval,
        exclude_self=not args.include_self,
        enable_ephemeral_watcher=not args.no_ephemeral_watcher,
        use_eslogger=resolve_use_eslogger(args, is_root=is_root),
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
