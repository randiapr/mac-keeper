# mac-keeper

A lightweight macOS **Activity Monitor** & **security audit** watcher built with Python, **Tkinter**, and embedded **SurrealDB (SurrealKV)** for persistent snapshots, process whitelist/blacklist policies, and live diff validation.

Monitor live processes, CPU, memory footprint, disk read/write, and **per-process / per-interface incoming & outgoing network data** — detect spoofed, hidden, blacklisted, or ephemeral processes, and capture, browse, export, and diff snapshots against historical baselines or **live system state** from either the desktop UI or headless CLI.

## Features

- **Activity Monitor Interface**: Dark-themed Tkinter UI with 4 live rolling sparkline cards (`CPU Usage`, `Memory Pressure`, `Network In / Out`, `Processes & Disk I/O`) and 8 tabs:
  - `Overview` — Combined PID, CPU %, memory footprint, network in/out totals & rates, and disk read/write
  - `CPU` — CPU %, cumulative CPU time, thread count, and process state
  - `Memory` — Activity Monitor-style physical memory footprint, `% Mem`, real RSS, threads, and open files
  - `Network (In/Out)` — Per-process received/sent bytes, live `In Rate` / `Out Rate` (`B/s`), and total I/O
  - `Disk (Read/Write)` — Cumulative bytes read/written and live read/write rates (`B/s`)
  - `Interfaces` — Per-interface (`en0`, `lo0`, `utun*`, etc.) bytes, live rates, and packet counts
  - `Snapshots` — Capture, inspect, export, delete, whitelist-seed, and diff saved snapshots (against another snapshot or **Compare to Live**)
  - `Audit & Alerts` — Privilege & watcher status (`Root / sudo` vs `Non-root` with one-click copyable `sudo` command), **Active Anomalies**, **Ephemeral Processes** history, and **Whitelist / Blacklist** SurrealDB policy manager
- **Security Hardening & Anomaly Detection**:
  - **Cross-Source PID Reconciliation**: Always queries both `/bin/ps` and `libproc` (`proc_listallpids()`), merges PIDs seen in `nettop` and `lsof`, and runs targeted liveness + `/bin/ps -p <pid>` re-checks to separate genuine hiding (`pid_hidden_from_ps`, `pid_hidden_from_libproc`, `net_only_pid`) from exited timing races
  - **Hardened Self-Exclusion & Spoof Tripwire**: Restricts self-exclusion to `self_pid`, multi-hop descendant helpers, and verified launcher ancestry; flags any unrelated process naming itself `mac-keeper` (`self_name_spoof`)
  - **Masquerading & Binary Integrity**: Detects `argv[0]` vs kernel `proc_pidpath()` spoofing (`argv_spoofing`, symlink-aware and Apple `/System/` XPC-safe), unlinked on-disk binaries (`deleted_executable`), and volatile `/tmp` execution (`suspicious_exec_path`)
  - **Ephemeral Process Watcher**: Background ~150 ms `libproc` PID-delta watcher captures short-lived processes that spawn and exit between poll intervals, with automatic `/usr/bin/eslogger` (`exec`/`exit`) upgrade when running as `root` with Full Disk Access (falling back cleanly to `libproc` if denied) and fork-burst alerting (`ephemeral_burst`)
  - **Host-vs-Process Discrepancy Accounting**: Multi-poll hysteresis comparison of physical interface network rates (`netstat -ibn`, excluding loopback/VPN tunnels) vs summed `nettop` process rates (`unaccounted_network_io`) and Mach host CPU vs summed visible process CPU (`unaccounted_cpu_usage`)
  - **Privilege & Visibility Transparency**: Tracks per-process `visibility` (`full` / `limited` / `net_only`) and provenance `sources`, plus host-level `is_root` and `limited_visibility_count`
- **SurrealDB Whitelist & Blacklist Policy Engine**:
  - Dedicated `process_whitelist` and `process_blacklist` tables in the embedded SurrealKV store supporting `name`, `path`, `command`, and `glob` match rules (blacklist always takes precedence over whitelist)
  - Validates live polls, snapshot-vs-snapshot diffs (`--compare`), and **snapshot-vs-live** comparisons (`--compare-live` / GUI **Compare to Live**), tracking `blacklisted`, `whitelisted`, `unlisted`, and `new_unlisted` counts plus `blacklisted_process` / `unlisted_new_process` violations
  - One-click baseline seeding (`--whitelist-from-snapshot` or GUI **Whitelist All**) and right-click whitelist/blacklist actions on live and diff tables
- **Filtering, Search & Sorting**:
  - Instant search across process name, PID, user, command line, and policy status
  - Preset filters: `All Processes`, `My Processes`, `Active Network`, `High CPU (>1%)`, `Anomalies Only`, `Blacklisted`, `Unlisted`, and `Limited Visibility`
  - Click any column header to sort while preserving row selection and scroll position
  - Configurable refresh interval (`1s`, `2s`, `5s`, `10s`) with `Pause` / `Resume` and manual refresh
- **Process Inspector & Controls**:
  - Double-click any process (or right-click → **Inspect**) to view full executable path, command line, resource metrics, `Visibility`, `Observed By` sources, `Policy Status`, `Anomaly Flags`, async macOS **Code Signature** (`/usr/bin/codesign`), and live open IP sockets (`lsof` merged with per-socket `nettop` bytes in/out)
  - Right-click context menu & inspector actions: `Copy PID`, `Copy Command`, quick `Whitelist` / `Blacklist`, `Quit (SIGTERM)`, and `Force Quit (SIGKILL)` with confirmation dialogs and protection against signaling PID `<= 1` or `mac-keeper` itself
- **Point-in-Time Snapshots, Diffs & Exports (Embedded SurrealDB + SurrealKV)**:
  - Stores snapshots and policy tables persistently in an on-disk **SurrealKV** database (`surrealkv://~/.mac-keeper/snapshots/surrealkv`) via embedded SurrealDB — no separate database server required
  - Preserves the invoking `SUDO_USER`'s snapshot store and restores file ownership after writes when run via `--sudo` / `sudo`
  - Automatic one-time migration of legacy `*.json` snapshots if present in the snapshot directory
  - Export snapshots to **JSON** (schema v1), **CSV**, or **Markdown** (including anomalies, policy counts, and captured ephemeral processes)

## Requirements

- **macOS** (Apple Silicon or Intel)
- **Python 3.10+** with Tkinter (required by `surrealdb[embedded]>=3.0.0`)

## Installation & Quick Start

### Using `uv` (Recommended)

`uv` runs with Python 3.12 and Tk 9.0:

```bash
# Run the Activity Monitor GUI directly
uv run mac-keeper

# Launch elevated with sudo for full root telemetry & eslogger support
uv run mac-keeper --sudo

# Or with a custom refresh interval (seconds)
uv run mac-keeper --interval 1
```

### Using `pip` (Editable Install)

```bash
python3 -m pip install -e .
mac-keeper
```

## Headless CLI Snapshot, Audit & Policy Mode

Capture, list, whitelist/blacklist, and compare snapshots (against another snapshot or live processes) without initializing Tk or opening a window. Headless `--snapshot` and `--compare-live` run a warm-up poll, wait `--sample-delay` seconds (with the ephemeral watcher active), and poll again so live `B/s` rates are populated:

```bash
# Save labeled snapshots into ~/.mac-keeper/snapshots/surrealkv (optionally with --sudo)
uv run mac-keeper --snapshot --label "baseline"
uv run mac-keeper --sudo --snapshot --sample-delay 0.5 --label "root-baseline"

# Seed SurrealDB `process_whitelist` from a trusted baseline snapshot
uv run mac-keeper --whitelist-from-snapshot snap_20261215_200300_002

# Manage SurrealDB `process_whitelist` and `process_blacklist` rules
uv run mac-keeper --blacklist-add "nc" --match-type name --rule-note "Block netcat"
uv run mac-keeper --whitelist-add "/Applications/*.app/*" --match-type path
uv run mac-keeper --list-rules

# Validate LIVE running processes against a saved baseline + whitelist/blacklist (exit 2 on blacklist hit)
uv run mac-keeper --compare-live snap_20261215_200300_002 --sample-delay 0.5 --fail-on-blacklist

# List snapshots & compare two saved snapshots directly from SurrealKV
uv run mac-keeper --list-snapshots
uv run mac-keeper --compare snap_20261215_145811_002 snap_20261215_145812_002

# Export a one-off snapshot directly to JSON, CSV, or Markdown
uv run mac-keeper --snapshot --sample-delay 0.5 --output ./snapshot.json
uv run mac-keeper --snapshot --include-sockets --output ./report.csv
uv run mac-keeper --snapshot --output ./report.md
```

### CLI Options

| Flag | Default | Description |
| --- | --- | --- |
| `--sudo` | `false` | Re-exec via `/usr/bin/sudo` for full root `libproc`/`lsof` telemetry and automatic `eslogger` probing while preserving the user's `--snapshot-dir`. |
| `--snapshot` | `false` | Capture a single headless snapshot and exit without launching the UI. |
| `--list-snapshots` | `false` | List snapshots stored in the embedded SurrealKV database and exit. |
| `--compare BASELINE_ID TARGET_ID` | `None` | Compare two snapshots stored in SurrealKV (validated against `process_whitelist` & `process_blacklist`). |
| `--compare-live BASELINE_ID` | `None` | Compare a saved baseline snapshot against current LIVE processes (validated against `process_whitelist` & `process_blacklist`). |
| `--fail-on-blacklist` | `false` | Exit with code `2` in `--snapshot`, `--compare`, or `--compare-live` if any blacklisted process is detected. |
| `--list-rules` | `false` | List all rules stored in SurrealDB `process_whitelist` and `process_blacklist`. |
| `--whitelist-add PATTERN` | `None` | Add a rule to SurrealDB `process_whitelist`. |
| `--blacklist-add PATTERN` | `None` | Add a rule to SurrealDB `process_blacklist`. |
| `--whitelist-remove RULE_ID` | `None` | Remove a rule by ID from SurrealDB `process_whitelist`. |
| `--blacklist-remove RULE_ID` | `None` | Remove a rule by ID from SurrealDB `process_blacklist`. |
| `--match-type {name,path,command,glob}` | `name` | Match type for `--whitelist-add` / `--blacklist-add`. |
| `--rule-note TEXT` | `""` | Optional note attached to a newly added rule. |
| `--whitelist-from-snapshot SNAPSHOT_ID` | `None` | Idempotently seed `process_whitelist` from all processes in a saved snapshot. |
| `--include-self` | `false` | Disable self-exclusion so `mac-keeper` and its helpers appear in process lists. |
| `--eslogger` / `--no-eslogger` | auto on root | Control `/usr/bin/eslogger` for ephemeral process tracking (auto-enabled under `sudo`; falls back to `libproc` if Full Disk Access is denied). |
| `--no-ephemeral-watcher` | `false` | Disable background ephemeral process watching. |
| `--sample-delay SECONDS` | `1.0` | Seconds between warm-up and final poll in `--snapshot` / `--compare-live` mode. |
| `--label LABEL` | `""` | Optional label attached to the captured snapshot. |
| `--include-sockets` | `false` | Include per-process open socket lists in `--snapshot` mode (slower). |
| `--format {json,csv,md}` | `json` | Output format when `--output` is given (overridden by `.csv` or `.md` file suffix). |
| `--output PATH` | `None` | Custom output path for `--snapshot`; if omitted, saves into SurrealKV under `--snapshot-dir`. |
| `--snapshot-dir DIR` | `~/.mac-keeper/snapshots` | Directory containing the embedded SurrealKV database (`<dir>/surrealkv`, or `<dir>` directly if already a SurrealKV directory). |
| `--interval SECONDS` | `2.0` | Live refresh interval in seconds for the Tkinter GUI. |

## Keyboard Shortcuts (UI)

| Shortcut | Action |
| --- | --- |
| `Cmd+S` / `Ctrl+S` | Capture a snapshot immediately |
| `Cmd+F` / `Ctrl+F` | Focus the search bar |
| `Cmd+R` / `F5` | Trigger an immediate refresh |

## How Telemetry Works

`mac-keeper` reads directly from native macOS kernel APIs and built-in system binaries:

| Metric | macOS Source |
| --- | --- |
| System CPU % | Mach `host_statistics` (`HOST_CPU_LOAD_INFO`) via `/usr/lib/libSystem.B.dylib` |
| System Memory | `/usr/bin/vm_stat` + `sysctl hw.memsize` (`(active - purgeable) + wired + compressed`) |
| Host Hardware | `/usr/sbin/sysctl` (`kern.osproductversion`, `machdep.cpu.brand_string`, `hw.ncpu`, `hw.memsize`) |
| Process List & Cross-Check | `/bin/ps` cross-checked and enriched with `libproc` (`proc_listallpids`, `proc_pidinfo`, `proc_pid_rusage`, `proc_pidpath`) |
| Memory Footprint & Disk I/O | `libproc` `RUSAGE_INFO_V4` (`ri_phys_footprint`, `ri_diskio_bytesread`, `ri_diskio_byteswritten`) |
| Per-Process Network In/Out | `/usr/bin/nettop -P -L 1 -J bytes_in,bytes_out -x -n` |
| Network Interfaces | `/usr/sbin/netstat -ibn` (deduplicated on `<Link#...>` rows; excludes `lo*` from external totals when non-loopback traffic exists) |
| Open Sockets | `/usr/sbin/lsof -i -n -P` merged with per-PID `nettop` socket counters |
| Ephemeral Processes | Background `libproc` fast PID-delta watcher (~150 ms) or `/usr/bin/eslogger exec exit` under `sudo` with Full Disk Access |
| Code Signatures | `/usr/bin/codesign -dv --verbose=2 <executable_path>` (cached per path/mtime/size, fetched asynchronously in Process Inspector) |

`mac-keeper` automatically excludes only its own PID, multi-hop descendant helper subprocesses (`nettop`, `ps`, `lsof`, `eslogger`), and verified launcher ancestry from process listings (pass `--include-self` to disable).

## Project Structure

```text
src/mac_keeper/
├── __init__.py            # Package version
├── __main__.py            # CLI entry point (GUI, --sudo, headless --snapshot / --compare-live / policy rules)
├── models.py              # Dataclasses & JSON serialization (schema_version=1, ProcessRule, SecurityAnomaly, EphemeralProcess)
├── anomalies.py           # Pure anomaly, masquerading, cross-source, host-discrepancy & policy evaluation engine
├── monitor.py             # SystemMonitor: polling, rate deltas, reconciliation, ephemeral watcher, signaling
├── snapshots.py           # Embedded SurrealDB (SurrealKV) SnapshotStore (snapshots + process_whitelist/blacklist), exporters, diffing
├── formatting.py          # Human byte/rate/percent/CPU-time formatters & parser
├── collectors/
│   ├── macos_native.py    # ctypes bindings for /usr/lib/libSystem.B.dylib (Mach + libproc)
│   ├── process.py         # /bin/ps + libproc cross-source enrichment & codesign inspector
│   ├── network.py         # nettop, netstat -ibn, and lsof collectors & parsers
│   ├── ephemeral.py       # Background libproc / eslogger ephemeral process watcher
│   └── system.py          # sysctl, Mach CPU ticks, and vm_stat collector
└── ui/
    ├── app.py             # Main Tkinter Activity Monitor window, Audit & Alerts tab & Policy Manager
    ├── icons.py           # Bundled macOS icon assets & runtime Tk PhotoImage loader
    ├── theme.py           # Dark theme palette & Tk 8.5/9.0-compatible clam ttk styling
    ├── widgets.py         # SparklineCard & SortableTable widgets
    ├── inspector.py       # ProcessInspectorWindow (async sockets, code signature, visibility, policy, signals)
    └── snapshot_views.py  # SnapshotsPanel tab & SnapshotDiffWindow (snapshot-vs-snapshot & snapshot-vs-live)
tests/
└── test_mac_keeper.py     # unittest suite (parsers, hardening, policy tables, sudo/root mode, live smoke tests)
```

## Running Tests

```bash
# Run unit tests and non-root live macOS smoke tests
uv run python -m unittest discover -s tests -v

# Run live root-mode integration tests (verifies full libproc/lsof visibility, eslogger/fallback & SUDO_UID ownership)
sudo .venv/bin/python -m unittest tests.test_mac_keeper.TestLiveRootMode -v
```

## Notes on macOS Permissions & Kernel Limits

- Running as a standard user shows processes and per-process incoming/outgoing network stats via `nettop`, while explicitly reporting how many root/other-user processes have `limited` telemetry and that `lsof` is scoped to the current user.
- Running with `--sudo` (or `sudo`) unlocks full `libproc` task/rusage inspection and system-wide `lsof` sockets across all users, preserves your user's SurrealKV store ownership, and automatically probes `/usr/bin/eslogger`.
- To enable kernel-level Endpoint Security `exec`/`exit` tracking via `eslogger` under `--sudo`, grant **Full Disk Access** to your terminal app under **System Settings → Privacy & Security → Full Disk Access**.
- Note: Like all user-space macOS tools, `mac-keeper` cannot directly enumerate a process unlinked inside a compromised XNU kernel, though host-vs-process CPU and network discrepancy checks help surface indirect resource anomalies.
