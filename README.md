# mac-keeper

A lightweight macOS **Activity Monitor** watcher built with Python, **Tkinter**, and embedded **SurrealDB (SurrealKV)** for persistent snapshot storage and diffing.

Monitor live processes, CPU, memory footprint, disk read/write, and **per-process / per-interface incoming & outgoing network data** — and capture, browse, export, and diff full point-in-time system snapshots from either the desktop UI or headless CLI.

## Features

- **Activity Monitor Interface**: Dark-themed Tkinter UI with 4 live rolling sparkline cards (`CPU Usage`, `Memory Pressure`, `Network In / Out`, `Processes & Disk I/O`) and 7 tabs:
  - `Overview` — Combined PID, CPU %, memory footprint, network in/out totals & rates, and disk read/write
  - `CPU` — CPU %, cumulative CPU time, thread count, and process state
  - `Memory` — Activity Monitor-style physical memory footprint, `% Mem`, real RSS, threads, and open files
  - `Network (In/Out)` — Per-process received/sent bytes, live `In Rate` / `Out Rate` (`B/s`), and total I/O
  - `Disk (Read/Write)` — Cumulative bytes read/written and live read/write rates (`B/s`)
  - `Interfaces` — Per-interface (`en0`, `lo0`, `utun*`, etc.) bytes, live rates, and packet counts
  - `Snapshots` — Capture, inspect, export, delete, and diff saved point-in-time snapshots
- **Filtering, Search & Sorting**:
  - Instant search across process name, PID, user, and command line
  - Preset filters: `All Processes`, `My Processes`, `Active Network`, and `High CPU (>1%)`
  - Click any column header to sort while preserving row selection and scroll position
  - Configurable refresh interval (`1s`, `2s`, `5s`, `10s`) with `Pause` / `Resume` and manual refresh
- **Process Inspector & Controls**:
  - Double-click any process (or right-click → **Inspect**) to inspect full executable path, command line, resource metrics, and live open IP sockets (`lsof` merged with per-socket `nettop` bytes in/out)
  - Right-click context menu & inspector actions: `Copy PID`, `Copy Command`, `Quit (SIGTERM)`, and `Force Quit (SIGKILL)` with confirmation dialogs and protection against signaling PID `<= 1` or `mac-keeper` itself
- **Point-in-Time Snapshots, Diffs & Exports (Embedded SurrealDB + SurrealKV)**:
  - Stores snapshots persistently in an on-disk **SurrealKV** database (`surrealkv://~/.mac-keeper/snapshots/surrealkv`) via embedded SurrealDB — no separate database server required
  - Capture snapshots in the UI (`Cmd+S` / **Take Snapshot**) or headlessly via `--snapshot`
  - Open any saved snapshot directly in the main Activity Monitor tables (with a banner to return to Live mode)
  - **Snapshot Diff** (`Baseline → Target`) powered directly by SurrealKV queries, highlighting new, exited, and persisted processes with `Δ Net In`, `Δ Net Out`, `Δ Memory`, `Δ Disk Read/Write`, and `Δ CPU %`, filterable by `All`, `Network Activity`, `New Processes`, `Exited Processes`, and `Memory Growth`
  - Automatic one-time migration of legacy `*.json` snapshots if present in the snapshot directory
  - Export snapshots to **JSON** (schema v1), **CSV**, or **Markdown**

## Requirements

- **macOS** (Apple Silicon or Intel)
- **Python 3.10+** with Tkinter (required by `surrealdb[embedded]>=3.0.0`)

## Installation & Quick Start

### Using `uv` (Recommended)

`uv` runs with Python 3.12 and Tk 9.0:

```bash
# Run the Activity Monitor GUI directly
uv run mac-keeper

# Or with a custom refresh interval (seconds)
uv run mac-keeper --interval 1
```

### Using `pip` (Editable Install)

```bash
python3 -m pip install -e .
mac-keeper
```

## Headless CLI Snapshot & Comparison Mode

Capture, list, and compare snapshots stored in the embedded SurrealKV database without initializing Tk or opening a window. Headless `--snapshot` runs a warm-up poll, waits `--sample-delay` seconds, and polls again so live `B/s` rates are populated:

```bash
# Save labeled snapshots into ~/.mac-keeper/snapshots/surrealkv
uv run mac-keeper --snapshot --label "before-deploy"
uv run mac-keeper --snapshot --label "after-deploy"

# List snapshots stored in SurrealKV
uv run mac-keeper --list-snapshots

# Compare two snapshots directly from SurrealKV
uv run mac-keeper --compare snap_20261215_145811_002 snap_20261215_145812_002

# Export a one-off snapshot directly to JSON, CSV, or Markdown
uv run mac-keeper --snapshot --sample-delay 0.5 --output ./snapshot.json
uv run mac-keeper --snapshot --include-sockets --output ./report.csv
uv run mac-keeper --snapshot --output ./report.md
```

### CLI Options

| Flag | Default | Description |
| --- | --- | --- |
| `--snapshot` | `false` | Capture a single headless snapshot and exit without launching the UI. |
| `--list-snapshots` | `false` | List snapshots stored in the embedded SurrealKV database and exit. |
| `--compare BASELINE_ID TARGET_ID` | `None` | Compare two snapshots stored in SurrealKV and print a diff report. |
| `--sample-delay SECONDS` | `1.0` | Seconds between warm-up and final poll in `--snapshot` mode so live rates are populated. |
| `--label LABEL` | `""` | Optional label attached to the captured snapshot. |
| `--include-sockets` | `false` | Include per-process open socket lists in `--snapshot` mode (slower). |
| `--format {json,csv,md}` | `json` | Output format when `--output` is given (overridden by `.csv` or `.md` file suffix). |
| `--output PATH` | `None` | Custom output path for `--snapshot`; if omitted, saves into the embedded SurrealKV database under `--snapshot-dir`. |
| `--snapshot-dir DIR` | `~/.mac-keeper/snapshots` | Directory containing the embedded SurrealKV snapshot database (`<dir>/surrealkv`, or `<dir>` directly if already a SurrealKV directory). |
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
| Process List & CPU | `/bin/ps` enriched with `libproc` (`proc_pidinfo`, `proc_pid_rusage`, `proc_pidpath`) |
| Memory Footprint & Disk I/O | `libproc` `RUSAGE_INFO_V4` (`ri_phys_footprint`, `ri_diskio_bytesread`, `ri_diskio_byteswritten`) |
| Per-Process Network In/Out | `/usr/bin/nettop -P -L 1 -J bytes_in,bytes_out -x -n` |
| Network Interfaces | `/usr/sbin/netstat -ibn` (deduplicated on `<Link#...>` rows; excludes `lo*` from external totals when non-loopback traffic exists) |
| Open Sockets | `/usr/sbin/lsof -i -n -P` merged with per-PID `nettop` socket counters |

`mac-keeper` automatically excludes itself, its launcher, and its short-lived helper subprocesses (`nettop`, `ps`, `lsof`) from process listings.

## Project Structure

```text
src/mac_keeper/
├── __init__.py            # Package version
├── __main__.py            # CLI entry point (GUI + headless --snapshot mode)
├── models.py              # Dataclasses & JSON serialization (schema_version=1)
├── monitor.py             # SystemMonitor: polling, rate deltas, self-exclusion, signaling
├── snapshots.py           # Embedded SurrealDB (SurrealKV) SnapshotStore, exporters, compare_snapshots()
├── formatting.py          # Human byte/rate/percent/CPU-time formatters & parser
├── collectors/
│   ├── macos_native.py    # ctypes bindings for /usr/lib/libSystem.B.dylib (Mach + libproc)
│   ├── process.py         # /bin/ps + libproc process enrichment
│   ├── network.py         # nettop, netstat -ibn, and lsof collectors & parsers
│   └── system.py          # sysctl, Mach CPU ticks, and vm_stat collector
└── ui/
    ├── app.py             # Main Tkinter Activity Monitor window & background poll loop
    ├── theme.py           # Dark theme palette & Tk 8.5/9.0-compatible clam ttk styling
    ├── widgets.py         # SparklineCard & SortableTable widgets
    ├── inspector.py       # ProcessInspectorWindow (async sockets + SIGTERM/SIGKILL)
    └── snapshot_views.py  # SnapshotsPanel tab & SnapshotDiffWindow
tests/
└── test_mac_keeper.py     # unittest suite (parsers, formatting, snapshots/diff, smoke tests)
```

## Running Tests

```bash
uv run python -m unittest discover -s tests -v
```

## Notes on macOS Permissions

- Running as a standard user shows all processes and per-process incoming/outgoing network stats via `nettop`.
- Inspecting open sockets (`lsof`) or sending `SIGTERM` / `SIGKILL` to processes owned by `root` or other users requires elevated privileges (`sudo`), matching macOS Activity Monitor behavior.
