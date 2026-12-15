# AGENTS.md

This file provides repository guidance for AI coding agents working in this codebase.

## RTK (Rust Token Killer) - Token-Optimized Commands

### Golden Rule

**Always prefix commands with `rtk`**. RTK use dedicated filter if exist. Else pass through unchanged. RTK always safe.

**Important**: Even chains with `&&`, use `rtk`:

#### ❌ Wrong

git add . && git commit -m "msg" && git push

#### ✅ Correct

rtk git add . && rtk git commit -m "msg" && rtk git push

## File Reading & Text Replacement Rules

### Reading Files

- **Never run `rtk read --range`** (it does not exist and triggers `/usr/bin/read` errors on macOS).
- Prefer your native `view_file` tool for inspecting files and line ranges.
- When reading files via terminal commands:
  - Read top of file: `head -n <lines> <file>`.
  - Read bottom of file: `tail -n <lines> <file>`.
  - Read a specific line range: `awk 'NR>=<start> && NR<=<end>' <file>` or `sed -n '<start>,<end>p' <file>`.

### Editing & Replacing Text

- **Never use `sed -i` or `sed --in-place`** to modify files.
- For targeted edits in a single file, use native file tools (`replace_file_content`, `multi_replace_file_content`, or `write_to_file`).
- If `replace_file_content` fails to match whitespace, run `view_file` on the target lines and retry the native tool.
- For bulk find-and-replace across one or multiple files in the terminal, use **`sd`**:
  - Regex replace: `sd 'pattern' 'replacement' <file>`
  - Literal string replace (no escaping needed): `sd -F 'exact_string' 'replacement' <file>`
  - Multi-file replace: `fd -e <ext> -X sd 'old' 'new'`

## Commit messages and pull requests

Do NOT add AI/agent attribution trailers or generator footers to commit messages or pull requests, including:

- Any `Co-Authored-By:` line for an AI model or coding agent (Claude, Codex, Copilot, Cursor, Gemini, etc.)
- Any `Generated with …` / `🤖 Generated with …` footer
- Any line containing `noreply@anthropic.com` or similar AI bot/noreply addresses
- Unrelated mentions of `CLAUDE.md` or local agent tooling

These trailers are unwanted in this repo's history (and may be stripped by a local `commit-msg` hook). Omit them entirely; do not add them expecting a hook to clean up.

## Project Overview

`mac-keeper` is a macOS Activity Monitor-style process, disk, and network I/O watcher with a Tkinter GUI, headless CLI snapshot/diff mode, and embedded **SurrealDB (SurrealKV)** on-disk snapshot storage.

- **Runtime & Packaging**: Python `>=3.10` (`pyproject.toml`, `src`-layout setuptools package, CLI entry point `mac-keeper = "mac_keeper.__main__:main"`). Development uses `uv` (Python 3.12 + Tk 9.0).
- **Dependencies**: Minimal — only `surrealdb[embedded]>=3.0.0` (for embedded on-disk SurrealKV snapshot persistence and querying). Keep all collectors, UI, and formatting strictly on the Python standard library, `tkinter`/`ttk`, and native macOS APIs/binaries unless explicitly instructed otherwise.
- **Typing Style**: Every module uses `from __future__ import annotations`.
- **macOS Native Telemetry**: Collectors rely on `/usr/lib/libSystem.B.dylib`, `/bin/ps`, `/usr/bin/nettop`, `/usr/sbin/netstat`, `/usr/sbin/lsof`, `/usr/bin/vm_stat`, and `/usr/sbin/sysctl`. Always invoke system tools via absolute paths with timeouts and graceful fallbacks on non-zero exits or timeouts.

## Repository Structure

```text
src/mac_keeper/
├── __init__.py          # Package version
├── __main__.py          # CLI entry point (GUI + headless --snapshot / --list-snapshots / --compare)
├── models.py            # Dataclasses + to_dict()/from_dict() (schema_version=1)
├── monitor.py           # SystemMonitor: polling, monotonic-time rate deltas, self-exclusion, signaling
├── snapshots.py         # Embedded SurrealDB (SurrealKV) SnapshotStore, JSON/CSV/MD export, compare_snapshots()
├── formatting.py        # Human byte/rate/percent/CPU-time formatting & parse_human_bytes()
├── collectors/
│   ├── macos_native.py  # Singleton ctypes bindings for libSystem.B.dylib (Mach + libproc)
│   ├── process.py       # /bin/ps + libproc enrichment (footprint, threads, fds, disk I/O, .app names)
│   ├── network.py       # nettop (per-process & per-socket), netstat -ibn (interfaces), lsof (sockets)
│   └── system.py        # sysctl host info, Mach CPU tick deltas, vm_stat memory breakdown
└── ui/
    ├── app.py            # MacKeeperApp main window, background poll loop, queue draining, launch_gui()
    ├── theme.py          # Dark COLORS palette & clam ttk styling (Tk 8.5 and Tk 9.0 safe)
    ├── widgets.py        # SparklineCard (Canvas) & SortableTable (Treeview with selection/scroll preservation)
    ├── inspector.py      # ProcessInspectorWindow (async socket inspection & SIGTERM/SIGKILL actions)
    └── snapshot_views.py # SnapshotsPanel tab & SnapshotDiffWindow
tests/
└── test_mac_keeper.py   # unittest suite (formatting, collector parsers, snapshots/diff, live smoke test)
```

## Commands

Run tests and tools with `rtk` prefixed (see RTK rules below):

```bash
# Run full unit test suite with uv (Python 3.12)
rtk uv run python -m unittest discover -s tests -v

# Launch the Tkinter GUI
rtk uv run mac-keeper

# Capture, list, and compare snapshots via embedded SurrealKV
rtk uv run mac-keeper --snapshot --sample-delay 0.5 --label "before"
rtk uv run mac-keeper --list-snapshots
rtk uv run mac-keeper --compare <baseline_id> <target_id>
```

## Architecture & Coding Guidelines

- **Headless CLI Isolation**: Keep GUI/Tkinter imports lazy inside `main()` in `src/mac_keeper/__main__.py` so `--snapshot` works without initializing Tk. Headless mode performs a warm-up `monitor.poll()`, sleeps `--sample-delay`, and polls again so live `B/s` rates are populated.
- **Pure Parsers vs. Subprocess/FFI**: Keep parsing logic in standalone functions (`parse_nettop_csv`, `parse_nettop_process_sockets`, `parse_netstat_ibn`, `parse_lsof_connections`, `parse_lsof_connection_counts`, `parse_ps_output`, `parse_ps_time`, `parse_vm_stat_output`) separate from `subprocess.run` / `ctypes` calls, and add unit tests with fixture strings in `tests/test_mac_keeper.py` whenever modifying or adding a collector parser.
- **macOS `ctypes` Structs (`collectors/macos_native.py`)**: `ProcBsdInfo`, `ProcBsdShortInfo`, `ProcTaskInfo`, `ProcTaskAllInfo`, and `RusageInfoV4` mirror macOS kernel ABI layouts (`<sys/proc_info.h>`, `<sys/resource.h>`). Do not reorder or resize fields without verifying `ctypes.sizeof(...)` against macOS SDK headers.
- **Memory & Rate Semantics**:
  - Prefer `ProcessMetrics.effective_memory_bytes` (`memory_footprint_bytes` when available, falling back to `memory_rss_bytes`) to match macOS Activity Monitor.
  - System "Memory Used" in `parse_vm_stat_output` follows `(active - min(active, purgeable)) + wired + compressed`.
  - Compute rate deltas only when monotonic `dt > 0.05` and clamp counter regressions with `max(0, current - prev)`.
  - Exclude `lo*` loopback interfaces from external system network totals unless no non-loopback traffic exists.
  - `SystemMonitor` excludes `mac-keeper` itself, its child helpers (`nettop`/`ps`/`lsof`), and launcher processes via `is_mac_keeper_process()`.
- **Concurrency & Tkinter Thread Safety**:
  - `SystemMonitor` guards rate-counter state with `self._lock`.
  - Never mutate Tk widgets from worker threads. `MacKeeperApp` passes poll/snapshot results via `queue.Queue` drained on the main thread with `root.after(150, self._drain_queue)`; `ProcessInspectorWindow` marshals results with `self.after(0, ...)` guarded by `self.winfo_exists()`.
  - Keep `ttk` styles in `ui/theme.py` compatible with both Tk 8.5 and Tk 9.0 (using the `clam` theme), and keep macOS right-click bindings (`<Button-2>`, `<Button-3>`, `<Control-Button-1>`) on tables.
- **Process Signaling Safety**: Route process termination through `SystemMonitor.send_signal()`, which refuses protected PIDs (`pid <= 1` or `os.getpid()`) and requires UI confirmation dialogs.
- **Embedded SurrealDB (SurrealKV) Storage (`snapshots.py`)**:
  - `SnapshotStore` opens an on-disk SurrealKV directory (`surrealkv://<dir>/surrealkv`, or `surrealkv://<dir>` if `<dir>` is already a SurrealKV directory), namespace `mac_keeper`, database `snapshots`, table `snapshot`.
  - SurrealDB Python SDK v3 treats plain strings as table names; always address specific records with `RecordID("snapshot", snapshot_id)` (or `type::record("snapshot", $id)` in SurrealQL), and always call `.execute()` on `select()`, `delete()`, and `query()` builders.
  - Because SurrealKV acquires an exclusive directory `LOCK` file while open, `SnapshotStore` opens short-lived connections per operation (guarded by `self._lock` + brief lock-contention retries) and closes them immediately in `finally` so GUI and CLI processes can share the same database directory safely.
  - `SnapshotStore.compare(baseline_id, target_id)` fetches both records in a single SurrealQL query and returns a `SnapshotDiff`; `list_snapshots()` uses a SurrealQL projection query so full process lists are not deserialized.
  - All model `from_dict()` methods must tolerate missing optional fields via `.get(...)` defaults. Update `tests/test_mac_keeper.py` round-trip/export/diff tests when changing model fields.

## RTK (Rust Token Killer) - Token-Optimized Commands

### Golden Rule

**Always prefix commands with `rtk`**. RTK use dedicated filter if exist. Else pass through unchanged. RTK always safe.

**Important**: Even chains with `&&`, use `rtk`:

#### ❌ Wrong

git add . && git commit -m "msg" && git push

#### ✅ Correct

rtk git add . && rtk git commit -m "msg" && rtk git push

## File Reading & Text Replacement Rules

### Reading Files

- **Never run `rtk read --range`** (it does not exist and triggers `/usr/bin/read` errors on macOS).
- Prefer your native `view_file` tool for inspecting files and line ranges.
- When reading files via terminal commands:
  - Read top of file: `head -n <lines> <file>`.
  - Read bottom of file: `tail -n <lines> <file>`.
  - Read a specific line range: `awk 'NR>=<start> && NR<=<end>' <file>` or `sed -n '<start>,<end>p' <file>`.

### Editing & Replacing Text

- **Never use `sed -i` or `sed --in-place`** to modify files.
- For targeted edits in a single file, use native file tools (`replace_file_content`, `multi_replace_file_content`, or `write_to_file`).
- If `replace_file_content` fails to match whitespace, run `view_file` on the target lines and retry the native tool.
- For bulk find-and-replace across one or multiple files in the terminal, use **`sd`**:
  - Regex replace: `sd 'pattern' 'replacement' <file>`
  - Literal string replace (no escaping needed): `sd -F 'exact_string' 'replacement' <file>`
  - Multi-file replace: `fd -e <ext> -X sd 'old' 'new'`

## Commit messages and pull requests

Do NOT add AI/agent attribution trailers or generator footers to commit messages or pull requests, including:

- Any `Co-Authored-By:` line for an AI model or coding agent (Claude, Codex, Copilot, Cursor, Gemini, etc.)
- Any `Generated with …` / `🤖 Generated with …` footer
- Any line containing `noreply@anthropic.com` or similar AI bot/noreply addresses
- Unrelated mentions of `CLAUDE.md` or local agent tooling

These trailers are unwanted in this repo's history (and may be stripped by a local `commit-msg` hook). Omit them entirely; do not add them expecting a hook to clean up.
