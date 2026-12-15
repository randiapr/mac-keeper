# Changelog

All notable changes to `mac-keeper` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [v0.2.0] - 2026-12-15

### Added

- **Security Hardening & Anomaly Detection (`src/mac_keeper/anomalies.py`)**:
  - Cross-source PID reconciliation combining `/bin/ps`, `libproc.proc_listallpids()`, `nettop`, and `lsof` with targeted liveness + `/bin/ps -p <pid>` verification (`pid_hidden_from_ps`, `pid_hidden_from_libproc`, `net_only_pid`), while capturing exited timing races as ephemeral records instead of false positives.
  - Process masquerading and binary integrity checks: symlink- and `/System/` XPC-aware `argv[0]` vs kernel `proc_pidpath()` spoofing (`argv_spoofing`), deleted on-disk executables (`deleted_executable`, ignoring `PermissionError`), volatile `/tmp` execution (`suspicious_exec_path`), and unrelated `mac-keeper` name spoofing (`self_name_spoof`).
  - Host-vs-process discrepancy accounting (`HostDiscrepancyTracker`) with 3-poll hysteresis comparing physical non-loopback interface rates (`netstat -ibn`, excluding VPN/virtual tunnels) against summed `nettop` rates (`unaccounted_network_io`) and Mach host CPU against summed visible process CPU (`unaccounted_cpu_usage`).
  - Async macOS code-signature verification (`/usr/bin/codesign`, cached per path/mtime/size) surfaced in `ProcessInspectorWindow`.
- **Ephemeral Process Watcher (`src/mac_keeper/collectors/ephemeral.py`)**:
  - Background ~150 ms `libproc` fast PID-delta watcher capturing short-lived processes between poll intervals and during `--snapshot` / `--compare-live` sample delays, plus fork-burst detection (`ephemeral_burst`).
  - Automatic privileged `/usr/bin/eslogger exec exit` support when running as `root` with Full Disk Access, gracefully falling back to `libproc` with an actionable TCC notice if denied.
- **SurrealDB Whitelist & Blacklist Policy Tables + Snapshot-vs-Live Validation (`src/mac_keeper/snapshots.py`)**:
  - Added `process_whitelist` and `process_blacklist` tables in embedded SurrealKV supporting `name`, `path`, `command`, and `glob` match rules (with blacklist-over-whitelist precedence) and idempotent baseline seeding (`seed_whitelist_from_snapshot()`).
  - Added `SnapshotStore.compare_against_live()` and extended `compare_snapshots()` / `SnapshotStore.compare()` to validate both snapshot-vs-snapshot and snapshot-vs-live diffs against both policy tables (`whitelisted_count`, `blacklisted_count`, `unlisted_count`, `new_unlisted_count`, and `blacklisted_process` / `unlisted_new_process` violations).
- **Root / `sudo` Elevation & Visibility Transparency**:
  - Added `--sudo` CLI flag to re-exec cleanly through `/usr/bin/sudo` while preserving flags and the invoking user's `--snapshot-dir`, plus `SUDO_USER` default store resolution and automatic `SUDO_UID:SUDO_GID` ownership restoration on SurrealKV files after writes.
  - Added explicit per-process `visibility` (`full` / `limited` / `net_only`), provenance `sources`, and host `is_root` / `limited_visibility_count` / `visibility_notice` metadata.
- **CLI & GUI Audit Views**:
  - CLI flags: `--sudo`, `--compare-live <BASELINE_ID>`, `--fail-on-blacklist` (exit code `2`), `--list-rules`, `--whitelist-add`, `--blacklist-add`, `--whitelist-remove`, `--blacklist-remove`, `--match-type`, `--rule-note`, `--whitelist-from-snapshot`, `--include-self`, `--eslogger` / `--no-eslogger`, and `--no-ephemeral-watcher`.
  - GUI **Audit & Alerts** tab (privilege status + copyable `sudo` command, Active Anomalies table, Ephemeral Processes history, and SurrealDB Whitelist/Blacklist Policy Manager), **Compare to Live** and **Whitelist All** controls in `SnapshotsPanel`, policy columns/filters and quick right-click whitelist/blacklist actions across live and diff tables, and expanded `ProcessInspectorWindow` metadata.
- **Tests**: Expanded `tests/test_mac_keeper.py` to 41 tests (37 non-root unit/smoke tests + 4 live root-mode integration tests in `TestLiveRootMode`).

### Changed

- **Hardened Self-Exclusion (`src/mac_keeper/monitor.py`)**: Removed blanket name-based process exclusion in `is_mac_keeper_process()` and replaced it with multi-hop `ppid` descendant and verified launcher ancestry exclusion (`compute_excluded_pids()`).
- **Enriched Exports**: Extended CSV and Markdown snapshot exports with `visibility`, `sources`, `policy_status`, `anomaly_codes`, security anomaly tables, and captured ephemeral processes while keeping `schema_version=1` backwards-compatible.

## [v0.1.2] - 2026-12-15

### Added

- **Application Icon**: Added custom transparent macOS squircle icon assets (`src/mac_keeper/assets/mac-keeper.icns`, `mac-keeper.png`, and `mac-keeper-24.png`), runtime Tkinter window/Dock & toolbar icon loading (`src/mac_keeper/ui/icons.py`), setuptools package-data configuration, local `just build-app` recipe, and PyInstaller `.app` bundle icon embedding & DMG verification in `.github/workflows/release.yml`.

### Changed

- **UI Branding (`Mac Keeper`)**: Renamed user-facing UI titles from `mac-keeper` to `Mac Keeper`, including the main window title, top toolbar title, macOS app bundle `CFBundleDisplayName` / `CFBundleName`, DMG volume name, and process self-exclusion matching.

## [v0.1.1] - 2026-12-15

### Changed

- **macOS Release Packaging (`.dmg`)**: Replaced the `mac/arm64` standalone `.tar.gz` executable in `.github/workflows/release.yml` with a PyInstaller `--onedir --windowed` `mac-keeper.app` bundle packaged as a compressed `UDZO` `.dmg` installer (with an `/Applications` symlink, `Info.plist` version metadata, ad-hoc code signing, and mounted `.dmg` verification/smoke testing).

### Removed

- **Windows CI Target**: Removed the `windows/amd64` matrix entry and Windows build, smoke-test, and `.zip` packaging steps from `.github/workflows/release.yml`.

## [v0.1.0] - 2026-12-15

### Added

- **macOS Activity Monitor Tkinter UI**: Dark-themed desktop interface (`MacKeeperApp`) with 4 live rolling sparkline cards (`CPU Usage`, `Memory Pressure`, `Network In / Out`, `Processes & Disk I/O`) and 7 sortable tabs (`Overview`, `CPU`, `Memory`, `Network (In/Out)`, `Disk (Read/Write)`, `Interfaces`, and `Snapshots`).
- **Native macOS Telemetry Collectors**:
  - Direct `ctypes` bindings for `/usr/lib/libSystem.B.dylib` (`Mach` CPU load ticks, `libproc` task info, `RUSAGE_INFO_V4` physical memory footprint and disk I/O, and executable paths).
  - Process, memory, and network collectors powered by `/bin/ps`, `/usr/bin/nettop`, `/usr/sbin/netstat -ibn`, `/usr/sbin/lsof`, `/usr/bin/vm_stat`, and `/usr/sbin/sysctl`.
  - Automatic exclusion of `mac-keeper`, its launcher, and helper subprocesses from process listings.
- **Process Inspector & Controls**: Double-click or right-click inspection showing full executable path, command line, resource metrics, and live open IP sockets (`lsof` merged with per-socket `nettop` byte counters), plus confirmed `Quit (SIGTERM)` and `Force Quit (SIGKILL)` actions with protected PID guards.
- **Embedded SurrealDB (SurrealKV) Snapshot Storage & Diffing**:
  - Persistent on-disk SurrealKV snapshot database (`surrealkv://~/.mac-keeper/snapshots/surrealkv`) using `surrealdb[embedded]>=3.0.0` with no external database server required.
  - Fast SurrealQL projection listing (`list_snapshots()`), single-query snapshot diffing (`compare()`), one-time legacy JSON snapshot migration, and JSON/CSV/Markdown snapshot exporters.
  - UI `Snapshots` tab and `SnapshotDiffWindow` for viewing historical snapshots and filtering process deltas (`All`, `Network Activity`, `New Processes`, `Exited Processes`, `Memory Growth`).
- **Headless CLI Mode**: Terminal support for `--snapshot`, `--list-snapshots`, `--compare <baseline_id> <target_id>`, `--include-sockets`, `--label`, `--sample-delay`, `--snapshot-dir`, and `--output`.
- **Testing, CI & Tooling**: Unit test suite (`tests/test_mac_keeper.py`), GitHub Actions tag-triggered binary release workflow (`mac/arm64`, `windows/amd64`), `justfile` task runner, and documentation (`README.md`, `AGENTS.md`).
