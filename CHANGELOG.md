# Changelog

All notable changes to `mac-keeper` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
