"""Unit tests for macOS collector parsers, formatting, and snapshot diffing."""

from __future__ import annotations

import os
from pathlib import Path
import sys
import tempfile
import unittest

from mac_keeper.anomalies import (
    HostDiscrepancyTracker,
    detect_argv_spoofing,
    detect_cross_source_discrepancies,
    detect_deleted_executable,
    detect_ephemeral_burst,
    detect_self_name_spoof,
    detect_suspicious_exec_path,
    evaluate_process_policy,
    is_physical_interface,
    match_process_rule,
)
from mac_keeper.collectors.ephemeral import EphemeralProcessWatcher, parse_eslogger_event
from mac_keeper.collectors.macos_native import NativeProcessDetail
from mac_keeper.collectors.network import (
    parse_lsof_connection_counts,
    parse_lsof_connections,
    parse_netstat_ibn,
    parse_nettop_csv,
    parse_nettop_entries,
    parse_nettop_process_sockets,
)
from mac_keeper.collectors.process import parse_codesign_output, parse_ps_output, parse_ps_time
from mac_keeper.collectors.system import parse_vm_stat_output
from mac_keeper.formatting import (
    format_bytes,
    format_cpu_time,
    format_rate,
    parse_human_bytes,
)
from mac_keeper.models import (
    EphemeralProcess,
    InterfaceStats,
    ProcessMetrics,
    ProcessRule,
    SecurityAnomaly,
    SystemMetrics,
    SystemSnapshot,
)
from mac_keeper.monitor import SystemMonitor, compute_excluded_pids, is_mac_keeper_process
from mac_keeper.snapshots import (
    SnapshotStore,
    compare_snapshots,
    export_snapshot_csv,
    export_snapshot_json,
    export_snapshot_markdown,
    resolve_default_snapshot_dir,
)


class TestFormatting(unittest.TestCase):
    def test_format_bytes(self) -> None:
        self.assertEqual(format_bytes(0), "0 B")
        self.assertEqual(format_bytes(512), "512 B")
        self.assertEqual(format_bytes(1024), "1.00 KB")
        self.assertEqual(format_bytes(15 * 1024 * 1024), "15.0 MB")
        self.assertEqual(format_bytes(-2048, signed=True), "-2.00 KB")
        self.assertEqual(format_bytes(2048, signed=True), "+2.00 KB")

    def test_format_rate(self) -> None:
        self.assertEqual(format_rate(0.0), "0 B/s")
        self.assertEqual(format_rate(1024.0), "1.00 KB/s")

    def test_format_cpu_time(self) -> None:
        self.assertEqual(format_cpu_time(65.4), "1:05.4")
        self.assertEqual(format_cpu_time(3661.0), "1:01:01")

    def test_parse_human_bytes(self) -> None:
        self.assertEqual(parse_human_bytes("4096"), 4096)
        self.assertEqual(parse_human_bytes("2 KiB"), 2048)
        self.assertEqual(parse_human_bytes("1.5 MiB"), int(1.5 * 1024 * 1024))
        self.assertEqual(parse_human_bytes("10KB"), 10000)


class TestCollectorParsers(unittest.TestCase):
    def test_parse_nettop_csv(self) -> None:
        sample = (
            ",bytes_in,bytes_out,\n"
            "Google Chrome.1485,1048576,204800,\n"
            "com.apple.WebKit.Networking.2345,512000,128000,\n"
            "badrow_without_pid,10,20,\n"
        )
        parsed = parse_nettop_csv(sample)
        self.assertEqual(parsed[1485], (1048576, 204800))
        self.assertEqual(parsed[2345], (512000, 128000))
        self.assertEqual(len(parsed), 2)

    def test_parse_nettop_csv_with_time_column(self) -> None:
        sample = (
            "time,,bytes_in,bytes_out,\n"
            "14:20:01.000,Safari.999,2 KiB,1 KiB,\n"
        )
        parsed = parse_nettop_csv(sample)
        self.assertEqual(parsed[999], (2048, 1024))

    def test_parse_nettop_process_sockets(self) -> None:
        sample = (
            ",bytes_in,bytes_out,\n"
            "curl.4444,5000,1000,\n"
            "tcp4 192.168.1.5:51234<->142.250.190.78:443,4500,900,\n"
            "udp4 *:5353<->*:*,500,100,\n"
        )
        conns = parse_nettop_process_sockets(sample)
        self.assertEqual(len(conns), 2)
        self.assertEqual(conns[0].protocol, "TCP4")
        self.assertEqual(conns[0].local_address, "192.168.1.5:51234")
        self.assertEqual(conns[0].remote_address, "142.250.190.78:443")
        self.assertEqual(conns[0].bytes_in, 4500)
        self.assertEqual(conns[0].bytes_out, 900)

    def test_parse_netstat_ibn(self) -> None:
        sample = (
            "Name       Mtu   Network       Address            Ipkts Ierrs     Ibytes    Opkts Oerrs     Obytes  Coll\n"
            "lo0        16384 <Link#1>                          3354     0    1194699     3354     0    1194699     0\n"
            "lo0        16384 127           127.0.0.1           3354     -    1194699     3354     -    1194699     -\n"
            "en0        1500  <Link#6>    aa:bb:cc:dd:ee:ff    10000     0   50000000     8000     0   12000000     0\n"
            "en0        1500  192.168.1     192.168.1.5        10000     -   50000000     8000     -   12000000     -\n"
        )
        ifaces = parse_netstat_ibn(sample)
        by_name = {i.name: i for i in ifaces}
        self.assertEqual(set(by_name.keys()), {"en0", "lo0"})
        self.assertEqual(by_name["en0"].bytes_in, 50000000)
        self.assertEqual(by_name["en0"].bytes_out, 12000000)
        self.assertEqual(by_name["lo0"].bytes_in, 1194699)

    def test_parse_lsof_connections_and_counts(self) -> None:
        lsof_out = (
            "COMMAND  PID USER   FD   TYPE DEVICE SIZE/OFF NODE NAME\n"
            "python3 1234 randi   5u  IPv4 0x1234      0t0  TCP 127.0.0.1:8000 (LISTEN)\n"
            "python3 1234 randi   6u  IPv4 0x5678      0t0  TCP 192.168.1.5:54321->93.184.216.34:443 (ESTABLISHED)\n"
        )
        conns = parse_lsof_connections(lsof_out)
        self.assertEqual(len(conns), 2)
        self.assertEqual(conns[0].state, "LISTEN")
        self.assertEqual(conns[1].remote_address, "93.184.216.34:443")
        self.assertEqual(conns[1].state, "ESTABLISHED")

        counts = parse_lsof_connection_counts("p100\nn127.0.0.1:80\nn127.0.0.1:443\np200\nn*:5353\n")
        self.assertEqual(counts, {100: 2, 200: 1})

    def test_parse_vm_stat_output(self) -> None:
        sample = (
            "Mach Virtual Memory Statistics: (page size of 16384 bytes)\n"
            "Pages free:                                    10000.\n"
            "Pages active:                                 100000.\n"
            "Pages wired down:                              50000.\n"
            "Pages purgeable:                               10000.\n"
            "Pages occupied by compressor:                  20000.\n"
        )
        total = 16 * 1024**3
        mem = parse_vm_stat_output(sample, total)
        expected_used = (100000 - 10000 + 50000 + 20000) * 16384
        self.assertEqual(mem.used_bytes, expected_used)
        self.assertAlmostEqual(mem.percent, (expected_used / total) * 100.0, places=3)

    def test_parse_ps_output_and_app_names(self) -> None:
        sample = (
            "  1485     1 randi  12.5  3.2 262144 S   10:25.50 /Applications/Google Chrome.app/Contents/MacOS/Google Chrome --profile-directory=Default\n"
            "  2000     1 root    0.1  0.5  10240 Rs  1-02:03:04 /usr/sbin/mDNSResponder\n"
        )
        procs = parse_ps_output(sample)
        self.assertEqual(procs[1485].name, "Google Chrome")
        self.assertEqual(procs[1485].memory_rss_bytes, 262144 * 1024)
        self.assertAlmostEqual(procs[1485].cpu_time_seconds, 625.5, places=2)
        self.assertEqual(procs[2000].name, "mDNSResponder")
        self.assertEqual(parse_ps_time("1-02:03:04"), 86400 + 7200 + 180 + 4)


class TestSnapshotsAndDiff(unittest.TestCase):
    def _make_snapshot(self, snap_id: str, procs: list[ProcessMetrics]) -> SystemSnapshot:
        return SystemSnapshot(
            snapshot_id=snap_id,
            captured_at="2026-12-15T14:30:00+07:00",
            label=f"label-{snap_id}",
            system=SystemMetrics(
                hostname="mac.local",
                macos_version="26.0",
                cpu_model="Apple M5",
                cpu_cores=10,
                cpu_total_percent=12.5,
                memory_total_bytes=16 * 1024**3,
                memory_used_bytes=8 * 1024**3,
                memory_percent=50.0,
                net_total_bytes_in=500000,
                net_total_bytes_out=100000,
                process_count=len(procs),
            ),
            processes=procs,
        )

    def test_store_roundtrip_and_exports(self) -> None:
        snap = self._make_snapshot(
            "snap_20261215_143000_001",
            [
                ProcessMetrics(
                    pid=100,
                    name="Safari",
                    user="randi",
                    cpu_percent=5.0,
                    memory_footprint_bytes=200_000_000,
                    net_bytes_in=50_000,
                    net_bytes_out=10_000,
                )
            ],
        )
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            with SnapshotStore(base / "snaps") as store:
                saved_id = store.save(snap)
                self.assertEqual(saved_id, snap.snapshot_id)
                self.assertTrue(store.db_path.is_dir())
                self.assertTrue(store.db_url.startswith("surrealkv://"))

            # Re-open fresh store to verify on-disk SurrealKV persistence
            with SnapshotStore(base / "snaps") as store:
                listed = store.list_snapshots()
                self.assertEqual(len(listed), 1)
                self.assertEqual(listed[0].snapshot_id, snap.snapshot_id)
                self.assertEqual(listed[0].process_count, 1)

                filtered = store.list_snapshots(label_filter="snap_20261215")
                self.assertEqual(len(filtered), 1)
                self.assertEqual(store.list_snapshots(label_filter="nomatch"), [])

                loaded = store.load(saved_id)
                self.assertEqual(loaded.snapshot_id, snap.snapshot_id)
                self.assertEqual(loaded.processes[0].net_bytes_in, 50_000)

                loaded_prefixed = store.load(f"snapshot:{saved_id}")
                self.assertEqual(loaded_prefixed.snapshot_id, snap.snapshot_id)

                csv_path = export_snapshot_csv(loaded, base / "out.csv")
                md_path = export_snapshot_markdown(loaded, base / "out.md")
                json_path = export_snapshot_json(loaded, base / "out.json")
                self.assertIn("Safari", csv_path.read_text(encoding="utf-8"))
                self.assertIn("Safari", md_path.read_text(encoding="utf-8"))
                self.assertIn("Safari", json_path.read_text(encoding="utf-8"))

                from_json = store.load(json_path)
                self.assertEqual(from_json.snapshot_id, snap.snapshot_id)

                self.assertTrue(store.delete(saved_id))
                self.assertFalse(store.delete(saved_id))
                self.assertEqual(store.list_snapshots(), [])
                with self.assertRaises(KeyError):
                    store.load(saved_id)

    def test_store_compare_using_surrealkv(self) -> None:
        base_snap = self._make_snapshot(
            "snap_a",
            [
                ProcessMetrics(pid=1, name="stay", user="u", memory_footprint_bytes=1000, net_bytes_in=100, net_bytes_out=50),
                ProcessMetrics(pid=2, name="gone", user="u", memory_footprint_bytes=2000, net_bytes_in=500, net_bytes_out=200),
            ],
        )
        target_snap = self._make_snapshot(
            "snap_b",
            [
                ProcessMetrics(pid=1, name="stay", user="u", memory_footprint_bytes=1500, net_bytes_in=400, net_bytes_out=150),
                ProcessMetrics(pid=3, name="fresh", user="u", memory_footprint_bytes=3000, net_bytes_in=1000, net_bytes_out=500),
            ],
        )
        with tempfile.TemporaryDirectory() as tmp:
            snap_dir = Path(tmp) / "snaps"
            with SnapshotStore(snap_dir) as store:
                store.save(base_snap)
                store.save(target_snap)
                skv_dir = store.db_path

            # Open directly via the SurrealKV directory on disk and compare
            with SnapshotStore(skv_dir) as direct_store:
                self.assertEqual(direct_store.db_path, skv_dir)
                diff = direct_store.compare("snap_a", "snap_b")
                self.assertEqual(diff.started_count, 1)
                self.assertEqual(diff.exited_count, 1)
                self.assertEqual(diff.persisted_count, 1)
                self.assertEqual(diff.total_net_in_delta_bytes, 1300)
                self.assertEqual(diff.total_net_out_delta_bytes, 600)
                with self.assertRaises(KeyError):
                    direct_store.compare("snap_a", "missing_snap")

    def test_store_migrates_legacy_json_snapshots(self) -> None:
        legacy_snap = self._make_snapshot(
            "snap_legacy_001",
            [ProcessMetrics(pid=77, name="Finder", user="randi", memory_footprint_bytes=50_000)],
        )
        with tempfile.TemporaryDirectory() as tmp:
            snap_dir = Path(tmp) / "legacy"
            export_snapshot_json(legacy_snap, snap_dir / "snap_legacy_001.json")

            with SnapshotStore(snap_dir) as store:
                listed = store.list_snapshots()
                self.assertEqual(len(listed), 1)
                self.assertEqual(listed[0].snapshot_id, "snap_legacy_001")
                self.assertTrue(store.db_path.is_dir())
                self.assertTrue(store.delete("snap_legacy_001"))

            # Deleting from SurrealKV stays deleted even if the legacy JSON file remains
            with SnapshotStore(snap_dir) as reopened:
                self.assertEqual(reopened.list_snapshots(), [])

    def test_cli_list_and_compare_snapshots(self) -> None:
        import contextlib
        import io
        from mac_keeper.__main__ import main

        base_snap = self._make_snapshot(
            "snap_cli_1",
            [ProcessMetrics(pid=10, name="worker", user="u", memory_footprint_bytes=1024, net_bytes_in=100)],
        )
        target_snap = self._make_snapshot(
            "snap_cli_2",
            [ProcessMetrics(pid=10, name="worker", user="u", memory_footprint_bytes=2048, net_bytes_in=600)],
        )
        with tempfile.TemporaryDirectory() as tmp:
            snap_dir = Path(tmp) / "snaps"
            with SnapshotStore(snap_dir) as store:
                store.save(base_snap)
                store.save(target_snap)

            out_list = io.StringIO()
            with contextlib.redirect_stdout(out_list):
                rc = main(["--snapshot-dir", str(snap_dir), "--list-snapshots"])
            self.assertEqual(rc, 0)
            self.assertIn("snap_cli_1", out_list.getvalue())
            self.assertIn("snap_cli_2", out_list.getvalue())

            out_diff = io.StringIO()
            with contextlib.redirect_stdout(out_diff):
                rc = main(["--snapshot-dir", str(snap_dir), "--compare", "snap_cli_1", "snap_cli_2"])
            self.assertEqual(rc, 0)
            self.assertIn("Snapshot Diff: snap_cli_1", out_diff.getvalue())
            self.assertIn("worker", out_diff.getvalue())

            err_buf = io.StringIO()
            with contextlib.redirect_stderr(err_buf):
                rc_err = main(["--snapshot-dir", str(snap_dir), "--compare", "snap_cli_1", "unknown"])
            self.assertEqual(rc_err, 1)

    def test_compare_snapshots(self) -> None:
        base = self._make_snapshot(
            "snap_a",
            [
                ProcessMetrics(pid=1, name="stay", user="u", memory_footprint_bytes=1000, net_bytes_in=100, net_bytes_out=50),
                ProcessMetrics(pid=2, name="gone", user="u", memory_footprint_bytes=2000, net_bytes_in=500, net_bytes_out=200),
            ],
        )
        target = self._make_snapshot(
            "snap_b",
            [
                ProcessMetrics(pid=1, name="stay", user="u", memory_footprint_bytes=1500, net_bytes_in=400, net_bytes_out=150),
                ProcessMetrics(pid=3, name="fresh", user="u", memory_footprint_bytes=3000, net_bytes_in=1000, net_bytes_out=500),
            ],
        )
        diff = compare_snapshots(base, target)
        self.assertEqual(diff.started_count, 1)
        self.assertEqual(diff.exited_count, 1)
        self.assertEqual(diff.persisted_count, 1)
        self.assertEqual(diff.total_net_in_delta_bytes, 300 + 1000)
        self.assertEqual(diff.total_net_out_delta_bytes, 100 + 500)
        by_pid = {d.pid: d for d in diff.deltas}
        self.assertEqual(by_pid[1].status, "running")
        self.assertEqual(by_pid[1].memory_delta_bytes, 500)
        self.assertEqual(by_pid[2].status, "exited")
        self.assertEqual(by_pid[3].status, "new")


class TestLiveMonitorSmoke(unittest.TestCase):
    @unittest.skipUnless(sys.platform == "darwin", "macOS live telemetry smoke test")
    def test_live_poll_collects_host_and_processes_excluding_self(self) -> None:
        import os

        monitor = SystemMonitor()
        snap = monitor.poll()
        self.assertTrue(snap.snapshot_id.startswith("snap_"))
        self.assertGreater(snap.system.cpu_cores, 0)
        self.assertGreater(len(snap.processes), 0)
        pids = {p.pid for p in snap.processes}
        self.assertNotIn(os.getpid(), pids)

    def test_is_mac_keeper_process(self) -> None:
        self_pid = 5000
        parent_pid = 4000
        self.assertTrue(is_mac_keeper_process(ProcessMetrics(pid=5000, ppid=4000, name="Python"), self_pid, parent_pid))
        self.assertTrue(is_mac_keeper_process(ProcessMetrics(pid=5001, ppid=5000, name="nettop"), self_pid, parent_pid))
        self.assertTrue(
            is_mac_keeper_process(
                ProcessMetrics(pid=4000, ppid=1, name="uv", command="uv run mac-keeper"),
                self_pid,
                parent_pid,
            )
        )
        self.assertFalse(
            is_mac_keeper_process(
                ProcessMetrics(pid=4000, ppid=1, name="zsh", command="-zsh"),
                self_pid,
                parent_pid,
            )
        )
        self.assertFalse(
            is_mac_keeper_process(
                ProcessMetrics(pid=9999, ppid=1, name="Safari", command="/Applications/Safari.app/Contents/MacOS/Safari"),
                self_pid,
                parent_pid,
            )
        )


class TestApplicationIconAssets(unittest.TestCase):
    def test_packaged_icon_assets_exist_and_have_valid_headers(self) -> None:
        import struct

        from mac_keeper.ui.icons import (
            APP_ICON_ICNS,
            APP_ICON_PNG,
            TOOLBAR_ICON_PNG,
            get_asset_path,
            load_photo_image,
        )

        icns_path = get_asset_path(APP_ICON_ICNS)
        self.assertIsNotNone(icns_path)
        assert icns_path is not None
        icns_bytes = icns_path.read_bytes()
        self.assertEqual(icns_bytes[:4], b"icns")
        declared_size = struct.unpack(">I", icns_bytes[4:8])[0]
        self.assertEqual(declared_size, len(icns_bytes))

        for filename, expected_size in ((APP_ICON_PNG, (256, 256)), (TOOLBAR_ICON_PNG, (24, 24))):
            png_path = get_asset_path(filename)
            self.assertIsNotNone(png_path)
            assert png_path is not None
            png_bytes = png_path.read_bytes()
            self.assertEqual(png_bytes[:8], b"\x89PNG\r\n\x1a\n")
            width, height = struct.unpack(">II", png_bytes[16:24])
            self.assertEqual((width, height), expected_size)

        self.assertIsNone(get_asset_path("does-not-exist.png"))
        self.assertIsNone(load_photo_image("does-not-exist.png"))


class TestHardeningAndAnomalies(unittest.TestCase):
    def test_self_exclusion_blocks_name_spoofing_and_tracks_descendants(self) -> None:
        self_pid = 5000
        parent_pid = 4000
        procs = [
            ProcessMetrics(pid=4000, ppid=1, name="uv", command="uv run mac-keeper"),
            ProcessMetrics(pid=5000, ppid=4000, name="Python", command="python -m mac_keeper"),
            ProcessMetrics(pid=5001, ppid=5000, name="ps", command="/bin/ps -axo ..."),
            ProcessMetrics(pid=5002, ppid=5001, name="helper", command="/usr/bin/helper"),
            # Unrelated process trying to hide by naming itself mac-keeper
            ProcessMetrics(
                pid=9999,
                ppid=1,
                name="mac-keeper",
                command="/tmp/mac-keeper",
                executable_path="/tmp/mac-keeper",
            ),
        ]
        # Name-only spoofing must NOT be excluded
        self.assertFalse(is_mac_keeper_process(procs[4], self_pid, parent_pid))
        excluded = compute_excluded_pids(procs, self_pid, parent_pid)
        self.assertEqual(excluded, {4000, 5000, 5001, 5002})
        self.assertNotIn(9999, excluded)

        spoof_alert = detect_self_name_spoof(procs[4])
        self.assertIsNotNone(spoof_alert)
        assert spoof_alert is not None
        self.assertEqual(spoof_alert.code, "self_name_spoof")
        self.assertEqual(spoof_alert.severity, "high")

    def test_cross_source_discrepancy_distinguishes_hiding_from_exited_races(self) -> None:
        procs_by_pid = {
            100: ProcessMetrics(pid=100, name="hidden_daemon"),
            200: ProcessMetrics(pid=200, name="short_lived"),
            300: ProcessMetrics(pid=300, name="net_phantom"),
            400: ProcessMetrics(pid=400, name="ps_only_live"),
        }
        anomalies, ephemerals = detect_cross_source_discrepancies(
            ps_pids={0, 400},
            libproc_pids={0, 100, 200},
            nettop_pids={300},
            lsof_pids=set(),
            excluded_pids=set(),
            procs_by_pid=procs_by_pid,
            nettop_names={300: "net_phantom"},
            ps_available=True,
            libproc_available=True,
            is_alive_fn=lambda pid: pid in {100, 300, 400},
            confirm_ps_fn=lambda _pid: False,
            confirm_libproc_fn=lambda _pid: False,
            detected_at="2026-12-15T19:00:00+07:00",
        )
        codes_by_pid = {a.pid: a.code for a in anomalies}
        self.assertEqual(codes_by_pid.get(100), "pid_hidden_from_ps")
        self.assertEqual(codes_by_pid.get(300), "net_only_pid")
        self.assertEqual(codes_by_pid.get(400), "pid_hidden_from_libproc")
        self.assertNotIn(200, codes_by_pid)
        self.assertNotIn(0, codes_by_pid)
        self.assertEqual(len(ephemerals), 1)
        self.assertEqual(ephemerals[0].pid, 200)
        self.assertEqual(ephemerals[0].source, "poll_race")

    def test_masquerading_and_binary_integrity_heuristics(self) -> None:
        # Genuine argv[0] spoofing impersonating system daemon
        spoofed = ProcessMetrics(
            pid=701,
            name="payload",
            command="/usr/sbin/syslogd --stealth",
            executable_path="/tmp/payload",
        )
        a_spoof = detect_argv_spoofing(spoofed, path_exists=lambda _p: False)
        self.assertIsNotNone(a_spoof)
        assert a_spoof is not None
        self.assertEqual(a_spoof.code, "argv_spoofing")
        self.assertEqual(a_spoof.severity, "high")

        # Symlinked venv python should NOT trigger argv_spoofing
        venv_py = ProcessMetrics(
            pid=702,
            name="python3.12",
            command="/app/.venv/bin/python -m mac_keeper",
            executable_path="/opt/python/bin/python3.12",
        )
        self.assertIsNone(
            detect_argv_spoofing(
                venv_py,
                path_exists=lambda _p: True,
                realpath_resolver=lambda _p: "/opt/python/bin/python3.12",
            )
        )

        # Login shell `-zsh` and Apple `/System/` XPC display title should NOT trigger
        shell = ProcessMetrics(pid=703, name="zsh", command="-zsh", executable_path="/bin/zsh")
        self.assertIsNone(detect_argv_spoofing(shell))
        xpc = ProcessMetrics(
            pid=704,
            name="com.apple.audio.Core-Audio-Driver-Service.helper",
            command="Core Audio Driver Service",
            executable_path="/System/Library/Frameworks/CoreAudio.framework/Versions/A/XPCServices/com.apple.audio.Core-Audio-Driver-Service.helper.xpc/Contents/MacOS/com.apple.audio.Core-Audio-Driver-Service.helper",
        )
        self.assertIsNone(detect_argv_spoofing(xpc))

        # Deleted executable on disk (ENOENT -> alert; PermissionError -> no false positive)
        deleted = ProcessMetrics(pid=705, name="ghost", executable_path="/tmp/unlinked_bin")
        a_del = detect_deleted_executable(deleted, path_exists=lambda _p: False)
        self.assertIsNotNone(a_del)
        assert a_del is not None
        self.assertEqual(a_del.code, "deleted_executable")
        self.assertEqual(a_del.severity, "high")

        from unittest import mock

        with mock.patch("os.stat", side_effect=PermissionError("Operation not permitted")):
            self.assertIsNone(detect_deleted_executable(deleted))

        # Suspicious temp path escalates to high with network I/O, suppressed when whitelisted
        tmp_proc = ProcessMetrics(pid=706, name="runner", executable_path="/tmp/runner", net_bytes_out=4096)
        a_tmp = detect_suspicious_exec_path(tmp_proc)
        self.assertIsNotNone(a_tmp)
        assert a_tmp is not None
        self.assertEqual(a_tmp.severity, "high")
        tmp_proc.policy_status = "whitelisted"
        self.assertIsNone(detect_suspicious_exec_path(tmp_proc))

    def test_parse_codesign_output_variants(self) -> None:
        apple = parse_codesign_output(
            "Identifier=com.apple.Safari\nAuthority=Software Signing\nAuthority=Apple Code Signing Certification Authority\n",
            0,
        )
        self.assertTrue(apple.signed)
        self.assertEqual(apple.status, "apple")

        dev = parse_codesign_output(
            "Identifier=com.example.App\nTeamIdentifier=ABC123XYZ\nAuthority=Developer ID Application: Example Inc\n",
            0,
        )
        self.assertTrue(dev.signed)
        self.assertEqual(dev.status, "signed")
        self.assertEqual(dev.team_id, "ABC123XYZ")

        adhoc = parse_codesign_output("Identifier=mytool\nSignature=adhoc\n", 0)
        self.assertTrue(adhoc.signed)
        self.assertEqual(adhoc.status, "adhoc")

        unsigned = parse_codesign_output("/tmp/foo: code object is not signed at all\n", 1)
        self.assertFalse(unsigned.signed)
        self.assertEqual(unsigned.status, "unsigned")

    def test_host_discrepancy_tracker_hysteresis_and_vpn_filtering(self) -> None:
        self.assertTrue(is_physical_interface("en0"))
        self.assertFalse(is_physical_interface("lo0"))
        self.assertFalse(is_physical_interface("utun3"))
        self.assertFalse(is_physical_interface("awdl0"))

        tracker = HostDiscrepancyTracker(required_streak=3)
        ifaces = [
            InterfaceStats(name="en0", in_rate_bps=1_000_000.0, out_rate_bps=200_000.0),
            InterfaceStats(name="utun0", in_rate_bps=1_000_000.0, out_rate_bps=200_000.0),
        ]
        procs = [ProcessMetrics(pid=10, name="quiet", cpu_percent=5.0, net_in_rate_bps=10_000.0)]

        # Polls 1 and 2 must NOT alert yet (hysteresis)
        for _ in range(2):
            anoms, unacc_in, _unacc_out, unacc_cpu = tracker.evaluate(
                dt=2.0,
                interfaces=ifaces,
                processes=procs,
                per_process_net_available=True,
                host_cpu_total_percent=60.0,
                cpu_cores=4,
            )
            self.assertEqual(anoms, [])
            self.assertAlmostEqual(unacc_in, 990_000.0)
            self.assertGreater(unacc_cpu, 50.0)

        # Poll 3 triggers both unaccounted_network_io and unaccounted_cpu_usage
        anoms, _, _, _ = tracker.evaluate(
            dt=2.0,
            interfaces=ifaces,
            processes=procs,
            per_process_net_available=True,
            host_cpu_total_percent=60.0,
            cpu_cores=4,
        )
        codes = {a.code for a in anoms}
        self.assertIn("unaccounted_network_io", codes)
        self.assertIn("unaccounted_cpu_usage", codes)

    def test_ephemeral_watcher_and_eslogger_parser(self) -> None:
        exec_line = (
            '{"time":"2026-12-15T19:00:01Z","process":{"ppid":1},'
            '"event":{"exec":{"target":{"audit_token":{"pid":8888,"euid":501},"ppid":1,'
            '"executable":{"path":"/usr/bin/curl"}}}}}'
        )
        exit_line = (
            '{"time":"2026-12-15T19:00:02Z","process":{"audit_token":{"pid":8888,"euid":501},'
            '"ppid":1,"executable":{"path":"/usr/bin/curl"}},"event":{"exit":{"stat":0}}}'
        )
        e1 = parse_eslogger_event(exec_line)
        e2 = parse_eslogger_event(exit_line)
        self.assertIsNotNone(e1)
        self.assertIsNotNone(e2)
        assert e1 is not None and e2 is not None
        self.assertEqual(e1["event_type"], "exec")
        self.assertEqual(e1["pid"], 8888)
        self.assertEqual(e1["name"], "curl")
        self.assertEqual(e2["event_type"], "exit")
        self.assertIsNone(parse_eslogger_event("not json"))

        # Mock native provider simulating a short-lived PID appearing then vanishing
        class _FakeNative:
            available = True

            def __init__(self) -> None:
                self.calls = 0

            def list_all_pids(self) -> list[int]:
                self.calls += 1
                if self.calls == 1:
                    return [1, 100]
                if self.calls == 2:
                    return [1, 100, 7777]
                return [1, 100]

            def get_process_detail(self, pid: int) -> NativeProcessDetail | None:
                if pid == 7777:
                    return NativeProcessDetail(
                        pid=7777,
                        ppid=100,
                        name="short_job",
                        executable_path="/tmp/short_job",
                        user="randi",
                    )
                return None

        watcher = EphemeralProcessWatcher(interval=0.05, use_eslogger=False, native=_FakeNative())
        self.assertEqual(watcher.start(), "libproc")
        try:
            import time

            time.sleep(0.22)
            captured = watcher.drain_since_last_poll()
        finally:
            watcher.stop()
        self.assertTrue(any(e.pid == 7777 and e.name == "short_job" for e in captured))

        burst = detect_ephemeral_burst(
            [EphemeralProcess(pid=i, name=f"p{i}") for i in range(30)], threshold=25
        )
        self.assertIsNotNone(burst)
        assert burst is not None
        self.assertEqual(burst.code, "ephemeral_burst")

    def test_nettop_entries_preserve_names(self) -> None:
        sample = ",bytes_in,bytes_out,\ncurl.4444,1024,512,\n"
        entries = parse_nettop_entries(sample)
        self.assertEqual(entries[4444], ("curl", 1024, 512))


class TestSudoElevation(unittest.TestCase):
    def test_build_sudo_reexec_argv_and_eslogger_resolution(self) -> None:
        from mac_keeper.__main__ import build_parser, build_sudo_reexec_argv, resolve_use_eslogger

        argv = build_sudo_reexec_argv(
            ["--sudo", "--snapshot", "--label", "audit"],
            python_executable="/opt/venv/bin/python",
            snapshot_dir=Path("/Users/alice/.mac-keeper/snapshots"),
        )
        self.assertEqual(
            argv,
            [
                "/usr/bin/sudo",
                "--",
                "/opt/venv/bin/python",
                "-m",
                "mac_keeper",
                "--snapshot",
                "--label",
                "audit",
                "--snapshot-dir",
                "/Users/alice/.mac-keeper/snapshots",
            ],
        )

        # Does not duplicate --snapshot-dir when user already specified it
        argv2 = build_sudo_reexec_argv(
            ["--sudo", "--snapshot-dir", "/custom/dir", "--list-snapshots"],
            python_executable="/opt/venv/bin/python",
            snapshot_dir=Path("/Users/alice/.mac-keeper/snapshots"),
        )
        self.assertEqual(argv2.count("--snapshot-dir"), 1)
        self.assertNotIn("--sudo", argv2)

        parser = build_parser()
        self.assertTrue(resolve_use_eslogger(parser.parse_args([]), is_root=True))
        self.assertFalse(resolve_use_eslogger(parser.parse_args(["--no-eslogger"]), is_root=True))
        self.assertFalse(resolve_use_eslogger(parser.parse_args([]), is_root=False))
        self.assertTrue(resolve_use_eslogger(parser.parse_args(["--eslogger"]), is_root=False))

    def test_resolve_default_snapshot_dir_under_sudo(self) -> None:
        class _FakePw:
            pw_dir = "/Users/alice"

        resolved = resolve_default_snapshot_dir(
            env={"SUDO_USER": "alice"},
            euid=0,
            getpwnam=lambda _u: _FakePw(),
        )
        self.assertEqual(resolved, Path("/Users/alice/.mac-keeper/snapshots"))


class TestProcessPolicyAndLiveCompare(unittest.TestCase):
    def test_rule_matching_and_blacklist_precedence(self) -> None:
        wl = [
            ProcessRule(rule_id="w1", list_type="whitelist", pattern="Safari", match_type="name"),
            ProcessRule(rule_id="w2", list_type="whitelist", pattern="/usr/bin/nc", match_type="path"),
            ProcessRule(rule_id="w3", list_type="whitelist", pattern="*chrome*", match_type="glob"),
        ]
        bl = [
            ProcessRule(rule_id="b1", list_type="blacklist", pattern="nc", match_type="name", note="No netcat"),
            ProcessRule(rule_id="b2", list_type="blacklist", pattern="--reverse-shell", match_type="command"),
        ]
        self.assertTrue(match_process_rule("Safari", "/Applications/Safari.app/Contents/MacOS/Safari", "", wl[0]))
        status_ok, rule_ok = evaluate_process_policy("Google Chrome", "", "", wl, bl)
        self.assertEqual(status_ok, "whitelisted")
        self.assertEqual(rule_ok.rule_id if rule_ok else "", "w3")

        # Blacklist MUST win over whitelist even when path is whitelisted
        status_bl, rule_bl = evaluate_process_policy("nc", "/usr/bin/nc", "/usr/bin/nc -l 4444", wl, bl)
        self.assertEqual(status_bl, "blacklisted")
        self.assertEqual(rule_bl.rule_id if rule_bl else "", "b1")

        status_cmd, _ = evaluate_process_policy("python3", "/usr/bin/python3", "python3 --reverse-shell", wl, bl)
        self.assertEqual(status_cmd, "blacklisted")

        status_un, _ = evaluate_process_policy("unknown_bin", "/tmp/unknown_bin", "/tmp/unknown_bin", wl, bl)
        self.assertEqual(status_un, "unlisted")

    def test_surrealdb_policy_tables_seeding_and_snapshot_vs_live(self) -> None:
        base = SystemSnapshot(
            snapshot_id="snap_base",
            captured_at="2026-12-15T18:00:00+07:00",
            label="clean-baseline",
            system=SystemMetrics(process_count=1),
            processes=[
                ProcessMetrics(
                    pid=10,
                    name="Finder",
                    user="randi",
                    executable_path="/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder",
                    memory_footprint_bytes=50_000,
                )
            ],
        )
        live = SystemSnapshot(
            snapshot_id="snap_live",
            captured_at="2026-12-15T18:05:00+07:00",
            system=SystemMetrics(process_count=3),
            processes=[
                ProcessMetrics(
                    pid=10,
                    name="Finder",
                    user="randi",
                    executable_path="/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder",
                    memory_footprint_bytes=55_000,
                ),
                ProcessMetrics(
                    pid=20,
                    name="nc",
                    user="randi",
                    executable_path="/usr/bin/nc",
                    command="/usr/bin/nc 1.2.3.4 4444",
                    memory_footprint_bytes=10_000,
                ),
                ProcessMetrics(
                    pid=30,
                    name="mystery_daemon",
                    user="randi",
                    executable_path="/tmp/mystery_daemon",
                    memory_footprint_bytes=20_000,
                ),
            ],
        )

        with tempfile.TemporaryDirectory() as tmp:
            snap_dir = Path(tmp) / "snaps"
            with SnapshotStore(snap_dir) as store:
                store.save(base)
                seeded = store.seed_whitelist_from_snapshot("snap_base", match_type="path")
                self.assertEqual(seeded, 1)
                # Idempotent second seed produces same single rule
                self.assertEqual(store.seed_whitelist_from_snapshot("snap_base", match_type="path"), 1)
                bl_rule = store.add_process_rule("blacklist", "nc", match_type="name", note="Blocked tool")

            # Re-open fresh store to verify SurrealKV persistence across sessions
            with SnapshotStore(snap_dir) as store:
                wl, bl = store.get_policy_lists()
                self.assertEqual(len(wl), 1)
                self.assertEqual(len(bl), 1)
                self.assertEqual(bl[0].rule_id, bl_rule.rule_id)

                diff = store.compare_against_live("snap_base", live, validate_policy=True)
                self.assertTrue(diff.is_live_comparison)
                self.assertEqual(diff.target_id, "LIVE")
                self.assertEqual(diff.whitelisted_count, 1)
                self.assertEqual(diff.blacklisted_count, 1)
                self.assertEqual(diff.unlisted_count, 1)
                self.assertEqual(diff.new_unlisted_count, 1)
                violation_codes = {v.code for v in diff.policy_violations}
                self.assertIn("blacklisted_process", violation_codes)
                self.assertIn("unlisted_new_process", violation_codes)

                # Blacklisted row sorts first
                self.assertEqual(diff.deltas[0].name, "nc")
                self.assertEqual(diff.deltas[0].policy_status, "blacklisted")

                self.assertTrue(store.remove_process_rule("blacklist", bl_rule.rule_id))
                self.assertFalse(store.remove_process_rule("blacklist", bl_rule.rule_id))

    def test_cli_policy_management_and_fail_on_blacklist(self) -> None:
        import contextlib
        import io
        from mac_keeper.__main__ import main

        base = SystemSnapshot(
            snapshot_id="snap_p1",
            captured_at="2026-12-15T18:00:00+07:00",
            processes=[ProcessMetrics(pid=1, name="Finder", executable_path="/System/Finder")],
        )
        target = SystemSnapshot(
            snapshot_id="snap_p2",
            captured_at="2026-12-15T18:01:00+07:00",
            processes=[
                ProcessMetrics(pid=1, name="Finder", executable_path="/System/Finder"),
                ProcessMetrics(pid=2, name="evil_miner", executable_path="/tmp/evil_miner"),
            ],
        )

        with tempfile.TemporaryDirectory() as tmp:
            snap_dir = Path(tmp) / "snaps"
            with SnapshotStore(snap_dir) as store:
                store.save(base)
                store.save(target)

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                self.assertEqual(main(["--snapshot-dir", str(snap_dir), "--whitelist-from-snapshot", "snap_p1"]), 0)
                self.assertEqual(
                    main(["--snapshot-dir", str(snap_dir), "--blacklist-add", "evil_miner", "--rule-note", "miner"]),
                    0,
                )
                self.assertEqual(main(["--snapshot-dir", str(snap_dir), "--list-rules"]), 0)
            out_txt = buf.getvalue()
            self.assertIn("BLACKLIST", out_txt)
            self.assertIn("WHITELIST", out_txt)
            self.assertIn("evil_miner", out_txt)

            diff_buf = io.StringIO()
            with contextlib.redirect_stdout(diff_buf):
                rc = main(
                    [
                        "--snapshot-dir",
                        str(snap_dir),
                        "--compare",
                        "snap_p1",
                        "snap_p2",
                        "--fail-on-blacklist",
                    ]
                )
            self.assertEqual(rc, 2)
            self.assertIn("BLACKLISTED", diff_buf.getvalue())

    def test_backwards_compatible_v1_snapshot_and_enriched_exports(self) -> None:
        # Legacy v1 JSON without any new fields must load cleanly
        legacy_dict = {
            "schema_version": 1,
            "snapshot_id": "snap_legacy",
            "captured_at": "2026-01-01T00:00:00Z",
            "label": "old",
            "system": {"hostname": "oldmac", "cpu_cores": 8},
            "processes": [{"pid": 42, "name": "oldproc", "user": "u"}],
        }
        loaded = SystemSnapshot.from_dict(legacy_dict)
        self.assertEqual(loaded.anomalies, [])
        self.assertEqual(loaded.ephemeral_processes, [])
        self.assertEqual(loaded.processes[0].visibility, "full")
        self.assertEqual(loaded.processes[0].policy_status, "unlisted")

        # Enriched snapshot with anomalies & ephemerals exports cleanly to CSV & MD
        enriched = SystemSnapshot(
            snapshot_id="snap_rich",
            captured_at="2026-12-15T19:00:00+07:00",
            system=SystemMetrics(
                hostname="mac.local",
                is_root=False,
                limited_visibility_count=1,
                ephemeral_watcher_mode="libproc",
                anomaly_count=1,
                blacklisted_count=1,
            ),
            processes=[
                ProcessMetrics(
                    pid=99,
                    name="badproc",
                    user="u",
                    visibility="limited",
                    sources=["ps", "libproc"],
                    policy_status="blacklisted",
                    anomaly_codes=["blacklisted_process"],
                )
            ],
            anomalies=[
                SecurityAnomaly(
                    code="blacklisted_process",
                    severity="high",
                    title="Blacklisted process",
                    detail="Matched rule badproc",
                    pid=99,
                    process_name="badproc",
                )
            ],
            ephemeral_processes=[
                EphemeralProcess(
                    pid=555,
                    ppid=1,
                    name="flash_cmd",
                    executable_path="/bin/echo",
                    user="u",
                    duration_seconds=0.15,
                    source="libproc_watcher",
                )
            ],
        )
        with tempfile.TemporaryDirectory() as tmp:
            base_dir = Path(tmp)
            csv_p = export_snapshot_csv(enriched, base_dir / "rich.csv")
            md_p = export_snapshot_markdown(enriched, base_dir / "rich.md")
            csv_txt = csv_p.read_text(encoding="utf-8")
            md_txt = md_p.read_text(encoding="utf-8")
            self.assertIn("policy_status", csv_txt)
            self.assertIn("blacklisted_process", csv_txt)
            self.assertIn("Security & Visibility Anomalies", md_txt)
            self.assertIn("Ephemeral Processes Captured", md_txt)
            self.assertIn("flash_cmd", md_txt)

    @unittest.skipUnless(sys.platform == "darwin", "macOS live telemetry smoke test")
    def test_live_poll_no_false_positives_and_ephemeral_capture(self) -> None:
        import subprocess
        import time

        # Pass exclude_self=False so our own spawned `/bin/sleep` test child is observed
        with SystemMonitor(exclude_self=False, enable_ephemeral_watcher=True) as monitor:
            monitor.poll()
            # Spawn a short-lived process completely between poll 1 and poll 2
            child = subprocess.Popen(["/bin/sleep", "0.35"])
            child.wait(timeout=3)
            time.sleep(0.25)
            snap2 = monitor.poll()

        self.assertEqual(snap2.system.ephemeral_watcher_mode, "libproc")
        self.assertTrue(all(p.sources for p in snap2.processes))
        # No false-positive argv_spoofing or deleted_executable on a clean macOS host
        false_positives = [
            a for a in snap2.anomalies if a.code in ("argv_spoofing", "deleted_executable")
        ]
        self.assertEqual(false_positives, [], f"Unexpected false positives: {false_positives}")
        self.assertTrue(
            any(e.pid == child.pid for e in snap2.ephemeral_processes),
            f"Expected short-lived PID {child.pid} in ephemeral_processes: {snap2.ephemeral_processes}",
        )


class TestRootModeUnit(unittest.TestCase):
    """Unit tests covering all root/sudo code paths using mocks (runnable without sudo)."""

    def test_main_sudo_reexecs_when_non_root_and_skips_when_already_root(self) -> None:
        import contextlib
        import io
        from unittest import mock

        from mac_keeper.__main__ import SUDO_BINARY, main

        with tempfile.TemporaryDirectory() as tmp:
            snap_dir = Path(tmp) / "snaps"

            # Non-root with --sudo -> must call os.execv("/usr/bin/sudo", ...)
            with (
                mock.patch("os.geteuid", return_value=501),
                mock.patch("os.path.exists", return_value=True),
                mock.patch("os.execv") as execv_mock,
            ):
                # Make execv raise SystemExit to mirror real process replacement
                execv_mock.side_effect = SystemExit(0)
                with self.assertRaises(SystemExit):
                    main(["--sudo", "--snapshot-dir", str(snap_dir), "--list-snapshots"])
                execv_mock.assert_called_once()
                bin_path, argv = execv_mock.call_args.args
                self.assertEqual(bin_path, SUDO_BINARY)
                self.assertNotIn("--sudo", argv)
                self.assertIn("--list-snapshots", argv)
                self.assertIn(str(snap_dir), argv)

            # Already root with --sudo -> must NOT re-exec sudo, executes command directly
            buf = io.StringIO()
            with (
                mock.patch("os.geteuid", return_value=0),
                mock.patch("os.execv") as execv_mock,
                contextlib.redirect_stdout(buf),
            ):
                rc = main(["--sudo", "--snapshot-dir", str(snap_dir), "--list-snapshots"])
            self.assertEqual(rc, 0)
            execv_mock.assert_not_called()
            self.assertIn("No snapshots stored yet.", buf.getvalue())

    def test_eslogger_root_active_and_fda_fallback(self) -> None:
        import io
        import time
        from unittest import mock

        class _FakeNative:
            available = True

            def list_all_pids(self) -> list[int]:
                return [1, 100]

            def get_process_detail(self, _pid: int) -> NativeProcessDetail | None:
                return None

        # 1. Non-root requesting eslogger -> falls back to libproc with clear root reason
        with mock.patch("os.geteuid", return_value=501):
            w_nonroot = EphemeralProcessWatcher(interval=0.05, use_eslogger=True, native=_FakeNative())
            mode = w_nonroot.start()
            w_nonroot.stop()
        self.assertEqual(mode, "libproc")
        self.assertIn("requires root", w_nonroot.fallback_reason.lower())

        # 2. Root with eslogger exiting non-zero (missing Full Disk Access) -> falls back to libproc
        class _DeniedPopen:
            pid = 99999
            returncode = 1
            stdout = io.StringIO("")
            stderr = io.StringIO("Failed to create ES client: ES_NEW_CLIENT_RESULT_ERR_NOT_PERMITTED\n")

            def poll(self) -> int | None:
                return 1

            def terminate(self) -> None:
                pass

            def wait(self, timeout: float | None = None) -> int:
                return 1

        with (
            mock.patch("os.geteuid", return_value=0),
            mock.patch("os.path.exists", return_value=True),
            mock.patch("subprocess.Popen", return_value=_DeniedPopen()),
        ):
            w_denied = EphemeralProcessWatcher(interval=0.05, use_eslogger=True, native=_FakeNative())
            mode_denied = w_denied.start()
            w_denied.stop()
        self.assertEqual(mode_denied, "libproc")
        self.assertIn("Full Disk Access", w_denied.fallback_reason)

        # 3. Root with working eslogger -> active eslogger mode captures exec+exit JSON events
        exec_json = (
            '{"time":"2026-12-15T20:00:01+07:00","process":{"ppid":1},'
            '"event":{"exec":{"target":{"audit_token":{"pid":4242,"euid":0},"ppid":1,'
            '"executable":{"path":"/usr/bin/whoami"}}}}}\n'
        )
        exit_json = (
            '{"time":"2026-12-15T20:00:01+07:00","process":{"audit_token":{"pid":4242,"euid":0},'
            '"ppid":1,"executable":{"path":"/usr/bin/whoami"}},"event":{"exit":{"stat":0}}}\n'
        )

        class _WorkingPopen:
            pid = 99998
            returncode: int | None = None
            stderr = io.StringIO("")

            def __init__(self) -> None:
                self.stdout = io.StringIO(exec_json + exit_json)

            def poll(self) -> int | None:
                return None

            def terminate(self) -> None:
                pass

            def wait(self, timeout: float | None = None) -> int:
                return 0

        with (
            mock.patch("os.geteuid", return_value=0),
            mock.patch("os.path.exists", return_value=True),
            mock.patch("subprocess.Popen", return_value=_WorkingPopen()),
        ):
            w_ok = EphemeralProcessWatcher(interval=0.05, use_eslogger=True, native=_FakeNative())
            mode_ok = w_ok.start()
            time.sleep(0.1)
            captured = w_ok.drain_since_last_poll()
            w_ok.stop()
        self.assertEqual(mode_ok, "eslogger")
        self.assertTrue(any(e.pid == 4242 and e.source == "eslogger" and e.name == "whoami" for e in captured))

    def test_restore_sudo_ownership_chowns_root_files(self) -> None:
        from unittest import mock

        with tempfile.TemporaryDirectory() as tmp:
            snap_dir = Path(tmp) / "snaps"
            skv_dir = snap_dir / "surrealkv"
            skv_dir.mkdir(parents=True)
            dummy_file = skv_dir / "wal"
            dummy_file.write_text("data", encoding="utf-8")

            store = SnapshotStore(snap_dir)
            real_stat = Path.stat

            class _RootStatProxy:
                def __init__(self, real_res: os.stat_result) -> None:
                    self._real = real_res
                    self.st_uid = 0

                def __getattr__(self, name: str) -> object:
                    return getattr(self._real, name)

            def _fake_stat(self_path: Path, *args: object, **kwargs: object) -> object:
                return _RootStatProxy(real_stat(self_path, *args, **kwargs))

            with (
                mock.patch("os.geteuid", return_value=0),
                mock.patch.dict("os.environ", {"SUDO_UID": "501", "SUDO_GID": "20"}, clear=False),
                mock.patch.object(Path, "stat", _fake_stat),
                mock.patch("os.chown") as chown_mock,
            ):
                store._restore_sudo_ownership()

            chowned_paths = {call.args[0] for call in chown_mock.call_args_list}
            self.assertIn(snap_dir, chowned_paths)
            self.assertIn(skv_dir, chowned_paths)
            self.assertIn(dummy_file, chowned_paths)
            for call in chown_mock.call_args_list:
                self.assertEqual(call.args[1:], (501, 20))

            # Non-root must never attempt os.chown
            with (
                mock.patch("os.geteuid", return_value=501),
                mock.patch("os.chown") as chown_nonroot,
            ):
                store._restore_sudo_ownership()
            chown_nonroot.assert_not_called()

    def test_monitor_root_visibility_notice_and_is_root_flag(self) -> None:
        notice_clean = SystemMonitor._build_visibility_notice(
            is_root=True, limited_count=0, fallback_reason=""
        )
        self.assertEqual(notice_clean, "")

        notice_fda = SystemMonitor._build_visibility_notice(
            is_root=True,
            limited_count=2,
            fallback_reason="eslogger unavailable (grant Full Disk Access); using libproc watcher.",
        )
        self.assertIn("Root mode active", notice_fda)
        self.assertIn("Full Disk Access", notice_fda)
        self.assertNotIn("Non-root", notice_fda)

        notice_nonroot = SystemMonitor._build_visibility_notice(
            is_root=False, limited_count=12, fallback_reason=""
        )
        self.assertIn("Non-root mode", notice_nonroot)
        self.assertIn("--sudo", notice_nonroot)


@unittest.skipUnless(
    sys.platform == "darwin" and getattr(os, "geteuid", lambda: -1)() == 0,
    "Live root-mode tests require macOS root privileges (run with sudo)",
)
class TestLiveRootMode(unittest.TestCase):
    """Live macOS integration tests verifying actual root/sudo privileges."""

    def test_live_root_poll_full_visibility_and_root_flag(self) -> None:
        with SystemMonitor(exclude_self=True, enable_ephemeral_watcher=False) as monitor:
            snap = monitor.poll(include_connection_counts=True)

        self.assertTrue(snap.system.is_root)
        self.assertNotIn("Non-root", snap.system.visibility_notice)
        self.assertGreater(len(snap.processes), 0)

        # Under root, root-owned system daemons (e.g. launchd / mDNSResponder) should have full visibility
        by_pid = {p.pid: p for p in snap.processes}
        self.assertIn(1, by_pid)
        launchd = by_pid[1]
        self.assertEqual(launchd.visibility, "full")
        self.assertGreater(launchd.threads, 0)
        self.assertTrue(launchd.executable_path)

        # Root lsof should observe root-owned sockets (e.g. mDNSResponder or system daemons)
        root_with_conns = [p for p in snap.processes if p.user == "root" and p.net_connections_count > 0]
        self.assertGreater(
            len(root_with_conns),
            0,
            "Expected root-mode lsof to report sockets for at least one root-owned daemon.",
        )

    def test_live_root_eslogger_or_graceful_fda_fallback(self) -> None:
        import subprocess
        import time

        with SystemMonitor(
            exclude_self=False,
            enable_ephemeral_watcher=True,
            use_eslogger=True,
        ) as monitor:
            monitor.poll()
            child = subprocess.Popen(["/bin/sleep", "0.35"])
            child.wait(timeout=3)
            time.sleep(0.25)
            snap = monitor.poll()

        self.assertTrue(snap.system.is_root)
        self.assertIn(snap.system.ephemeral_watcher_mode, {"eslogger", "libproc"})
        if snap.system.ephemeral_watcher_mode == "libproc":
            # If Terminal lacks Full Disk Access, fallback reason must explain why
            self.assertIn("eslogger", snap.system.visibility_notice.lower())
        self.assertTrue(
            any(e.pid == child.pid for e in snap.ephemeral_processes),
            f"Expected ephemeral capture of PID {child.pid} in mode={snap.system.ephemeral_watcher_mode}",
        )

    def test_live_root_store_restores_sudo_user_ownership(self) -> None:
        import os

        sudo_uid_str = os.environ.get("SUDO_UID", "").strip()
        if not sudo_uid_str.isdigit() or int(sudo_uid_str) <= 0:
            self.skipTest("SUDO_UID not set (run via `sudo`, not direct root shell)")
        expected_uid = int(sudo_uid_str)

        with tempfile.TemporaryDirectory() as tmp:
            snap_dir = Path(tmp) / "snaps"
            snap = SystemSnapshot(
                snapshot_id="snap_root_own_test",
                captured_at="2026-12-15T20:00:00+07:00",
                system=SystemMetrics(is_root=True, process_count=1),
                processes=[ProcessMetrics(pid=1, name="launchd", user="root", visibility="full")],
            )
            with SnapshotStore(snap_dir) as store:
                store.save(snap)
                store.add_process_rule("whitelist", "launchd", match_type="name")
                skv_dir = store.db_path

            # Verify every file/dir under SurrealKV was chowned back to SUDO_UID
            self.assertEqual(skv_dir.stat().st_uid, expected_uid)
            for root_dir, dirnames, filenames in os.walk(skv_dir):
                for entry in (*dirnames, *filenames):
                    p = Path(root_dir) / entry
                    self.assertEqual(
                        p.stat().st_uid,
                        expected_uid,
                        f"Expected {p} to be owned by SUDO_UID {expected_uid}, got {p.stat().st_uid}",
                    )

    def test_live_root_cli_sudo_flag_does_not_reexec(self) -> None:
        import contextlib
        import io
        from mac_keeper.__main__ import main

        with tempfile.TemporaryDirectory() as tmp:
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = main(["--sudo", "--snapshot-dir", tmp, "--list-snapshots"])
            self.assertEqual(rc, 0)
            self.assertIn("No snapshots stored yet.", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
