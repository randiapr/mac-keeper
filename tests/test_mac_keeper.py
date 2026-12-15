"""Unit tests for macOS collector parsers, formatting, and snapshot diffing."""

from __future__ import annotations

from pathlib import Path
import sys
import tempfile
import unittest

from mac_keeper.collectors.network import (
    parse_lsof_connection_counts,
    parse_lsof_connections,
    parse_netstat_ibn,
    parse_nettop_csv,
    parse_nettop_process_sockets,
)
from mac_keeper.collectors.process import parse_ps_output, parse_ps_time
from mac_keeper.collectors.system import parse_vm_stat_output
from mac_keeper.formatting import (
    format_bytes,
    format_cpu_time,
    format_rate,
    parse_human_bytes,
)
from mac_keeper.models import ProcessMetrics, SystemMetrics, SystemSnapshot
from mac_keeper.monitor import SystemMonitor, is_mac_keeper_process
from mac_keeper.snapshots import (
    SnapshotStore,
    compare_snapshots,
    export_snapshot_csv,
    export_snapshot_json,
    export_snapshot_markdown,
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


if __name__ == "__main__":
    unittest.main()
