"""Tests for the desktop app's data layer: snapshots, parallel network run, and health transitions."""
import shutil
import tempfile
import unittest

from proxy_gui import history
from proxy_gui.checks import ProbeError
from proxy_gui.config import Config
from proxy_gui.services import Monitor, NetFns, local_checks, local_snapshot, network_snapshot
from tests.test_checks import FakeFacts, healthy_facts


def fns(warp=b"HTTP/1.1 200 OK\r\n\r\nip=198.51.100.7\nwarp=on\n", fail_warp=False):
    def warp_trace():
        if fail_warp:
            raise ProbeError("refused")
        return warp
    return NetFns(
        direct_ip=lambda: "203.0.113.1",
        socks_ip=lambda port: "203.0.113.40",
        warp_trace=warp_trace,
        clash_ip=lambda: "198.51.100.7",
        ipv6=lambda: False,
    )


class SnapshotTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.cfg = Config(homerelay_host="192.168.1.10", data_dir=self.tmp).validate()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_local_checks_send_no_probe_and_mark_warp_unchecked(self):
        results = local_checks(self.cfg, healthy_facts(self.cfg))
        warp = [r for r in results if r.id == "warp_route"][0]
        self.assertIsNone(warp.ok)
        self.assertEqual(len(results), 5)

    def test_local_snapshot_shape(self):
        snap = local_snapshot(self.cfg, healthy_facts(self.cfg))
        self.assertEqual({"checks", "apps", "killswitch", "mullvad", "history", "ssh_ports", "mullvad_lan"}, set(snap))
        self.assertIsNone(snap["mullvad"])

    def test_network_snapshot_all_good(self):
        snap = network_snapshot(self.cfg, healthy_facts(self.cfg), fns())
        self.assertTrue(snap["route"]["chain_ok"])
        self.assertTrue(snap["warp"]["ok"])
        self.assertEqual(len(snap["leaks"]), 4)
        self.assertEqual(snap["leaks"][0]["status"], "pass")

    def test_network_snapshot_survives_failed_warp(self):
        snap = network_snapshot(self.cfg, healthy_facts(self.cfg), fns(fail_warp=True))
        self.assertFalse(snap["route"]["chain_ok"])
        self.assertFalse(snap["warp"]["ok"])


class MonitorTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_logs_only_changes(self):
        m = Monitor(self.tmp)
        m.observe_checks([{"id": "c", "ok": True, "title": "T", "detail": "d"}])
        m.observe_checks([{"id": "c", "ok": True, "title": "T", "detail": "d"}])
        self.assertEqual(history.read_recent(self.tmp), [])
        m.observe_checks([{"id": "c", "ok": False, "title": "T", "detail": "down"}])
        m.observe_checks([{"id": "c", "ok": True, "title": "T", "detail": "up"}])
        events = [e["event"] for e in history.read_recent(self.tmp)]
        self.assertEqual(events, ["check_recovered", "check_failed"])

    def test_unknown_checks_are_ignored(self):
        m = Monitor(self.tmp)
        m.observe_checks([{"id": "w", "ok": None, "title": "W", "detail": ""}])
        self.assertEqual(history.read_recent(self.tmp), [])

    def test_route_drop_records_kill_switch_state(self):
        m = Monitor(self.tmp)
        m.observe_chain(True, False)
        m.observe_chain(False, True)
        event = history.read_recent(self.tmp)[0]
        self.assertEqual(event["event"], "route_down")
        self.assertIn("ON", event["detail"])


if __name__ == "__main__":
    unittest.main()
