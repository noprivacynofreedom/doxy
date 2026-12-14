"""Tests for route chain, leak tests, per-app view, history, kill switch, router, and config."""
import shutil
import tempfile
import unittest

from proxy_gui import actions, history, killswitch
from proxy_gui.checks import ProbeError
from proxy_gui.config import Config
from proxy_gui.leaks import dns_test, ipv6_test, public_ip_test, run_leak_tests
from proxy_gui.perapp import Conn, classify_apps, parse_established
from proxy_gui.probes import exit_ip_from_trace, trace_fields
from proxy_gui.router import router_overview
from proxy_gui.routes import build_route, parse_mullvad_status

TRACE_WARP_ON = b"HTTP/1.1 200 OK\r\n\r\nip=198.51.100.7\nwarp=on\n"
TRACE_WARP_OFF = b"HTTP/1.1 200 OK\r\n\r\nip=198.51.100.9\nwarp=off\n"


class RouteTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.cfg = Config(homerelay_host="192.168.1.10", data_dir=self.tmp)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def build(self, warp=TRACE_WARP_ON, socks_ip="203.0.113.40", direct="203.0.113.1", mullvad=None):
        def fail():
            raise ProbeError("down")
        return build_route(
            self.cfg,
            fetch_direct_ip=lambda: direct,
            fetch_socks_ip=(lambda port: socks_ip) if socks_ip else (lambda port: fail()),
            fetch_warp_trace=lambda: warp,
            mullvad_text=mullvad,
        )

    def test_all_good_chain(self):
        r = self.build()
        self.assertTrue(r["chain_ok"])
        self.assertEqual([h["id"] for h in r["hops"]], ["pc", "homerelay_direct", "homerelay_warp"])
        self.assertEqual(r["hops"][2]["exit_ip"], "198.51.100.7")

    def test_warp_off_breaks_chain(self):
        r = self.build(warp=TRACE_WARP_OFF)
        self.assertFalse(r["chain_ok"])
        self.assertIsNone(r["hops"][2]["exit_ip"])

    def test_homerelay_route_down_reports_down_hop(self):
        r = self.build(socks_ip=None)
        self.assertEqual(r["hops"][1]["status"], "down")

    def test_mullvad_hop_only_when_enabled(self):
        self.assertEqual(len(self.build()["hops"]), 3)
        self.cfg.mullvad_enabled = True
        self.assertTrue(self.build(mullvad="Connected to se-got\n")["chain_ok"])
        self.assertFalse(self.build(mullvad="Disconnected\n")["chain_ok"])

    def test_mullvad_status_parse(self):
        self.assertEqual(parse_mullvad_status("Connected\nRelay: x"), "connected")
        self.assertEqual(parse_mullvad_status("  Disconnected"), "disconnected")
        self.assertEqual(parse_mullvad_status(None), "unknown")


class TraceParseTests(unittest.TestCase):
    def test_fields_and_ip(self):
        raw = b"HTTP/1.1 200 OK\r\n\r\nip=198.51.100.7\nwarp=on\n"
        self.assertEqual(trace_fields(raw)["warp"], "on")
        self.assertEqual(exit_ip_from_trace(raw), "198.51.100.7")

    def test_bad_ip_rejected(self):
        with self.assertRaises(ProbeError):
            exit_ip_from_trace(b"HTTP/1.1 200 OK\r\n\r\nip=not-an-ip\n")


class LeakTests(unittest.TestCase):
    def test_public_ip_pass_and_fail(self):
        self.assertEqual(public_ip_test("203.0.113.1", "198.51.100.7").status, "pass")
        self.assertEqual(public_ip_test("203.0.113.1", "203.0.113.1").status, "fail")
        self.assertEqual(public_ip_test(None, "x").status, "not_tested")

    def test_dns_pass_only_for_allowed(self):
        allowed = ["192.168.1.10", "192.168.1.1"]
        self.assertEqual(dns_test(["192.168.1.10"], allowed).status, "pass")
        r = dns_test(["192.168.1.10", "8.8.8.8"], allowed)
        self.assertEqual(r.status, "fail")
        self.assertIn("8.8.8.8", r.reason)

    def test_ipv6(self):
        self.assertEqual(ipv6_test(False).status, "pass")
        self.assertEqual(ipv6_test(True).status, "fail")
        self.assertEqual(ipv6_test(None).status, "not_tested")

    def test_webrtc_is_never_pass(self):
        results = run_leak_tests("203.0.113.1", "198.51.100.7", ["192.168.1.10"], ["192.168.1.10"], False)
        self.assertEqual([r for r in results if r["id"] == "webrtc"][0]["status"], "not_tested")


class PerAppTests(unittest.TestCase):
    NETSTAT = """
  TCP    192.168.1.50:50001     127.0.0.1:7897         ESTABLISHED     100
  TCP    192.168.1.50:50002     151.101.1.1:443        ESTABLISHED     200
  TCP    192.168.1.50:50003     203.0.113.5:27015      ESTABLISHED     300
  TCP    192.168.1.50:50004     127.0.0.1:7897         ESTABLISHED     100
  TCP    127.0.0.1:1080         0.0.0.0:0              LISTENING       400
"""

    def test_parse_only_established(self):
        conns = parse_established(self.NETSTAT)
        self.assertEqual(len(conns), 4)
        self.assertEqual(conns[0], Conn(100, "127.0.0.1", 7897))

    def test_classify(self):
        names = {100: "browser.exe", 200: "mail.exe", 300: "game.exe"}
        by = {r["app"]: r for r in classify_apps(parse_established(self.NETSTAT), names, 7897, ["game.exe"])}
        self.assertEqual(by["browser.exe"]["route"], "via proxy")
        self.assertEqual(by["browser.exe"]["connections"], 2)
        self.assertEqual(by["mail.exe"]["route"], "direct or other")
        self.assertEqual(by["game.exe"]["route"], "direct")


class HistoryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_record_and_read_newest_first(self):
        history.record(self.tmp, "route_down", "first")
        history.record(self.tmp, "route_recovered", "second")
        events = history.read_recent(self.tmp, 10)
        self.assertEqual([e["event"] for e in events], ["route_recovered", "route_down"])

    def test_detail_is_truncated(self):
        history.record(self.tmp, "x", "a" * 1000)
        self.assertLessEqual(len(history.read_recent(self.tmp)[0]["detail"]), history.MAX_DETAIL)

    def test_empty_history(self):
        self.assertEqual(history.read_recent(self.tmp), [])


class KillSwitchTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_default_off_and_toggle(self):
        self.assertFalse(killswitch.get_state(self.tmp)["enabled"])
        killswitch.set_state(self.tmp, True)
        self.assertTrue(killswitch.get_state(self.tmp)["enabled"])

    def test_action_requires_exact_confirm(self):
        cfg = Config(homerelay_host="192.168.1.10", data_dir=self.tmp)
        self.assertFalse(actions.run_action("kill_switch_on", "yes", cfg)["ok"])
        self.assertFalse(killswitch.get_state(self.tmp)["enabled"])
        self.assertTrue(actions.run_action("kill_switch_on", "kill_switch_on", cfg)["ok"])
        self.assertTrue(killswitch.get_state(self.tmp)["enabled"])


class RouterTests(unittest.TestCase):
    def test_overview_has_no_credentials(self):
        cfg = Config(homerelay_host="192.168.1.10")
        opened = {("192.168.1.1", 80), ("192.168.1.10", 53)}
        r = router_overview(cfg, lambda h, p: (h, p) in opened, ["192.168.1.10"])
        self.assertTrue(r["router_admin_reachable"])
        self.assertTrue(r["homerelay_dns_reachable"])
        self.assertFalse(any("password" in k.lower() for k in r))

    def test_router_actions_are_guide_or_open_only(self):
        self.assertEqual(actions.ACTIONS["guide_router_dns"].kind, "guide")
        self.assertEqual(actions.ACTIONS["open_router_admin"].kind, "run")


class ConfigValidationTests(unittest.TestCase):
    def test_bad_router_ip_rejected(self):
        with self.assertRaises(ValueError):
            Config(homerelay_host="192.168.1.10", router_ip="not an ip").validate()

    def test_mullvad_flag_must_be_bool(self):
        with self.assertRaises(ValueError):
            Config(homerelay_host="192.168.1.10", mullvad_enabled="yes").validate()


if __name__ == "__main__":
    unittest.main()
