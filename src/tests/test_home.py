"""Live dashboard tests: controller calls, speeds, verdict, hidden IP and in-place updates.

A small server on 127.0.0.1 stands in for the core. Nothing leaves this PC.
"""
import json
import threading
import tkinter as tk
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

from proxy_gui import api, app, home
from proxy_gui.core import redact
from tests import test_startup

PROXIES = {"ROUTE": {"type": "Selector", "now": "HOME-WARP", "all": ["HOME-WARP", "HOME-DIRECT", "DIRECT"]}}
CONNECTIONS = {"downloadTotal": 5000, "uploadTotal": 1000, "memory": 2048, "connections": [
    {"id": "a1", "download": 4096, "upload": 100, "chains": ["HOME-WARP", "ROUTE"], "rule": "Match", "rulePayload": "",
     "metadata": {"process": "app.exe", "host": "example.com", "destinationPort": "443"}}]}


class FakeCore(BaseHTTPRequestHandler):
    calls: list = []

    def log_message(self, *args):
        pass

    def answer(self, status, body=None):
        raw = json.dumps(body).encode() if body is not None else b""
        self.send_response(status)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def handle_any(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(length)) if length else None
        type(self).calls.append((self.command, self.path, body))
        if self.path.startswith("http://"):          # used as a web proxy by site_test
            return self.answer(502 if "bad" in self.path else 403)
        if self.headers.get("Authorization") != "Bearer right":
            return self.answer(401, {})
        if "/delay" in self.path:
            return self.answer(200, {"delay": 42}) if "HOME-WARP" in self.path else self.answer(504, {})
        if self.command == "GET":
            replies = {"/connections": CONNECTIONS, "/configs": {"mode": "Rule"}, "/proxies": {"proxies": PROXIES}}
            return self.answer(200, replies[self.path])
        self.answer(204)

    do_GET = do_PUT = do_PATCH = handle_any


class ApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), FakeCore)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.port = cls.server.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        FakeCore.calls.clear()
        self.core = api.Controller(self.port, "right")

    def test_snapshot_and_wrong_password(self):
        self.assertEqual(self.core.snapshot()["mode"], "rule")
        with self.assertRaises(OSError):
            api.Controller(self.port, "wrong").snapshot()

    def test_ping_value_and_failure(self):
        self.assertEqual(self.core.delay("HOME-WARP"), 42)
        self.assertIsNone(self.core.delay("HOME-DIRECT"))

    def test_global_mode_points_global_at_the_route_first(self):
        self.core.set_mode("global", "HOME-WARP")
        self.assertEqual(FakeCore.calls, [("PUT", "/proxies/GLOBAL", {"name": "HOME-WARP"}),
                                          ("PATCH", "/configs", {"mode": "global"})])

    def test_site_answer_counts_as_reached_but_proxy_error_does_not(self):
        self.assertTrue(api.site_test("http://site.test/", self.port)["ok"])
        self.assertFalse(api.site_test("http://bad.test/", self.port)["ok"])

    def test_new_password_every_start(self):
        self.assertNotEqual(api.new_controller_credentials()[1], api.new_controller_credentials()[1])
        self.assertNotIn("abc123", redact('"secret": "abc123"'))


class MeterTests(unittest.TestCase):
    def test_speed_from_totals_and_never_negative_after_restart(self):
        meter = api.TrafficMeter()
        meter.update({"downloadTotal": 1000, "uploadTotal": 0}, now=10.0)
        meter.update({"downloadTotal": 5000, "uploadTotal": 200}, now=12.0)
        self.assertEqual((meter.down, meter.up), (2000.0, 100.0))
        meter.update({"downloadTotal": 0, "uploadTotal": 0}, now=13.0)
        self.assertEqual((meter.down, meter.up), (0.0, 0.0))


class VerdictTests(unittest.TestCase):
    def state(self, **sites):
        live = home.LiveState()
        live.updated, live.proxies = 1.0, PROXIES
        live.sites = {name: {"ok": ok} for name, ok in sites.items()}
        return live

    def test_never_says_working_without_a_real_test(self):
        self.assertNotIn("Working", home.verdict(True, self.state())[0])
        self.assertEqual(home.verdict(True, self.state(a=True, b=True))[0], "Working end to end")
        self.assertEqual(home.verdict(True, self.state(a=True, b=False))[0], "Partly working")
        self.assertEqual(home.verdict(True, self.state(a=False))[0], "Not getting through")
        self.assertEqual(home.verdict(False, self.state(a=True))[0], "Not connected")


class DashboardTests(test_startup.WindowBase):
    def setUp(self):
        super().setUp()
        running = mock.patch.object(type(self.win.core), "running", new_callable=mock.PropertyMock, return_value=True)
        running.start()
        self.addCleanup(running.stop)
        self.win.render()

    def snapshot(self):
        home.apply_snapshot(self.win, {"connections": CONNECTIONS, "mode": "rule", "proxies": PROXIES})
        self.win.update()

    def test_live_update_keeps_buttons_and_lists_proxies(self):
        button = self.win.check_btn
        self.snapshot()
        self.snapshot()
        self.assertTrue(button.winfo_exists())
        self.assertEqual(list(self.win.view.route_widgets), ["HOME-WARP", "HOME-DIRECT", "DIRECT"])
        self.assertEqual(self.win.view.route_widgets["HOME-WARP"][0].cget("text"), "In use")
        self.assertEqual(self.win.view.stats["active"].cget("text"), "1")

    def mode_screen(self, mode, proxy_on=False):
        self.snapshot()
        self.win.live.mode = mode
        self.win.proxy_state = (proxy_on, f"127.0.0.1:{self.win.cfg.clash_mixed_port}" if proxy_on else "")
        self.win.view.refresh()
        return self.win.view.mode_help.cget("text")

    def test_mode_buttons_say_where_traffic_goes(self):
        self.mode_screen("rule")
        self.assertEqual([b.cget("text") for b in self.win.view.mode_btns.values()],
                         ["My rules", "All via HOME-WARP", "Skip route"])

    def test_each_mode_is_explained_in_plain_words(self):
        self.assertIn("direct list skip HOME-WARP", self.mode_screen("rule"))
        self.assertIn("Your direct list and route rules are ignored", self.mode_screen("global"))
        self.assertIn("HOME-WARP is not used", self.mode_screen("direct"))

    def test_the_screen_says_which_apps_are_covered(self):
        self.assertIn("only apps you set up yourself", self.mode_screen("global", proxy_on=False))
        self.assertIn("apps that ignore it, like many games, are not covered",
                      self.mode_screen("global", proxy_on=True))

    def test_a_direct_route_is_never_called_a_protected_route(self):
        self.assertEqual(home.mode_label("global", "DIRECT"), "All via route")
        self.assertIn("straight to the internet", home.mode_text("global", "DIRECT"))
        self.assertNotIn("through DIRECT", home.mode_text("rule", "DIRECT"))

    def map_link(self, a, b):
        return {(k.a, k.b): k for k in self.win.view.scene.links}.get((a, b))

    def test_the_map_follows_the_windows_proxy_switch(self):
        ours = f"127.0.0.1:{self.win.cfg.clash_mixed_port}"
        self.snapshot()
        self.win.map_grey = False      # unused stops hidden: the straight-out line has no Doxy on it
        for state, bypass in (((False, ""), True), ((True, ours), False), ((False, ""), True)):
            with mock.patch.object(self.win.facts, "system_proxy", return_value=state), \
                    mock.patch.object(self.win, "state", return_value="normal"), \
                    mock.patch.object(home, "poll"), mock.patch.object(self.win, "after"):
                self.win._live_tick()   # the once-a-second tick reads the switch itself
            self.assertEqual(self.map_link("pc", "core") is None, bypass, state)   # straight out: Doxy is not on the map

    def test_unused_stops_stay_on_the_map_greyed_out_by_default(self):
        self.snapshot()
        self.assertTrue(self.win.map_grey)
        with mock.patch.object(self.win.facts, "system_proxy", return_value=(False, "")),                 mock.patch.object(self.win, "state", return_value="normal"),                 mock.patch.object(home, "poll"), mock.patch.object(self.win, "after"):
            self.win._live_tick()
        keys = [n.key for n in self.win.view.scene.nodes]
        self.assertEqual([k for k in keys if k in ("pc", "core", "vpn", "net")], ["pc", "core", "vpn", "net"])
        self.assertEqual({n.key: n.status for n in self.win.view.scene.nodes}["core"], "off")

    def test_the_top_status_says_when_this_pc_is_not_using_droxy(self):
        self.snapshot()
        self.win.live.sites = {"a": {"ok": True, "ms": 5, "detail": "HTTP 204"}}
        self.win.proxy_state = (False, "")
        self.win.update_header()
        self.assertEqual(self.win.status_title.cget("text"), "Doxy works, but your PC isn't using it")
        self.win.proxy_state = (True, f"127.0.0.1:{self.win.cfg.clash_mixed_port}")
        self.win.update_header()
        self.assertNotIn("isn't using it", self.win.status_title.cget("text"))

    def header(self, proxy, vpn):
        self.win.proxy_state = proxy
        self.win.data["mullvad"] = vpn
        self.win.update_header()
        return self.win.status_title.cget("text"), self.win.status_dot.cget("fg")

    def test_proxy_off_with_the_vpn_connected_is_a_green_state_not_a_warning(self):
        self.snapshot()
        self.win.live.sites = {"a": {"ok": True, "ms": 5, "detail": "HTTP 204"}}
        self.assertEqual(self.header((False, ""), "connected"), ("Your PC is using the VPN", app.OK))
        self.assertIn("Doxy's route is not used", self.win.status_detail.cget("text"))
        self.assertNotEqual(self.header((False, ""), "disconnected")[1], app.OK)
        self.assertNotEqual(self.header((False, ""), "connecting")[1], app.OK)
        self.assertNotEqual(self.header((True, "10.0.0.1:9"), "connected")[0], "Your PC is using the VPN")

    def test_the_bottom_line_does_not_keep_saying_an_old_connection_mode(self):
        self.snapshot()
        self.win.footer.configure(text="Now: Proxy only.")
        self.win.proxy_state, self.win.data["mullvad"] = (False, ""), "connected"
        self.win.render()
        self.assertEqual(self.win.footer.cget("text"), "Now: VPN only.")
        self.win.footer.configure(text="Checked this PC at 10:00:00.")
        self.win.render()
        self.assertEqual(self.win.footer.cget("text"), "Checked this PC at 10:00:00.")

    def test_ip_is_hidden_until_revealed(self):
        self.win.live.ip = {"ip": "203.0.113.7", "loc": "NZ", "colo": "AKL", "warp": "on"}
        self.win.view.refresh()
        self.assertNotIn("203.0.113.7", self.win.view.ip_text.cget("text"))
        self.win.view.toggle_ip()
        self.assertIn("203.0.113.7", self.win.view.ip_text.cget("text"))

    def test_connections_tab_updates_rows_in_place(self):
        self.snapshot()
        self.win.show_tab("connections")
        table = self.win.view.table
        self.snapshot()
        self.assertTrue(table.winfo_exists())
        self.assertEqual(table.item("a1")["values"][:3], ["app.exe", "example.com:443", "ROUTE > HOME-WARP"])


if __name__ == "__main__":
    unittest.main()


class BlockedProxyColourTests(unittest.TestCase):
    def test_a_proxy_that_rules_block_is_red_not_amber(self):
        words, colour = home.ms_text(None, blocked=True)
        self.assertEqual((words, colour), ("blocked by rules (TUN)", home.BAD))

    def test_a_failed_ping_is_red_and_a_good_one_is_not(self):
        self.assertEqual(home.ms_text(None)[1], home.BAD)
        self.assertNotEqual(home.ms_text(40)[1], home.BAD)

    def test_the_row_bar_goes_red_for_failed_or_blocked_but_not_for_untested_or_good(self):
        self.assertTrue(home.row_is_red(None, False))
        self.assertTrue(home.row_is_red(None, True))
        self.assertFalse(home.row_is_red(40, False))
        self.assertFalse(home.row_is_red("untested", False))
