"""Per-app/site routes, the plain-web block, route comparison and connection tools."""
import json
import tkinter as tk
import unittest
from tkinter import ttk
from unittest import mock

from proxy_gui import api, home, routing
from tests import test_home, test_startup
from tests.test_editor import walk
from tests.test_routing import setup_with

SPLIT = [{"match": "DOMAIN-SUFFIX,example.com", "via": "HOME-DIRECT"}]


class SplitRoutingTests(unittest.TestCase):
    def rules(self, **changes):
        return json.loads(routing.build_core_config(setup_with(**changes), 7897))["rules"]

    def test_order_is_direct_then_block_then_route_rules_then_default(self):
        rules = self.rules(route_rules=SPLIT, block_plain_http=True)
        order = [rules.index(r) for r in ("PROCESS-NAME,steam.exe,DIRECT", "DST-PORT,80,REJECT",
                                          "DOMAIN-SUFFIX,example.com,HOME-DIRECT", "MATCH,ROUTE")]
        self.assertEqual(order, sorted(order))

    def test_block_is_off_unless_switched_on(self):
        self.assertNotIn("DST-PORT,80,REJECT", self.rules())

    def test_older_setup_files_still_load(self):
        routing.validate(setup_with())

    def test_bad_route_rules_are_refused(self):
        for entry in ({"match": "DOMAIN-SUFFIX,a.com", "via": "Gone"}, {"match": "MATCH,x", "via": "HOME-WARP"},
                      {"match": "DOMAIN-SUFFIX,a.com,REJECT", "via": "HOME-WARP"}):
            with self.assertRaises(ValueError):
                routing.validate(setup_with(route_rules=[entry]))

    def test_rename_follows_and_used_server_cannot_be_removed(self):
        data = setup_with(route_rules=SPLIT, chains=[])
        renamed = routing.put_server(data, {"name": "Fast", "type": "socks5", "server": "127.0.0.1", "port": 1080},
                                     old_name="HOME-DIRECT")
        self.assertEqual(renamed["route_rules"][0]["via"], "Fast")
        with self.assertRaises(ValueError):
            routing.remove_server(data, "HOME-DIRECT")


class CompareTests(unittest.TestCase):
    def test_median_spread_and_failures(self):
        core = api.Controller(1, "x")
        with mock.patch.object(core, "delay", side_effect=[100, None, 300, 120, 110]):
            self.assertEqual(core.compare("A"), {"median": 120, "spread": 200, "failed": 1, "tries": 5})
        with mock.patch.object(core, "delay", return_value=None):
            self.assertIsNone(core.compare("A")["median"])

    def test_encryption_is_only_a_port_guess(self):
        self.assertEqual([api.encryption_guess(p) for p in ("443", "80", "27015")],
                         ["likely", "NO (plain)", "unknown"])


class FakeLink:
    """Stands in for the HTTPS connection through the proxy port."""
    def __init__(self, *a, reopen=False, **k):
        self.sock, self.reopen = object(), reopen

    def set_tunnel(self, host, port):
        self.tunnel = (host, port)

    def request(self, *a, **k):
        if self.reopen:
            self.sock = object()

    def getresponse(self):
        return mock.Mock(status=200, read=lambda: b"")

    def close(self):
        pass


class TimingTests(unittest.TestCase):
    def test_setup_is_first_fetch_minus_a_typical_round_trip(self):
        clock = iter([0.0, 0.170, 1.0, 1.040, 2.0, 2.038, 3.0, 3.042])
        with mock.patch.object(api.http.client, "HTTPSConnection", FakeLink), \
                mock.patch.object(api.time, "perf_counter", lambda: next(clock)):
            self.assertEqual(api.timing(7897, trips=3), {"first": 170, "trip": 40, "setup": 130, "best": 38})

    def test_a_reopened_connection_is_not_reported_as_a_round_trip(self):
        with mock.patch.object(api.http.client, "HTTPSConnection", lambda *a, **k: FakeLink(reopen=True)):
            self.assertIsNone(api.timing(7897, trips=2))


class SplitBarTests(test_home.DashboardTests):
    def test_measured_route_is_drawn_as_two_parts(self):
        self.snapshot()
        self.win.live.timings["HOME-WARP"] = {"first": 173, "trip": 39, "setup": 134, "best": 19}
        self.win.view.refresh()
        _, value, bar = self.win.view.route_widgets["HOME-WARP"]
        self.assertEqual((len(bar.find_withtag("setup")), len(bar.find_withtag("trip"))), (1, 1))
        self.assertEqual(value.cget("text"), "open 134 + trip 39 ms")


class ConnectionToolTests(test_startup.WindowBase):
    def setUp(self):
        super().setUp()
        running = mock.patch.object(type(self.win.core), "running", new_callable=mock.PropertyMock, return_value=True)
        running.start()
        self.addCleanup(running.stop)
        self.win.core.controller = mock.Mock()
        self.win.core.controller.snapshot.return_value = None
        self.items = test_home.CONNECTIONS["connections"] + [
            {"id": "b2", "chains": ["DIRECT"], "metadata": {"process": "old.exe", "host": "plain.test",
                                                            "destinationPort": "80"}}]
        self.win.live.connections = self.items
        self.win.show_tab("connections")

    def test_filter_and_plain_count(self):
        view = self.win.view
        self.assertIn("1 on a plain", view.summary.cget("text"))
        view.search.insert(0, "old.exe")
        view.refresh()
        self.assertEqual(view.table.get_children(), ("b2",))

    def test_close_selected_asks_the_core_for_that_connection_only(self):
        self.win.view.table.selection_set("b2")
        self.win.view.close_selected()
        self.pump(lambda: "close" not in self.win.busy)
        self.win.core.controller.close_connection.assert_called_once_with("b2")


class ProblemCountTests(test_startup.WindowBase):
    def count_with(self, proxy_state):
        self.win.data["checks"] = [{"id": "system_proxy", "title": "Windows system proxy", "ok": False,
                                    "detail": "", "explanation": ""}]
        self.win.proxy_state = proxy_state
        self.win.render()
        return self.win.summary.cget("text")

    def test_proxy_switched_off_is_not_a_problem_but_wrong_address_is(self):
        self.assertEqual(self.count_with((False, "")), "Everything local looks fine.")
        self.assertIn("1 local problem", self.count_with((True, "10.0.0.1:8080")))


class SetupSplitFormTests(test_startup.WindowBase):
    def setUp(self):
        super().setUp()
        self.win.show_tab("setup")
        self.press(self.win.inner, "Create my setup")

    def press(self, root, text):
        next(b for b in walk(root, tk.Button) if b.cget("text") == text).invoke()
        self.win.update()

    def test_add_route_rule_and_switch_block_on(self):
        self.press(self.win.inner, "Add route rule")
        dialog = [d for d in self.win.winfo_children() if isinstance(d, tk.Toplevel) and d.title()][-1]
        boxes = [w for w in walk(dialog, tk.Widget) if isinstance(w, (tk.Entry, ttk.Combobox))]
        boxes[1].insert(0, "example.com")
        boxes[2].set("HOME-DIRECT")
        self.press(dialog, "Save")
        self.press(self.win.inner, "Off")
        saved = routing.load(routing.setup_path(self.win.cfg))
        self.assertEqual((saved["route_rules"], saved["block_plain_http"]), (SPLIT, True))


if __name__ == "__main__":
    unittest.main()
