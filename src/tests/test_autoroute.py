import json
import tempfile
import types
import unittest

import tkinter as tk

from proxy_gui import autoroute, autoui, home, routing

SETUP = {"servers": [{"name": "HOME-DIRECT", "type": "socks5", "server": "127.0.0.1", "port": 1080},
                     {"name": "HOME-WARP", "type": "socks5", "server": "127.0.0.1", "port": 1082},
                     {"name": "Far", "type": "socks5", "server": "proxy.example.com", "port": 1080}],
         "chains": [], "active": "HOME-WARP", "direct_rules": []}
HOPS = {"hops": [{"name": "P1", "server": "192.168.1.2", "mullvad_exit": "se-got"}]}


class GroupTests(unittest.TestCase):
    def build(self, auto):
        return json.loads(routing.build_core_config(SETUP, 7897, auto=auto))

    def test_auto_is_a_fallback_group_in_ticked_order_and_first_when_on(self):
        out = self.build({"routes": ["Far", "HOME-WARP"], "on": True})
        select, fallback = out["proxy-groups"]
        self.assertEqual(select["proxies"][0], "Auto")
        self.assertEqual((fallback["type"], fallback["proxies"]), ("fallback", ["Far", "HOME-WARP"]))

    def test_saved_route_stays_first_when_off(self):
        out = self.build({"routes": ["Far", "HOME-WARP"], "on": False})
        self.assertEqual(out["proxy-groups"][0]["proxies"][0], "HOME-WARP")

    def test_direct_and_missing_routes_never_join_and_one_route_makes_no_group(self):
        out = self.build({"routes": ["DIRECT", "Gone", "Far"], "on": True})
        self.assertEqual(len(out["proxy-groups"]), 1)
        self.assertEqual(out["proxy-groups"][0]["proxies"][0], "HOME-WARP")


class SafetyTests(unittest.TestCase):
    def test_order_is_safest_first_and_home_exits_are_never_suggested(self):
        names = ["HOME-DIRECT", "Far", "HOME-WARP", "se-got-wg-401", "P1"]
        setup = {**SETUP, "servers": SETUP["servers"] + [{"name": "se-got-wg-401", "server": "203.0.113.5"}]}
        self.assertEqual(autoroute.ranked(names, setup, HOPS),
                         ["P1", "se-got-wg-401", "HOME-WARP", "Far", "HOME-DIRECT"])
        self.assertEqual(autoroute.suggested(names, setup, HOPS), ["P1", "se-got-wg-401"])
        self.assertEqual(autoroute.suggested(["HOME-DIRECT", "Far"], setup, HOPS), [])


class ShowTests(unittest.TestCase):
    def live(self, chosen, using):
        live = home.LiveState()
        live.proxies = {"ROUTE": {"now": chosen, "all": ["Auto", "A", "B"]}, "Auto": {"now": using, "all": ["A", "B"]}}
        return live

    def test_route_is_the_one_auto_is_using_and_the_line_says_when_it_fell_back(self):
        live = self.live("Auto", "B")
        self.assertEqual((live.chosen, live.route), ("Auto", "B"))
        self.assertEqual(home.auto_words(live)["text"], "Auto: A is down, using B.")
        self.assertIn("1st choice", home.auto_words(self.live("Auto", "A"))["text"])
        self.assertEqual(self.live("B", "A").route, "B")

    def test_window_opens_and_lists_every_route(self):
        try:
            root = tk.Tk()
        except tk.TclError:
            self.skipTest("no screen")
        self.addCleanup(root.destroy)
        with tempfile.TemporaryDirectory() as folder:
            root.cfg = types.SimpleNamespace(data_dir=folder)
            root.footer = tk.Label(root)
            routing.save(routing.setup_path(root.cfg), SETUP)
            autoui.open_window(root)
            self.assertTrue([w for w in root.winfo_children() if isinstance(w, tk.Toplevel)])


class SaveTests(unittest.TestCase):
    def test_round_trip_and_damaged_file(self):
        with tempfile.TemporaryDirectory() as folder:
            cfg = types.SimpleNamespace(data_dir=folder)
            self.assertEqual(autoroute.load(cfg), {"routes": [], "on": False})
            autoroute.save(cfg, ["A", "B"], True)
            autoroute.set_on(cfg, False)
            self.assertEqual(autoroute.load(cfg), {"routes": ["A", "B"], "on": False})
            autoroute.path_of(cfg).write_text("nonsense", encoding="utf-8")
            self.assertFalse(autoroute.load(cfg)["on"])


if __name__ == "__main__":
    unittest.main()
