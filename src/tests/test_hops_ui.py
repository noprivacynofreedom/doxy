"""The hop manager card: add through the dialog, switch off, chain through, no secret on screen or in the file."""
import tkinter as tk
import unittest
from tkinter import ttk
from unittest import mock

from proxy_gui import editor, hops
from proxy_gui.ui import Switch
from tests.test_editor import SetupFormTests as Base, walk

KEY = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
SECRET = "my-very-secret-ss-key"


class HopCardTests(Base):
    test_bad_port_is_explained_and_nothing_saved = test_add_server_chain_rule_then_pick_the_chain = None

    def saved(self):
        return hops.load(hops.path_of(self.win.cfg))

    def add(self, values):
        self.press(self.win.inner, "Add hop")
        dialog = self.dialog()
        kind = next(walk(dialog, ttk.Combobox))
        kind.set(values[1])
        kind.event_generate("<<ComboboxSelected>>")     # the protocol's own fields appear
        dialog.update()
        self.fill(dialog, values)
        self.press(dialog, "Save")
        return dialog

    def test_add_edit_switch_and_chain(self):
        self.add(["Exit relay", "Shadowsocks", "203.0.113.5", "8388", "1280", None, "aes-256-gcm", SECRET])
        self.add(["Mullvad", "WireGuard", "198.51.100.7", "51820", "1280", "Exit relay", KEY, KEY, "", "10.64.0.2", "10.64.0.1"])
        data = self.saved()
        self.assertEqual([h["name"] for h in data["hops"]], ["Exit relay", "Mullvad"])
        self.assertEqual(data["hops"][1]["detour"], "Exit relay")
        text = hops.path_of(self.win.cfg).read_text(encoding="utf-8")
        self.assertNotIn(SECRET, text)
        self.assertNotIn("private-key", text)
        shown = " ".join(str(w.cget("text")) for w in walk(self.win.inner, tk.Label))
        self.assertNotIn(SECRET, shown)
        self.assertIn("MTU 1280", shown)
        switches = [w for w in walk(self.win.inner, Switch)]
        self.assertTrue(len(switches) >= 2)
        # switching a hop that another hop chains through is refused, with the reason
        switches[0].invoke()
        self.assertTrue(self.saved()["hops"][0]["enabled"])
        self.assertIn("chains through", self.said[-1])
        switches[1].invoke()
        self.assertFalse(self.saved()["hops"][1]["enabled"])

    def test_save_a_preset_then_switch_to_gaming_direct(self):
        self.add(["Exit relay", "Shadowsocks", "203.0.113.5", "8388", "1280", None, "aes-256-gcm", SECRET])
        self.press(self.win.inner, "Save current as preset")
        dialog = self.dialog()
        self.fill(dialog, ["Daily"])
        self.press(dialog, "Save")
        self.assertEqual([p["name"] for p in self.saved()["presets"]], ["Daily"])
        with mock.patch.object(self.win, "restart_core") as restart:
            self.press(self.win.inner, "Use preset")           # the first entry is the built-in Gaming: Direct
            restart.assert_called_once()
        saved = self.saved()
        self.assertEqual((saved["active"], saved["hops"][0]["enabled"]), ("DIRECT", False))

    def test_route_in_use_lists_the_hops_and_choosing_one_saves_it_in_the_hop_file(self):
        from proxy_gui import routing
        self.add(["Exit relay", "Shadowsocks", "203.0.113.5", "8388", "1280", None, "aes-256-gcm", SECRET])
        before = routing.load(routing.setup_path(self.win.cfg))["active"]
        radios = [r for r in walk(self.win.inner, tk.Radiobutton) if "goes through" in str(r.cget("text"))
                  or "direct from this PC" in str(r.cget("text"))]
        self.assertEqual(len(radios), 1)
        self.assertIn("Exit relay", radios[0].cget("text"))
        radios[0].invoke()
        self.win.update()
        self.assertEqual(self.saved()["active"], "Exit relay")
        self.assertEqual(routing.load(routing.setup_path(self.win.cfg))["active"], before)
        # picking an ordinary route again clears the hop choice, so there is only one route in use
        next(r for r in walk(self.win.inner, tk.Radiobutton) if r.cget("text") == "HOME-WARP").invoke()
        self.win.update()
        self.assertEqual(self.saved()["active"], "")
        self.assertEqual(routing.load(routing.setup_path(self.win.cfg))["active"], "HOME-WARP")

    def test_bad_hop_is_explained_and_not_saved(self):
        self.add(["Exit relay", "Shadowsocks", "203.0.113.5", "abc", "1280", None, "aes-256-gcm", SECRET])
        self.assertEqual(self.saved()["hops"], [])
        self.assertIn("numbers", self.said[-1])
