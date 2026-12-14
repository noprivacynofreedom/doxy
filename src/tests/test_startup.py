"""Tests for startup cleanup (which processes count as Doxy's) and for the window's buttons."""
import dataclasses
import gc
import shutil
import tempfile
import time
import tkinter as tk
import unittest
from pathlib import Path
from unittest import mock

from proxy_gui import app, startup
from proxy_gui.config import Config
from tests.test_checks import healthy_facts

CFG_FILE = Path(r"C:\Users\me\Desktop\Droxy\data\core\config.yaml")
CORE = "verge-mihomo.exe"


def proc(pid, name, cmd):
    return {"pid": pid, "name": name, "cmd": cmd}


PROCS = [
    proc(10, "pythonw.exe", "pythonw  -m proxy_gui"),
    proc(11, "pythonw.exe", "pythonw -m proxy_gui"),                      # ourselves
    proc(12, "python.exe", "python -m unittest discover -s tests"),
    proc(14, "pythonw.exe", r'"C:\Python312\pythonw.exe" "C:\Users\me\Desktop\Droxy\Droxy.pyzw"'),
    proc(16, "pythonw.exe", r'"C:\Python312\pythonw.exe" "C:\Users\me\Desktop\Droxy\Doxy.pyzw"'),   # the new name
    proc(15, "python.exe", r"python C:\tools\notdroxy.pyzw"),
    proc(13, "python.exe", r"python C:\bot\server.py"),
    proc(20, CORE, rf'"C:\Program Files\Clash Verge\{CORE}" -d {CFG_FILE.parent} -f {CFG_FILE}'),
    proc(21, CORE, rf"{CORE} -d C:\Users\me\AppData\Roaming\clash -f C:\Users\me\AppData\Roaming\clash\clash-verge.yaml"),
    proc(22, CORE, ""),                                                   # unreadable command line
    proc(30, "notepad.exe", rf"notepad {CFG_FILE}"),
]


class LeftoverMatchTests(unittest.TestCase):
    def test_only_other_droxy_windows_and_droxy_cores_match(self):
        apps, cores = startup.find_leftovers(PROCS, {11}, CORE, CFG_FILE)
        self.assertEqual(apps, [10, 14, 16])
        self.assertEqual(cores, [20])   # never Clash Verge's own core

    def test_window_is_stopped_before_its_core(self):
        killed = []
        note = startup.clean_up(CORE, CFG_FILE, {11}, lister=lambda names: PROCS, kill=killed.append)
        self.assertEqual(killed, [10, 14, 16, 20])
        self.assertTrue(note.core_was_running)

    def test_nothing_to_stop(self):
        killed = []
        note = startup.clean_up(CORE, CFG_FILE, {11}, lister=lambda names: [], kill=killed.append)
        self.assertEqual((killed, note.core_was_running, note.message), ([], False, ""))


class WindowBase(unittest.TestCase):
    def setUp(self):
        # a window test must never run the real VPN command-line tool on this PC
        quiet = mock.patch.object(app.vpnview, "reload")
        quiet.start()
        self.addCleanup(quiet.stop)
        # ...and must not depend on whether this PC has Doxy's TUN service installed or running
        self.tun_state = {"state": "off", "detail": "", "route": "", "age": 0.0}
        tun = mock.patch("proxy_gui.tunservice.read", side_effect=lambda *a, **k: dict(self.tun_state))
        tun.start()
        self.addCleanup(tun.stop)
        # ...nor on whether the home relay tunnel is up here
        self.homerelay_state = {"state": "off"}
        homerelay = mock.patch("proxy_gui.wgpc.read", side_effect=lambda *a, **k: dict(self.homerelay_state))
        homerelay.start()
        self.addCleanup(homerelay.stop)
        # ...and a window test must never find (or stop) the real programs running here
        quit_find = mock.patch("proxy_gui.shutdown.find",
                               return_value={"tun": False, "homerelay": False, "tunnel": False, "verge": False})
        self.find = quit_find.start()
        self.addCleanup(quit_find.stop)
        self.tmp = tempfile.mkdtemp()
        try:
            cfg = dataclasses.replace(Config(homerelay_host="192.168.1.10"), data_dir=self.tmp)
            self.win = app.App(cfg, facts=healthy_facts(cfg))
        except tk.TclError:
            self.skipTest("no display")
        self.win.withdraw()
        self.win.attributes("-alpha", 0.0)   # invisible even if something maps it
        self.win.geometry("1060x800-4000-4000")
        self.pump(lambda: bool(self.win.data))

    def tearDown(self):
        self.pump(lambda: not self.win.busy)   # let background reads finish first
        self.win.destroy()
        self.win = None
        gc.collect()   # free the closed window here, not later on a background thread
        shutil.rmtree(self.tmp, ignore_errors=True)

    def pump(self, done, seconds=5.0):
        end = time.time() + seconds
        while time.time() < end and not done():
            self.win.update()
            time.sleep(0.02)

    def buttons(self, root=None):
        for child in (root or self.win.inner).winfo_children():
            if isinstance(child, tk.Button):
                yield child
            yield from self.buttons(child)


class WindowTests(WindowBase):
    def test_control_tab_loads_router_details(self):
        self.win.show_tab("control")
        self.pump(lambda: "router" in self.win.extra)
        self.assertIn("router", self.win.extra)

    def test_redraw_without_changes_keeps_buttons(self):
        self.win.show_tab("control")
        self.pump(lambda: "router" in self.win.extra)
        button = next(self.buttons())
        self.win.render()
        self.assertTrue(button.winfo_exists())

    def test_core_tick_keeps_button_when_only_log_changes(self):
        self.win.show_tab("core")
        button = next(self.buttons())
        self.win.core.lines.append("new log line")
        self.win._supervise_tick()
        self.assertTrue(button.winfo_exists())
        self.assertIn("new log line", self.win.core_log.get("1.0", "end"))


if __name__ == "__main__":
    unittest.main()
