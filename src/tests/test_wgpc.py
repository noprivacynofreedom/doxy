"""The home relay tunnel switch: what it reads from Windows, what it launches, and how it sits beside TUN."""
import sys
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from proxy_gui import wgpc
from tests import test_startup

RUNNING = "SERVICE_NAME: x\n        TYPE : 10\n        STATE              : 4  RUNNING\n"
REPLY = "Reply from 10.10.0.1: bytes=32 time=3ms TTL=64\n"


def fake(service_code=0, service_text=RUNNING, ping_text=REPLY):
    def run(args, **_):
        if args[0] == "sc.exe":
            return subprocess.CompletedProcess(args, service_code, service_text, "")
        return subprocess.CompletedProcess(args, 0, ping_text, "")
    return run


class ReadTests(unittest.TestCase):
    def test_on_only_when_the_service_runs_and_the_homerelay_answers(self):
        self.assertEqual(wgpc.read(fake())["state"], "on")
        self.assertEqual(wgpc.read(fake(ping_text="Request timed out.\n"))["state"], "no-homerelay")

    def test_a_missing_service_is_off(self):
        self.assertEqual(wgpc.read(fake(service_code=1060, service_text=""))["state"], "off")

    def test_a_failed_question_is_unknown_not_off(self):
        def broken(*_, **__):
            raise OSError("no sc")
        self.assertEqual(wgpc.read(broken)["state"], "unknown")
        self.assertEqual(wgpc.read(fake(service_code=5, service_text=""))["state"], "unknown")


class LaunchTests(unittest.TestCase):
    def test_asks_windows_for_administrator_with_a_hidden_window(self):
        calls = []
        ok, _ = wgpc.launch("up", Path(r"C:\d o\doxy-wg.ps1"), shell=lambda *a: calls.append(a) or 42)
        self.assertTrue(ok)
        _, verb, program, params, _, show = calls[0]
        self.assertEqual((verb, program, show), ("runas", "powershell.exe", 0))
        self.assertIn(r'-File "C:\d o\doxy-wg.ps1" up -Elevated', params)
        self.assertNotIn("FailOpen", params)

    def test_a_refused_prompt_or_a_missing_script_is_reported(self):
        self.assertFalse(wgpc.launch("up", Path("x.ps1"), shell=lambda *a: 5)[0])
        self.assertFalse(wgpc.launch("up", None, shell=lambda *a: 42)[0])


def write_log(folder, *lines):
    log = Path(folder) / "doxy-wg.log"
    log.write_text("".join(f"t {line}{chr(10)}" for line in lines), encoding="utf-8")
    return log


class OutcomeTests(unittest.TestCase):
    def test_reads_only_this_run(self):
        with tempfile.TemporaryDirectory() as folder:
            log = write_log(folder, "start: cmd=up", "FAIL: old", "start: cmd=up", "PRE-FLIGHT FAILED: no handshake")
            when = os.path.getmtime(log)
            self.assertEqual(wgpc.outcome(when - 5, log), "PRE-FLIGHT FAILED: no handshake")
            self.assertEqual(wgpc.outcome(when + 5, log), "")
            self.assertEqual(wgpc.outcome(0, write_log(folder, "start: cmd=up", "UP. Whole PC")), "up")


class TunnelTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.now = [1000.0]
        self.homerelay = wgpc.Tunnel(self.folder.name, clock=lambda: self.now[0])
        self.log = Path(self.folder.name) / "doxy-wg.log"

    def test_not_on_until_the_script_has_tested_the_tunnel(self):
        self.homerelay.ask("on")
        self.homerelay.update("on", self.log)
        self.assertEqual(self.homerelay.words(), ("starting", "STARTING"))
        write_log(self.folder.name, "start: cmd=up", "UP. Whole PC")
        self.homerelay.update("on", self.log)
        self.assertEqual(self.homerelay.words(), ("on", "ON"))

    def test_a_homerelay_that_drops_after_a_good_start_is_not_a_failed_start(self):
        self.homerelay.ask("on")
        write_log(self.folder.name, "start: cmd=up", "UP. Whole PC")
        self.assertEqual(self.homerelay.update("no-homerelay", self.log), "")
        self.assertEqual(self.homerelay.words(), ("bad", "HOME NOT ANSWERING"))

    def test_a_rollback_is_reported(self):
        self.homerelay.ask("on")
        write_log(self.folder.name, "start: cmd=up", "TUNNEL TEST FAILED (no internet)")
        self.assertIn("TEST FAILED", self.homerelay.update("off", self.log))
        self.assertEqual(self.homerelay.words(), ("bad", "DID NOT START"))

    def test_a_stopped_tunnel_is_never_shown_as_off(self):
        self.homerelay.update("stopped", self.log)
        self.assertEqual(self.homerelay.words(), ("bad", "NOT PROTECTED"))
        self.assertTrue(self.homerelay.busy())

    def test_what_was_taken_down_survives_a_restart(self):
        self.homerelay.ask("on")
        self.homerelay.took.add("vpn")
        self.homerelay.save()
        again = wgpc.Tunnel(self.folder.name)
        self.assertEqual((again.want, again.took), ("on", {"vpn"}))


@unittest.skipUnless(sys.platform == "win32", "the PC to home relay tunnel switch is Windows only")
class SwitchTests(test_startup.WindowBase):
    def setUp(self):
        super().setUp()
        self.view = self.win.view
        self.lockdown = ["Block traffic when the VPN is disconnected: off"]
        tool = mock.patch("proxy_gui.vpn.run", side_effect=lambda *a, **k: (True, self.lockdown[0]))
        tool.start()
        self.addCleanup(tool.stop)
        for name in ("askyesno", "showinfo", "showerror"):
            patch = mock.patch(f"proxy_gui.home.messagebox.{name}", return_value=True)
            setattr(self, name, patch.start())
            self.addCleanup(patch.stop)
        for target, value in (("proxy_gui.wgpc.launch", (True, "ok")), ("proxy_gui.tunservice.start", (True, "ok"))):
            patch = mock.patch(target, return_value=value)
            setattr(self, target.split(".")[-1], patch.start())
            self.addCleanup(patch.stop)

    def read_now(self, state):
        self.homerelay_state["state"] = state
        self.pump(lambda: not self.win.busy)
        self.win.read_homerelay()
        self.pump(lambda: not self.win.busy)

    def test_refused_while_the_vpn_kill_switch_is_on(self):
        self.read_now("off")
        self.win.cfg.mullvad_enabled = True
        self.lockdown[0] = "Block traffic when the VPN is disconnected: on"
        self.view.toggle_homerelay()
        self.launch.assert_not_called()

    def show_another_screen(self):
        self.win.show_tab("settings")
        self.win.show_tab("home")
        self.win.update()
        self.view = self.win.view

    def test_the_vpn_and_proxy_are_refused_while_the_tunnel_is_on(self):
        self.read_now("on")
        self.assertTrue(self.win.homerelay_blocks("The VPN app", quiet=True))
        with mock.patch("proxy_gui.app.messagebox.showinfo"), mock.patch("proxy_gui.actions.run_action") as act:
            self.win.do_action("set_system_proxy_clash")
        act.assert_not_called()

    def test_turning_on_launches_up_and_waits(self):
        self.read_now("off")
        self.view.toggle_homerelay()
        self.assertEqual(self.launch.call_args.args[0], "up")
        self.assertEqual(self.win.homerelay.want, "on")

    def test_turning_off_launches_down_even_with_no_homerelay(self):
        self.read_now("no-homerelay")
        self.view.toggle_homerelay()
        self.assertEqual(self.launch.call_args.args[0], "down")

    def test_refused_while_tun_is_on(self):
        self.read_now("off")
        self.tun_state["state"] = "on"
        self.view.toggle_homerelay()
        self.launch.assert_not_called()

    def test_tun_is_refused_while_the_homerelay_tunnel_is_on(self):
        self.read_now("on")
        self.view.toggle_tun()
        self.start.assert_not_called()

    def test_the_vpn_and_proxy_come_back_only_after_the_tunnel_is_off(self):
        self.read_now("off")
        self.win.data["mullvad"] = "connected"
        ours = f"127.0.0.1:{self.win.cfg.clash_mixed_port}"
        self.win.proxy_state = (True, ours)
        asked = []

        def act(action, *_):
            asked.append(action)
            if action == "clear_system_proxy":
                self.win.proxy_state = (False, "")
            return {"ok": True}

        running = mock.patch.object(type(self.win.core), "running", new_callable=mock.PropertyMock, return_value=True)
        with running, mock.patch("proxy_gui.actions.run_action", side_effect=act),                 mock.patch.object(self.win, "_read_proxy"):
            self.view.toggle_homerelay()
            self.read_now("off")        # still starting: nothing handed back, and the proxy still works
            self.assertEqual(asked, ["mullvad_disconnect"])
            with mock.patch("proxy_gui.wgpc.outcome", return_value="up"):
                self.read_now("on")     # proven: now the proxy comes off
            took = ["mullvad_disconnect", "clear_system_proxy"]
            self.assertEqual(asked, took)
            self.show_another_screen()
            self.view.toggle_homerelay()
            self.read_now("off")
            self.assertEqual(asked, took + ["mullvad_connect", "set_system_proxy_clash"])


if __name__ == "__main__":
    unittest.main()
