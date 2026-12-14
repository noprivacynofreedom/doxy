"""Quit stops everything: what counts as running, the one administrator command, and the window's Quit."""
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from proxy_gui import procs, shutdown
from proxy_gui.audit import Listener
from proxy_gui.config import Config
from proxy_gui.system import SSH
from tests import test_startup


def found(tun=False, homerelay=False, tunnel=False, verge=False):
    return {"tun": tun, "homerelay": homerelay, "tunnel": tunnel, "verge": verge}


class Facts:
    def __init__(self, listeners=(), images=()):
        self.rows, self.images = list(listeners), set(images)

    def listeners(self):
        return self.rows

    def running_images(self):
        return self.images


def answers(task_status="Ready", service="1  STOPPED"):
    def run(args, **_):
        if args[0] == "schtasks.exe":
            return subprocess.CompletedProcess(args, 0, f'"{chr(92)}{args[3]}","N/A","{task_status}"', "")
        return subprocess.CompletedProcess(args, 0, f"        STATE              : {service}", "")
    return run


def ssh_on(port):
    return Listener("TCP", "127.0.0.1", port, 7, SSH)


class FindTests(unittest.TestCase):
    def look(self, tun="off", homerelay="off", facts=None, run=None, **more):
        return shutdown.find(Config(homerelay_host="192.168.1.10", tunnel_task="My-Tunnel", tunnel_watchdog_task="My-Watchdog", tunnel_scripts=["Start-MyTunnel", "My-Watchdog"]), tun_read=lambda: {"state": tun}, homerelay_read=lambda: {"state": homerelay},
                             facts=facts or Facts(), run=run or answers(), **more)

    def test_reports_each_thing_that_is_running(self):
        self.assertEqual(self.look("on", "stopped", Facts([ssh_on(1080)], {"clash-verge.exe"})),
                         found(tun=True, homerelay=True, tunnel=True, verge=True))

    def test_a_running_task_counts_even_while_the_tunnel_reconnects(self):
        self.assertTrue(self.look(run=answers("Running"))["tunnel"])

    def test_after_quit_a_task_that_windows_could_run_again_still_counts(self):
        self.assertFalse(self.look()["tunnel"])
        self.assertTrue(self.look(switched_off=True)["tunnel"])
        self.assertFalse(self.look(run=answers("Disabled"), switched_off=True)["tunnel"])

    def test_nothing_running(self):
        result = self.look("not-installed", "unknown", Facts([ssh_on(10800)]))
        self.assertEqual(result, found())
        self.assertFalse(shutdown.needs_admin(result))

    def test_after_the_stop_a_stopped_service_with_an_old_status_file_counts_as_off(self):
        self.assertTrue(self.look("unknown")["tun"])
        self.assertFalse(self.look("unknown", stopped=True)["tun"])


class CommandTests(unittest.TestCase):
    def test_one_command_in_a_safe_order_with_full_paths(self):
        text = shutdown.admin_params(found(tun=True, homerelay=True, tunnel=True), Config(homerelay_host="192.168.1.10", tunnel_task="My-Tunnel", tunnel_watchdog_task="My-Watchdog", tunnel_scripts=["Start-MyTunnel", "My-Watchdog"]),
                                     Path(r"C:\d o\doxy-wg.ps1"), root=r"C:\Windows")
        order = [text.index(part) for part in (
            r'-File "C:\d o\doxy-wg.ps1" down -Elevated', 'droxy-tun.exe" stop <nul',
            '/End /TN "My-Watchdog"', '/End /TN "My-Tunnel"', "Stop-Process")]
        self.assertEqual(order, sorted(order))
        self.assertTrue(text.startswith('/d /s /c "') and text.endswith('"'))
        self.assertIn(r"C:\Windows\System32\schtasks.exe", text)

    def test_the_tasks_are_switched_off_or_windows_restarts_them(self):
        text = shutdown.admin_params(found(tunnel=True), Config(homerelay_host="192.168.1.10", tunnel_task="My-Tunnel", tunnel_watchdog_task="My-Watchdog", tunnel_scripts=["Start-MyTunnel", "My-Watchdog"]), None, root=r"C:\\Windows")
        for task in ("My-Watchdog", "My-Tunnel"):
            self.assertLess(text.index(f'"{task}" /DISABLE'), text.index(f'/End /TN "{task}"'))

    def test_taking_the_homerelay_tunnel_down_is_followed_by_tun_off(self):
        with mock.patch("proxy_gui.tunservice.installed", return_value=True):
            text = shutdown.admin_params(found(homerelay=True), Config(homerelay_host="192.168.1.10", tunnel_task="My-Tunnel", tunnel_watchdog_task="My-Watchdog", tunnel_scripts=["Start-MyTunnel", "My-Watchdog"]), Path("x.ps1"), root=r"C:\\Windows")
        self.assertLess(text.index("down -Elevated"), text.index('droxy-tun.exe" stop'))

    def test_only_what_is_running_is_named(self):
        text = shutdown.admin_params(found(tun=True), Config(homerelay_host="192.168.1.10", tunnel_task="My-Tunnel", tunnel_watchdog_task="My-Watchdog", tunnel_scripts=["Start-MyTunnel", "My-Watchdog"]), None, root=r"C:\Windows")
        for absent in ("schtasks", "Stop-Process", "powershell"):
            self.assertNotIn(absent, text)

    def test_the_leftover_filter_matches_the_tunnel_and_not_itself(self):
        script = shutdown._kill_script(1080, ["Start-MyTunnel", "My-Watchdog"])
        self.assertNotIn('"', script)
        names, forward = re.findall(r"CommandLine -match '([^']+)'", script)
        self.assertTrue(re.search(names, r'powershell.exe -File "C:\u\Start-MyTunnel.ps1"', re.I))
        self.assertTrue(re.search(forward, "ssh.exe -N -D 127.0.0.1:1080 homerelay@192.168.1.10", re.I))
        self.assertFalse(re.search(forward, "ssh.exe -D 127.0.0.1:10800 host", re.I))
        self.assertFalse(re.search(names, script, re.I))

    def test_hidden_window_through_the_administrator_prompt(self):
        calls = []
        self.assertTrue(shutdown.launch("/c x", shell=lambda *a: calls.append(a) or 42, root=r"C:\Windows"))
        _, verb, program, params, _, show = calls[0]
        self.assertEqual((verb, program, params, show), ("runas", r"C:\Windows\System32\cmd.exe", "/c x", 0))
        self.assertFalse(shutdown.launch("/c x", shell=lambda *a: 5))

    def test_gone_must_stay_gone_for_longer_than_a_reconnect(self):
        reads = [found(tun=True), found(), found(tunnel=True)] + [found()] * 20
        ticks = iter(range(0, 1000))
        seen = []
        left = shutdown.wait_gone(Config(homerelay_host="192.168.1.10", tunnel_task="My-Tunnel", tunnel_watchdog_task="My-Watchdog", tunnel_scripts=["Start-MyTunnel", "My-Watchdog"]), finder=lambda *a, **k: seen.append(1) or reads.pop(0),
                                  sleep=lambda s: None, clock=lambda: next(ticks))
        self.assertEqual(left, found())
        self.assertGreaterEqual(len(seen), 10)

    def test_gives_up_after_the_time_limit(self):
        ticks = iter(range(0, 1000, 50))
        left = shutdown.wait_gone(Config(homerelay_host="192.168.1.10", tunnel_task="My-Tunnel", tunnel_watchdog_task="My-Watchdog", tunnel_scripts=["Start-MyTunnel", "My-Watchdog"]), finder=lambda *a, **k: found(tunnel=True), sleep=lambda s: None,
                                  clock=lambda: next(ticks))
        self.assertTrue(left["tunnel"])


class StartAgainTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.cfg = Config(homerelay_host="192.168.1.10", tunnel_task="My-Tunnel", tunnel_watchdog_task="My-Watchdog", tunnel_scripts=["Start-MyTunnel", "My-Watchdog"], data_dir=self.folder.name)
        self.marker = Path(self.folder.name) / shutdown.MARKER

    def test_only_what_doxy_switched_off_is_offered(self):
        self.assertFalse(shutdown.must_start_again(self.cfg, run=answers()))
        shutdown.mark_stopped(self.folder.name)
        self.assertTrue(shutdown.must_start_again(self.cfg, run=answers()))
        self.assertFalse(shutdown.must_start_again(self.cfg, run=answers("Running")))
        self.assertFalse(self.marker.exists())

    def test_switched_on_before_it_is_run(self):
        text = shutdown.start_params(self.cfg, root=r"C:\\Windows")
        self.assertLess(text.index('"My-Tunnel" /ENABLE'), text.index('/Run /TN "My-Tunnel"'))
        self.assertIn('/Run /TN "My-Watchdog"', text)

    def test_a_start_that_fails_is_offered_again(self):
        shutdown.mark_stopped(self.folder.name)
        ticks = iter(range(0, 1000, 20))
        said = shutdown.started_again(self.cfg, run=answers(), sleep=lambda s: None, clock=lambda: next(ticks))
        self.assertIn("did not start", said)
        self.assertTrue(self.marker.exists())
        self.assertIn("started again", shutdown.started_again(self.cfg, run=answers("Running")))


@unittest.skipUnless(sys.platform == "win32", "Windows process list")
class ProcessListTests(unittest.TestCase):
    def test_reads_names_and_command_lines_without_starting_any_program(self):
        with mock.patch("subprocess.Popen", side_effect=AssertionError("started a program")):
            rows = procs.command_lines({Path(sys.executable).name.lower()})
        mine = [r for r in rows if r["pid"] == os.getpid()]
        self.assertEqual(len(mine), 1)
        self.assertIn("python", mine[0]["cmd"].lower())


class QuitTests(test_startup.WindowBase):
    def setUp(self):
        super().setUp()
        for name, answer in (("askokcancel", True), ("askyesno", False), ("showwarning", None)):
            patch = mock.patch(f"proxy_gui.app.messagebox.{name}", return_value=answer)
            setattr(self, name, patch.start())
            self.addCleanup(patch.stop)
        for target, value in (("launch", True), ("wait_gone", found())):
            patch = mock.patch(f"proxy_gui.shutdown.{target}", return_value=value)
            setattr(self, target, patch.start())
            self.addCleanup(patch.stop)
        for name in ("exit_app", "show_window"):
            patch = mock.patch.object(self.win, name)
            setattr(self, name, patch.start())
            self.addCleanup(patch.stop)

    def finish(self):
        self.pump(lambda: not self.win.quitting)

    def test_nothing_extra_running_quits_at_once(self):
        self.win.quit_app()
        self.exit_app.assert_called_once_with()
        self.launch.assert_not_called()

    def test_stops_everything_then_exits_and_remembers_the_tunnel(self):
        self.find.return_value = found(tun=True, tunnel=True)
        self.win.quit_app()
        self.finish()
        self.launch.assert_called_once()
        self.exit_app.assert_called_once_with()
        self.assertTrue((Path(self.tmp) / shutdown.MARKER).is_file())

    def test_saying_no_changes_nothing(self):
        self.find.return_value = found(tun=True)
        self.askokcancel.return_value = False
        self.win.quit_app()
        self.launch.assert_not_called()
        self.exit_app.assert_not_called()

    def test_a_refused_administrator_prompt_keeps_doxy_open(self):
        self.find.return_value = found(tun=True)
        self.launch.return_value = False
        self.win.quit_app()
        self.exit_app.assert_not_called()
        self.showwarning.assert_called_once()
        self.assertFalse(self.win.quitting)

    def test_something_still_running_is_said_out_loud(self):
        self.find.return_value = found(tun=True)
        self.wait_gone.return_value = found(tun=True)
        self.win.quit_app()
        self.finish()
        self.askyesno.assert_called_once()
        self.exit_app.assert_not_called()

    def test_a_second_quit_while_the_question_is_open_does_nothing(self):
        self.find.return_value = found(tun=True)
        self.askokcancel.side_effect = lambda *a, **k: self.win.quit_app() or False
        self.win.quit_app()
        self.assertEqual(self.askokcancel.call_count, 1)

    def test_nothing_is_switched_back_on_while_quitting(self):
        self.find.return_value = found(tun=True)
        self.win.view._restore_proxy = self.win.view._restore_vpn = True
        self.win.quit_app()
        self.assertEqual((self.win.view._restore_proxy, self.win.view._restore_vpn), (False, False))
        with mock.patch("proxy_gui.actions.run_action") as act:
            self.win.do_action("set_system_proxy_clash")
        act.assert_not_called()
        self.finish()

    def test_launch_offers_to_start_what_quit_switched_off(self):
        with mock.patch("proxy_gui.shutdown.must_start_again", return_value=True), \
                mock.patch("proxy_gui.shutdown.started_again", return_value="ok"):
            self.win.cfg.tunnel_task = "My-Tunnel"
            self.win._offer_tunnel_start()
        self.assertIn("/ENABLE", self.launch.call_args.args[0])

    def test_no_quit_while_the_homerelay_tunnel_is_still_starting(self):
        self.win.homerelay.want = "on"
        self.win.quit_app()
        self.exit_app.assert_not_called()
        self.launch.assert_not_called()
        self.showwarning.assert_called_once()
        self.win.homerelay.want = None

    def test_a_half_done_quit_offers_the_ssh_tunnel_back(self):
        self.find.return_value = found(tun=True, tunnel=True)
        self.wait_gone.return_value = found(tun=True)
        with mock.patch.object(self.win, "_offer_tunnel_start") as offer:
            self.win.quit_app()
            self.finish()
        offer.assert_called_once_with()

    def test_the_window_has_a_quit_button_and_the_tray_uses_the_same_path(self):
        self.assertEqual(self.win.quit_btn.cget("text"), "Quit")
        with mock.patch.object(self.win, "quit_app", return_value=False) as quit_app:
            self.win.tray_events.put("exit")
            self.assertTrue(self.win._read_tray())
        quit_app.assert_called_once_with()


if __name__ == "__main__":
    unittest.main()
