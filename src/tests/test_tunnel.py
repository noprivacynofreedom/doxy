"""The tunnel button: shows the real state and starts the user's own scheduled task, only after a yes."""
import dataclasses
import subprocess
import unittest
from unittest import mock

from proxy_gui import actions, app
from proxy_gui.config import Config
from tests import test_startup


def done(code):
    return subprocess.CompletedProcess([], code, "", "")


class TunnelActionTests(unittest.TestCase):
    def run_start(self, cfg, **result):
        with mock.patch.object(actions.subprocess, "run", **result) as run, \
                mock.patch.object(actions.history, "record"):
            return actions.run_action("start_ssh_tunnel", "start_ssh_tunnel", cfg), run

    def test_it_runs_only_the_named_task_with_fixed_arguments(self):
        result, run = self.run_start(Config(homerelay_host="192.168.1.10", tunnel_task="My-Tunnel"), return_value=done(0))
        self.assertTrue(result["ok"])
        self.assertEqual(run.call_args.args[0], ["schtasks.exe", "/Run", "/TN", "My-Tunnel"])
        self.assertFalse(run.call_args.kwargs["shell"])

    def test_a_refusal_from_windows_is_reported(self):
        result, _ = self.run_start(Config(homerelay_host="192.168.1.10", tunnel_task="My-Tunnel"), return_value=done(1))
        self.assertFalse(result["ok"])
        self.assertIn("exit code 1", result["message"])

    def test_nothing_runs_without_the_confirmation(self):
        with mock.patch.object(actions.subprocess, "run") as run, mock.patch.object(actions.history, "record"):
            self.assertFalse(actions.run_action("start_ssh_tunnel", "", Config(homerelay_host="192.168.1.10", tunnel_task="My-Tunnel"))["ok"])
        run.assert_not_called()

    def test_a_task_name_cannot_smuggle_in_options_or_paths(self):
        for bad in ("/Delete", "a\\b", 'a" /F', "x\ny"):
            with self.assertRaises(ValueError, msg=repr(bad)):
                dataclasses.replace(Config(homerelay_host="192.168.1.10", tunnel_task="My-Tunnel"), tunnel_task=bad).validate()


class TunnelButtonTests(test_startup.WindowBase):
    def show(self, ports):
        self.pump(lambda: not self.win.busy)
        self.win.data = {**self.win.data, "ssh_ports": ports}
        self.win.update_header()
        return self.win.tunnel_btn.cget("text"), str(self.win.tunnel_btn.cget("state"))

    def test_both_ports_means_on_and_nothing_to_press(self):
        self.assertEqual(self.show([1080, 1082]), ("Tunnel: on", "disabled"))

    def test_a_missing_port_offers_to_start_it(self):
        self.assertEqual(self.show([1080]), ("Start tunnel", "normal"))
        self.assertEqual(self.show([]), ("Start tunnel", "normal"))

    def test_pressing_it_asks_first(self):
        self.show([])
        with mock.patch.object(app.messagebox, "askokcancel", return_value=False) as ask, \
                mock.patch.object(actions.subprocess, "run") as run:
            self.win.tunnel_btn.invoke()
        ask.assert_called_once()
        run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
