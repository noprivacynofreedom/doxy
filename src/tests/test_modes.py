"""Proxy only / VPN only / VPN + Proxy / Off."""
import unittest
from unittest import mock

from proxy_gui import app, modes
from tests import test_startup


class PlanTests(unittest.TestCase):
    def test_current_state_is_read_from_facts(self):
        self.assertEqual(modes.current(True, True, "disconnected"), "proxy")
        self.assertEqual(modes.current(True, False, "connected"), "vpn")
        self.assertEqual(modes.current(True, True, "connected"), "both")
        self.assertEqual(modes.current(False, False, "disconnected"), "off")
        self.assertEqual(modes.current(True, True, None), "")

    def test_new_protection_comes_up_before_the_old_goes_down(self):
        self.assertEqual(modes.plan("proxy", False, False, "connected"),
                         ["core_start", "proxy_on", "vpn_disconnect"])
        self.assertEqual(modes.plan("vpn", True, True, "disconnected"), ["vpn_connect", "proxy_off"])
        self.assertEqual(modes.plan("both", True, True, "connected"), [])
        self.assertEqual(modes.plan("off", True, True, "connected"), ["proxy_off", "vpn_disconnect"])

    def test_a_failed_step_stops_everything_after_it(self):
        ran = []
        ok, message = modes.run(["vpn_connect", "proxy_off"], lambda s: (ran.append(s), (False, "no"))[1])
        self.assertEqual((ok, ran), (False, ["vpn_connect"]))
        self.assertIn("Nothing else was changed", message)

    def test_both_is_described_as_split(self):
        self.assertIn("Stacked", modes.ABOUT["both"])


class SwitchTests(test_startup.WindowBase):
    def test_cancel_changes_nothing(self):
        self.win.data["mullvad"] = "disconnected"
        with mock.patch.object(app.messagebox, "askokcancel", return_value=False), \
                mock.patch.object(self.win.core, "start") as start, \
                mock.patch.object(app.vpn, "run") as runner, mock.patch.object(app.actions, "run_action") as act:
            self.win.set_connection_mode("both")
        start.assert_not_called()
        runner.assert_not_called()
        act.assert_not_called()

    def test_unknown_vpn_state_changes_nothing(self):
        self.win.data.pop("mullvad", None)
        with mock.patch.object(app.messagebox, "askokcancel") as ask:
            self.win.set_connection_mode("vpn")
        ask.assert_not_called()


if __name__ == "__main__":
    unittest.main()
