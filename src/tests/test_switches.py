"""Every on/off control is a switch: it shows only what the backend reports, plus a visible wait after a click."""
import unittest
from unittest import mock

from proxy_gui import home, switchstate, tunservice, ui
from tests import test_home


class RuleTests(unittest.TestCase):
    def test_without_a_click_the_screen_shows_exactly_what_the_backend_says(self):
        for real in ("on", "off", "starting", "stopping", "bad"):
            self.assertEqual(switchstate.display(real, None, 0.0), (real, switchstate.WORDS[real], None))
        self.assertEqual(switchstate.display("nonsense", None, 0.0)[0], "bad")      # an unknown word is never "on"

    def test_a_click_shows_starting_until_the_backend_says_on(self):
        waiting = switchstate.command("on", 100.0, 30.0)
        self.assertEqual(switchstate.display("off", waiting, 105.0), ("starting", "STARTING", waiting))
        self.assertEqual(switchstate.display("on", waiting, 106.0), ("on", "ON", None))

    def test_a_click_shows_stopping_until_the_backend_says_off(self):
        waiting = switchstate.command("off", 100.0, 30.0)
        self.assertEqual(switchstate.display("on", waiting, 105.0)[:2], ("stopping", "STOPPING"))
        self.assertEqual(switchstate.display("off", waiting, 106.0), ("off", "OFF", None))

    def test_a_change_that_never_arrives_is_reported_not_hidden(self):
        waiting = switchstate.command("on", 100.0, 30.0)
        self.assertEqual(switchstate.display("off", waiting, 131.0), ("bad", "DID NOT START", None))
        waiting = switchstate.command("off", 100.0, 30.0)
        self.assertEqual(switchstate.display("on", waiting, 131.0), ("bad", "DID NOT STOP", None))


class SwitchTests(test_home.DashboardTests):
    def with_vpn_controls(self):
        self.win.cfg.mullvad_enabled = True
        self.win.show_tab("connections")
        self.win.show_tab("home")
        self.win.render()
        self.assertIsNotNone(self.win.view.vpn_sw)
        return self.win.view

    def test_the_switch_ignores_clicks_while_it_is_busy_and_stops_spinning_when_done(self):
        clicks = []
        switch = ui.Switch(self.win, lambda: clicks.append(1))
        switch.set("starting", "STARTING")
        switch._clicked()
        self.assertEqual(clicks, [])
        self.assertIsNotNone(switch._job)
        switch.set("on", "ON")
        self.assertIsNone(switch._job)
        switch._clicked()
        self.assertEqual(clicks, [1])
        self.assertEqual(switch.cget("text"), "ON")

    def test_clicking_tun_on_shows_starting_then_on_when_the_service_reports_it(self):
        view = self.win.view
        self.snapshot()
        self.tun_state.update(state="off", route="HOME-WARP")
        with mock.patch.object(home.messagebox, "askyesno", return_value=True), \
                mock.patch.object(tunservice, "start", return_value=(True, "Starting.")):
            view.toggle_tun()
        self.assertEqual(view.tun_sw.cget("text"), "STARTING")
        self.assertEqual(view.tun_sw.state, "starting")
        self.tun_state.update(state="on")
        view.refresh()
        self.assertEqual((view.tun_sw.state, view.tun_sw.cget("text")), ("on", "ON"))

    def test_a_refused_start_shows_an_error_and_no_spinner(self):
        view = self.win.view
        self.snapshot()
        self.tun_state.update(state="off", route="HOME-WARP")
        with mock.patch.object(home.messagebox, "askyesno", return_value=True), \
                mock.patch.object(home.messagebox, "showerror") as error, \
                mock.patch.object(tunservice, "start", return_value=(False, "no")):
            view.toggle_tun()
        error.assert_called_once()
        self.assertEqual(view.tun_sw.state, "off")

    def test_the_stop_prompt_opens_in_front_of_doxy(self):
        seen = []
        shell = lambda *a: seen.append(a) or 42
        with mock.patch.object(tunservice, "_foreground") as front:
            tunservice.stop_elevated(shell, hwnd=1234)
        front.assert_called_once_with(1234)
        self.assertEqual(seen[0][0], 1234)         # the prompt belongs to Doxy's window

    def test_the_proxy_switch_follows_windows_and_waits_after_a_click(self):
        view = self.win.view
        self.win.proxy_state = (False, "")
        view.refresh()
        self.assertEqual(view.proxy_sw.state, "off")
        with mock.patch.object(view, "set_system_proxy") as setter:
            view.flip_proxy()
        setter.assert_called_once_with(True)
        self.assertEqual(view.proxy_sw.state, "starting")
        self.win.proxy_state = (True, f"127.0.0.1:{self.win.cfg.clash_mixed_port}")
        view.refresh()
        self.assertEqual(view.proxy_sw.state, "on")

    def test_the_vpn_switch_reads_the_vpn_first_and_notices_it_was_already_up(self):
        view = self.with_vpn_controls()
        self.win.data.pop("mullvad", None)
        with mock.patch.object(view, "_read_vpn"):
            view.refresh()
        self.assertEqual((view.vpn_sw.state, view.vpn_sw.cget("text")), ("starting", "READING VPN..."))
        self.win.data["mullvad"] = "connected"
        self.win.extra["vpn"] = {"status": "connected", "where": "Somewhere"}
        view.refresh()
        self.assertEqual(view.vpn_sw.state, "on")
        self.assertEqual(view.vpn_where.cget("text"), "@ ******* click to reveal")
        self.win.vpn_shown.add("map")
        view.refresh()
        self.assertEqual(view.vpn_where.cget("text"), "ALREADY UP @ Somewhere")

    def test_a_refused_vpn_command_stops_the_spinner_and_says_so(self):
        view = self.with_vpn_controls()
        self.win.data["mullvad"] = "disconnected"
        with mock.patch.object(self.win, "_run", side_effect=lambda key, fn, done: done({"ok": False, "message": "no"})):
            view.toggle_mullvad()
        self.assertEqual((view.vpn_sw.state, view.vpn_sw.cget("text")), ("bad", "DID NOT START"))

    def test_every_yes_or_no_setting_on_the_overview_is_a_switch(self):
        view = self.win.view
        for name in ("tun_sw", "proxy_sw", "motion_btn", "auto_btn", "addr_btn"):
            self.assertIsInstance(getattr(view, name), ui.Switch, name)


if __name__ == "__main__":
    unittest.main()
