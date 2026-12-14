"""The system proxy switch shows what Windows really has, and TUN hands the proxy back only if it took it."""
import unittest
from unittest import mock

from proxy_gui import home
from tests import test_home


class ProxySwitchTests(test_home.DashboardTests):
    def port(self):
        return f"127.0.0.1:{self.win.cfg.clash_mixed_port}"

    def screen(self, state):
        self.snapshot()
        self.win.proxy_state = state
        self.win.view.refresh()
        view = self.win.view
        return (view.proxy_sw.state, view.proxy_sw.cget("text"), view.proxy_text.cget("text"))

    def test_on_shows_the_switch_on(self):
        state, said, words = self.screen((True, self.port()))
        self.assertEqual((state, said), ("on", "ON"))
        self.assertIn("Doxy", words)

    def test_off_shows_the_switch_off_and_it_flips_with_windows(self):
        state, said, words = self.screen((False, ""))
        self.assertEqual((state, said), ("off", "OFF"))
        self.assertIn("off", words)
        self.assertEqual(self.screen((True, self.port()))[0], "on")

    def test_another_proxy_is_not_called_on_and_says_so(self):
        state, said, words = self.screen((True, "10.1.2.3:8080"))
        self.assertEqual((state, said), ("off", "OTHER PROXY"))
        self.assertIn("another proxy", words)
        self.assertNotIn("10.1.2.3", words)        # hidden until the owner reveals it
        self.win.view.toggle_proxy_address()
        self.assertIn("10.1.2.3:8080", self.win.view.proxy_words()[1])

    def test_pressing_the_state_already_set_does_nothing(self):
        self.screen((True, self.port()))
        with mock.patch.object(self.win, "do_action") as act:
            self.win.view.set_system_proxy(True)
            self.assertFalse(act.called)
        self.screen((False, ""))
        with mock.patch.object(self.win, "do_action") as act:
            self.win.view.set_system_proxy(False)
            self.assertFalse(act.called)

    def test_each_press_asks_for_the_matching_action(self):
        self.screen((False, ""))
        with mock.patch.object(self.win, "do_action") as act:
            self.win.view.set_system_proxy(True)
            act.assert_called_once_with("set_system_proxy_clash")
        self.screen((True, "10.1.2.3:8080"))
        with mock.patch.object(self.win, "do_action") as act:
            self.win.view.set_system_proxy(False)      # clears the other proxy too, after its own confirmation
            act.assert_called_once_with("clear_system_proxy")


class TunHandsTheProxyBackTests(test_home.DashboardTests):
    def tun(self, state):
        return {"state": state, "detail": "", "route": "HOME-WARP", "age": 0.5}

    def test_turning_tun_on_switches_our_proxy_off_and_remembers_it(self):
        self.snapshot()
        self.win.proxy_state = (True, f"127.0.0.1:{self.win.cfg.clash_mixed_port}")
        view = self.win.view
        with mock.patch("proxy_gui.home.tunservice.read", return_value=self.tun("off")), \
                mock.patch("proxy_gui.home.tunservice.start", return_value=(True, "Starting.")), \
                mock.patch.object(home.messagebox, "askyesno", return_value=True) as ask, \
                mock.patch.object(home.messagebox, "showinfo"), \
                mock.patch.object(self.win, "_proxy_off") as off:
            view.toggle_tun()
            off.assert_not_called()                     # nothing is dropped before TUN is blocking
            view._maybe_hand_over(self.tun("on"))
        off.assert_called_once_with()
        self.assertTrue(view._restore_proxy)
        self.assertIn("proxy will be turned off", ask.call_args[0][1])

    def test_a_proxy_that_was_already_off_is_left_alone(self):
        self.snapshot()
        self.win.proxy_state = (False, "")
        view = self.win.view
        with mock.patch("proxy_gui.home.tunservice.read", return_value=self.tun("off")), \
                mock.patch("proxy_gui.home.tunservice.start", return_value=(True, "Starting.")), \
                mock.patch.object(home.messagebox, "askyesno", return_value=True), \
                mock.patch.object(home.messagebox, "showinfo"), \
                mock.patch.object(self.win, "_proxy_off") as off:
            view.toggle_tun()
        self.assertFalse(off.called)
        self.assertFalse(view._restore_proxy)

    def test_the_proxy_comes_back_only_once_tun_is_really_off(self):
        view = self.win.view
        view._restore_proxy = True
        with mock.patch("proxy_gui.home.actions.run_action") as run:
            view._maybe_restore_proxy(self.tun("on"))
            view._maybe_restore_proxy(self.tun("starting"))
            self.assertFalse(run.called)
            self.assertTrue(view._restore_proxy)
            self.win.proxy_state = (False, "")
            view._maybe_restore_proxy(self.tun("off"))
            run.assert_called_once()
            self.assertFalse(view._restore_proxy)
            view._maybe_restore_proxy(self.tun("off"))       # and only once
            run.assert_called_once()

    def test_a_choice_made_by_hand_cancels_the_hand_back(self):
        self.snapshot()
        view = self.win.view
        view._restore_proxy = True
        self.win.proxy_state = (False, "")
        with mock.patch.object(self.win, "do_action"):
            view.set_system_proxy(True)
        self.assertFalse(view._restore_proxy)


if __name__ == "__main__":
    unittest.main()
