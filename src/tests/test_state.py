"""Doxy comes back as it was left, and turns the Windows proxy on at start only as the setting says."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from proxy_gui import app, state
from tests import test_home


class FileTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()

    def test_proxy_on_at_start_is_the_default(self):
        self.assertIs(state.load(self.dir)["proxy_on_start"], True)

    def test_saved_values_come_back(self):
        kept = {**state.DEFAULTS, "proxy_on_start": False, "geometry": "1200x800+40+60", "zoomed": True,
                "tab": "vpn", "map_view": "tun", "mode": "global", "connection": "both", "auto_ping": True}
        state.save(self.dir, kept)
        self.assertEqual(state.load(self.dir), kept)

    def test_a_damaged_or_odd_file_falls_back_value_by_value(self):
        path = Path(self.dir) / state.FILE
        path.write_text("{ not json", encoding="utf-8")
        self.assertEqual(state.load(self.dir), state.DEFAULTS)
        path.write_text(json.dumps({"tab": "../x", "map_view": 7, "mode": "evil", "geometry": "1x1; calc",
                                    "proxy_on_start": "no", "connection": "both"}), encoding="utf-8")
        self.assertEqual(state.load(self.dir), {**state.DEFAULTS, "connection": "both"})


class LaunchTests(test_home.DashboardTests):
    OURS = None

    def ready(self, proxy=(False, ""), vpn="disconnected", healthy=True, **saved):
        self.snapshot()
        self.win.saved.update(saved)
        self.win.data["mullvad"] = vpn
        self.win._restored = False
        patches = [mock.patch.object(self.win.facts, "system_proxy", return_value=proxy),
                   mock.patch.object(self.win.core, "health_ok", return_value=healthy),
                   mock.patch.object(app.actions, "run_action", return_value={"ok": True, "message": "ok"}),
                   mock.patch.object(app.messagebox, "askokcancel", return_value=False),
                   mock.patch.object(self.win, "set_connection_mode"),
                   mock.patch.object(self.win, "_run"),
                   mock.patch.object(self.win.view, "set_mode")]
        mocks = [p.start() for p in patches]
        for p in patches:
            self.addCleanup(p.stop)
        self.acted, self.asked, self.chose, self.ran, self.mode = mocks[2:]
        self.win.restore_last_state()

    def turned_proxy_on(self):
        return [c.args[0] for c in self.acted.call_args_list] == ["set_system_proxy_clash"]

    def test_by_default_the_proxy_is_turned_on_once_the_core_is_healthy(self):
        self.ready()
        self.assertTrue(self.turned_proxy_on())
        self.asked.assert_not_called()                 # the owner's setting is the yes
        self.assertTrue(self.win._restored)
        self.win.restore_last_state()
        self.assertEqual(self.acted.call_count, 1)     # once per launch

    def test_never_while_the_core_is_not_healthy(self):
        self.ready(healthy=False)
        self.acted.assert_not_called()
        self.assertFalse(self.win._restored)           # tried again later

    def test_another_programs_proxy_is_left_alone(self):
        self.ready(proxy=(True, "10.0.0.1:8080"))
        self.acted.assert_not_called()
        self.assertIn("another proxy", self.win.footer.cget("text"))

    def test_with_the_setting_off_nothing_changes_without_a_question(self):
        self.ready(proxy_on_start=False, connection="proxy")
        self.acted.assert_not_called()
        self.chose.assert_called_once_with("proxy")    # which asks before doing anything
        self.ready(proxy_on_start=False, connection="off")
        self.chose.assert_not_called()

    def test_the_vpn_is_only_reconnected_after_a_yes(self):
        self.ready(connection="both")
        self.asked.assert_called_once()
        self.assertIn("VPN", self.asked.call_args.args[1])
        self.ran.assert_not_called()                   # the answer was no
        self.asked.return_value = True
        self.win._restored = False
        self.win.restore_last_state()
        self.assertEqual(self.ran.call_args.args[0], "vpn-change")

    def test_a_connected_vpn_is_never_disconnected_to_match_the_past(self):
        self.ready(vpn="connected", connection="proxy")
        self.asked.assert_not_called()
        self.ran.assert_not_called()

    def test_the_routing_mode_comes_back(self):
        self.ready(mode="global")
        self.mode.assert_called_once_with("global")

    def test_what_you_see_is_saved_and_the_old_connection_is_kept_until_restored(self):
        self.snapshot()
        self.win.saved["connection"], self.win._restored = "both", False
        self.win.map_view = "tun"
        self.win.proxy_state, self.win.data["mullvad"] = (False, ""), "disconnected"
        self.win.remember()
        kept = state.load(self.win.cfg.data_dir)
        self.assertEqual((kept["map_view"], kept["connection"]), ("tun", "both"))
        self.win._restored = True
        self.win.remember()
        self.assertEqual(state.load(self.win.cfg.data_dir)["connection"], "off")

    def test_exit_saves_before_it_turns_the_proxy_off(self):
        self.snapshot()
        order = []
        with mock.patch.object(self.win, "remember", side_effect=lambda: order.append("save")), \
                mock.patch.object(self.win, "_proxy_points_here", return_value=True), \
                mock.patch.object(self.win, "_proxy_off", side_effect=lambda: order.append("off")), \
                mock.patch.object(self.win.core, "stop"), mock.patch.object(self.win, "destroy"):
            self.win.exit_app()
        self.assertEqual(order, ["save", "off"])

    def test_the_switch_is_in_settings_and_is_remembered(self):
        self.win.show_tab("settings")
        button = self.win.start_proxy_btn
        self.assertEqual(button.cget("text"), "On")
        button.invoke()
        self.assertEqual(self.win.start_proxy_btn.cget("text"), "Off")
        self.assertIs(state.load(self.win.cfg.data_dir)["proxy_on_start"], False)

    def test_auto_ping_survives_a_core_restart(self):
        self.win.live.auto_ping = True
        self.win.live.forget()
        self.assertTrue(self.win.live.auto_ping)


if __name__ == "__main__":
    unittest.main()
