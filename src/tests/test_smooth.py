"""Smooth motion and the lightweight tray mode. Windows stay hidden."""
import dataclasses
import unittest
from pathlib import Path
from unittest import mock

from proxy_gui import home, pacing, scene
from tests import test_home


class PacingTests(unittest.TestCase):
    def test_fast_in_front_slow_behind(self):
        self.assertEqual(pacing.interval_ms(True, True, 3.0), 16)
        self.assertEqual(pacing.interval_ms(True, False, 3.0), 33)
        self.assertEqual(pacing.interval_ms(False, True, 3.0), 66)

    def test_slow_drawing_lowers_the_frame_rate_to_protect_the_pc(self):
        self.assertEqual(pacing.interval_ms(True, True, 12.0), 30)
        self.assertEqual(pacing.interval_ms(True, True, 500.0), 100)

    def test_motion_follows_the_clock_and_never_jumps(self):
        self.assertEqual(pacing.step_seconds(10.0, None), 0.0)
        self.assertAlmostEqual(pacing.step_seconds(10.05, 10.0), 0.05)
        self.assertEqual(pacing.step_seconds(20.0, 10.0), pacing.MAX_STEP)


class NoRebuildTests(test_home.DashboardTests):
    def state(self, open_count, status_sites):
        live = home.LiveState()
        live.proxies, live.updated = test_home.PROXIES, 1.0
        live.sites = status_sites
        live.meter.active = open_count
        live.meter.lanes = {"proxy": (50_000.0, 0.0, open_count)}
        return scene.build_state(True, live, ["HOME-WARP"])

    def test_new_numbers_and_colours_reuse_the_same_drawing(self):
        view = self.win.view.scene
        view.show(*self.state(1, {}))
        before = view.find_all()
        view.show(*self.state(7, {"a": {"ok": False}}))
        self.assertEqual(view.find_all(), before)          # nothing deleted or recreated
        texts = [view.itemcget(i, "text") for i in before if view.type(i) == "text"]
        self.assertIn("7 open", texts)

    def test_a_longer_chain_is_the_only_thing_that_rebuilds(self):
        view = self.win.view.scene
        view.show(*self.state(1, {}))
        before = view.find_all()
        live = home.LiveState()
        view.show(*scene.build_state(True, live, ["One", "Two"]))
        self.assertNotEqual(view.find_all(), before)


class FixedViewTests(test_home.DashboardTests):
    def test_the_map_cannot_be_dragged_or_zoomed_and_the_wheel_scrolls_the_page(self):
        view = self.win.view.scene
        for event in ("<B1-Motion>", "<ButtonRelease-1>", "<MouseWheel>"):
            self.assertEqual(view.bind(event), "", event)
        for gone in ("move_btn", "reset_btn", "move_help"):
            self.assertFalse(hasattr(self.win.view, gone), gone)

    def test_the_animation_switch_goes_off_and_back_on_with_a_matching_label(self):
        for expected in (False, True, False, True):
            self.win.view.motion_btn.invoke()
            self.assertEqual(self.win.map_animate, expected)
            self.assertEqual(self.win.view.motion_btn.cget("text"), "ANIMATIONS ON" if expected else "ANIMATIONS OFF")
            self.assertEqual((Path(self.win.cfg.data_dir) / "map_animate_off").exists(), not expected)

    def test_animations_off_removes_packets_and_survives_a_new_screen(self):
        self.snapshot()
        self.win.view.motion_btn.invoke()
        self.win.show_tab("connections")
        self.win.show_tab("home")
        view = self.win.view.scene
        self.assertFalse(view.moving)
        self.assertEqual(self.win.view.motion_btn.cget("text"), "ANIMATIONS OFF")
        self.assertEqual(view._shown_dots, {})


class LiteModeTests(test_home.DashboardTests):
    def test_tray_throws_the_screen_away_and_stops_screen_work(self):
        self.win.tray = mock.Mock(ok=True)
        self.win.close()
        self.assertEqual((self.win.lite, self.win.view, len(self.win.inner.winfo_children())), (True, None, 0))
        self.win.render()                       # a finished background job must not draw
        self.assertEqual(len(self.win.inner.winfo_children()), 0)
        with mock.patch.object(home, "poll") as poll, mock.patch.object(self.win, "refresh_local") as refresh, \
                mock.patch.object(self.win, "after"):
            self.win._live_tick()
            self.win._tick()
        poll.assert_not_called()
        refresh.assert_not_called()
        self.win.tray = None

    def test_opening_again_rebuilds_the_screen(self):
        self.win.enter_lite()
        with mock.patch.object(self.win, "deiconify"), mock.patch.object(self.win, "lift"), \
                mock.patch.object(self.win, "focus_force"):
            self.win.show_window()
        self.assertFalse(self.win.lite)
        self.assertTrue(self.win.view.scene.winfo_exists())


if __name__ == "__main__":
    unittest.main()
