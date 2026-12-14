"""Resizing and moving the window must stay cheap: move what is drawn, rebuild only once things settle."""
import time
import unittest
from unittest import mock

from proxy_gui import app, scene
from tests import test_startup


class ResizeTests(test_startup.WindowBase):
    def setUp(self):
        super().setUp()
        self.win.render()
        self.map = self.win.view.scene
        if not self.map._edges:
            self.map._rebuild()

    def test_a_new_size_moves_the_map_without_rebuilding_it(self):
        items = self.map.find_all()
        with mock.patch.object(self.map, "_rebuild") as rebuild:
            self.map._resized()
            self.map._redraw_now()
        rebuild.assert_not_called()
        self.assertEqual(self.map.find_all(), items)

    def test_drawing_asks_for_the_map_size_once_not_once_per_point(self):
        with mock.patch.object(self.map, "winfo_width", return_value=1200) as width:
            self.map._view_key = None
            self.map._move()
        self.assertLessEqual(width.call_count, 2)

    def test_the_page_is_not_rebuilt_in_the_middle_of_a_resize(self):
        event = mock.Mock(width=900)
        with mock.patch.object(self.win, "render") as render, \
                mock.patch.object(self.win, "_view_state", return_value="changed"):
            for _ in range(10):
                self.win._resized(event)
            self.win.update_idletasks()
            render.assert_not_called()
            end = time.time() + (app.SETTLE_MS / 1000) * 4
            while time.time() < end:
                self.win.update()
                time.sleep(0.01)
        self.assertEqual(render.call_count, 1)

    def test_another_tab_still_opens_while_a_resize_is_settling(self):
        self.win._resized(mock.Mock(width=900))
        self.assertIsNotNone(self.win._settle)
        self.win.show_tab("connections")
        self.assertTrue(hasattr(self.win.view, "table"))

    def test_the_page_keeps_its_layout_while_dragging_and_fits_once_afterwards(self):
        self.win._page_fitted = True   # past the very first size, which fits at once
        with mock.patch.object(self.win.canvas, "itemconfigure") as fit_page:
            for width in range(900, 1000, 10):
                self.win._resized(mock.Mock(width=width))
            fit_page.assert_not_called()
            self.win.after_cancel(self.win._settle)
            self.win._settled()
        fit_page.assert_called_once_with(self.win.window_id, width=990)

    def test_moving_or_resizing_the_window_holds_the_animation(self):
        self.map.hold_until = 0.0
        self.win._window_changed(mock.Mock(widget=self.win))
        self.assertGreater(self.map.hold_until, time.perf_counter())

    def test_a_change_inside_the_window_does_not_hold_it(self):
        self.map.hold_until = 0.0
        self.win._window_changed(mock.Mock(widget=self.map))
        self.assertEqual(self.map.hold_until, 0.0)


if __name__ == "__main__":
    unittest.main()
