"""The icon file is written under a name that changes with the picture."""
import importlib.util
import tempfile
import tkinter as tk
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from proxy_gui import app
from proxy_gui.install import ICON_CHOICES, choose_icon, chosen_icon, icon_file
from tests import test_startup
from tests.test_editor import walk


class IconFileTests(unittest.TestCase):
    def test_name_follows_the_picture_and_content_is_kept(self):
        with tempfile.TemporaryDirectory() as folder:
            first, second = (icon_file(Path(folder), data) for data in (b"one", b"two"))
            self.assertNotEqual(first.name, second.name)
            self.assertEqual(first.read_bytes(), b"one")
            self.assertEqual(icon_file(Path(folder), b"one"), first)

    def test_no_picture_means_no_file(self):
        self.assertIsNone(icon_file(Path(tempfile.gettempdir()), b""))


class IconChoiceTests(unittest.TestCase):
    def test_green_is_default_and_bad_values_are_ignored(self):
        with tempfile.TemporaryDirectory() as folder:
            self.assertEqual(chosen_icon(folder), "green")
            choose_icon(folder, "orange")
            self.assertEqual(chosen_icon(folder), "orange")
            with self.assertRaises(ValueError):
                choose_icon(folder, "../x")
            (Path(folder) / "icon.txt").write_text("nonsense", encoding="utf-8")
            self.assertEqual(chosen_icon(folder), "green")

    def test_all_four_are_packed_into_the_single_file(self):
        root = Path(__file__).resolve().parent.parent
        if not (root / "icons").is_dir():
            self.skipTest("no icons folder next to the source")
        spec = importlib.util.spec_from_file_location("droxy_build", root / "build.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with tempfile.TemporaryDirectory() as folder:
            packed = zipfile.ZipFile(module.build(Path(folder) / "t.pyzw")).namelist()
        for name in ICON_CHOICES:
            self.assertIn(f"proxy_gui/doxy-{name}.ico", packed)


class IconPickerTests(test_startup.WindowBase):
    def test_picking_a_colour_saves_it_and_updates_the_shortcut(self):
        self.win.show_tab("settings")
        with mock.patch.object(app, "install", return_value="Desktop shortcut created.") as shortcut:
            next(r for r in walk(self.win.inner, tk.Radiobutton) if r.cget("text") == "Orange on black").invoke()
            self.pump(lambda: "icon" not in self.win.busy)
        shortcut.assert_called_once_with("orange")
        self.assertEqual(chosen_icon(self.win.cfg.data_dir), "orange")


if __name__ == "__main__":
    unittest.main()
