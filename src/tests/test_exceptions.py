"""Program exceptions: validated, listed, applied only through the service's own step, and shown on the map."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from proxy_gui import exceptions, home, layouts, tunservice
from tests import test_home, test_map_layout
from tests.test_tun_map import tun, scene

STEAM = r"C:\Program Files (x86)\Steam\steam.exe"
GAME = r"C:\Users\me\Downloads\game.exe"


class RuleTests(unittest.TestCase):
    def test_only_full_exe_paths_without_rule_syntax_are_accepted(self):
        self.assertEqual(exceptions.check(STEAM), "")
        for bad in ("", "steam.exe", r"Steam\steam.exe", r"C:\a\..\b.exe", r"C:\a\b.dll", r"C:\a,DIRECT\b.exe",
                    r"C:\a\b#.exe", 'C:\\a\\"b.exe', None, 5):
            self.assertNotEqual(exceptions.check(bad), "", repr(bad))

    def test_a_folder_ordinary_programs_can_write_to_is_flagged(self):
        self.assertFalse(exceptions.risky(STEAM))
        self.assertFalse(exceptions.risky(r"C:\Windows\System32\curl.exe"))
        self.assertTrue(exceptions.risky(GAME))
        self.assertTrue(exceptions.risky(r"C:\Program Files Evil\x.exe"))      # a look-alike folder name

    def test_adding_is_checked_and_not_duplicated(self):
        items, problem = exceptions.add([], STEAM)
        self.assertEqual((items, problem), ([STEAM], ""))
        self.assertEqual(exceptions.add(items, STEAM.upper())[1], "That program is already listed.")
        self.assertNotEqual(exceptions.add(items, "x.exe")[1], "")
        self.assertEqual(exceptions.remove(items, STEAM.lower()), [])

    def test_the_list_survives_a_restart_and_junk_is_dropped(self):
        with tempfile.TemporaryDirectory() as folder:
            exceptions.save(folder, [STEAM])
            self.assertEqual(exceptions.load(folder), [STEAM])
            (Path(folder) / exceptions.FILE).write_text(json.dumps({"programs": [STEAM, "bad", 7]}), encoding="utf-8")
            self.assertEqual(exceptions.load(folder), [STEAM])
            (Path(folder) / exceptions.FILE).write_text("{nope", encoding="utf-8")
            self.assertEqual(exceptions.load(folder), [])

    def test_the_proposal_changes_only_the_program_list(self):
        base = {"version": 1, "route": "PI-WARP", "servers": [], "direct_programs": [], "home_cidrs": ["10.0.0.0/8"]}
        made = exceptions.proposal(base, [STEAM, "bad"])
        self.assertEqual(made["direct_programs"], [STEAM])
        self.assertEqual({k: v for k, v in made.items() if k != "direct_programs"},
                         {k: v for k, v in base.items() if k != "direct_programs"})
        self.assertEqual(base["direct_programs"], [])        # the base is never changed in place

    def test_map_words(self):
        self.assertEqual(exceptions.words([]), "")
        self.assertEqual(exceptions.words([STEAM]), "1 SKIP TUNNEL: steam.exe")
        many = [rf"C:\Program Files\a\p{i}.exe" for i in range(5)]
        self.assertEqual(exceptions.words(many), "5 SKIP TUNNEL: p0.exe +4")


class ServiceStepTests(unittest.TestCase):
    def test_apply_goes_through_the_administrator_prompt_with_a_quoted_path(self):
        seen = []
        shell = lambda *a: seen.append(a) or 42
        ok, _ = tunservice.apply_elevated(Path(r"C:\Doxy data\tun-proposal.json"), shell)
        self.assertTrue(ok)
        self.assertEqual(seen[0][1], "runas")
        self.assertEqual(seen[0][3], 'apply --file "C:\\Doxy data\\tun-proposal.json"')
        self.assertFalse(tunservice.apply_elevated(Path(r"C:\x.json"), lambda *a: 5)[0])
        self.assertFalse(tunservice.apply_elevated(Path('C:\\x"; calc; ".json'), shell)[0])


class MapTests(unittest.TestCase):
    def test_the_map_says_which_programs_skip_the_tunnel(self):
        nodes, _ = layouts.tun_live(tun("on"), ["PI-WARP"], {}, exceptions.words([STEAM]))
        self.assertEqual(nodes[0].note, "1 SKIP TUNNEL: steam.exe")
        nodes, _ = layouts.tun_live(tun("on"), ["PI-WARP"], {})
        self.assertEqual(nodes[0].note, "")


class ExceptionsFitTests(test_map_layout.LayoutTests):
    scenes = {"tun with exceptions": lambda: layouts.tun_live(
        tun("on"), ["PI-WARP"], {}, exceptions.words([STEAM, GAME, r"C:\Windows\a.exe", r"C:\Windows\b.exe"]))}


class WindowTests(test_home.DashboardTests):
    def setUp(self):
        super().setUp()
        self.win.exceptions = []

    def test_adding_and_removing_shows_in_the_list_and_is_saved(self):
        view = self.win.view
        with mock.patch.object(exceptions, "save") as save:
            view.add_exception(STEAM)
        self.assertEqual(self.win.exceptions, [STEAM])
        self.assertEqual(view.exception_list.get(0), STEAM)
        save.assert_called_once()
        view.exception_list.selection_set(0)
        with mock.patch.object(exceptions, "save"):
            view.remove_exception()
        self.assertEqual(self.win.exceptions, [])

    def test_a_risky_program_is_marked_and_a_bad_one_refused(self):
        view = self.win.view
        with mock.patch.object(exceptions, "save"), mock.patch.object(home.messagebox, "showinfo") as info:
            view.add_exception(GAME)
            view.add_exception("notepad.exe")
        self.assertTrue(view.exception_list.get(0).startswith("▲ "))
        self.assertEqual(info.call_count, 1)

    @unittest.skipUnless((Path(__file__).resolve().parents[2] / "tun/settings.proposal.json").is_file(), "the TUN service is not included")
    def test_apply_writes_a_proposal_and_opens_only_the_service_step(self):
        view = self.win.view
        self.win.exceptions = [STEAM]
        with tempfile.TemporaryDirectory() as folder:
            self.win.cfg = type(self.win.cfg)(**{**self.win.cfg.__dict__, "data_dir": folder})
            with mock.patch.object(home.messagebox, "askyesno", return_value=True), \
                    mock.patch.object(home.messagebox, "showinfo"), \
                    mock.patch.object(home.messagebox, "showerror") as error, \
                    mock.patch.object(tunservice, "apply_elevated", return_value=(True, "ok")) as step:
                view.apply_exceptions()
            made = json.loads((Path(folder) / "tun-proposal.json").read_text(encoding="utf-8"))
        self.assertEqual(made["direct_programs"], [STEAM])
        step.assert_called_once()
        error.assert_not_called()

    @unittest.skipUnless((Path(__file__).resolve().parents[2] / "tun/settings.proposal.json").is_file(), "the TUN service is not included")
    def test_declining_changes_nothing(self):
        view = self.win.view
        self.win.exceptions = [STEAM]
        with mock.patch.object(home.messagebox, "askyesno", return_value=False), \
                mock.patch.object(home.messagebox, "showerror") as error, \
                mock.patch.object(tunservice, "apply_elevated") as step:
            view.apply_exceptions()
        step.assert_not_called()
        error.assert_not_called()       # the base settings were found: a missing file would raise a dialog


if __name__ == "__main__":
    unittest.main()
