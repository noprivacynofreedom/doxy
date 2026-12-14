"""One solid line per step. A step that is not communicating is faded and struck through."""
import unittest

from proxy_gui import exposure, home, scene
from tests import test_startup
from tests.test_map_layout import SCENES, build


class LookTests(unittest.TestCase):
    def test_working_lines_are_bright_and_unmarked(self):
        for status, colour in (("ok", scene.MAP_OK), ("warn", scene.MAP_WARN), ("vpn", scene.MAP_OK)):
            self.assertEqual(scene.line_look(status), (colour, None))

    def test_broken_is_faded_with_a_red_slash_and_unused_with_a_grey_one(self):
        faded, red = scene.line_look("bad")
        self.assertEqual((red, scene.line_look("off")), (scene.MAP_BAD, (faded, scene.SLASH_GREY)))
        self.assertNotIn(faded, (scene.MAP_OK, scene.MAP_BAD, scene.MAP_WARN))

    def test_untested_is_plain_grey_and_not_marked_as_broken(self):
        colour, slash = scene.line_look("unknown")
        self.assertIsNone(slash)
        self.assertNotEqual(colour, scene.line_look("off")[0])

    def test_a_downed_tunnel_marks_that_step_and_greys_the_rest(self):
        live = home.LiveState()
        live.proxies, live.updated = {"ROUTE": {"type": "Selector", "now": "Two", "all": ["Two"]}}, 1.0
        tags = exposure.link_tags(exposure.Facts(running=True, direct=False, ssh_leg=False, warp="on"))
        nodes, links = scene.build_state(True, live, ["One", "Two"], tags, first_down=True)
        steps = [k for k in links if k.lane == "proxy"]
        self.assertEqual([k.status for k in steps], ["ok", "bad", "off", "off"])
        self.assertEqual(steps[1].tag.split("\n")[0], "SSH TUNNEL IS NOT RUNNING")
        self.assertEqual({(k.lock, k.tag) for k in steps[2:]}, {("", "")})   # no claims past the break
        self.assertEqual([n.status for n in nodes if n.kind in ("hop", "net")], ["off", "off", "unknown"])


class DrawingTests(test_startup.WindowBase):
    def setUp(self):
        super().setUp()
        self.win.render()
        self.view = self.win.view.scene
        self.view.winfo_width = lambda: 1400

    def draw(self, nodes, links):
        self.view._structure = None
        self.view.show(nodes, links)
        self.view._view_key = None
        self.view._move()

    def test_each_step_is_a_single_solid_line(self):
        for name in SCENES:
            self.draw(*build(name))
            for link, strands, _, _ in self.view._link_items:
                self.assertEqual(len(strands), 1, (name, link))
                self.assertEqual((self.view.itemcget(strands[0], "dash"),
                                  float(self.view.itemcget(strands[0], "width"))), ("", 2.0), (name, link))

    def test_a_slash_crosses_only_the_steps_that_are_not_communicating(self):
        for name in SCENES:
            self.draw(*build(name))
            for link, strands, slash, _ in self.view._link_items:
                wanted = scene.line_look(link.status)[1]
                shown = self.view.itemcget(slash[1], "state") != "hidden"
                self.assertEqual(shown, wanted is not None, (name, link))
                if wanted:
                    self.assertEqual(self.view.itemcget(slash[1], "fill"), wanted)
                    left, top, right, bottom = self.view.bbox(slash[1])
                    self.assertTrue(right - left < 24 and bottom - top < 24, "a small mark")

    def test_a_step_with_a_slash_has_no_padlock(self):
        self.draw(*build("stopped proxy target"))
        for index, link in enumerate(self.view.links):
            if link.status in ("off", "bad"):
                self.assertEqual(self.view.itemcget(self.view._locks[index][2], "state"), "hidden", link)

    def test_lines_run_straight_across_and_straight_down(self):
        for name in SCENES:
            self.draw(*build(name))
            for link, strands, _, _ in self.view._link_items:
                xy = self.view.coords(strands[0])
                for x1, y1, x2, y2 in zip(xy[::2], xy[1::2], xy[2::2], xy[3::2]):
                    self.assertTrue(abs(x1 - x2) < 0.6 or abs(y1 - y2) < 0.6, (name, link, x1, y1, x2, y2))


if __name__ == "__main__":
    unittest.main()
