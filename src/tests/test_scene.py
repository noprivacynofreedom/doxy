"""The 3D map must only show what is true: tested results and bytes that really moved."""
import math
import unittest

from proxy_gui import api, home, scene
from tests import test_startup

PROXIES = {"ROUTE": {"type": "Selector", "now": "HOME-WARP", "all": ["HOME-WARP"]}}


def conn(key, exit_name, down, up=0):
    return {"id": key, "chains": [exit_name, "ROUTE"], "download": down, "upload": up}


class LaneTests(unittest.TestCase):
    def test_bytes_are_split_by_where_they_left(self):
        meter = api.TrafficMeter()
        meter.update({"connections": [conn("a", "HOME-WARP", 100), conn("b", "DIRECT", 100)]}, now=1.0)
        meter.update({"connections": [conn("a", "HOME-WARP", 2100, 50), conn("b", "DIRECT", 100)]}, now=2.0)
        self.assertEqual(meter.lanes["proxy"], (2000.0, 50.0, 1))
        self.assertEqual(meter.lanes["direct"], (0.0, 0.0, 1))


class MapStateTests(unittest.TestCase):
    def live(self, **sites):
        live = home.LiveState()
        live.proxies, live.updated = PROXIES, 1.0
        live.sites = {name: {"ok": ok} for name, ok in sites.items()}
        return live

    def proxy_links(self, links):
        return {link.status for link in links if link.lane == "proxy" and link.a != "pc"}

    def test_untested_is_never_shown_as_working(self):
        nodes, links = scene.build_state(True, self.live(), ["HOME-WARP"])
        self.assertEqual(self.proxy_links(links), {"unknown"})
        self.assertEqual(links[-1].status, "unknown")   # direct lane: nothing has come back

    def test_results_colour_the_whole_proxy_path(self):
        for sites, expected in (({"a": True}, "ok"), ({"a": True, "b": False}, "warn"), ({"a": False}, "bad")):
            _, links = scene.build_state(True, self.live(**sites), ["One", "Two"])
            self.assertEqual(self.proxy_links(links), {expected})

    def test_direct_lane_works_only_when_data_comes_back(self):
        live = self.live()
        live.meter.lanes = {"direct": (0.0, 500.0, 3)}
        self.assertEqual(scene.build_state(True, live, [])[1][-1].status, "unknown")
        live.meter.lanes = {"direct": (900.0, 0.0, 3)}
        self.assertEqual(scene.build_state(True, live, [])[1][-1].status, "ok")

    def test_stopped_core_is_all_off(self):
        nodes, links = scene.build_state(False, self.live(a=True), ["HOME-WARP"])
        self.assertEqual({link.status for link in links}, {"off"})

    def by_ends(self, links):
        return {(link.a, link.b): link for link in links}

    def test_proxy_off_never_shows_the_pc_routed_through_the_proxy(self):
        # website tests pass through Doxy, but Windows is not sending this PC's apps to it
        nodes, links = scene.build_state(True, self.live(a=True), ["HOME-WARP"],
                                         {"first": ("✓ SSH LOCKED", "hidden"), "exit": ("✓ WARP", "hidden")},
                                         pc_path="normal")
        found = self.by_ends(links)
        self.assertEqual(found[("pc", "core")].status, "off")
        self.assertEqual({found[("core", "hop0")].status, found[("hop0", "net")].status}, {"off"})
        said = {link.tag.split("\n")[0] for link in links if link.lane == "proxy"}
        self.assertEqual(said, {"", "STANDBY"})   # no "encrypted" or "WARP" claim on an unused path
        self.assertEqual(found[("pc", "net")].tag.split("\n")[0], "WINDOWS PROXY IS OFF")
        self.assertEqual({n.key: n.value for n in nodes}, {"pc": "", "core": "not in use",
                                                           "hop0": "standby", "net": ""})

    def test_an_app_really_using_droxy_with_the_proxy_off_is_still_shown(self):
        live = self.live(a=True)
        live.meter.lanes = {"proxy": (900.0, 0.0, 2)}
        _, links = scene.build_state(True, live, ["HOME-WARP"], pc_path="normal")
        found = self.by_ends(links)
        self.assertEqual(found[("core", "hop0")].status, "ok")
        self.assertEqual(found[("pc", "core")].count, 2)
        self.assertIn(("pc", "net"), found)    # the PC as a whole still goes around Doxy

    def test_the_other_ways_round_droxy_are_named(self):
        for path, words, status in (("normal", "WINDOWS PROXY IS OFF", "warn"),
                                    ("other","WINDOWS USES ANOTHER PROXY", "warn"),
                                    ("broken", "PROXY POINTS AT STOPPED DOXY", "bad")):
            _, links = scene.build_state(path != "broken", self.live(), ["HOME-WARP"], pc_path=path)
            link = self.by_ends(links)[("pc", "net")]
            self.assertEqual((link.tag.split("\n")[0], link.status), (words, status))

    def test_proxy_on_has_no_way_round(self):
        _, links = scene.build_state(True, self.live(a=True), ["HOME-WARP"], pc_path="droxy")
        self.assertNotIn(("pc", "net"), self.by_ends(links))

    def test_every_active_line_says_what_it_means(self):
        from proxy_gui import exposure
        for warp in ("on", "off", ""):
            for ssh, plain in ((True, 0), (False, 2)):
                tags = exposure.link_tags(exposure.Facts(running=True, direct=False, ssh_leg=ssh, warp=warp,
                                                         plain_proxy=plain, plain_direct=plain))
                _, links = scene.build_state(True, self.live(a=True), ["HOME-WARP"], tags)
                for link in links:   # a headline, then what it means for you; short enough to fit
                    lines = link.tag.split("\n")
                    self.assertEqual(len(lines), 2, (warp, ssh, plain, link))
                    self.assertTrue(all(0 < len(line) <= 32 for line in lines), lines)
                    self.assertNotIn("your home relay", link.tag)   # the first server may be anything
        for path in scene.BYPASS:
            _, links = scene.build_state(path != "broken", self.live(), ["HOME-WARP"], pc_path=path)
            said = [link.tag for link in links if link.tag]
            self.assertEqual(len(said), 2, path)   # the way round, and why the Doxy path is dim
            self.assertTrue(all(len(line) <= 32 for tag in said for line in tag.split("\n")), said)

    def test_no_bytes_no_dots_and_more_bytes_more_dots(self):
        self.assertEqual(scene.dots_for(0), 0)
        self.assertTrue(0 < scene.dots_for(1_000) < scene.dots_for(5_000_000) <= 9)

    def test_farther_is_higher_and_smaller(self):
        near, far = (scene.project((2, 0, z), 1000, 300, 70) for z in (-2, 2))
        self.assertLess(far[1], near[1])
        self.assertLess(abs(far[0] - 500), abs(near[0] - 500))


class FitTests(unittest.TestCase):
    def test_shapes_stay_clear_of_labels_and_inside_the_map_at_any_width(self):
        nodes = [scene.Node(k, k if k != "hop0" else "hop", k, "", "ok") for k in ("pc", "core", "hop0", "net")]
        direct = scene.Link("core", "net", "direct", "ok")
        height = scene.HEIGHT
        for width in (900, 1000, 1400, 1900, 3800):
            scale, stretch = scene.fit(width, scene.SIZE_FOR)   # as the map itself sizes things
            where = scene.positions(nodes, stretch)
            see = lambda p: scene.project(p, width, height, scale)
            for node in nodes:
                ox, oy, oz = where[node.key]
                for turn in (0.12,) if node.kind == "pc" else (0.0, 0.4, 0.8, 1.2):   # the PC does not spin
                    c, s = math.cos(turn), math.sin(turn)
                    for x, y, z in scene.shape(node.kind)[0]:
                        sx, sy, _ = see((ox + x * c - z * s, oy + y, oz + x * s + z * c))
                        self.assertTrue(55 < sy < height - 4 and 0 < sx < width, (width, node.kind, sx, sy))  # names end at 54
            for point in scene.lane_path(direct, where):
                self.assertLess(see(point)[1], height - 12, width)


class MapWindowTests(test_startup.WindowBase):
    def test_animation_moves_items_without_creating_new_ones(self):
        view = self.win.view.scene
        count = len(view.find_all())
        for _ in range(50):
            view.clock += 0.033
            view._move()
        self.assertEqual(len(view.find_all()), count)

    def test_detail_screens_sit_under_diagnostics(self):
        self.assertEqual(self.win.sub_bar.winfo_manager(), "")
        self.win.diag_button.invoke()
        self.assertEqual((self.win.tab, self.win.sub_bar.winfo_manager()), ("status", "pack"))


if __name__ == "__main__":
    unittest.main()


class SmoothDotTests(unittest.TestCase):
    def test_the_dot_level_grows_smoothly_and_has_a_floor(self):
        self.assertEqual(scene.dots_level(0), 0.0)
        steps = [scene.dots_level(r) for r in (300, 1_000, 10_000, 100_000, 10_000_000)]
        self.assertEqual(steps, sorted(steps))
        self.assertTrue(all(0 < s <= 4.0 for s in steps))
        self.assertTrue(len({round(s, 3) for s in steps}) == len(steps), "no flat spots until the cap")

    def test_the_shape_of_a_dot_says_the_protocol(self):
        self.assertEqual(scene.kind_for((), 0, True), "tcp")
        seen = {scene.kind_for((("tcp", 3), ("udp", 1), ("dns", 1)), n, True) for n in range(12)}
        self.assertEqual(seen, {"tcp", "udp", "dns"})
        self.assertEqual({scene.SHAPES[k] for k in seen}, {"square", "diamond", "triangle"})

    def test_dots_fade_at_both_ends(self):
        self.assertEqual(scene.taper(0, 200), 0.0)
        self.assertEqual(scene.taper(200, 200), 0.0)
        self.assertEqual(scene.taper(100, 200), 1.0)
        self.assertTrue(0 < scene.taper(7, 200) < 1)

    def test_the_two_directions_differ_in_hue_and_brightness(self):
        def parts(code):
            r, g, b = (int(code[i:i + 2], 16) for i in (1, 3, 5))
            return (r, g, b), 0.2126 * r + 0.7152 * g + 0.0722 * b
        (dr, dg, db), down = parts(scene.DOWN_COLOUR)
        (ur, ug, ub), up = parts(scene.UP_COLOUR)
        self.assertGreater(dg, dr)         # download leans green
        self.assertGreater(ur, ug)         # upload leans red
        self.assertGreater(down - up, 40)  # and download is clearly brighter
