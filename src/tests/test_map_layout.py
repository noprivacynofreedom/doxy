"""What the map actually puts on screen: no words cut off or on top of each other, every shape inside the picture."""
import itertools
import math
import unittest
from unittest import mock

from proxy_gui import exposure, home, scene
from tests import test_startup

WIDTHS = (900, 1100, 1400, 1860)
SERVERS = [("VPN entry", "aa-one-wg-001\n203.0.113.5"), ("VPN exit", "bb-two-wg-002\n198.51.100.9")]
BUSY = {"direct": (900.0, 90.0, 13)}
SCENES = {   # name: (lanes, hops, build_state options)
    "proxy on": ({}, ["HOME-WARP"], {}),
    "proxy on, direct list in use": (BUSY, ["HOME-WARP"], {}),
    "proxy off, nothing using Doxy": ({}, ["HOME-WARP"], {"pc_path": "normal"}),
    "owner's screenshot: skip route, proxy off": (BUSY, [], {"pc_path": "normal"}),
    "owner's screenshot with the VPN": (BUSY, [], {"pc_path": "normal", "vpn": True}),
    "VPN + proxy, multihop, addresses shown": (BUSY, ["HOME-WARP"], {"vpn": SERVERS, "eye": "shown"}),
    "VPN only, multihop": ({}, ["HOME-WARP"], {"pc_path": "normal", "vpn": SERVERS, "eye": "hidden"}),
    "stopped proxy target": ({}, ["Proxy"], {"pc_path": "broken"}),
}


def build(name):
    lanes, hops, options = SCENES[name]
    live = home.LiveState()
    live.proxies = {"ROUTE": {"type": "Selector", "now": "HOME-WARP", "all": ["HOME-WARP"]}}
    live.updated = 1.0
    live.meter.lanes = lanes
    live.meter.active = sum(v[2] for v in lanes.values())
    tags = exposure.link_tags(exposure.Facts(running=True, direct=not hops, ssh_leg=True, warp="on"))
    return scene.build_state(name != "stopped proxy target", live, hops, tags, **options)


class LayoutTests(test_startup.WindowBase):
    scenes = None   # a subclass may bring its own: {name: function returning (nodes, links)}

    def made(self, name):
        return self.scenes[name]() if self.scenes else build(name)

    def names(self):
        return self.scenes or SCENES

    def setUp(self):
        super().setUp()
        self.win.render()
        self.view = self.win.view.scene
        self.width = 1400   # the hidden window has no real width: say one, for the whole test
        sized = mock.patch.object(self.view, "winfo_width", side_effect=lambda: self.width)
        sized.start()
        self.addCleanup(sized.stop)

    def draw(self, name, width):
        self.width = width
        self.view._structure = None
        self.view.show(*self.made(name))
        self.view._view_key = None
        self.view._move()

    def words(self):
        found = []
        for item in self.view.find_all():
            if self.view.type(item) == "text" and self.view.itemcget(item, "text") \
                    and self.view.itemcget(item, "state") != "hidden" and self.view.itemcget(item, "text") != "?":
                found.append((self.view.itemcget(item, "text"), self.view.bbox(item)))
        return found

    def test_no_words_are_cut_off_or_on_top_of_each_other(self):
        problems = []
        for name, width in itertools.product(self.names(), WIDTHS):
            self.draw(name, width)
            tall, words = int(self.view.cget("height")), self.words()
            for text, (left, top, right, bottom) in words:
                if left < 0 or top < 0 or right > width or bottom > tall:
                    problems.append(f"{name} @{width}: cut off: {text!r} {left, top, right, bottom} of {width}x{tall}")
            for (a, p), (b, q) in itertools.combinations(words, 2):
                if min(p[2], q[2]) - max(p[0], q[0]) > 3 and min(p[3], q[3]) - max(p[1], q[1]) > 3:
                    problems.append(f"{name} @{width}: overlap: {a!r} / {b!r}")
        self.assertEqual(problems, [], "\n" + "\n".join(problems[:25]))

    def test_no_words_run_into_a_shape(self):
        problems = []
        for name, width in itertools.product(self.names(), WIDTHS):
            self.draw(name, width)
            boxes = {}
            for key, entry in self.view._edges.items():
                points = [self.view.coords(line) for _, line in entry[2]]
                xs = [v for p in points for v in p[0::2]]
                ys = [v for p in points for v in p[1::2]]
                boxes[key] = (min(xs), min(ys), max(xs), max(ys))
            for _, _, _, tag in self.view._link_items:
                if not self.view.itemcget(tag, "text"):
                    continue
                p = self.view.bbox(tag)
                for key, q in boxes.items():
                    if min(p[2], q[2]) - max(p[0], q[0]) > 4 and min(p[3], q[3]) - max(p[1], q[1]) > 4:
                        problems.append(f"{name} @{width}: {self.view.itemcget(tag, 'text')!r} runs into {key}")
        self.assertEqual(problems, [], "\n" + "\n".join(problems[:20]))

    def test_no_connection_line_runs_through_words(self):
        problems = []
        for name, width in itertools.product(self.names(), WIDTHS):
            self.draw(name, width)
            for link, strands, _, _ in self.view._link_items:
                c = self.view.coords(strands[0])
                for x1, y1, x2, y2 in zip(c[::2], c[1::2], c[2::2], c[3::2]):
                    for text, (left, top, right, bottom) in self.words():
                        if max(x1, x2) > left + 3 and min(x1, x2) < right - 3 \
                                and max(y1, y2) > top + 3 and min(y1, y2) < bottom - 3:
                            problems.append(f"{name} @{width}: {link.a}-{link.b} crosses {text!r}")
        self.assertEqual(sorted(set(problems)), [], "\n" + "\n".join(sorted(set(problems))[:20]))

    def test_every_line_between_shapes_is_long_enough_to_see(self):
        for name, width in itertools.product(self.names(), WIDTHS):
            self.draw(name, width)
            for link, strands, _, _ in self.view._link_items:
                c = self.view.coords(strands[0])
                long = sum(math.dist(c[i:i + 2], c[i + 2:i + 4]) for i in range(0, len(c) - 2, 2))
                if not link.b.startswith("vpn") or link.a != "core":   # Doxy's short drop into the VPN
                    self.assertGreater(long, 44, (name, width, link.a, link.b))

    def test_every_line_in_use_says_what_it_is(self):
        for name in self.names():
            _, links = self.made(name)
            mute = [(k.a, k.b) for k in links
                    if k.status != "off" and not k.tag and not (k.a == "core" and k.b.startswith("vpn"))]
            self.assertEqual(mute, [], name)   # Doxy's line into the VPN is explained on the VPN's way out

    def test_with_no_route_droxy_goes_straight_along_the_row(self):
        if self.scenes:
            self.skipTest("about the built-in setups")
        nodes, links = build("owner's screenshot: skip route, proxy off")
        line = next(k for k in links if (k.a, k.b) == ("core", "net"))
        self.assertTrue(line.row)
        self.assertEqual({y for _, y, _ in scene.lane_path(line, scene.positions(nodes))}, {0.0})

    def depths(self, node, turn):
        """How far each edge of a shape is behind (+) or in front of (-) its own centre, from the camera."""
        where = scene.positions(self.view.nodes, scene.fit(1400, scene.SIZE_FOR, self.view._row_count())[1])
        ox, oy, oz = where[node]
        points, edges = scene.shape(next(n.kind for n in self.view.nodes if n.key == node))
        c, s = math.cos(turn), math.sin(turn)
        away = lambda p: scene.project(p, 1400, scene.HEIGHT, 70)[2]
        flat = [away((ox + x * c - z * s, oy + y, oz + x * s + z * c)) for x, y, z in points]
        return [(flat[a] + flat[b]) / 2 - away((ox, oy, oz)) for a, b in edges]

    def test_the_diamond_is_inside_the_ball_however_it_has_turned(self):
        if self.scenes:
            self.skipTest("about the built-in setups")
        wrong = []
        for name in ("proxy on", "proxy off, nothing using Doxy"):
            self.draw(name, 1400)
            node = next(n for n in self.view.nodes if n.key == "core")
            for clock in (0.0, 1.7, 4.2, 9.9, 13.3):
                self.view.clock, self.view._view_key = clock, None
                self.view._move()
                turn = 0.6 if node.status == "off" else 0.55 + clock * 0.28
                order = {item: place for place, item in enumerate(self.view.find_all())}
                entry = self.view._edges["core"]
                diamond = [order[item] for item in entry[6]]
                for depth, pair in zip(self.depths("core", turn), entry[2]):
                    for item in pair:   # the glow and the line of one edge
                        if depth < -0.05 and order[item] < max(diamond):
                            wrong.append((name, clock, "front edge behind the diamond"))
                        if depth > 0.05 and order[item] > min(diamond):
                            wrong.append((name, clock, "back edge in front of the diamond"))
        self.assertEqual(wrong[:5], [])

    def test_a_nearer_shape_is_drawn_over_a_farther_one(self):
        if self.scenes:
            self.skipTest("about the built-in setups")
        self.draw("VPN + proxy, multihop, addresses shown", 1400)
        where = scene.positions(self.view.nodes, scene.fit(1400, scene.SIZE_FOR, self.view._row_count())[1])
        order = {item: place for place, item in enumerate(self.view.find_all())}
        away = {key: scene.project(where[key], 1400, scene.HEIGHT, 70)[2] for key in where}
        drawn = sorted(away, key=lambda key: order[self.view._edges[key][2][0][1]])
        self.assertEqual(drawn, sorted(away, key=lambda key: -away[key]))
        top_node = max(order[item] for key in away for pair in self.view._edges[key][2] for item in pair)
        self.assertGreater(min(order[items[2]] for items in self.view._locks), top_node)   # padlocks stay on top

    def test_every_shape_is_inside_the_picture_at_any_width(self):
        for name, width in itertools.product(self.names(), WIDTHS):
            self.draw(name, width)
            for key, entry in self.view._edges.items():
                xs, ys = [], []
                for _, line in entry[2]:
                    points = self.view.coords(line)
                    xs += points[0::2]
                    ys += points[1::2]
                self.assertTrue(0 <= min(xs) and max(xs) <= width and 0 <= min(ys)
                                and max(ys) <= int(self.view.cget("height")), (name, width, key))


if __name__ == "__main__":
    unittest.main()
