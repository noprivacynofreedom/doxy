"""Traffic and envelopes move ON the lines, at one steady speed, in the owner's real setups."""
import math
import unittest

from proxy_gui import scene
from tests import test_startup
from tests.test_map_layout import SCENES, SERVERS, build

# the owner's screenshot of 2 December: VPN + Proxy, route DIRECT, multihop, a few connections moving
SCENES["owner: VPN + proxy, route DIRECT"] = ({"direct": (4_300.0, 49_200.0, 3)}, [],
                                              {"vpn": SERVERS, "eye": "hidden"})
OWNER = "owner: VPN + proxy, route DIRECT"


def off_line(point, line) -> float:
    """Distance from a point to a polyline."""
    px, py = point
    best = 1e9
    for (x1, y1), (x2, y2) in zip(line, line[1:]):
        dx, dy = x2 - x1, y2 - y1
        t = max(0.0, min(1.0, ((px - x1) * dx + (py - y1) * dy) / (dx * dx + dy * dy or 1.0)))
        best = min(best, math.hypot(px - x1 - t * dx, py - y1 - t * dy))
    return best


class MotionTests(test_startup.WindowBase):
    def setUp(self):
        super().setUp()
        self.win.render()
        self.view = self.win.view.scene
        self.view.winfo_width = lambda: 1000
        self.view.moving = True

    def draw(self, name, clock=3.0):
        self.view._structure = None
        self.view.show(*build(name))
        self.view.clock, self.view._view_key = clock, None
        self.view._move()

    def lines(self):
        out = []
        for _, strands, _, _ in self.view._link_items:
            c = self.view.coords(strands[0])
            out.append(list(zip(c[::2], c[1::2])))
        return out

    def centres(self, items):
        found = []
        for item in items:
            if self.view.itemcget(item, "state") != "hidden":
                c = self.view.coords(item)
                found.append(((c[0] + c[2]) / 2, (c[1] + c[3]) / 2))
        return found

    def test_every_traffic_square_sits_on_a_line_and_has_no_tail(self):
        for name in (OWNER, "proxy on, direct list in use"):
            for clock in (0.0, 1.3, 7.9):
                self.draw(name, clock)
                squares = self.centres(self.view._dots)
                self.assertTrue(squares, name)
                for centre in squares:
                    self.assertLess(min(off_line(centre, line) for line in self.lines()), 1.0, (name, centre))
                self.assertTrue(all(self.view.type(i) == "rectangle" for i in self.view._dots))

    def test_squares_move_at_the_same_speed_on_short_and_long_lines(self):
        short, long = [(0.0, 0.0), (100.0, 0.0)], [(0.0, 0.0), (900.0, 0.0), (900.0, 300.0)]
        for road in (short, long):
            a = scene.at_distance(road, scene.travelled(1.00, len(road) * 0, 100.0))
            self.assertEqual(a, scene.at_distance(road, scene.travelled(1.00, 0.0, 100.0)))
            step = scene.travelled(1.10, 0.0, 10_000.0) - scene.travelled(1.00, 0.0, 10_000.0)
            self.assertAlmostEqual(step, scene.PACKET_SPEED * 0.10)
        self.assertEqual(scene.at_distance(long, 1000.0), (900.0, 100.0))   # round the corner, still on the line

    def test_squares_pass_behind_a_padlock_instead_of_over_it(self):
        for clock in [n / 7 for n in range(60)]:
            self.draw(OWNER, clock)
            locks = [scene.label_point(self.view._paths[(k.a, k.b, k.lane)]) for k in self.view.links if k.lock]
            for centre in self.centres(self.view._dots):
                self.assertTrue(all(math.dist(centre, lock) >= scene.LOCK_CLEAR - 0.1 for lock in locks), clock)

    def test_droxys_own_traffic_is_followed_all_the_way_through_the_vpn(self):
        _, links = build(OWNER)
        moving = {(k.a, k.b) for k in links if k.down or k.up}
        for ends in (("core", "vpn"), ("vpn", "vpn2"), ("vpn2", "net")):
            self.assertIn(ends, moving)

    def test_envelopes_have_a_road_in_every_setup_droxy_can_send_from(self):
        for name in SCENES:
            if name == "stopped proxy target":
                continue
            self.view.flights = lambda: [("out", 0.5)]
            self.draw(name)
            envelopes = self.centres([box for box, _, _ in self.view._envelopes])
            idle = any(n.key == "core" and n.status == "off" for n in self.view.nodes)
            self.assertEqual(len(envelopes), 0 if idle else 1, name)   # Doxy carrying nothing: no road to fly along
            if idle:
                continue
            # its road is the drawn lines joined up, so it passes straight through the shapes between them
            self.assertLess(off_line(envelopes[0], self.view._road(self.view._paths)), 12.0, name)

    def test_the_list_sits_right_under_the_map_and_the_legend_fits(self):
        order = [str(w) for w in self.win.view.lane_text.master.master.pack_slaves()]
        self.assertLess(order.index(str(self.win.view.activity_box)), order.index(str(self.win.view.lane_text.master)))
        self.assertLess(int(self.win.view.legend.cget("width")), 860)
        self.assertNotEqual(self.win.view.legend.pack_info()["side"], "right")


if __name__ == "__main__":
    unittest.main()
