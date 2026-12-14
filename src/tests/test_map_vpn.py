"""The lower lanes: nothing is drawn that is not in use, and the VPN appears only while it is connected."""
import unittest

from proxy_gui import exposure, home, scene, vpn, vpnview
from proxy_gui.system import OS
from tests import test_startup

PROXIES = {"ROUTE": {"type": "Selector", "now": "HOME-WARP", "all": ["HOME-WARP"]}}


def state(lanes=None, **kw):
    live = home.LiveState()
    live.proxies, live.updated = PROXIES, 1.0
    live.meter.lanes = lanes or {}
    nodes, links = scene.build_state(True, live, kw.pop("hops", ["HOME-WARP"]), **kw)
    return {n.key: n for n in nodes}, {(k.a, k.b): k for k in links}


class DirectLaneTests(unittest.TestCase):
    def test_nothing_skipping_the_route_means_no_lower_line(self):
        _, links = state()
        self.assertNotIn(("core", "net"), links)

    def test_a_used_direct_lane_says_how_many_and_what_it_means(self):
        _, links = state({"direct": (900.0, 0.0, 3)})
        self.assertEqual(links[("core", "net")].tag, "3 SKIPPING YOUR ROUTE\nprovider can see which sites")

    def test_it_stays_a_moment_after_use_so_it_does_not_flicker(self):
        _, links = state(recent_direct=True)
        self.assertEqual(links[("core", "net")].tag, "DIRECT LIST JUST USED\nit skipped your route")

    def test_skip_route_mode_always_shows_how_droxy_gets_out(self):
        _, links = state(hops=[])
        self.assertEqual(links[("core", "net")].tag, "SKIP ROUTE\nDoxy goes straight out")


class VpnShapeTests(unittest.TestCase):
    def test_no_vpn_shape_or_line_while_it_is_not_connected(self):
        for path in ("droxy", "normal", "other", "broken"):
            nodes, links = state(pc_path=path)
            self.assertNotIn("vpn", nodes, path)
            self.assertFalse([k for k in links if "vpn" in k], path)

    def test_proxy_off_this_pc_goes_through_the_vpn_not_straight_out(self):
        nodes, links = state(pc_path="normal", vpn=True)
        self.assertEqual((nodes["vpn"].kind, nodes["vpn"].title, nodes["vpn"].value), ("vpn", "VPN", "connected"))
        self.assertNotIn(("pc", "net"), links)
        self.assertEqual(links[("pc", "vpn")].tag, f"YOUR PC IS USING THE VPN\n{OS} proxy is off")
        self.assertEqual(links[("vpn", "net")].tag, "VPN TUNNEL\nsites see the VPN's address")
        self.assertEqual({links[("pc", "vpn")].status, links[("vpn", "net")].status}, {"vpn"})   # never "tested" green

    def test_proxy_on_other_apps_use_the_vpn_and_direct_traffic_joins_it(self):
        _, links = state({"direct": (900.0, 0.0, 2)}, pc_path="droxy", vpn=True)
        self.assertEqual(links[("pc", "vpn")].tag, "OTHER APPS USE THE VPN\nunless set to skip it")
        self.assertEqual(links[("vpn", "net")].tag, "VPN TUNNEL\n+2 skipping your route")
        self.assertEqual(links[("core", "vpn")].count, 2)
        self.assertNotIn(("core", "net"), links)
        self.assertIn(("core", "hop0"), links)     # the route through Doxy is still there, outside the VPN

    def test_a_stopped_droxy_stays_red_with_the_vpn_on(self):
        _, links = state(pc_path="broken", vpn=True)
        self.assertEqual(links[("pc", "vpn")].status, "bad")
        self.assertIn("STOPPED DOXY", links[("pc", "vpn")].tag)

    def test_every_new_line_of_words_is_short_enough(self):
        for path in ("droxy", "normal", "other", "broken"):
            _, links = state({"direct": (1.0, 1.0, 12)}, pc_path=path, vpn=True)
            for link in links.values():
                self.assertTrue(all(len(line) <= 32 for line in link.tag.split("\n")), link.tag)

    def test_the_vpn_sits_below_the_row_and_does_not_move_it(self):
        row = [scene.Node(k, k, k, "", "ok") for k in ("pc", "core", "net")]
        with_vpn = row + [scene.Node("vpn", "vpn", "VPN", "connected", "ok")]
        plain, extra = scene.positions(row), scene.positions(with_vpn)
        self.assertEqual({k: extra[k] for k in plain}, plain)
        self.assertLess(extra["vpn"][1], -1.5)
        points, edges = scene.shape("vpn")
        self.assertTrue(points and all(a < len(points) and b < len(points) for a, b in edges))
        for a, b in (("pc", "vpn"), ("vpn", "net")):
            path = scene.lane_path(scene.Link(a, b, "vpn", "vpn"), extra)
            self.assertAlmostEqual(min(y for _, y, _ in path), extra["vpn"][1], places=2)


class MultihopTests(unittest.TestCase):
    COUNTRIES = vpn.parse_relays(
        "Aland (aa)\n\tOne (one) @ 1.0, 2.0\n\t\taa-one-wg-001 (203.0.113.5, ::1) - hosted by X\n"
        "Bland (bb)\n\tTwo (two) @ 1.0, 2.0\n\t\tbb-two-wg-002 (198.51.100.9, ::2) - hosted by Y\n")

    def hops(self, relay, multihop):
        return vpn.hops({"relay": relay, "multihop": multihop, "countries": self.COUNTRIES})

    def test_one_server(self):
        self.assertEqual(self.hops("aa-one-wg-001", "off"), [("aa-one-wg-001", "203.0.113.5")])

    def test_multihop_is_listed_entry_first_then_exit(self):
        self.assertEqual(self.hops("bb-two-wg-002 via aa-one-wg-001", "on"),
                         [("aa-one-wg-001", "203.0.113.5"), ("bb-two-wg-002", "198.51.100.9")])

    def test_an_unreported_entry_is_not_made_up(self):
        self.assertEqual(self.hops("bb-two-wg-002", "on"), [("", ""), ("bb-two-wg-002", "198.51.100.9")])

    def test_nothing_reported_means_no_servers(self):
        self.assertEqual(self.hops("", "off"), [])

    def test_two_linked_shields(self):
        nodes, links = state(pc_path="normal", vpn=[("VPN entry", "a"), ("VPN exit", "b")])
        self.assertEqual([nodes["vpn"].title, nodes["vpn2"].title], ["VPN entry", "VPN exit"])
        for ends in (("pc", "vpn"), ("vpn", "vpn2"), ("vpn2", "net")):
            self.assertIn(ends, links)
        self.assertEqual(links[("vpn", "vpn2")].tag, "MULTIHOP\nentry passes to exit")
        row = [scene.Node(k, k, k, "", "ok") for k in ("pc", "core", "net")]
        where = scene.positions(row + [nodes["vpn"], nodes["vpn2"]])
        self.assertLess(where["vpn"][0], where["vpn2"][0])


class PadlockTests(unittest.TestCase):
    def locks(self, lanes=None, **evidence):
        kw = {k: evidence.pop(k) for k in ("pc_path", "vpn") if k in evidence}
        facts = dict(running=True, direct=False, ssh_leg=True, warp="on")
        facts.update(evidence)
        _, links = state(lanes, tags=exposure.link_tags(exposure.Facts(**facts)), **kw)
        return {ends: link.lock for ends, link in links.items()}

    def test_proven_steps_are_locked(self):
        found = self.locks()
        self.assertEqual((found[("core", "hop0")], found[("hop0", "net")]), ("locked", "locked"))
        self.assertEqual(found[("pc", "core")], "local")   # inside this PC: its own mark, no padlock claim

    def test_no_evidence_is_never_a_closed_lock(self):
        found = self.locks(ssh_leg=False, warp="")
        self.assertEqual((found[("core", "hop0")], found[("hop0", "net")]), ("unknown", "unknown"))

    def test_warp_off_is_an_open_lock(self):
        self.assertEqual(self.locks(warp="off")[("hop0", "net")], "open")

    def test_unencrypted_traffic_opens_the_exit_lock_even_with_warp_on(self):
        found = self.locks(plain_proxy=2)
        self.assertEqual((found[("core", "hop0")], found[("hop0", "net")]), ("locked", "plain"))

    def test_going_round_droxy_is_open_and_an_unused_path_has_no_lock(self):
        found = self.locks(pc_path="normal")
        self.assertEqual(found[("pc", "net")], "open")
        self.assertEqual((found[("core", "hop0")], found[("hop0", "net")]), ("", ""))

    def test_the_vpn_is_locked_up_to_its_exit_and_open_after_it(self):
        found = self.locks(pc_path="normal", vpn=[("VPN entry", ""), ("VPN exit", "")])
        self.assertEqual((found[("pc", "vpn")], found[("vpn", "vpn2")], found[("vpn2", "net")]),
                         ("locked", "locked", "open"))

    def test_a_chain_step_nothing_proves_is_unknown(self):
        _, links = state(hops=["One", "Two"], tags=exposure.link_tags(exposure.Facts(
            running=True, direct=False, ssh_leg=True, warp="on")))
        self.assertEqual(links[("hop0", "hop1")].lock, "unknown")


class PadlockDrawingTests(test_startup.WindowBase):
    def test_an_open_lock_hangs_by_one_side(self):
        self.win.render()
        view = self.win.view.scene
        closed, opened = view._lock_points(100, 100, "locked"), view._lock_points(100, 100, "open")
        body_top = closed["body"][1]
        self.assertEqual((closed["shackle"][1], closed["shackle"][-1]), (body_top, body_top))
        self.assertEqual(opened["shackle"][1], body_top)
        self.assertLess(opened["shackle"][-1], body_top)   # the other end is lifted clear


class VpnOnTheMapTests(test_startup.WindowBase):
    RELAY = "bb-two-wg-002 via aa-one-wg-001"

    def setUp(self):
        super().setUp()
        self.win.data["mullvad"] = "connected"
        self.win.extra["vpn"] = {"status": "connected", "relay": self.RELAY, "multihop": "on",
                                 "countries": MultihopTests.COUNTRIES}
        self.win.render()

    def values(self):
        self.win.view._draw_scene()
        return {n.key: n.value for n in self.win.view.scene.nodes}

    def test_addresses_are_hidden_until_the_eye_on_the_map_is_clicked(self):
        self.assertEqual(self.values()["vpn1"], "location hidden")   # no server names until the eye is clicked
        self.assertTrue(self.win.view.scene.find_withtag("eye"))
        self.win.view.scene.on_eye()
        self.assertEqual(self.values()["vpn"], "multihop")
        self.assertEqual((self.values()["vpn1"], self.values()["vpn2"]), ("aa-one-wg-001", "bb-two-wg-002"))
        self.win.show_tab("connections")
        self.win.show_tab("home")
        self.assertEqual(self.values()["vpn"], "multihop")

    def test_the_vpn_leaves_the_map_when_it_disconnects(self):
        self.win.map_grey = False      # unused stops hidden
        self.win.data["mullvad"] = "disconnected"
        self.assertNotIn("vpn", self.values())
        self.win.map_grey = True       # unused stops grey: still there, but disconnected
        self.win.view.refresh()
        self.assertEqual(self.values()["vpn"], "disconnected")
        self.assertFalse(self.win.view.scene.find_withtag("eye"))


if __name__ == "__main__":
    unittest.main()
