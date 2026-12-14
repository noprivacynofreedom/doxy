"""The map follows Doxy's TUN service: Auto draws TUN while the service runs, never otherwise, and only claims
what its state proves."""
import sys
import unittest

from proxy_gui import layouts, exposure
from tests import test_home, test_map_layout
from tests.test_layouts import live_state

STATES = ("on", "starting", "route-down", "core-down", "error", "unknown")


def tun(state, route="HOME-WARP", detail=""):
    return {"state": state, "detail": detail, "route": route, "age": 0.5}


def scene(state, hops=("HOME-WARP",)):
    found = exposure.link_tags(exposure.Facts(running=True, direct=False, ssh_leg=True, warp="on"))
    return layouts.tun_live(tun(state), list(hops), found)


class LayoutChoiceTests(unittest.TestCase):
    def test_auto_draws_tun_for_every_active_state_and_nothing_else(self):
        for state in STATES:
            self.assertEqual(layouts.current(True, True, state), "tun", state)
        for state in ("off", "not-installed", "stopping", ""):
            self.assertEqual(layouts.current(True, False, state), "proxy", state)
        self.assertEqual(layouts.shown("auto", "tun"), ("tun", False))
        self.assertEqual(layouts.shown("tun", "tun"), ("tun", False))    # not a preview while it is the real setup
        self.assertEqual(layouts.shown("tun", "proxy"), ("tun", True))

    def test_a_long_route_is_not_turned_into_a_chain_layout(self):
        self.assertEqual(layouts.for_route("tun", 5), "tun")


class TunSceneTests(unittest.TestCase):
    def test_on_is_green_end_to_end_with_honest_words(self):
        nodes, links = scene("on")
        self.assertEqual([n.title for n in nodes], ["All programs", "TUN adapter", "Doxy TUN", "HOME-WARP", "Internet"])
        self.assertEqual({k.status for k in links}, {"ok"})
        self.assertEqual(links[0].tag.split("\n")[0], "ALL CAPTURED")
        self.assertTrue(all(k.down == 0 and k.up == 0 for k in links), "no traffic numbers are invented")
        self.assertEqual(nodes[1].note, "no live numbers")

    def test_numbers_appear_only_from_the_services_own_counters(self):
        found = exposure.link_tags(exposure.Facts(running=True, direct=False, ssh_leg=True, warp="on"))
        counted = dict(tun("on"), down_rate=2_500_000.0, up_rate=12_000.0, active=17)
        nodes, links = layouts.tun_live(counted, ["HOME-WARP"], found)
        self.assertEqual(nodes[1].note, "17 open · 2.5 MB/s down · 12.0 KB/s up")
        self.assertTrue(all((k.down, k.up, k.count) == (2_500_000.0, 12_000.0, 17) for k in links))
        nodes, links = layouts.tun_live(dict(counted, state="route-down"), ["HOME-WARP"], found)
        self.assertTrue(all(k.down == 0 and k.count == 0 for k in links), "nothing flows while the route is down")
        idle, _ = layouts.tun_live(dict(tun("on"), down_rate=0.0, up_rate=0.0, active=0), ["HOME-WARP"], found)
        self.assertEqual(idle[1].note, "0 open · 0 B/s down · 0 B/s up")

    def test_the_route_down_shows_where_it_stops(self):
        nodes, links = scene("route-down")
        self.assertEqual([k.status for k in links], ["ok", "ok", "bad", "off"][:len(links)])
        self.assertIn("blocked, not leaked", links[2].tag)

    def test_a_dead_core_or_a_problem_says_everything_is_blocked(self):
        for state in ("core-down", "error", "unknown"):
            _, links = scene(state)
            self.assertEqual(links[0].status, "bad", state)
            self.assertIn("blocked", links[0].tag, state)
            self.assertEqual({k.status for k in links[1:]}, {"off"}, state)

    def test_starting_proves_nothing(self):
        _, links = scene("starting")
        self.assertEqual({k.status for k in links}, {"unknown"})

    def test_a_chain_of_servers_keeps_its_order(self):
        nodes, links = scene("on", ("HOME-DIRECT", "HOME-WARP"))
        self.assertEqual([n.title for n in nodes][3:5], ["HOME-DIRECT", "HOME-WARP"])
        self.assertEqual(len(links), 5)


def with_addresses(state, hops=("HOME-WARP",)):
    from proxy_gui import addresses
    nodes, links = scene(state, hops)
    found = addresses.address_map(pc="192.168.100.200", core_port=7897,
                                  hops=[("127.0.0.1", "1082", "192.168.100.100")] * len(hops), exit_ip="255.255.255.255")
    return addresses.apply(nodes, found), links


@unittest.skipUnless(sys.platform == "win32", "TUN mode is Windows only")
class TunFitsTests(test_map_layout.LayoutTests):
    scenes = {f"tun {state}": (lambda s=state: scene(s)) for state in STATES}
    scenes["tun chain"] = lambda: scene("on", ("HOME-DIRECT", "HOME-WARP"))
    scenes["tun with addresses"] = lambda: with_addresses("on")
    scenes["tun chain with addresses"] = lambda: with_addresses("on", ("HOME-DIRECT", "HOME-WARP"))


class TunWindowTests(test_home.DashboardTests):
    def test_the_map_draws_tun_when_the_service_is_on(self):
        self.snapshot()
        self.tun_state.update(state="on", route="HOME-WARP")
        self.win.view.refresh()
        self.assertEqual(self.win.view.tun_sw.cget("text"), "ON")
        self.assertEqual(self.win.view.preview_note.cget("text"), "")
        self.win.view._draw_scene()
        by = {n.key: n for n in self.win.view.scene.nodes}
        self.assertEqual((by["core"].status, by["core"].value), ("ok", "TUN on"))

    def test_off_goes_back_to_the_normal_map(self):
        self.snapshot()
        self.tun_state.update(state="on", route="HOME-WARP")
        self.win.view.refresh()
        self.tun_state.update(state="off")
        self.win.proxy_state = (False, "")
        self.win.map_grey = False      # unused stops hidden
        self.win.view.refresh()
        self.win.view._draw_scene()
        by = {n.key: n for n in self.win.view.scene.nodes}
        self.assertNotIn("core", by)       # Doxy is off, so it is not on the live map
        self.assertEqual(self.win.view.tun_sw.state, "off")


if __name__ == "__main__":
    unittest.main()
