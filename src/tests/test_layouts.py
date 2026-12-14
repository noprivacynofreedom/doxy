"""A layout per setup. Auto follows what is detected; anything else is clearly a preview with no claims."""
import itertools
import unittest
from unittest import mock

from proxy_gui import layouts, scene
from tests import test_home, test_map_layout
from tests.test_map_layout import SERVERS, WIDTHS


def live_state(lanes=None):
    live = test_map_layout.home.LiveState()
    live.proxies = {"ROUTE": {"type": "Selector", "now": "HOME-WARP", "all": ["HOME-WARP"]}}
    live.updated = 1.0
    live.meter.lanes = lanes or {}
    return live


def made(layout, hops=("HOME-WARP",), lanes=None, vpn=False, pc_path="normal", droxy_in_use=False):
    nodes, links = layouts.live(layout, True, live_state(lanes), list(hops), {}, pc_path=pc_path, vpn=vpn,
                                droxy_in_use=droxy_in_use)
    return [n.key for n in nodes], {(k.a, k.b): k for k in links}, nodes


class DetectTests(unittest.TestCase):
    def test_auto_follows_the_two_real_switches(self):
        for proxy, vpn, wanted in ((True, True, "both"), (True, False, "proxy"), (False, True, "vpn"),
                                   (False, False, "off")):
            self.assertEqual(layouts.current(proxy, vpn), wanted)

    def test_only_a_view_that_is_not_current_is_a_preview_and_tun_always_is(self):
        self.assertEqual(layouts.shown("auto", "both"), ("both", False))
        self.assertEqual(layouts.shown("vpn", "vpn"), ("vpn", False))
        self.assertEqual(layouts.shown("off", "vpn"), ("off", True))
        for now in ("both", "proxy", "vpn", "off"):
            self.assertEqual(layouts.shown("tun", now), ("tun", True))


class OrderTests(unittest.TestCase):
    def test_off_is_just_this_pc_to_the_internet(self):
        keys, links, _ = made("off")
        self.assertEqual((keys, list(links)), (["pc", "net"], [("pc", "net")]))
        line = links[("pc", "net")]
        self.assertEqual((line.row, line.lock, line.tag), (True, "open", "WINDOWS PROXY IS OFF\nyour PC connects normally"))
        _, links, _ = made("off", pc_path="other")
        self.assertIn("ANOTHER PROXY", links[("pc", "net")].tag)

    def test_vpn_only_puts_the_vpn_in_the_row(self):
        keys, links, nodes = made("vpn", vpn=SERVERS)
        self.assertEqual(keys, ["pc", "vpn", "vpn2", "net"])
        self.assertEqual(list(links), [("pc", "vpn"), ("vpn", "vpn2"), ("vpn2", "net")])
        self.assertTrue(all(k.row and k.status == "vpn" for k in links.values()))
        self.assertEqual([links[e].lock for e in links], ["locked", "locked", "open"])
        where = scene.positions(nodes, 1.0)
        self.assertEqual({y for _, y, _ in where.values()}, {0.0})
        keys, _, _ = made("vpn", vpn=True)
        self.assertEqual(keys, ["pc", "vpn", "net"])

    def test_droxy_comes_back_into_view_while_something_uses_it(self):
        for layout, vpn in (("off", False), ("vpn", True)):
            self.assertNotIn("core", made(layout, vpn=vpn)[0])
            self.assertIn("core", made(layout, vpn=vpn, droxy_in_use=True)[0])
            self.assertIn("core", made(layout, vpn=vpn, lanes={"proxy": (1.0, 1.0, 2)})[0])

    def test_tun_shows_the_planned_order(self):
        nodes, links = layouts.preview("tun", ["HOME-WARP"], vpn_hops=1)
        self.assertEqual([n.key for n in nodes], ["pc", "tun", "core", "hop0", "net"])
        self.assertEqual(nodes[0].title, "All apps")
        self.assertIn("BLOCKS THE REST", " ".join(k.tag for k in links))

    def test_a_preview_makes_no_claim_about_now(self):
        for key in layouts.VIEWS:
            if key == "auto":
                continue
            for hops, vpn_hops in (([], 1), (["HOME-WARP"], 2)):
                nodes, links = layouts.preview(key, hops, vpn_hops)
                self.assertEqual({(k.status, k.lock, k.down, k.up, k.count) for k in links},
                                 {("unknown", "", 0.0, 0.0, 0)}, key)
                self.assertEqual({n.value for n in nodes}, {""}, key)
                self.assertTrue(all(n.status == "unknown" and not n.eye for n in nodes), key)


class ColourTests(unittest.TestCase):
    def test_a_connected_vpn_line_is_green_like_other_working_lines(self):
        self.assertEqual(scene.line_look("vpn"), (scene.MAP_OK, None))

    def test_the_step_inside_this_pc_has_its_own_mark_and_colour_not_a_padlock(self):
        nodes, links = scene.build_state(True, live_state(), ["HOME-WARP"], {})
        first = next(k for k in links if (k.a, k.b) == ("pc", "core"))
        self.assertEqual((first.lock, first.tag_state), ("local", "local"))
        self.assertTrue(first.tag.startswith("STAYS ON THIS PC\n"))
        self.assertNotIn(scene.TAG_COLOUR["local"], (scene.MAP_OK, scene.MAP_WARN, scene.MAP_BAD))


class ViewWindowTests(test_home.DashboardTests):
    def setup_state(self, proxy, vpn):
        ours = f"127.0.0.1:{self.win.cfg.clash_mixed_port}"
        self.snapshot()
        self.win.proxy_state, self.win.data["mullvad"] = ((True, ours) if proxy else (False, "")), vpn
        self.win.live.meter.lanes = {}
        self.win.view.refresh()

    def keys(self):
        return [n.key for n in self.win.view.scene.nodes]


class EveryViewFitsTests(test_map_layout.LayoutTests):
    """The same no-cut-off, no-overlap and inside-the-picture checks, over every new layout."""
    scenes = {
        "live off": lambda: layouts.live("off", True, live_state(), ["HOME-WARP"], {}, pc_path="normal"),
        "live off, other proxy": lambda: layouts.live("off", True, live_state(), [], {}, pc_path="other"),
        "live vpn only": lambda: layouts.live("vpn", True, live_state(), [], {}, pc_path="normal", vpn=True),
        "live vpn only, multihop shown": lambda: layouts.live("vpn", True, live_state(), [], {}, pc_path="normal",
                                                              vpn=SERVERS, eye="shown"),
        **{f"preview {key}, {len(hops)} hop(s), {servers} server(s)":
           (lambda k=key, h=hops, s=servers: layouts.preview(k, h, s))
           for key in ("both", "proxy", "vpn", "off", "tun") for hops in ([], ["HOME-WARP"]) for servers in (1, 2)},
    }


if __name__ == "__main__":
    unittest.main()
