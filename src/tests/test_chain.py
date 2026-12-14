"""Chain layout and machine icons: the picture follows the saved chain, claims only what is proven, and fits."""
import json
import unittest

from proxy_gui import exposure, layouts, routing, scene
from tests import test_home, test_map_layout
from tests.test_layouts import live_state
from tests.test_routing import setup_with

SERVERS = [{"name": "HOME-DIRECT", "type": "socks5", "server": "127.0.0.1", "port": 1080, "icon": "homerelay"},
           {"name": "Office box", "type": "socks5", "server": "192.0.2.10", "port": 1081, "icon": "rdp"},
           {"name": "Web proxy", "type": "http", "server": "192.0.2.20", "port": 3128, "icon": "server"},
           {"name": "WARP", "type": "socks5", "server": "127.0.0.1", "port": 1082, "icon": "cloud"},
           {"name": "Plain", "type": "socks5", "server": "192.0.2.30", "port": 1083}]


def setup(hops):
    return {"servers": SERVERS, "chains": [{"name": "Long", "hops": hops}], "active": "Long", "direct_rules": []}


def chain(count, **tags):
    hops = [s["name"] for s in SERVERS][:count]
    found = exposure.link_tags(exposure.Facts(running=True, direct=False, ssh_leg=True, warp="on"))
    state = live_state()
    state.sites = {"a": {"ok": True}}
    return layouts.chain(True, state, hops, tags.get("tags", found), layouts.machines(setup(hops), hops))


class SavingTests(unittest.TestCase):
    def test_a_machine_choice_is_saved_but_never_reaches_the_core(self):
        data = setup(["HOME-DIRECT", "Office box"])
        routing.validate(data)
        built = json.loads(routing.build_core_config(data, 7897))
        self.assertTrue(all("icon" not in proxy for proxy in built["proxies"]))

    def test_an_unknown_machine_is_refused(self):
        bad = setup(["HOME-DIRECT", "Office box"])
        bad["servers"] = [{**SERVERS[0], "icon": "toaster"}, *SERVERS[1:]]
        with self.assertRaises(ValueError):
            routing.validate(bad)


class CaptionTests(unittest.TestCase):
    def test_the_caption_says_machine_type_and_udp_truthfully(self):
        icons = layouts.machines(setup(["HOME-DIRECT", "Office box", "Web proxy"]),
                                 ["HOME-DIRECT", "Office box", "Web proxy"])
        self.assertEqual(icons, [("homerelay", "home relay device\nSOCKS5 · no UDP"),
                                 ("rdp", "Windows (RDP)\nSOCKS5 · no UDP"), ("server", "Server\nHTTP · no UDP")])
        wg = {"name": "W1", "type": "wireguard", "server": "x", "port": 1}
        data = {"servers": [wg, {**wg, "name": "W2"}, SERVERS[4]]}
        self.assertEqual([n.split(" · ")[-1] for _, n in layouts.machines(data, ["W1", "W2", "Plain"])],
                         ["UDP", "UDP", "no UDP"])
        self.assertEqual(layouts.machines(data, ["Plain", "W1"])[1][1], "WireGuard · no UDP")
        self.assertEqual(layouts.machines(data, ["nobody"]), [("", "")])

    def test_every_machine_has_its_own_shape(self):
        seen = {kind: scene.shape(kind) for kind in ("hop", "homerelay", "rdp", "server", "cloud")}
        self.assertEqual(len({repr(value) for value in seen.values()}), 5)
        for points, edges in seen.values():
            self.assertTrue(all(a < len(points) and b < len(points) for a, b in edges))


class ChainLayoutTests(unittest.TestCase):
    def test_the_chain_is_drawn_in_order_with_numbered_steps(self):
        nodes, links, steps = chain(3)
        self.assertEqual([n.title for n in nodes], ["This PC", "Doxy", "HOME-DIRECT", "Office box", "Web proxy",
                                                     "Internet"])
        self.assertEqual([n.icon for n in nodes[2:5]], ["homerelay", "rdp", "server"])
        self.assertEqual([k.tag.split("\n")[0] for k in links], [f"STEP {n}" for n in range(1, 6)])
        self.assertTrue(all(len(line) <= 14 for k in links for line in k.tag.split("\n")))
        self.assertEqual([k.tag.split("\n")[1] for k in links],
                         ["stays on PC", "encrypted", "not proven", "not proven", "encrypted"])
        self.assertEqual(len(steps), 5)
        self.assertTrue(steps[0].startswith("1  This PC → Doxy: stays on this pc"))
        self.assertIn("Office box → Web proxy: not proven", steps[3])

    def test_without_evidence_no_step_between_servers_is_ever_locked(self):
        _, links, _ = chain(5, tags={})
        self.assertEqual({k.lock for k in links[1:]}, {"unknown"})

    def test_long_chains_wrap_and_short_ones_do_not(self):
        for count, rows in ((2, 1), (3, 2), (4, 2), (5, 2)):
            nodes, links, _ = chain(count)
            self.assertEqual(len({n.line for n in nodes}), rows, count)
            where = scene.positions(nodes, 1.0)
            self.assertEqual(len({y for _, y, _ in where.values()}), rows, count)
        nodes, links, _ = chain(5)
        self.assertEqual(sum(k.lane == "wrap" for k in links), 1)

    def test_auto_uses_it_from_three_servers(self):
        self.assertEqual([layouts.for_route("proxy", n) for n in (1, 2, 3, 5)], ["proxy", "proxy", "chain", "chain"])
        self.assertEqual(layouts.for_route("vpn", 4), "vpn")


class ChainFitsTests(test_map_layout.LayoutTests):
    scenes = {**{f"chain of {n}": (lambda n=n: chain(n)[:2]) for n in (2, 3, 4, 5)},
              **{f"chain preview of {n}": (lambda n=n: layouts.preview("chain", [s["name"] for s in SERVERS][:n]))
                 for n in (2, 3, 5)}}


class ChainWindowTests(test_home.DashboardTests):
    def test_the_server_box_offers_the_machine_choice(self):
        self.assertIn("Windows PC (Remote Desktop)", routing.MACHINES.values())


if __name__ == "__main__":
    unittest.main()
