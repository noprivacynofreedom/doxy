import unittest

from proxy_gui import mapcard
from proxy_gui.scene import Link, Node

NODES = [Node("pc", "pc", "This PC", "", "ok"), Node("hop0", "hop", "P1 wireguard", "12 ms", "ok"),
         Node("hop1", "hop", "EXIT_RELAY", "", "ok"), Node("net", "net", "Internet", "3/3 test sites", "ok")]


def links(first="locked", second="locked", third="open"):
    return [Link("pc", "hop0", "proxy", "ok", 1000, 200, 3, tag="WIREGUARD\nprovider sees noise", lock=first),
            Link("hop0", "hop1", "proxy", "ok", lock=second, tag="SHADOWSOCKS"),
            Link("hop1", "net", "proxy", "ok", lock=third, tag="EXIT\nsites see the relay")]


class CardTests(unittest.TestCase):
    def test_hop_sealed_both_sides_still_says_it_opens_one_layer(self):
        header, level, rows = mapcard.rows("hop0", NODES, links())
        self.assertEqual(header, "02 // HEALTH")
        self.assertEqual(level, "warn")
        self.assertIn("opens one layer", dict((r[0], r[1]) for r in rows)["e2e"])

    def test_open_or_plain_side_is_a_hole(self):
        _, level, rows = mapcard.rows("hop0", NODES, links(second="open"))
        self.assertEqual(level, "bad")
        values = dict((r[0], r[1]) for r in rows)
        self.assertIn("HOLE", values["e2e"])
        self.assertIn("CAN BE SEEN", values["exit"])
        _, level, rows = mapcard.rows("hop0", NODES, links(second="plain"))
        self.assertIn("unencrypted", dict((r[0], r[1]) for r in rows)["e2e"])

    def test_the_exit_to_the_internet_is_not_a_leak(self):
        vpn_nodes = NODES[:2] + [Node("hop1", "vpn", "VPN", "", "ok")] + NODES[3:]
        _, level, rows = mapcard.rows("hop1", vpn_nodes, links())
        self.assertEqual(level, "ok")
        self.assertIn("normal exit", dict((r[0], r[1]) for r in rows)["exit"])
        self.assertEqual(mapcard.leak_nodes(vpn_nodes, links()), [])
        _, level, _ = mapcard.rows("hop1", NODES, links())      # a proxy exit sees the sites: a warning, not a leak
        self.assertEqual(level, "warn")
        _, level, _ = mapcard.rows("hop1", vpn_nodes, links(second="open"))   # readable on the way in: a hole
        self.assertEqual(level, "bad")

    def test_server_names_and_values_are_hidden_until_revealed(self):
        _, _, rows = mapcard.rows("hop0", NODES, links())
        name = next(r for r in rows if r[0] == "name")
        self.assertTrue(name[2])
        self.assertEqual(mapcard.shown_value(name[1], name[2], revealed=False), "•••••• hidden")
        self.assertEqual(mapcard.shown_value(name[1], name[2], revealed=True), "P1 wireguard")
        entry = next(r for r in rows if r[0] == "entry")
        self.assertFalse(entry[2])          # how it is protected is never hidden

    def test_locked_down_only_when_every_step_is_encrypted(self):
        self.assertFalse(mapcard.sealed_chain(NODES, links(second="open")))
        self.assertTrue(mapcard.sealed_chain(NODES, links()))       # the plain last link out to the internet is normal
        self.assertTrue(mapcard.sealed_chain(NODES, links(third="locked")))
        self.assertFalse(mapcard.sealed_chain(NODES, links(second="unknown", third="locked")))

    def test_each_link_kind_has_its_own_colour(self):
        wg, ss, _ = links(third="locked")
        self.assertNotEqual(mapcard.flow_colour(wg), mapcard.flow_colour(ss))

    def test_lightning_changes_each_frame_but_repeats_for_a_seed(self):
        self.assertEqual(mapcard.bolt(3), mapcard.bolt(3))
        self.assertNotEqual(mapcard.bolt(3), mapcard.bolt(4))

    def test_unknown_key_gives_nothing(self):
        self.assertEqual(mapcard.rows("nope", NODES, links())[2], [])


if __name__ == "__main__":
    unittest.main()
