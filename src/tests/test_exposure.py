"""The exposure picture must never claim protection it cannot show evidence for."""
import unittest

from proxy_gui import exposure, scene
from tests import test_home


def facts(**changes):
    base = dict(running=True, direct=False, ssh_leg=True, warp="on")
    base.update(changes)
    return exposure.Facts(**base)


def cell(f, observer, column):
    row = next(r for r in exposure.matrix(f) if r.observer == observer)
    return row.cells[exposure.COLUMNS.index(column)][0]


class MatrixTests(unittest.TestCase):
    def test_unchecked_exit_is_never_called_hidden(self):
        f = facts(warp="", ssh_leg=False)
        states = {c[0] for row in exposure.matrix(f) for c in row.cells}
        self.assertNotIn("hidden", states)

    def test_warp_hides_contents_from_provider_but_cloudflare_sees_sites(self):
        self.assertEqual(cell(facts(), "Internet provider", "Page contents"), "hidden")
        self.assertEqual(cell(facts(), "Cloudflare (WARP)", "Which sites"), "seen")
        self.assertEqual(cell(facts(), "Internet provider", "Which sites"), "unknown")  # Home relay DNS not checked
        self.assertEqual(cell(facts(), "Websites", "Your home IP"), "unknown")

    def test_without_warp_provider_sees_sites_and_home_ip(self):
        f = facts(warp="off")
        self.assertEqual(cell(f, "Internet provider", "Which sites"), "seen")
        self.assertEqual(cell(f, "Websites", "Your home IP"), "seen")

    def test_plain_traffic_is_marked_readable_to_whoever_can_see_it(self):
        self.assertEqual(cell(facts(warp="off", plain_proxy=2), "Internet provider", "Page contents"), "readable")
        self.assertEqual(cell(facts(plain_proxy=2), "Cloudflare (WARP)", "Page contents"), "readable")
        self.assertEqual(cell(facts(plain_proxy=2), "Internet provider", "Page contents"), "hidden")


class FindingTests(unittest.TestCase):
    def titles(self, **changes):
        return [f.title for f in exposure.findings(facts(**changes))]

    def test_fingerprint_limit_is_always_stated(self):
        self.assertIn("Browser fingerprint and sign-ins are not hidden", self.titles())

    def test_problems_are_listed_worst_first(self):
        found = exposure.findings(facts(plain_proxy=1, system_proxy=False, unstable="1 of 5 pings failed",
                                        leaks=(("DNS", "fail", "x"),)))
        self.assertEqual(found[0].level, "readable")
        titles = [f.title for f in found]
        for expected in ("Unencrypted connections open", "Leak test failed: DNS", "Most apps can bypass Doxy",
                         "Weak or unsteady link"):
            self.assertIn(expected, titles)

    def test_nothing_is_claimed_while_stopped(self):
        self.assertEqual((exposure.matrix(facts(running=False)), exposure.findings(facts(running=False))), ([], []))

    def test_map_tags_follow_the_evidence(self):
        self.assertEqual(exposure.link_tags(facts())["first"][1], "hidden")
        self.assertEqual(exposure.link_tags(facts(ssh_leg=False, warp=""))["first"][1], "unknown")
        _, links = scene.build_state(True, __import__("proxy_gui.home").home.LiveState(), ["HOME-WARP"],
                                     exposure.link_tags(facts()))
        self.assertEqual([link.tag.split("\n")[0] for link in links],
                         ["STAYS ON THIS PC", "✓ ENCRYPTED WITH SSH", "✓ GOES THROUGH WARP"])


class ExposureWindowTests(test_home.DashboardTests):
    def test_grid_needs_ssh_evidence_and_a_warp_check(self):
        self.snapshot()
        self.assertFalse(self.win.view.grid_canvas.find_withtag("hidden"))
        self.win.data["ssh_ports"] = [self.win.cfg.warp_forward_port]
        self.win.live.ip = {"warp": "on"}
        self.win.view.refresh()
        self.assertTrue(self.win.view.grid_canvas.find_withtag("hidden"))


if __name__ == "__main__":
    unittest.main()
