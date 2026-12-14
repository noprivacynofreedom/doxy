"""VPN controls: only checked, fixed commands; state parsing; no account or reset commands."""
import unittest
from pathlib import Path
from unittest import mock

from proxy_gui import editor, exposure, routemap, routing, vpn, vpnview
from tests import test_startup
from tests.test_routing import setup_with

RELAYS = """New Zealand (nz)
\tAuckland (akl) @ -36.8, 174.7\u00b0W
\t\tnz-akl-wg-301 (1.2.3.4, ::1) - hosted by X (rented)
Sweden (se)
\tGothenburg (got) @ 57.7, 11.9
\t\tse-got-wg-004 (1.2.3.5, ::2) - hosted by Y (owned)
"""
ANSWERS = {"status": "Connected\n    Relay:  nz-akl-wg-301\n    Visible location:  New Zealand, Auckland. IPv4: 1.1.1.1\n",
           "relay get": "  Location:  country nz\n  Multihop state:  enabled\n  Multihop entry:  city got, se\n",
           "relay list": RELAYS, "lan get": "Local network sharing setting: allow", "lockdown-mode get": "x: off",
           "auto-connect get": "Autoconnect: off", "tunnel get": " Quantum resistance:  on\n DAITA:  true\n",
           "dns get": "Custom DNS: no\nBlock ads: true\nBlock malware: false\n",
           "split-tunnel get": "Split tunneling state: on\nExcluded applications:\nC:\\Games\\a.exe\n"}


def fake_run(argv, **kwargs):
    return mock.Mock(returncode=0, stdout=ANSWERS.get(" ".join(argv[1:]), ""), stderr="")


class CommandTests(unittest.TestCase):
    def test_fixed_argument_lists(self):
        self.assertEqual(vpn.command("connect"), ["mullvad", "connect"])
        self.assertEqual(vpn.command("multihop", "on"), ["mullvad", "relay", "set", "multihop", "on"])
        self.assertEqual(vpn.command("exit-location", "nz", "akl"), ["mullvad", "relay", "set", "location", "nz", "akl"])
        self.assertEqual(vpn.command("entry-location", "se"), ["mullvad", "relay", "set", "entry", "location", "se"])
        self.assertEqual(vpn.command("dns-block", "ads"), ["mullvad", "dns", "set", "default", "--block-ads"])

    def test_anything_else_is_refused(self):
        for bad in (("account",), ("factory-reset",), ("lan", "off"), ("multihop", "on; calc"),
                    ("exit-location", "nz & calc"), ("exit-location", "--help"), ("dns-block", "everything"),
                    ("split-add", "C:\\x.bat"), ("split-add", "C:\\missing\\no.exe"), ("tunnel", "rotate-key")):
            with self.assertRaises(ValueError, msg=bad):
                vpn.command(*bad)

    def test_state_is_read_with_read_only_commands(self):
        asked = []
        state = vpn.read_state(lambda argv, **k: (asked.append(argv[1:]), fake_run(argv))[1])
        self.assertTrue(all(a[-1] in ("status", "get", "list") for a in asked), asked)
        self.assertEqual((state["status"], state["multihop"], state["exit"], state["entry"]),
                         ("connected", "on", ("nz", ""), ("se", "got")))
        self.assertEqual((state["lan"], state["quantum"], state["daita"], state["blockers"], state["split_apps"]),
                         ("allow", "on", "on", ["ads"], ["C:\\Games\\a.exe"]))
        self.assertEqual(state["countries"]["nz"]["cities"]["akl"]["hosts"], ["nz-akl-wg-301"])
        self.assertNotIn("1.1.1.1", state["where"])


class VpnTabTests(test_startup.WindowBase):
    def setUp(self):
        super().setUp()
        self.win.extra["vpn"] = vpn.read_state(fake_run)
        self.win.show_tab("vpn")

    def on_screen(self):
        """Every word and box value on the page."""
        found, waiting = [], [self.win.inner]
        while waiting:
            widget = waiting.pop()
            waiting += widget.winfo_children()
            if widget.winfo_class() == "TCombobox":
                found.append(f"{widget.get()} {widget.cget('values')}")
            elif widget.winfo_class() in ("Label", "Button"):
                found.append(str(widget.cget("text")))
        return "\n".join(found)

    def eyes(self):
        found, waiting = {}, [self.win.inner]
        while waiting:
            widget = waiting.pop()
            waiting += widget.winfo_children()
            if isinstance(widget, vpnview.Eye):
                found[widget.what] = widget
        return found

    SECRETS = ("nz-akl-wg-301", "New Zealand", "Auckland", "Gothenburg", "Sweden", "NZ", "SE / GOT")

    def test_locations_are_hidden_until_an_eye_is_clicked(self):
        text = self.on_screen()
        for secret in self.SECRETS:
            self.assertNotIn(secret, text)
        self.assertEqual(sorted(self.eyes()), ["relay", "route"])

    def test_each_eye_reveals_only_what_is_beside_it_and_hides_it_again(self):
        self.eyes()["relay"].toggle()
        text = self.on_screen()
        self.assertIn("nz-akl-wg-301", text)
        self.assertNotIn("Gothenburg", text)          # the route stays hidden
        self.eyes()["route"].toggle()
        self.assertIn("Gothenburg (got)", self.on_screen())
        self.eyes()["relay"].toggle()
        self.eyes()["route"].toggle()
        self.assertNotIn("nz-akl-wg-301", self.on_screen())
        self.assertNotIn("Gothenburg", self.on_screen())

    def test_leaving_the_tab_hides_them_again(self):
        self.eyes()["relay"].toggle()
        self.win.show_tab("home")
        self.win.show_tab("vpn")
        self.assertNotIn("nz-akl-wg-301", self.on_screen())

    def test_nothing_runs_without_a_yes(self):
        with mock.patch.object(vpnview.messagebox, "askokcancel", return_value=False), \
                mock.patch.object(vpnview.vpn, "run") as runner:
            vpnview.change(self.win, "disconnect")
        runner.assert_not_called()

    def test_yes_runs_exactly_that_command(self):
        with mock.patch.object(vpnview.messagebox, "askokcancel", return_value=True), \
                mock.patch.object(vpnview, "reload"), \
                mock.patch.object(vpnview.vpn, "run", return_value=(True, "")) as runner:
            vpnview.change(self.win, "multihop", "off")
            self.pump(lambda: "vpn-change" not in self.win.busy)
        runner.assert_called_once_with(["mullvad", "relay", "set", "multihop", "off"])


class RouteMapTests(unittest.TestCase):
    def test_lanes_follow_rule_order_and_count_real_connections(self):
        data = setup_with(route_rules=[{"match": "DOMAIN-SUFFIX,a.com", "via": "HOME-DIRECT"}], block_plain_http=True)
        open_now = [{"rule": "ProcessName", "chains": ["DIRECT"]},
                    {"rule": "DomainSuffix", "chains": ["HOME-DIRECT"]},
                    {"rule": "Match", "chains": ["HOME-WARP", "ROUTE"]}]
        lanes = routemap.lanes(data, open_now)
        self.assertEqual([l.key for l in lanes], ["direct", "block", "via:HOME-DIRECT", "default"])
        self.assertEqual([l.count for l in lanes], [1, 0, 1, 1])

    def test_a_chain_shows_every_hop(self):
        lanes = routemap.lanes(setup_with(active="Double"), [])
        self.assertEqual(lanes[-1].hops, ("HOME-DIRECT", "Far"))


class RouteMapClickTests(test_startup.WindowBase):
    def test_clicking_the_block_box_does_not_remove_protection_without_a_yes(self):
        routing.save(routing.setup_path(self.win.cfg), setup_with(block_plain_http=True))
        self.win.show_tab("setup")
        with mock.patch.object(editor.messagebox, "askokcancel", return_value=False):
            self.win.view.add_for("block")
        self.assertTrue(routing.load(routing.setup_path(self.win.cfg))["block_plain_http"])


class VpnExposureTests(unittest.TestCase):
    def test_vpn_covers_direct_but_never_claims_split_apps_or_the_homerelay(self):
        direct = exposure.Facts(running=True, direct=True, ssh_leg=False, warp="", mullvad=True)
        rows = {r.observer: r.cells for r in exposure.matrix(direct)}
        self.assertEqual(rows["Internet provider"][1][0], "unknown")
        via_homerelay = exposure.Facts(running=True, direct=False, ssh_leg=True, warp="on", mullvad=True)
        self.assertIn("The VPN does not cover traffic through the home relay", [f.title for f in exposure.findings(via_homerelay)])


if __name__ == "__main__":
    unittest.main()
