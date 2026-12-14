"""Router exposure check, the kill switch on the map, and the quiet timed leak test."""
import tempfile
import unittest
from unittest import mock

from proxy_gui import exposure, home, hoptest, layouts, routercheck, tunservice
from tests import test_home, test_map_layout
from tests.test_tun_map import tun

DESCRIPTION = """<root xmlns="urn:schemas-upnp-org:device-1-0"><device><serviceList><service>
<serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType><controlURL>/ctl/IPConn</controlURL>
</service></serviceList></device></root>"""


def answer(proto="TCP", ext="3306", to="192.168.1.10", internal="3306", on="1"):
    return ('<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:GetGenericPortMappingEntryResponse '
            'xmlns:u="x"><NewExternalPort>%s</NewExternalPort><NewProtocol>%s</NewProtocol><NewInternalPort>%s</NewInternalPort>'
            '<NewInternalClient>%s</NewInternalClient><NewEnabled>%s</NewEnabled><NewPortMappingDescription>db'
            '</NewPortMappingDescription></u:GetGenericPortMappingEntryResponse></s:Body></s:Envelope>'
            % (ext, proto, internal, to, on))


class RouterParseTests(unittest.TestCase):
    def test_only_private_http_addresses_are_ever_contacted(self):
        self.assertTrue(routercheck.private_url("http://192.168.1.1:37215/rootDesc.xml"))
        for bad in ("http://8.8.8.8/x", "https://192.168.1.1/x", "http://router.example.com/x", "file:///c:/x", ""):
            self.assertFalse(routercheck.private_url(bad), bad)
        self.assertEqual(routercheck.parse_location("HTTP/1.1 200 OK\r\nLOCATION: http://8.8.8.8/d.xml\r\n"), "")
        self.assertEqual(routercheck.parse_location("HTTP/1.1 200 OK\r\nLocation: http://192.168.1.1:80/d.xml\r\n"),
                         "http://192.168.1.1:80/d.xml")

    def test_control_url_comes_from_the_wan_service_and_stays_on_the_router(self):
        url, kind = routercheck.parse_control(DESCRIPTION, "http://192.168.1.1:80/d.xml")
        self.assertEqual((url, kind), ("http://192.168.1.1:80/ctl/IPConn", "urn:schemas-upnp-org:service:WANIPConnection:1"))
        hostile = DESCRIPTION.replace("/ctl/IPConn", "http://8.8.8.8/steal")
        self.assertEqual(routercheck.parse_control(hostile, "http://192.168.1.1:80/d.xml"), ("", ""))
        self.assertEqual(routercheck.parse_control("<broken", "http://192.168.1.1/"), ("", ""))

    def test_a_mapping_is_read_and_an_error_answer_is_not(self):
        got = routercheck.parse_mapping(answer())
        self.assertEqual((got["proto"], got["external"], got["to"], got["on"]), ("TCP", "3306", "192.168.1.10", True))
        self.assertEqual(routercheck.parse_mapping("<s:Envelope xmlns:s='x'><s:Body><s:Fault/></s:Body></s:Envelope>"), {})
        self.assertEqual(routercheck.parse_mapping("not xml"), {})

    def test_reading_stops_at_the_first_error_answer(self):
        replies = [DESCRIPTION, answer(), answer(ext="25565", internal="25565"), "error"]
        seen = []

        def fetch(url, data=None, headers=None, timeout=4.0):
            seen.append(url)
            return replies.pop(0)
        entries, reason = routercheck.read_mappings(fetch=fetch, find=lambda: "http://192.168.1.1:80/d.xml")
        self.assertEqual([e["external"] for e in entries], ["3306", "25565"])
        self.assertEqual(reason, "")
        self.assertTrue(all(u.startswith("http://192.168.1.1") for u in seen))

    def test_no_answer_is_not_a_failure(self):
        entries, reason = routercheck.read_mappings(fetch=lambda *a, **k: "", find=lambda: "")
        self.assertIsNone(entries)
        self.assertEqual(routercheck.judge(entries, reason, [])[0].status, "info")


class RouterJudgeTests(unittest.TestCase):
    def entry(self, **k):
        return routercheck.parse_mapping(answer(**k))

    def test_a_forward_you_did_not_accept_fails_and_an_accepted_one_passes(self):
        e = self.entry()
        self.assertEqual(routercheck.judge([e], "", [])[0].status, "fail")
        self.assertEqual(routercheck.judge([e], "", [routercheck.key(e)])[0].status, "ok")
        self.assertEqual(routercheck.judge([], "", [])[0].status, "ok")
        off = self.entry(on="0")
        self.assertEqual(routercheck.judge([off], "", [])[0].status, "ok")      # a switched-off forward exposes nothing

    def test_the_result_says_what_it_cannot_see(self):
        self.assertIn("Firewall", routercheck.judge([], "", [])[1].title)

    def test_accepted_list_survives_a_restart(self):
        with tempfile.TemporaryDirectory() as folder:
            e = self.entry()
            routercheck.save(folder, [e])
            self.assertEqual(routercheck.load(folder), [routercheck.key(e)])
            self.assertEqual(routercheck.load(folder + "-missing"), [])


class MapTests(unittest.TestCase):
    def test_kill_switch_is_named_when_on_and_flagged_when_not_confirmed(self):
        on = layouts.tun_live(tun("on"), ["HOME-WARP"], {})[1]
        self.assertTrue(any("KILL SWITCH ON" in link.tag for link in on))
        unsure = layouts.tun_live(tun("unknown"), ["HOME-WARP"], {})[1]
        self.assertTrue(any("KILL SWITCH UNSURE" in link.tag for link in unsure))

    def test_a_router_failure_does_not_paint_the_exit_as_a_leak(self):
        facts = exposure.Facts(True, False, True, "on", leaks=(("Port forwards (UPnP)", "fail", "x"),))
        self.assertNotIn("LEAK FOUND", exposure.link_tags(facts)["exit"][0])
        facts = exposure.Facts(True, False, True, "on", leaks=(("UDP / WebRTC leak", "fail", "x"),))
        self.assertIn("LEAK FOUND", exposure.link_tags(facts)["exit"][0])

    def test_a_new_run_replaces_the_same_test_only(self):
        a, b = hoptest.Result("This PC", "UDP", "fail", "x"), hoptest.Result("This PC", "DNS", "ok", "y")
        merged = hoptest.merge([a, b], [hoptest.Result("This PC", "UDP", "ok", "fixed")])
        self.assertEqual([(r.title, r.status) for r in merged], [("DNS", "ok"), ("UDP", "ok")])


class TimerTests(test_home.DashboardTests):
    def test_the_quiet_test_runs_only_with_a_known_exit_and_not_while_playing(self):
        win = self.win
        with mock.patch.object(win, "after"), mock.patch.object(win, "_run") as run:
            win.lite, win.live.ip = False, {"ip": "203.0.113.5"}
            win._auto_leak_tick()
            self.assertEqual(run.call_count, 1)
            win.lite = True
            win._auto_leak_tick()
            win.lite, win.live.ip = False, {}
            win._auto_leak_tick()
            self.assertEqual(run.call_count, 1)

    def test_a_failed_quiet_test_reaches_the_map_facts(self):
        win = self.win
        with mock.patch.object(win, "render"):
            win.merge_hop_results([hoptest.Result("This PC", "UDP / WebRTC leak", "fail", "leaks")])
        self.assertEqual(win.hop_leaks[0][0], "UDP / WebRTC leak")


class TunDetailTests(test_home.DashboardTests):
    def test_programs_are_counted_by_internet_connections_only(self):
        from proxy_gui import perapp
        c = perapp.Conn
        conns = [c(1, "93.184.216.34", 443), c(1, "93.184.216.35", 443), c(2, "142.250.1.1", 443),
                 c(3, "192.168.1.10", 22), c(3, "127.0.0.1", 7897), c(4, "not-an-ip", 1)]
        self.assertEqual(perapp.programs_summary(conns, {1: "steam.exe", 2: "firefox.exe", 3: "ssh.exe"}),
                         [("steam.exe", 2), ("firefox.exe", 1)])

    def test_the_tun_node_says_what_it_blocks_and_who_uses_it(self):
        nodes, _ = layouts.tun_live(tun("on"), ["HOME-WARP"], {}, "", [("steam.exe", 12), ("firefox.exe", 9)])
        notes = {n.key: n.note for n in nodes}
        self.assertIn("no direct traffic", [l.tag for l in layouts.tun_live(tun("on"), ["HOME-WARP"], {})[1]][1])
        self.assertIn("steam.exe 12", notes["tun"])

    def test_the_details_button_lists_blocked_allowed_and_carried(self):
        view = self.win.view
        view._tun = {"state": "on", "route": "HOME-WARP", "tcp": 30, "udp": 0, "active": 30}
        self.win.tun_programs = [("steam.exe", 12)]
        view.tun_details()
        text = view.hop_text.cget("text")
        for word in ("Blocked", "Allowed", "30 TCP", "steam.exe (12)"):
            self.assertIn(word, text)

    def test_turning_tun_on_disconnects_the_vpn_and_off_brings_it_back(self):
        view, win = self.win.view, self.win
        win.data["mullvad"] = "connecting"
        with mock.patch.object(tunservice, "read", return_value={"state": "off", "route": "HOME-WARP"}),                 mock.patch.object(tunservice, "start", return_value=(True, "ok")),                 mock.patch.object(home.messagebox, "askyesno", return_value=True),                 mock.patch.object(home.messagebox, "showinfo"),                 mock.patch.object(win, "do_action") as act:
            view.toggle_tun()
            act.assert_not_called()                     # the VPN stays until TUN is blocking
            view._maybe_hand_over({"state": "on"})
        act.assert_called_once_with("mullvad_disconnect")
        self.assertTrue(view._restore_vpn)
        view._pending.clear()                 # TUN came on, and now goes off
        with mock.patch.object(win, "do_action") as act:
            view._maybe_restore_proxy({"state": "off"})
        act.assert_called_once_with("mullvad_connect")
        self.assertFalse(view._restore_vpn)


def one(**kw):
    base = dict(running=True, proxy_ours=False, tun={}, hops=[], vpn=False, tags={})
    base.update(kw)
    return layouts.unified(**base)


class OneMapTests(unittest.TestCase):
    def lit(self, kw):
        nodes, links = one(**kw)
        return [n.key for n in nodes if n.status != "off"], [(k.a, k.b) for k in links if k.status != "off"]

    def test_the_order_never_changes_and_only_connected_stops_are_drawn(self):
        for kw, keys in (({}, ["pc", "net"]), ({"vpn": True}, ["pc", "vpn", "net"]),
                         ({"tun": tun("on"), "hops": ["HOME-WARP"]}, ["pc", "core", "homerelay", "warp", "net"]),
                         ({"tun": tun("on"), "hops": ["HOME-WARP"], "vpn": True}, ["pc", "core", "homerelay", "warp", "vpn", "net"])):
            self.assertEqual([n.key for n in one(**kw)[0]], keys)

    def test_every_line_joins_two_neighbours_and_the_ones_it_passes_say_skipped(self):
        nodes, links = one(tun=tun("on"), hops=["HOME-WARP"], vpn=True)
        by = {(k.a, k.b): k for k in links}
        self.assertEqual(list(by), [("pc", "core"), ("core", "homerelay"), ("homerelay", "warp"), ("warp", "vpn"), ("vpn", "net")])
        self.assertEqual(by[("warp", "vpn")].tag, "SKIPPED")      # connected, but this traffic does not use the VPN

    def test_homerelay_without_warp_draws_the_homerelay_only(self):
        nodes, links = one(tun=tun("on"), hops=["HOME-DIRECT"])
        self.assertEqual([n.key for n in nodes], ["pc", "core", "homerelay", "net"])
        self.assertTrue(all(k.status == "ok" for k in links))

    def test_vpn_only_draws_this_pc_the_vpn_and_the_internet(self):
        nodes, links = one(vpn=True, running=False)
        by = {n.key: n for n in nodes}
        self.assertEqual((by["vpn"].status, by["vpn"].value), ("ok", "connected"))
        self.assertEqual([(k.a, k.b) for k in links], [("pc", "vpn"), ("vpn", "net")])

    def test_nothing_connected_is_one_unprotected_line(self):
        nodes, links = one(running=False)
        self.assertEqual([(k.a, k.b) for k in links], [("pc", "net")])
        self.assertTrue(links[0].tag.startswith("NOT PROTECTED"))

    def test_traffic_numbers_travel_on_the_lit_lines_only(self):
        counted = dict(tun("on"), down_rate=2000.0, up_rate=30.0, active=7)
        _, links = one(tun=counted, hops=["HOME-WARP"])
        self.assertTrue(all((k.down, k.up, k.count) == (2000.0, 30.0, 7) for k in links if k.status == "ok"))
        self.assertTrue(all(k.down == 0 for k in links if k.status == "off"))

    def test_a_dead_core_blocks_and_nothing_else_is_lit(self):
        nodes, links = one(tun=tun("core-down"))
        self.assertIn("NO TUNNEL", links[0].tag)
        self.assertEqual({k.status for k in links[1:]}, {"off"})

    def test_a_route_that_is_down_shows_where_it_stops(self):
        _, links = one(tun=tun("route-down"), hops=["HOME-WARP"])
        self.assertEqual({(k.a, k.b): k.status for k in links}[("core", "homerelay")], "bad")

    def test_a_chain_of_servers_and_a_multihop_vpn_are_both_drawn(self):
        nodes, links = one(tun=tun("on"), hops=["EU-1", "US-2"], vpn=[("VPN entry", "a"), ("VPN exit", "b")])
        keys = [n.key for n in nodes]
        self.assertEqual(keys, ["pc", "core", "hop0", "hop1", "vpn", "vpn1", "vpn2", "net"])
        self.assertEqual([n.title for n in nodes[2:4]], ["EU-1", "US-2"])
        self.assertEqual({k.status for k in links if (k.a, k.b) in (("core", "hop0"), ("hop0", "hop1"), ("hop1", "net"))}, {"ok"})
        self.assertEqual([n for n in nodes if n.key == "vpn"][0].value, "multihop")
        self.assertEqual([n.title for n in nodes if n.key in ("vpn1", "vpn2")], ["VPN entry", "VPN exit"])


class AdviceTests(unittest.TestCase):
    def teach(self, **kw):
        from proxy_gui import advice
        nodes, links = one(**kw)
        return advice.lessons(nodes, links, bool(kw.get("vpn")))

    def test_warp_at_the_end_says_cloudflare_sees_the_sites_and_to_route_on_through_the_vpn(self):
        found = self.teach(tun=tun("on"), hops=["HOME-WARP"])
        warp = [l for l in found if l.where.endswith("Internet") and "Cloudflare" in l.where]
        self.assertTrue(warp and "Home relay > VPN" in warp[0].fix and "Cloudflare" in warp[0].risk)

    def test_without_a_vpn_the_browser_identifier_leaks_are_taught(self):
        found = self.teach(tun=tun("on"), hops=["HOME-WARP"])
        self.assertTrue(any(l.where == "Your browser" and "WebRTC" in l.risk for l in found))
        with_vpn = self.teach(tun=tun("on"), hops=["HOME-WARP"], vpn=True)
        self.assertFalse(any(l.where == "Your browser" for l in with_vpn))

    def test_nothing_connected_says_nothing_hides_this_pc(self):
        found = self.teach(running=False)
        self.assertIn("Nothing hides this PC", found[0].risk)

    def test_a_step_that_is_not_carrying_traffic_gets_no_lesson(self):
        self.assertEqual(self.teach(tun=tun("core-down")), [])


class TopologyTests(unittest.TestCase):
    def test_the_topology_view_draws_every_machine_grey_ones_included(self):
        nodes, links = one(show_all=True)
        self.assertEqual([n.key for n in nodes], ["pc", "core", "homerelay", "warp", "vpn", "net"])
        self.assertEqual(len(links), 5)          # one line between every neighbour


class EditRouteTests(test_home.DashboardTests):
    def test_clicking_the_homerelay_and_warp_sets_the_matching_route(self):
        view = self.win.view
        self.snapshot()
        live = self.win.live
        live.proxies = {"ROUTE": {"type": "Selector", "now": "DIRECT", "all": ["DIRECT", "HOME-DIRECT", "HOME-WARP"]}}
        with mock.patch.object(view, "choose") as choose:
            view.map_click("homerelay")
            choose.assert_not_called()            # not editing: a click does nothing
            view.toggle_editing()
            view.map_click("homerelay")
            choose.assert_called_with("HOME-DIRECT")
            live.proxies["ROUTE"]["now"] = "HOME-DIRECT"
            view.map_click("warp")
            choose.assert_called_with("HOME-WARP")
            live.proxies["ROUTE"]["now"] = "HOME-WARP"
            view.map_click("warp")
            choose.assert_called_with("HOME-DIRECT")
            view.map_click("homerelay")
            choose.assert_called_with("DIRECT")
        self.assertEqual(view.edit_sw.state, "on")

    def test_a_click_near_a_machine_finds_it(self):
        view = self.win.view
        self.snapshot()
        view.toggle_editing()
        view._draw_scene()
        self.win.update()
        keys = {n.key for n in view.scene.nodes}
        self.assertIn("homerelay", keys)
        self.assertIsNone(view.scene.node_at(-500, -500))


class OneMapFitTests(test_map_layout.LayoutTests):
    scenes = {
        "tun homerelay warp": lambda: one(tun=dict(tun("on"), down_rate=1.0, up_rate=1.0, active=3), hops=["HOME-WARP"],
                                   programs=[("steam.exe", 12), ("firefox.exe", 9)]),
        "vpn only": lambda: one(vpn=True, running=False),
        "nothing": lambda: one(running=False),
        "proxy direct vpn": lambda: one(proxy_ours=True, hops=["DIRECT"], vpn=True),
        "core down": lambda: one(tun=tun("core-down")),
        "chain and multihop": lambda: one(tun=tun("on"), hops=["EU-1", "US-2"], vpn=[("VPN entry", "a"), ("VPN exit", "b")]),
    }


if __name__ == "__main__":
    unittest.main()
