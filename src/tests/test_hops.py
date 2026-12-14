"""The hop chain manager: validation, sealed secrets, compile to the core, saved file, per-node test."""
import base64
import copy
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from proxy_gui import hops, hoptest, routing

KEY = base64.b64encode(bytes(range(32))).decode()
KEY2 = base64.b64encode(bytes(range(1, 33))).decode()
PSK = base64.b64encode(bytes(range(2, 34))).decode()
SS_SECRET = "s3cret-ss-password-xyz"
SOCKS_PASS = "hunter2-socks"


def seal(text):
    return "SEALED:" + base64.b64encode(text.encode()).decode()


def unseal(text):
    return base64.b64decode(text[7:]).decode()


def ss(name="Exit relay", **kw):
    return {"name": name, "protocol": "shadowsocks", "server": "203.0.113.5", "port": 8388,
            "cipher": "chacha20-ietf-poly1305", "key": SS_SECRET, "udp": True, **kw}


def wg(name="Mullvad", **kw):
    return {"name": name, "protocol": "wireguard", "server": "198.51.100.7", "port": 51820,
            "private_key": KEY, "public_key": KEY2, "ip": "10.64.0.2", "dns": ["10.64.0.1"], **kw}


def socks(name="Home relay", **kw):
    return {"name": name, "protocol": "socks5", "server": "192.168.1.10", "port": 1080, **kw}


def build(*items):
    data = hops.empty()
    for item in items:
        data = hops.put_hop(data, item, seal=seal)
    return data


class ModelTests(unittest.TestCase):
    def test_defaults_mtu_1280_and_enabled(self):
        h = build(ss())["hops"][0]
        self.assertEqual((h["mtu"], h["enabled"], h["detour"]), (1280, True, ""))

    def test_secrets_are_stored_sealed_never_plain(self):
        text = json.dumps(build(ss(), wg(), socks(password=SOCKS_PASS, username="u")))
        for secret in (SS_SECRET, KEY, SOCKS_PASS):
            self.assertNotIn(secret, text)
        self.assertIn("key_protected", text)

    def test_bad_values_are_refused(self):
        bad = [ss(name="DIRECT"), ss(name="a,b"), ss(server="bad host!"), ss(port=0), ss(port="80"),
               ss(cipher="rc4"), ss(key=""), ss(mtu=100), ss(mtu=9999), ss(protocol="ftp"),
               wg(private_key="nope"), wg(public_key=""), wg(ip="x"), wg(dns=["x"]), socks(password="p"),
               {**ss(), "extra": 1}]
        for item in bad:
            with self.assertRaises(ValueError, msg=str(item)):
                hops.put_hop(hops.empty(), item, seal=seal)

    def test_errors_never_contain_the_secret(self):
        with self.assertRaises(ValueError) as caught:
            hops.put_hop(hops.empty(), wg(private_key=SS_SECRET), seal=seal)
        self.assertNotIn(SS_SECRET, str(caught.exception))

    def test_duplicate_names_refused(self):
        with self.assertRaises(ValueError):
            build(ss("A"), ss("a"))

    def test_edit_keeps_old_secret_when_left_blank_and_follows_rename(self):
        data = build(ss("A"), socks("B", detour="A"))
        data = hops.put_hop(data, ss("A2", key=""), "A", seal=seal)
        self.assertEqual(data["hops"][1]["detour"], "A2")
        self.assertEqual(unseal(data["hops"][0]["key_protected"]), SS_SECRET)

    def test_detour_rules(self):
        with self.assertRaises(ValueError):
            hops.put_hop(build(ss()), socks("A", detour="A"), seal=seal)
        data = build(ss("A"), socks("B", detour="A"))
        with self.assertRaises(ValueError):     # A through B would be a loop
            hops.put_hop(data, ss("A", detour="B"), "A", seal=seal)

    def test_remove_refused_while_another_hop_chains_through_it(self):
        data = build(ss("A"), socks("B", detour="A"))
        with self.assertRaises(ValueError):
            hops.remove_hop(data, "A")
        self.assertEqual([h["name"] for h in hops.remove_hop(data, "B")["hops"]], ["A"])

    def test_move_and_enable(self):
        data = build(ss("A"), socks("B"), socks("C", port=1081))
        self.assertEqual([h["name"] for h in hops.move_hop(data, "C", -1)["hops"]], ["A", "C", "B"])
        self.assertEqual([h["name"] for h in hops.move_hop(data, "A", -1)["hops"]], ["A", "B", "C"])
        self.assertFalse(hops.set_enabled(data, "B", False)["hops"][1]["enabled"])

    def test_cannot_disable_a_hop_something_enabled_chains_through(self):
        data = build(ss("A"), socks("B", detour="A"))
        with self.assertRaises(ValueError):
            hops.set_enabled(data, "A", False)

    def test_chain_names_run_from_the_pc_outward(self):
        data = build(socks("Home relay"), ss("Exit relay", detour="Home relay"), wg("Mullvad", detour="Exit relay"))
        self.assertEqual(hops.chain_names(data, "Mullvad"), ["Home relay", "Exit relay", "Mullvad"])
        self.assertEqual(hops.chain_names(data, "Home relay"), ["Home relay"])
        self.assertEqual(hops.chain_names(data, "Gone"), [])


class CompileTests(unittest.TestCase):
    def test_each_protocol_and_the_detour(self):
        data = build(socks("Home relay", username="me", password=SOCKS_PASS), ss("Exit relay", detour="Home relay"),
                     wg("Mullvad", detour="Exit relay", mtu=1280),
                     {"name": "Box", "protocol": "ssh", "server": "example.com", "port": 22, "username": "root",
                      "password": "pw-ssh"})
        out = {p["name"]: p for p in hops.compile_proxies(data, unseal)}
        self.assertEqual(out["Home relay"], {"name": "Home relay", "type": "socks5", "server": "192.168.1.10", "port": 1080,
                                     "username": "me", "password": SOCKS_PASS, "udp": True})
        self.assertEqual((out["Exit relay"]["type"], out["Exit relay"]["cipher"], out["Exit relay"]["password"],
                          out["Exit relay"]["udp"], out["Exit relay"]["dialer-proxy"]),
                         ("ss", "chacha20-ietf-poly1305", SS_SECRET, True, "Home relay"))
        w = out["Mullvad"]
        self.assertEqual((w["type"], w["private-key"], w["public-key"], w["ip"], w["mtu"], w["dialer-proxy"]),
                         ("wireguard", KEY, KEY2, "10.64.0.2", 1280, "Exit relay"))
        self.assertEqual(w["dns"], ["10.64.0.1"])
        self.assertEqual((out["Box"]["type"], out["Box"]["username"], out["Box"]["password"]), ("ssh", "root", "pw-ssh"))
        self.assertNotIn("dialer-proxy", out["Home relay"])

    def test_wireguard_preshared_key_is_sealed_checked_kept_and_compiled(self):
        data = build(wg("Home relay", preshared_key=PSK))
        self.assertNotIn(PSK, json.dumps(data))
        self.assertEqual(hops.compile_proxies(data, unseal)[0]["pre-shared-key"], PSK)
        kept = hops.put_hop(data, wg("Home relay", private_key="", preshared_key=""), "Home relay", seal=seal)
        self.assertEqual(hops.compile_proxies(kept, unseal)[0]["pre-shared-key"], PSK)
        with self.assertRaises(ValueError):
            build(wg("Home relay", preshared_key="nope"))
        self.assertNotIn("pre-shared-key", hops.compile_proxies(build(wg()), unseal)[0])

    def test_switched_off_hops_are_left_out(self):
        data = hops.set_enabled(build(ss("A"), socks("B")), "B", False)
        self.assertEqual([p["name"] for p in hops.compile_proxies(data, unseal)], ["A"])

    def test_core_config_lists_the_hops_and_the_chosen_one_first(self):
        setup = {"servers": [{"name": "HOME-DIRECT", "type": "socks5", "server": "127.0.0.1", "port": 1080}],
                 "chains": [], "active": "HOME-DIRECT", "direct_rules": []}
        data = build(ss("Exit relay"), wg("Mullvad", detour="Exit relay"))
        data["active"] = "Mullvad"
        config = json.loads(routing.build_core_config(setup, 7897, extra=hops.compile_proxies(data, unseal),
                                                      active=data["active"]))
        self.assertEqual([p["name"] for p in config["proxies"]], ["HOME-DIRECT", "Exit relay", "Mullvad"])
        self.assertEqual(config["proxy-groups"][0]["proxies"][0], "Mullvad")
        self.assertIn("Exit relay", config["proxy-groups"][0]["proxies"])

    def test_a_name_used_by_routing_json_is_refused(self):
        setup = {"servers": [{"name": "Exit relay", "type": "socks5", "server": "127.0.0.1", "port": 1080}],
                 "chains": [], "active": "Exit relay", "direct_rules": []}
        with self.assertRaises(ValueError):
            routing.build_core_config(setup, 7897, extra=hops.compile_proxies(build(ss("Exit relay")), unseal))


class OutsideDetourTests(unittest.TestCase):
    """A hop may chain through a server of the route setup (routing.json), for example HOME-DIRECT or HOME-WARP."""
    SETUP = {"servers": [{"name": "HOME-DIRECT", "type": "socks5", "server": "127.0.0.1", "port": 1080},
                         {"name": "HOME-WARP", "type": "socks5", "server": "127.0.0.1", "port": 1082}],
             "chains": [], "active": "HOME-DIRECT", "direct_rules": []}

    def test_exitrelay_through_homerelay_warp_reaches_the_core_and_the_map(self):
        data = build(ss("Exit relay", detour="HOME-WARP"))
        self.assertEqual(hops.compile_proxies(data, unseal)[0]["dialer-proxy"], "HOME-WARP")
        self.assertEqual(hops.chain_names(data, "Exit relay"), ["HOME-WARP", "Exit relay"])
        self.assertEqual(hops.map_names(data, "Exit relay"), ["HOME-WARP", "Exit relay"])
        config = json.loads(routing.build_core_config(self.SETUP, 7897, extra=hops.compile_proxies(data, unseal),
                                                      active="Exit relay"))
        exitrelay = next(p for p in config["proxies"] if p["name"] == "Exit relay")
        self.assertEqual(exitrelay["dialer-proxy"], "HOME-WARP")
        self.assertEqual(config["proxy-groups"][0]["proxies"][0], "Exit relay")

    def test_a_detour_that_exists_nowhere_is_refused_when_the_core_is_built(self):
        data = build(ss("Exit relay", detour="Nowhere"))
        with self.assertRaises(ValueError) as caught:
            routing.build_core_config(self.SETUP, 7897, extra=hops.compile_proxies(data, unseal))
        self.assertIn("Nowhere", str(caught.exception))

    def test_a_hop_that_also_chains_through_a_hop_keeps_working(self):
        data = build(socks("Home relay"), ss("Exit relay", detour="Home relay"), wg("Mullvad", detour="Exit relay"))
        self.assertEqual(hops.chain_names(data, "Mullvad"), ["Home relay", "Exit relay", "Mullvad"])


class MapCheckTests(unittest.TestCase):
    def test_a_tested_hop_is_proven_or_failed_and_an_untested_one_says_nothing(self):
        self.assertEqual(hops.node_check(120), ("answers 120 ms", "ok"))
        self.assertEqual(hops.node_check(None), ("no answer", "bad"))
        self.assertIsNone(hops.node_check("untested"))
        self.assertIsNone(hops.node_check(True))

    def test_the_hop_card_shows_what_comes_after_a_relay_without_a_key(self):
        data = build(ss("Relay", mullvad_entry="Entry on the relay", mullvad_exit="Gothenburg"))
        words = hops.exit_words(data["hops"][0])
        self.assertIn("VPN", words)
        self.assertIn("Gothenburg", words)
        self.assertNotIn(SS_SECRET, words)
        self.assertEqual(hops.exit_words(build(socks("Home relay"))["hops"][0]), "")
        flagged = build(wg("Exit", vpn=True, location="Perth"))["hops"][0]
        self.assertIn("Perth", hops.exit_words(flagged))


class RouteChoiceTests(unittest.TestCase):
    def test_the_map_uses_the_saved_route_while_the_core_is_still_starting(self):
        data = build(ss("Exit relay"))
        data["active"] = "Exit relay"
        self.assertEqual(hops.route_in_use("HOME-DIRECT", data, None), "HOME-DIRECT")      # the live route wins
        self.assertEqual(hops.route_in_use("", data, {"active": "HOME-WARP"}), "Exit relay")  # hop choice first
        data["active"] = ""
        self.assertEqual(hops.route_in_use("", data, {"active": "HOME-WARP"}), "HOME-WARP")
        self.assertEqual(hops.route_in_use("", data, None), "")

    def test_choices_say_what_each_route_goes_through(self):
        data = build(wg("home relay device WG"), ss("Exit relay relay", detour="home relay device WG"))
        words = dict(hops.route_choices(data))
        self.assertIn("direct from this PC", words["home relay device WG"])
        self.assertIn("goes through home relay device WG", words["Exit relay relay"])
        self.assertEqual(hops.kind_of(data, "Exit relay relay"), "Shadowsocks")
        self.assertEqual(hops.kind_of(data, "HOME-DIRECT"), "route setup")

    def test_a_hop_that_is_off_is_not_offered(self):
        data = hops.set_enabled(build(ss("Exit relay")), "Exit relay", False)
        self.assertEqual(hops.route_choices(data), [])

    def test_the_route_tab_map_shows_the_chain_and_what_each_hop_is(self):
        from proxy_gui import routemap
        setup = {"servers": [{"name": "HOME-DIRECT", "type": "socks5", "server": "127.0.0.1", "port": 1080}],
                 "chains": [], "active": "HOME-DIRECT", "direct_rules": []}
        data = build(wg("home relay device WG"), ss("Exit relay relay", detour="home relay device WG"))
        lane = routemap.lanes(setup, [], "Exit relay relay", data)[-1]
        self.assertEqual(lane.hops, ("home relay device WG", "Exit relay relay"))
        self.assertEqual(lane.kinds, ("WireGuard", "Shadowsocks"))
        plain = routemap.lanes(setup, [], "HOME-DIRECT")[-1]
        self.assertEqual((plain.hops, plain.kinds), (("HOME-DIRECT",), ()))


class PresetTests(unittest.TestCase):
    def setUp(self):
        self.data = build(socks("Home relay"), ss("Exit relay", detour="Home relay"), wg("Mullvad", detour="Exit relay"))

    def test_save_current_then_apply_restores_switches_and_route(self):
        data = hops.set_active(self.data, "Mullvad")
        data = hops.save_preset(data, "Full chain")
        data = hops.set_active(data, "Home relay")
        data = hops.set_enabled(hops.set_enabled(data, "Mullvad", False), "Exit relay", False)
        data = hops.apply_preset(data, "Full chain")
        self.assertEqual([h["enabled"] for h in data["hops"]], [True, True, True])
        self.assertEqual(data["active"], "Mullvad")

    def test_gaming_direct_is_built_in_and_turns_every_hop_off(self):
        data = hops.apply_preset(self.data, hops.GAMING)
        self.assertEqual([h["enabled"] for h in data["hops"]], [False, False, False])
        self.assertEqual(data["active"], "DIRECT")
        self.assertEqual(hops.compile_proxies(data, unseal), [])

    def test_a_preset_that_breaks_a_detour_is_refused(self):
        data = hops.save_preset(self.data, "P")
        data["presets"][0]["enabled"] = ["Mullvad"]
        with self.assertRaises(ValueError):
            hops.apply_preset(data, "P")

    def test_unknown_hops_are_refused_and_deleting_a_hop_cleans_presets(self):
        data = hops.save_preset(self.data, "P")
        bad = copy.deepcopy(data)
        bad["presets"][0]["enabled"].append("Ghost")
        with self.assertRaises(ValueError):
            hops.validate(bad)
        data = hops.remove_hop(data, "Mullvad")
        self.assertNotIn("Mullvad", data["presets"][0]["enabled"])

    def test_presets_hold_no_secrets_and_can_be_replaced_and_removed(self):
        data = hops.save_preset(self.data, "P")
        data = hops.save_preset(data, "P")
        self.assertEqual(len(data["presets"]), 1)
        self.assertNotIn(SS_SECRET, json.dumps(data["presets"]))
        self.assertEqual(hops.remove_preset(data, "P")["presets"], [])
        with self.assertRaises(ValueError):
            hops.apply_preset(self.data, "Nope")
        with self.assertRaises(ValueError):
            hops.save_preset(self.data, hops.GAMING)

    def test_old_files_without_presets_still_load(self):
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d, True)
        (d / "p.json").write_text(json.dumps({"version": 1, "hops": [], "active": ""}), encoding="utf-8")
        self.assertEqual(hops.load(d / "p.json")["presets"], [])

    def test_direct_is_a_valid_route_in_the_core(self):
        setup = {"servers": [{"name": "HOME", "type": "socks5", "server": "127.0.0.1", "port": 1080}],
                 "chains": [], "active": "HOME", "direct_rules": []}
        data = hops.apply_preset(self.data, hops.GAMING)
        config = json.loads(routing.build_core_config(setup, 7897, extra=[], active=data["active"]))
        self.assertEqual(config["proxy-groups"][0]["proxies"][0], "DIRECT")


class VpnStopsTests(unittest.TestCase):
    def chain(self):
        return build(socks("home relay device"), ss("Exit relay relay", detour="home relay device"),
                     wg("Mullvad", detour="Exit relay relay", vpn=True, location="Gothenburg, se-got-wg-401"))

    def test_a_vpn_hop_is_drawn_as_entry_and_exit_not_as_a_plain_stop(self):
        data = self.chain()
        self.assertEqual(hops.map_names(data, "Mullvad"), ["home relay device", "Exit relay relay"])
        stops = hops.vpn_stops(data, "Mullvad")
        self.assertEqual([t for t, _ in stops], ["VPN entry node", "VPN exit node"])
        self.assertIn("198.51.100.7", stops[0][1])
        self.assertIn("Gothenburg", stops[1][1])

    def test_no_vpn_flag_means_no_vpn_stops(self):
        data = build(socks("Home relay"), ss("Exit relay", detour="Home relay"))
        self.assertEqual(hops.vpn_stops(data, "Exit relay"), [])
        self.assertEqual(hops.map_names(data, "Exit relay"), ["Home relay", "Exit relay"])

    def test_the_location_label_is_checked_and_holds_no_key(self):
        for bad in ("x" * 61, "a\nb"):
            with self.assertRaises(ValueError):
                build(wg(vpn=True, location=bad))
        text = repr(hops.vpn_stops(self.chain(), "Mullvad"))
        for secret in (KEY, SS_SECRET, "SEALED"):
            self.assertNotIn(secret, text)

    def test_the_live_map_draws_the_real_chain_with_hidden_locations(self):
        from proxy_gui import layouts
        data = self.chain()
        stops = [(t, "hidden") for t, _ in hops.vpn_stops(data, "Mullvad")]
        nodes, links = layouts.unified(running=True, proxy_ours=True, tun={}, hops=hops.map_names(data, "Mullvad"),
                                       vpn=False, tags={}, route_vpn=stops)
        self.assertEqual([n.title for n in nodes], ["This PC", "Doxy", "home relay device", "Exit relay relay", "VPN entry node",
                                                    "VPN exit node", "Internet"])
        keys = [n.key for n in nodes]
        self.assertEqual([(k.a, k.b) for k in links if k.status != "off"], list(zip(keys, keys[1:])))
        self.assertEqual({n.value for n in nodes if n.title.startswith("VPN")}, {"location hidden"})
        self.assertNotIn("198.51.100.7", repr(nodes) + repr(links))

    def test_locations_show_when_revealed_and_a_long_chain_wraps_to_two_rows(self):
        from proxy_gui import layouts
        data = self.chain()
        nodes, links = layouts.unified(running=True, proxy_ours=True, tun={}, hops=hops.map_names(data, "Mullvad"),
                                       vpn=False, tags={}, route_vpn=hops.vpn_stops(data, "Mullvad"), eye="shown")
        self.assertTrue(any("Gothenburg" in n.value for n in nodes))
        self.assertEqual({n.line for n in nodes}, {0, 1})


class ImportTests(unittest.TestCase):
    def test_a_wireguard_file_becomes_a_hop_with_sealed_keys(self):
        conf = ("[Interface]\nPrivateKey = %s\nAddress = 10.10.0.2/32\nDNS = 1.1.1.1\nMTU = 1280\n"
                "[Peer]\nPublicKey = %s\nPresharedKey = %s\nEndpoint = 192.168.1.10:51820\nAllowedIPs = 0.0.0.0/0\n"
                % (KEY, KEY2, PSK))
        from proxy_gui import wireguard
        entry, _ = wireguard.parse(conf, "doxy-pc", protect=seal)
        data = hops.put_hop(hops.empty(), hops.plain_from_entry(entry, unseal), seal=seal)
        out = hops.compile_proxies(data, unseal)[0]
        self.assertEqual((out["server"], out["port"], out["ip"], out["private-key"], out["pre-shared-key"], out["mtu"]),
                         ("192.168.1.10", 51820, "10.10.0.2", KEY, PSK, 1280))
        self.assertNotIn(KEY, json.dumps(data))


class MapTests(unittest.TestCase):
    def test_the_map_is_drawn_from_the_configured_hops_in_order(self):
        from proxy_gui import layouts
        data = build(socks("Home relay"), ss("Exit relay", detour="Home relay"), wg("Mullvad", detour="Exit relay"))
        nodes, _ = layouts.unified(running=True, proxy_ours=True, tun={}, hops=hops.chain_names(data, "Mullvad"),
                                   vpn=None, tags={})
        stops = [n.title for n in nodes if n.kind == "hop"]
        self.assertEqual(stops, ["Home relay", "Exit relay", "Mullvad"])
        self.assertNotIn(SS_SECRET + KEY, repr(nodes))


class SafeTextTests(unittest.TestCase):
    def test_describe_never_shows_a_secret(self):
        data = build(ss(), wg(), socks(password=SOCKS_PASS, username="u"))
        for h in data["hops"]:
            text = hops.describe(h) + repr(hops.redacted(h))
            for secret in (SS_SECRET, KEY, SOCKS_PASS, "SEALED"):
                self.assertNotIn(secret, text)


class FileTests(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.dir, True)

    @unittest.skipUnless(sys.platform == "win32", "icacls")
    def test_round_trip_and_owner_only(self):
        calls = []
        path = self.dir / "profiles.json"
        data = build(ss("A"), socks("B", detour="A"))
        hops.save(path, data, runner=lambda args, **k: calls.append(args) or SimpleNamespace(returncode=0),
                  restrict=True)
        self.assertEqual(hops.load(path), data)
        self.assertTrue(any("icacls" in c[0].lower() and "/inheritance:r" in c for c in calls))

    @unittest.skipUnless(sys.platform == "win32", "icacls")
    def test_a_failed_lock_down_refuses_to_save(self):
        path = self.dir / "profiles.json"
        with self.assertRaises(ValueError):
            hops.save(path, build(ss()), runner=lambda *a, **k: SimpleNamespace(returncode=5), restrict=True)
        self.assertFalse(path.exists())

    @unittest.skipIf(sys.platform == "win32", "file modes")
    def test_the_saved_file_is_owner_only(self):
        path = self.dir / "profiles.json"
        hops.save(path, build(ss()), restrict=True)
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_bad_file_is_refused_not_trusted(self):
        path = self.dir / "profiles.json"
        path.write_text(json.dumps({"hops": [{"name": "x"}]}), encoding="utf-8")
        with self.assertRaises((ValueError, KeyError)):
            hops.load(path)

    def test_missing_file_is_an_empty_list(self):
        self.assertEqual(hops.load(self.dir / "none.json")["hops"], [])


class NodeTestTests(unittest.TestCase):
    def conn(self, reply=b"", fail=False):
        sock = SimpleNamespace(sent=[], settimeout=lambda t: None, sendall=lambda b: sock.sent.append(b),
                               recv=lambda n: reply, close=lambda: None,
                               __enter__=None)

        class Ctx:
            def __enter__(s):
                return sock

            def __exit__(s, *a):
                return False

        def connect(addr, timeout=0):
            if fail:
                raise OSError("no")
            return Ctx()
        return connect, sock

    def test_socks5_needs_a_real_handshake_answer(self):
        connect, sock = self.conn(b"\x05\x00")
        self.assertEqual(hoptest.node_test(hops.hop_of(socks()), connect=connect).status, "ok")
        self.assertEqual(sock.sent[0], b"\x05\x01\x00")
        connect, _ = self.conn(b"HTTP/1.1")
        self.assertEqual(hoptest.node_test(hops.hop_of(socks()), connect=connect).status, "fail")

    def test_ssh_needs_the_banner(self):
        item = hops.hop_of({"name": "B", "protocol": "ssh", "server": "example.com", "port": 22, "username": "r"})
        connect, _ = self.conn(b"SSH-2.0-OpenSSH_9")
        self.assertEqual(hoptest.node_test(item, connect=connect).status, "ok")

    def test_shadowsocks_is_tcp_only_and_says_so(self):
        connect, _ = self.conn()
        result = hoptest.node_test(hops.hop_of(ss()), connect=connect)
        self.assertEqual(result.status, "ok")
        self.assertIn("UDP", result.detail)
        connect, _ = self.conn(fail=True)
        self.assertEqual(hoptest.node_test(hops.hop_of(ss()), connect=connect).status, "fail")

    @unittest.skipUnless(sys.platform == "win32", "reads Windows ping output")
    def test_wireguard_is_pinged_and_an_honest_note_added(self):
        out = "Reply from x\n    Packets: Sent = 4, Received = 4, Lost = 0 (0% loss),\n    Average = 9ms\n"
        runner = lambda args, **k: SimpleNamespace(returncode=0, stdout=out, stderr="")
        result = hoptest.node_test(hops.hop_of(wg()), runner=runner, tun_on=lambda: False)
        self.assertEqual(result.status, "ok")
        self.assertIn("handshake", result.detail.lower())

    @unittest.skipUnless(sys.platform == "win32", "reads Windows ping output")
    def test_ping_is_not_trusted_while_tun_answers_it_itself(self):
        out = "Reply from x\n    Packets: Sent = 4, Received = 4, Lost = 0 (0% loss),\n    Average = 0ms\n"
        runner = lambda args, **k: SimpleNamespace(returncode=0, stdout=out, stderr="")
        result = hoptest.node_test(hops.hop_of(wg()), runner=runner, tun_on=lambda: True)
        self.assertEqual(result.status, "skip")
        self.assertIn("TUN", result.detail)
        home = hoptest.node_test({**hops.hop_of(wg()), "server": "192.168.1.10"}, runner=runner, tun_on=lambda: True)
        self.assertEqual(home.status, "ok")     # a home address never enters the tunnel, so its ping is real

    def test_a_node_behind_a_detour_is_not_tested_from_this_pc(self):
        self.assertEqual(hoptest.node_test(hops.hop_of(ss(detour="A"))).status, "skip")

    def test_result_text_has_no_secret(self):
        connect, _ = self.conn()
        text = repr(hoptest.node_test(hops.hop_of(ss()), connect=connect))
        self.assertNotIn(SS_SECRET, text)


@unittest.skipUnless(sys.platform == "win32", "key encryption needs Windows")
class CoreBuildTests(unittest.TestCase):
    def test_the_core_config_is_built_from_profiles_json(self):
        from proxy_gui.config import Config
        from proxy_gui.core import CoreManager
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, True)
        cfg = Config(homerelay_host="192.168.1.10", data_dir=str(tmp))
        routing.save(routing.setup_path(cfg), {"servers": [{"name": "HOME", "type": "socks5", "server": "127.0.0.1",
                                                           "port": 1080}], "chains": [], "active": "HOME",
                                              "direct_rules": []})
        data = hops.put_hop(hops.empty(), ss("Exit relay"))            # real Windows sealing
        hops.save(hops.path_of(cfg), data)
        text = (hops.path_of(cfg)).read_text(encoding="utf-8")
        self.assertNotIn(SS_SECRET, text)
        built = CoreManager(cfg, None)._build_config(routing.setup_path(cfg), None, (9090, "x"))
        names = [p["name"] for p in json.loads(built)["proxies"]]
        self.assertEqual(names, ["HOME", "Exit relay"])


if __name__ == "__main__":
    unittest.main()


class RelayThroughMullvadTests(unittest.TestCase):
    def test_a_relay_that_exits_through_mullvad_draws_entry_and_exit_stops_after_itself(self):
        plain = {"name": "Exit relay", "protocol": "shadowsocks", "server": "203.0.113.5", "port": 44331,
                 "cipher": hops.CIPHERS[0], "key": "k", "mullvad_exit": "Gothenburg, AU"}
        data = hops.put_hop(hops.empty(), plain, seal=lambda t: "sealed")
        self.assertEqual(hops.map_names(data, "Exit relay"), ["Exit relay"])
        self.assertEqual(hops.vpn_stops(data, "Exit relay"),
                         [("VPN entry node", "entry on the relay\ntyped label, not verified"),
                          ("VPN exit node", "Gothenburg, AU\ntyped label, not verified")])
        self.assertNotIn('"key"', json.dumps(hops.redacted(data["hops"][0])))

    def test_the_labels_must_be_one_short_line(self):
        plain = {"name": "Exit relay", "protocol": "shadowsocks", "server": "203.0.113.5", "port": 1,
                 "cipher": hops.CIPHERS[0], "key": "k", "mullvad_exit": "a\nb"}
        with self.assertRaises(ValueError):
            hops.put_hop(hops.empty(), plain, seal=lambda t: "x")
