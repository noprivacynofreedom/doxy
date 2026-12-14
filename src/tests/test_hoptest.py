"""The per-point tests catch what they claim to catch, and cannot be turned into other commands."""
import struct
import sys
import unittest
from types import SimpleNamespace

from proxy_gui.system import SSH
from proxy_gui import addresses, exposure, hoptest, layouts
from proxy_gui.hoptest import Result


def done(code=0, out=""):
    return lambda args, **k: SimpleNamespace(returncode=code, stdout=out, stderr="")


class TargetTests(unittest.TestCase):
    def test_only_plain_addresses_and_names_are_accepted(self):
        for good in ("1.1.1.1", "192.168.1.10", "example.com", "a-b.example.org", "2606:4700:4700::1111"):
            self.assertTrue(hoptest.valid_target(good), good)
        for bad in ("", "1.1.1.1; reboot", "a b", "-oProxyCommand=x", "x$(id)", "a..b", "host\nname", "`id`", "a&b", None, 5):
            self.assertFalse(hoptest.valid_target(bad), repr(bad))

    def test_the_homerelay_login_is_checked_and_the_command_is_quoted(self):
        self.assertEqual(hoptest.homerelay_target("homerelay", "192.168.1.10"), "homerelay@192.168.1.10")
        for bad in (("", "1.1.1.1"), ("a b", "1.1.1.1"), ("-x", "1.1.1.1"), ("homerelay", "bad host"), ("homerelay", "x;y")):
            self.assertIsNone(hoptest.homerelay_target(*bad), bad)
        seen = {}

        def run(args, **k):
            seen["args"] = args
            return SimpleNamespace(returncode=0, stdout="", stderr="")
        hoptest.homerelay_run("homerelay@192.168.1.10", ["ping", "-c", "4", "x; reboot"], run)
        self.assertEqual(seen["args"][0], SSH)
        self.assertIn("BatchMode=yes", seen["args"])
        self.assertEqual(seen["args"][-1], "ping -c 4 'x; reboot'")      # one argument, quoted for the home relay
        self.assertNotIn("shell", seen)

    def test_an_invalid_target_is_never_sent_anywhere(self):
        called = []
        run = lambda *a, **k: called.append(1) or SimpleNamespace(returncode=0, stdout="", stderr="")
        self.assertEqual(hoptest.ping_pc("1.1.1.1; calc", run).status, "skip")
        self.assertEqual(hoptest.homerelay_ping("homerelay@h", "x y", "t", run).status, "skip")
        self.assertEqual(hoptest.homerelay_trace("homerelay@h", "$(id)", run).status, "skip")
        self.assertEqual(called, [])


class PcTests(unittest.TestCase):
    OK = "Reply from 1.1.1.1\n    Packets: Sent = 4, Received = 4, Lost = 0 (0% loss),\n    Minimum = 1ms, Maximum = 3ms, Average = 2ms\n"

    @unittest.skipIf(sys.platform == "win32", "reads Linux ping output")
    def test_linux_ping_and_mtu_output_is_read(self):
        out = """64 bytes from 1.1.1.1: icmp_seq=1 ttl=58 time=9.1 ms
4 packets transmitted, 4 received, 0% packet loss
rtt min/avg/max/mdev = 8.0/9.2/10.1/0.5 ms
"""
        self.assertEqual(hoptest.ping_pc("1.1.1.1", done(0, out)).status, "ok")
        self.assertEqual(hoptest.ping_pc("1.1.1.1", done(1, "100% packet loss")).status, "fail")
        self.assertEqual(hoptest.mtu_pc("1.1.1.1", done(0, out)).status, "ok")
        self.assertEqual(hoptest.mtu_pc("1.1.1.1", done(1, "ping: sendmsg: Message too long")).status, "fail")

    @unittest.skipUnless(sys.platform == "win32", "reads Windows ping output")
    def test_ping_passes_and_fails_for_real_reasons(self):
        self.assertEqual(hoptest.ping_pc("1.1.1.1", done(0, self.OK)).status, "ok")
        lost = "Packets: Sent = 4, Received = 0, Lost = 4 (100% loss),\n"
        self.assertEqual(hoptest.ping_pc("1.1.1.1", done(1, lost)).status, "fail")

        def broken(*a, **k):
            raise OSError("no ping")
        self.assertEqual(hoptest.ping_pc("1.1.1.1", broken).status, "fail")

    def test_tcp_connect_reports_refusal(self):
        import contextlib

        @contextlib.contextmanager
        def ok(*a, **k):
            yield
        self.assertEqual(hoptest.tcp_pc("192.168.1.10", 22, ok).status, "ok")

        def refuse(*a, **k):
            raise ConnectionRefusedError
        self.assertEqual(hoptest.tcp_pc("192.168.1.10", 22, refuse).status, "fail")
        self.assertEqual(hoptest.tcp_pc("1.1.1.1", 70000).status, "skip")

    def test_dns_tells_a_tunnel_answer_from_an_ordinary_one(self):
        tun = lambda *a: [(2, 1, 6, "", ("198.18.0.5", 443))]
        real = lambda *a: [(2, 1, 6, "", ("93.184.216.34", 443))]
        self.assertIn("never left this PC", hoptest.dns_pc("example.com", tun).detail)
        self.assertIn("ordinary resolver", hoptest.dns_pc("example.com", real).detail)

    def test_a_trace_lists_each_hop_address(self):
        out = "  1    <1 ms    <1 ms    <1 ms  192.168.1.1\n  2     *        *        *     Request timed out.\n  3    9 ms  9 ms  9 ms  10.1.2.3\n"
        self.assertEqual(hoptest.trace_pc("1.1.1.1", done(0, out)).detail, "1: 192.168.1.1 > 2: * > 3: 10.1.2.3")


class HomeRelayTests(unittest.TestCase):
    LOGIN = "homerelay@192.168.1.10"

    def test_warp_on_means_the_homerelay_uplink_is_inside_the_tunnel(self):
        result = hoptest.homerelay_warp(self.LOGIN, done(0, "ip=203.0.113.5\nwarp=on\n"))
        self.assertEqual(result.status, "ok")

    def test_warp_off_is_reported_as_readable_at_the_router(self):
        result = hoptest.homerelay_warp(self.LOGIN, done(0, "ip=203.0.113.5\nwarp=off\n"))
        self.assertEqual(result.status, "fail")
        self.assertIn("router and provider can read", result.detail)

    def test_a_dead_warp_proxy_is_a_failure_not_a_pass(self):
        self.assertEqual(hoptest.homerelay_warp(self.LOGIN, done(7, "curl: (7) Failed to connect")).status, "fail")

    def test_an_unreachable_homerelay_is_a_failure_with_the_reason(self):
        result = hoptest.homerelay_warp(self.LOGIN, done(255, "homerelay@192.168.1.10: Permission denied (publickey)."))
        self.assertEqual(result.status, "fail")
        self.assertIn("could not reach the home relay", result.detail)

    def test_ping_trace_gateway_and_dns_from_the_homerelay(self):
        ping = "4 packets transmitted, 4 received, 0% packet loss\nrtt min/avg/max/mdev = 0.9/1.2/2.0/0.3 ms\n"
        self.assertEqual(hoptest.homerelay_ping(self.LOGIN, "1.1.1.1", "t", done(0, ping)).status, "ok")
        self.assertEqual(hoptest.homerelay_ping(self.LOGIN, "1.1.1.1", "t", done(1, "100% packet loss")).status, "fail")
        self.assertEqual(hoptest.homerelay_dns(self.LOGIN, done(0, "93.184.216.34 example.com\n")).status, "ok")
        self.assertEqual(hoptest.homerelay_dns(self.LOGIN, done(2, "")).status, "fail")
        replies = iter([(0, "default via 192.168.1.1 dev eth0 proto static metric 100\n"), (0, ping)])

        def run(args, **k):
            code, out = next(replies)
            return SimpleNamespace(returncode=code, stdout=out, stderr="")
        self.assertEqual(hoptest.homerelay_gateway(self.LOGIN, run).status, "ok")


def stun_answer(txid, ip="203.0.113.7", port=4000):
    import ipaddress
    raw = int(ipaddress.IPv4Address(ip)) ^ 0x2112A442
    attr = struct.pack(">HHBBH", 0x0020, 8, 0, 1, port ^ 0x2112) + struct.pack(">I", raw)
    return struct.pack(">HHI", 0x0101, len(attr), 0x2112A442) + txid + attr


class UdpLeakTests(unittest.TestCase):
    def test_a_stun_answer_is_decoded_and_a_foreign_one_is_ignored(self):
        request, txid = hoptest.stun_request()
        self.assertEqual(hoptest.parse_stun(stun_answer(txid), txid), "203.0.113.7")
        self.assertIsNone(hoptest.parse_stun(stun_answer(b"x" * 12), txid))     # not our request
        self.assertIsNone(hoptest.parse_stun(b"junk", txid))
        self.assertEqual(len(request), 20)

    def test_no_udp_answer_is_the_good_outcome_when_udp_is_refused(self):
        self.assertEqual(hoptest.udp_leak("203.0.113.9", lambda h, p: None, lambda: True).status, "ok")
        # no answer AND no internet proves nothing: it must not be reported as "no leak"
        self.assertEqual(hoptest.udp_leak("203.0.113.9", lambda h, p: None, lambda: False).status, "info")

    def test_the_probe_works_over_a_real_udp_socket(self):
        """A positive control: a local server answers like a STUN server, and the real probe reads it."""
        import socket
        import threading
        server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        server.bind(("127.0.0.1", 0))
        server.settimeout(5)

        def answer():
            data, peer = server.recvfrom(1024)
            server.sendto(stun_answer(data[8:20], "203.0.113.7"), peer)
        thread = threading.Thread(target=answer)
        thread.start()
        try:
            self.assertEqual(hoptest.stun_probe("127.0.0.1", server.getsockname()[1]), "203.0.113.7")
        finally:
            thread.join()
            server.close()

    def test_udp_answered_with_the_routes_exit_is_fine(self):
        self.assertEqual(hoptest.udp_leak("203.0.113.9", lambda h, p: "203.0.113.9").status, "ok")

    def test_udp_answered_with_another_address_is_a_leak(self):
        result = hoptest.udp_leak("203.0.113.9", lambda h, p: "198.51.100.77")
        self.assertEqual(result.status, "fail")
        self.assertIn("198.51.100.77", result.detail)
        self.assertEqual(hoptest.udp_leak("", lambda h, p: "198.51.100.77").status, "fail")   # unknown exit: still flagged


class MapReflectsTests(unittest.TestCase):
    """A failed test must change the map, not only a list."""

    def facts(self, **k):
        return exposure.Facts(running=True, direct=False, ssh_leg=True, warp="on", **k)

    def test_a_failed_test_turns_the_exit_leg_red(self):
        clean = exposure.link_tags(self.facts())["exit"]
        leak = exposure.link_tags(self.facts(leaks=hoptest.leak_facts(
            [Result("This PC", "UDP / WebRTC leak", "fail", "x")])))["exit"]
        self.assertEqual(clean[1], "hidden")
        self.assertEqual((leak[1], leak[0].split("\n")[0]), ("readable", "✕ LEAK FOUND"))
        self.assertIn("UDP / WebRTC leak", leak[0])

    def test_a_homerelay_uplink_outside_warp_reaches_the_map(self):
        failed = hoptest.homerelay_warp("homerelay@h", done(0, "ip=1.2.3.4\nwarp=off\n"))
        tags = exposure.link_tags(self.facts(leaks=hoptest.leak_facts([failed])))
        self.assertEqual(tags["exit"][1], "readable")

    def test_the_tun_map_shows_it_too(self):
        found = exposure.link_tags(self.facts(leaks=(("UDP / WebRTC leak", "fail", "x"),)))
        tun = {"state": "on", "detail": "", "route": "HOME-WARP", "age": 0.5}
        _, links = layouts.tun_live(tun, ["HOME-WARP"], found)
        self.assertIn("readable", {k.tag_state for k in links})
        self.assertTrue(any("LEAK FOUND" in k.tag for k in links))

    def test_plain_traffic_is_still_flagged_unencrypted(self):
        tags = exposure.link_tags(self.facts(plain_proxy=2))
        self.assertEqual((tags["exit"][1], tags["exit"][0].split("\n")[0]), ("readable", "✕ UNENCRYPTED TRAFFIC"))

    def test_a_step_that_is_merely_broken_is_not_called_a_leak(self):
        broken = [Result("This PC", "DNS example.com", "fail", "no answer"), Result("This PC", "Ping 1.2.3.4", "fail", "no reply"),
                  Result("This PC", "TCP 1.2.3.4:22", "fail", "refused"), Result("The home relay", "Home relay DNS", "fail", "x")]
        self.assertEqual(hoptest.leak_facts(broken), ())

    @unittest.skipUnless(sys.platform == "win32", "reads Windows ping output")
    def test_the_mtu_check_sends_one_unsplittable_packet_and_reads_the_answer(self):
        seen = []
        def fits(args, *a, **k):
            seen.append(args)
            return SimpleNamespace(returncode=0, stdout="Reply from 192.168.1.10: bytes=1252 time=1ms TTL=64", stderr="")
        self.assertEqual(hoptest.mtu_pc("192.168.1.10", fits).status, "ok")
        self.assertEqual(seen[0][-4:-1], ["-f", "-l", "1252"])
        split = hoptest.mtu_pc("192.168.1.10", done(0, "Packet needs to be fragmented but DF set."))
        self.assertEqual(split.status, "fail")

    def test_passing_tests_add_nothing_red(self):
        self.assertEqual(hoptest.leak_facts([Result("p", "t", "ok", ""), Result("p", "t", "info", "")]), ())


class AddressTests(unittest.TestCase):
    NODES = [layouts.Node("pc", "pc", "All programs", "", "ok"), layouts.Node("tun", "tun", "TUN adapter", "on", "ok"),
             layouts.Node("hop0", "hop", "HOME-WARP", "", "ok"), layouts.Node("net", "net", "Internet", "", "ok")]

    def test_addresses_go_under_every_device_and_unknown_says_so(self):
        found = addresses.address_map(pc="192.168.1.73", core_port=7897, hops=[("", "")], exit_ip="203.0.113.7")
        shown = {n.key: n.value for n in addresses.apply(self.NODES, found)}
        self.assertEqual(shown["pc"], "192.168.1.73")
        self.assertTrue(shown["tun"].startswith("on\n198.18.0.1"))
        self.assertEqual(shown["hop0"], "address not known")
        self.assertEqual(shown["net"], "203.0.113.7")

    def test_a_hop_shows_its_host_and_port(self):
        found = addresses.address_map(pc="", core_port=7897, hops=[("192.168.1.10", "1082")], exit_ip="")
        self.assertEqual(found["hop0"], "192.168.1.10:1082")

    def test_the_toggle_runs_out(self):
        self.assertEqual(addresses.time_left(100.0, 160.0), 0.0)
        self.assertEqual(addresses.time_left(100.0, 70.0), 30.0)

    def test_nothing_is_added_when_the_toggle_is_off(self):
        self.assertEqual([n.value for n in self.NODES], ["", "on", "", ""])


if __name__ == "__main__":
    unittest.main()


class AddressBehindTests(unittest.TestCase):
    def test_a_local_forward_also_shows_the_machine_it_leads_to(self):
        found = addresses.address_map(pc="", core_port=7897, hops=[("127.0.0.1", "1082", "192.168.1.10")], exit_ip="")
        self.assertEqual(found["hop0"], "127.0.0.1:1082\n> 192.168.1.10")
