"""The Linux parsers and the no-Pi setup a new user starts with. Pure: runs on any system."""
import shutil
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from proxy_gui import linux, routing
from proxy_gui.config import Config
from proxy_gui.services import local_checks
from tests.test_checks import healthy_facts


class ParserTests(unittest.TestCase):
    def test_listeners(self):
        found = linux.parse_listeners(
            'tcp LISTEN 0 4096 127.0.0.1:7897 0.0.0.0:* users:(("mihomo",pid=12,fd=3))\n'
            "udp UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:*\n"
            "tcp LISTEN 0 128 [::]:22 [::]:*\n"
            "tcp LISTEN 0 128 *:8080 *:*\n"
            "nonsense\n")
        self.assertEqual([(l.proto, l.address, l.port, l.pid, l.process) for l in found],
                         [("TCP", "127.0.0.1", 7897, 12, "mihomo"), ("UDP", "127.0.0.53", 53, 0, "unknown"),
                          ("TCP", "::", 22, 0, "unknown"), ("TCP", "0.0.0.0", 8080, 0, "unknown")])

    def test_established(self):
        conns, names = linux.parse_established(
            '0 0 192.168.1.50:50001 127.0.0.1:7897 users:(("firefox",pid=100,fd=9))\n'
            "0 0 192.168.1.50:50002 203.0.113.5:443\n")
        self.assertEqual([(c.pid, c.remote_addr, c.remote_port) for c in conns],
                         [(100, "127.0.0.1", 7897), (0, "203.0.113.5", 443)])
        self.assertEqual(names, {100: "firefox"})

    def test_dns(self):
        self.assertEqual(linux.parse_dns("Global:\nLink 2 (eth0): 192.168.1.1 192.168.1.1 fe80::1%eth0\n"),
                         ["192.168.1.1", "fe80::1"])
        self.assertEqual(linux.parse_dns("# nameserver 9.9.9.9\nsearch lan\nnameserver 192.0.2.53\n"), ["192.0.2.53"])

    def test_command_lines_matches_any_python3(self):
        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root, True)
        (root / "41").mkdir()
        (root / "41" / "cmdline").write_bytes(b"/usr/bin/python3.12\0/opt/doxy/Doxy.pyzw\0")
        (root / "self").mkdir()
        self.assertEqual(linux.command_lines({"python3"}, root),
                         [{"pid": 41, "name": "python3", "cmd": "/usr/bin/python3.12 /opt/doxy/Doxy.pyzw"}])

    def test_service_state(self):
        answer = lambda text: lambda args: text
        self.assertEqual(linux.service_state("x", answer("LoadState=loaded\nActiveState=active\n")), "RUNNING")
        self.assertEqual(linux.service_state("x", answer("LoadState=loaded\nActiveState=inactive\n")), "STOPPED")
        self.assertIsNone(linux.service_state("x", answer("LoadState=not-found\n")))
        self.assertIsNone(linux.service_state("Two Words", answer("")))


class ProxyTests(unittest.TestCase):
    def test_set_proxy_points_at_this_computer_then_turns_manual_on(self):
        calls = []
        linux.set_proxy(7897, runner=lambda args, **kw: calls.append(args) or SimpleNamespace(returncode=0))
        self.assertIn(["gsettings", "set", "org.gnome.system.proxy.socks", "port", "7897"], calls)
        self.assertEqual(calls[-1], ["gsettings", "set", "org.gnome.system.proxy", "mode", "manual"])

    def test_a_desktop_without_the_setting_is_told(self):
        with self.assertRaisesRegex(RuntimeError, "by hand"):
            linux.clear_proxy(runner=lambda args, **kw: SimpleNamespace(returncode=1))

    def test_read_proxy(self):
        values = {"mode": "'manual'\n", "host": "'127.0.0.1'\n", "port": "7897\n"}
        self.assertEqual(linux.read_proxy(lambda args: values[args[-1]]), (True, "127.0.0.1:7897"))
        self.assertEqual(linux.read_proxy(lambda args: ""), (False, ""))


class MenuEntryTests(unittest.TestCase):
    def test_paths_with_spaces_are_quoted(self):
        text = linux.desktop_entry("/usr/bin/python3", "/home/me/My Apps/Doxy.pyzw", "/home/me/My Apps", "")
        self.assertIn('Exec="/usr/bin/python3" "/home/me/My Apps/Doxy.pyzw"\n', text)
        self.assertNotIn("Icon=", text)


class NewUserTests(unittest.TestCase):
    """What a first start looks like: nothing about anyone's home network, and no Pi."""

    def test_defaults_have_no_pi_or_tunnel(self):
        cfg = Config().validate()
        self.assertEqual((cfg.has_pi, cfg.tunnel_task, cfg.tunnel_watchdog_task, cfg.tunnel_scripts, cfg.allowed_dns),
                         (False, "", "", [], []))

    def test_first_setup_is_direct_only(self):
        setup = routing.first_setup(Config().validate())
        self.assertEqual((setup["servers"], setup["active"]), ([], "DIRECT"))

    def test_no_pi_checks_are_shown(self):
        cfg = Config(data_dir=tempfile.gettempdir()).validate()
        ids = [r.id for r in local_checks(cfg, healthy_facts(cfg))]
        self.assertNotIn("warp_route", ids)
        self.assertNotIn("ssh_tunnel", ids)

    def test_no_clash_verge_service_is_not_a_problem(self):
        cfg = Config(data_dir=tempfile.gettempdir()).validate()
        facts = healthy_facts(cfg)
        self.assertIn("clash_service", [r.id for r in local_checks(cfg, facts)])
        facts._services = {}
        self.assertNotIn("clash_service", [r.id for r in local_checks(cfg, facts)])


if __name__ == "__main__":
    unittest.main()
