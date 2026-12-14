"""Tests for the built-in core: config rewrite and test, port conflict, PID-only stop, admin refusal, redaction."""
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

from proxy_gui.checks import CheckResult  # noqa: F401  (import check keeps module graph honest)
from proxy_gui.config import Config
from proxy_gui.core import (
    CoreManager, extract_prepend_rules, port_free, prepare_config, redact, validate_config,
)

PROFILE = """proxy-groups:
  - name: PROXY
    type: select
proxies:
  - name: node
    type: ss
    server: 203.0.113.9
    password: hunter2
external-controller: 0.0.0.0:9090
secret: topsecret
mixed-port: 1234
tun:
  enable: true
  stack: system
rules:
  - MATCH,PROXY
"""


class FakeFacts:
    def __init__(self, listeners=(), tcp=False):
        self._l = list(listeners)
        self._tcp = tcp

    def tcp_open(self, host, port):
        return self._tcp

    def listeners(self):
        return self._l


def unused_port() -> int:
    """A free port, so these tests pass while a real core is using 7897."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class ConfigRewriteTests(unittest.TestCase):
    def test_local_settings_replaced_and_tun_off(self):
        out = prepare_config(PROFILE)
        self.assertNotIn("external-controller", out)
        self.assertNotIn("topsecret", out)
        self.assertNotIn("mixed-port: 1234", out)
        self.assertIn("mixed-port: 7897", out)
        self.assertIn('bind-address: "127.0.0.1"', out)
        self.assertIn("allow-lan: false", out)
        self.assertIn("  enable: false", out)
        self.assertNotIn("stack: system", out)

    def test_no_other_controller_or_listener_from_the_profile_survives(self):
        # the core's pipe controller takes no password and by default lets any local user in
        risky = ("external-controller-pipe: '\\\\.\\pipe\\x'\n"
                 "external-controller-unix: x.sock\n"
                 "external-controller-tls: 0.0.0.0:9443\n"
                 "'external-controller-pipe': quoted\n"
                 '"external-doh-server": /dns-query\n'
                 "listeners:\n- name: open-door\n  type: socks\n  port: 1999\n"
                 "tunnels:\n  - tcp,0.0.0.0:6553,example.com:80,PROXY\n"
                 "ss-config: ss://open-door\n"
                 "vmess-config: vmess://open-door\n"
                 "tuic-server:\n  enable: true\n  listen: 0.0.0.0:10443\n")
        out = prepare_config(risky + PROFILE)
        for word in ("external-controller", "external-doh", "open-door", "tunnels", "6553", "tuic-server", "10443"):
            self.assertNotIn(word, out)
        self.assertIn("MATCH,PROXY", out)

    def test_proxies_and_rules_kept(self):
        out = prepare_config(PROFILE)
        self.assertIn("proxy-groups:", out)
        self.assertIn("server: 203.0.113.9", out)
        self.assertIn("MATCH,PROXY", out)

    def test_validate_passes_on_zero_exit(self):
        class R:
            returncode, stdout, stderr = 0, "configuration file test is successful", ""
        ok, detail = validate_config(Path("c.exe"), Path("d"), Path("f.yaml"), run=lambda *a, **k: R())
        self.assertTrue(ok)

    def test_validate_fails_and_redacts_output(self):
        class R:
            returncode, stdout, stderr = 1, "", "error: password: hunter2 in node"
        ok, detail = validate_config(Path("c.exe"), Path("d"), Path("f.yaml"), run=lambda *a, **k: R())
        self.assertFalse(ok)
        self.assertNotIn("hunter2", detail)


class RouteAndRuleTests(unittest.TestCase):
    GROUPS = """proxy-groups:
  - name: ROUTE
    type: select
    proxies:
      - DIRECT
      - HOME-DIRECT
      - HOME-WARP

rules:
  - MATCH,ROUTE
"""
    MERGE = """prepend-rules:
  # Steam
  - PROCESS-NAME,steam.exe,DIRECT
  - IP-CIDR,192.168.1.0/24,DIRECT,no-resolve

tun:
  dns-hijack:
    - any:53
"""

    def test_chosen_route_becomes_first(self):
        out = prepare_config(self.GROUPS, "HOME-WARP")
        self.assertIn("    proxies:\n      - HOME-WARP\n      - DIRECT\n      - HOME-DIRECT\n", out)

    def test_unknown_route_is_refused(self):
        with self.assertRaises(ValueError):
            prepare_config(self.GROUPS, "NOPE")

    def test_only_prepend_rules_are_read(self):
        self.assertEqual(extract_prepend_rules(self.MERGE),
                         ["PROCESS-NAME,steam.exe,DIRECT", "IP-CIDR,192.168.1.0/24,DIRECT,no-resolve"])

    def test_direct_rules_go_before_match(self):
        out = prepare_config(self.GROUPS, "", extract_prepend_rules(self.MERGE))
        self.assertLess(out.index("steam.exe,DIRECT"), out.index("MATCH,ROUTE"))
        self.assertNotIn("any:53", out)


class RedactionTests(unittest.TestCase):
    def test_secret_values_hidden(self):
        self.assertNotIn("hunter2", redact('password: "hunter2"'))
        self.assertNotIn("abc-123", redact("uuid: abc-123"))
        self.assertIn("[redacted]", redact("secret: topsecret"))

    def test_url_query_hidden(self):
        out = redact("fetching https://example.com/sub?token=ABCDEF&x=1")
        self.assertNotIn("ABCDEF", out)
        self.assertIn("https://example.com/sub?[redacted]", out)

    def test_normal_lines_untouched(self):
        self.assertEqual(redact("listening on 127.0.0.1:7897"), "listening on 127.0.0.1:7897")


class PortTests(unittest.TestCase):
    def test_port_in_use_is_detected(self):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.bind(("127.0.0.1", 0))
        s.listen(1)
        port = s.getsockname()[1]
        try:
            self.assertFalse(port_free(port))
        finally:
            s.close()
        self.assertTrue(port_free(port))


class StopTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.cfg = Config(homerelay_host="192.168.1.10", data_dir=self.tmp)
        self.others = []

    def tearDown(self):
        for p in self.others:
            p.kill()
            p.wait(timeout=5)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def sleeper(self):
        return subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])

    def test_stop_ends_only_droxy_process(self):
        mgr = CoreManager(self.cfg, FakeFacts())
        mine = self.sleeper()
        unrelated = self.sleeper()
        self.others.extend([mine, unrelated])
        mgr.proc = mine
        mgr.want_running = True
        msg = mgr.stop()
        self.assertIn(str(mine.pid), msg)
        self.assertIsNotNone(mine.poll())          # our process ended
        self.assertIsNone(unrelated.poll())        # someone else's process untouched
        self.assertFalse(mgr.want_running)

    def test_stop_when_nothing_running(self):
        mgr = CoreManager(self.cfg, FakeFacts())
        self.assertEqual(mgr.stop(), "Core is not running.")


class StartGuardTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.core = self.tmp / "verge-mihomo.exe"
        self.core.write_bytes(b"MZ")
        self.profile = self.tmp / "profile.yaml"
        self.profile.write_text(PROFILE, encoding="utf-8")
        self.cfg = Config(homerelay_host="192.168.1.10", data_dir=str(self.tmp / "data"), core_path=str(self.core),
                          profile_path=str(self.profile), clash_mixed_port=unused_port())

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def spawn_spy(self):
        calls = []
        def popen(*a, **k):
            calls.append(a)
            raise AssertionError("core must not start in this test")
        return popen, calls

    def test_refuses_when_admin(self):
        popen, calls = self.spy = self.spawn_spy()
        mgr = CoreManager(self.cfg, FakeFacts(), popen=popen, admin_check=lambda: True)
        self.assertIn("administrator", mgr.start())
        self.assertEqual(calls, [])

    def test_missing_profile_is_explained(self):
        cfg = Config(homerelay_host="192.168.1.10", data_dir=self.cfg.data_dir, core_path=str(self.core), profile_path="",
                     clash_mixed_port=self.cfg.clash_mixed_port)
        mgr = CoreManager(cfg, FakeFacts(), admin_check=lambda: False)
        self.assertIn("profile_path", mgr.start())

    def test_port_conflict_blocks_start_and_names_owner(self):
        from proxy_gui.audit import Listener
        popen, calls = self.spawn_spy()
        listener = Listener("TCP", "127.0.0.1", self.cfg.clash_mixed_port, 42, "verge-mihomo.exe")
        mgr = CoreManager(self.cfg, FakeFacts(listeners=[listener]), popen=popen, admin_check=lambda: False)
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.bind(("127.0.0.1", self.cfg.clash_mixed_port))
        s.listen(1)
        try:
            msg = mgr.start()
        finally:
            s.close()
        self.assertIn("already in use by verge-mihomo.exe", msg)
        self.assertEqual(calls, [])

    def log_text(self):
        return (Path(self.cfg.data_dir) / "core.log").read_text(encoding="utf-8")

    def test_refusal_is_saved_to_log(self):
        mgr = CoreManager(self.cfg, FakeFacts(), admin_check=lambda: True)
        mgr.start()
        self.assertIn("administrator", self.log_text())
        self.assertIn("administrator", "\n".join(mgr.log_lines()))

    def test_unexpected_error_is_shown_saved_and_redacted(self):
        def broken(*a, **k):
            raise PermissionError("blocked password: hunter2")
        mgr = CoreManager(self.cfg, FakeFacts(), run=broken, admin_check=lambda: False)
        msg = mgr.start()
        self.assertIn("Core not started. PermissionError", msg)
        self.assertIn("PermissionError", self.log_text())
        self.assertNotIn("hunter2", msg + self.log_text())
        self.assertFalse(mgr.running)

    def test_config_test_failure_blocks_start(self):
        class R:
            returncode, stdout, stderr = 1, "", "bad rule"
        popen, calls = self.spawn_spy()
        mgr = CoreManager(self.cfg, FakeFacts(), popen=popen, run=lambda *a, **k: R(),
                          admin_check=lambda: False)
        self.assertIn("Config test failed", mgr.start())
        self.assertEqual(calls, [])


class ForceStopTests(unittest.TestCase):
    def test_force_stop_kills_the_process_and_falls_back_to_taskkill(self):
        ran = []

        class Proc:
            pid = 4242

            def __init__(self, fail):
                self.fail = fail
                self.killed = False

            def poll(self):
                return None

            def kill(self):
                if self.fail:
                    raise PermissionError("access denied")
                self.killed = True
        for fail in (False, True):
            mgr = CoreManager(Config(homerelay_host="192.168.1.10", data_dir=tempfile.mkdtemp()), None, run=lambda args, **k: ran.append(args))
            mgr.proc = proc = Proc(fail)
            mgr.force_stop()
            self.assertIsNone(mgr.proc)
            self.assertEqual(proc.killed, not fail)
        self.assertEqual(ran, [["taskkill.exe", "/PID", "4242", "/T", "/F"]])


if __name__ == "__main__":
    unittest.main()
