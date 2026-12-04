import unittest

from proxy_gui.audit import (
    attach_process_names, build_report, classify_scope, flag_for_scope, parse_netstat,
)

SAMPLE = """
Active Connections

  Proto  Local Address          Foreign Address        State           PID
  TCP    0.0.0.0:135            0.0.0.0:0              LISTENING       900
  TCP    127.0.0.1:1080         0.0.0.0:0              LISTENING       4321
  TCP    127.0.0.1:1082         0.0.0.0:0              LISTENING       4321
  TCP    127.0.0.1:7897         0.0.0.0:0              LISTENING       555
  TCP    192.168.1.50:8000      0.0.0.0:0              LISTENING       777
  TCP    [::]:445               [::]:0                 LISTENING       4
  TCP    [::1]:9000             [::]:0                 LISTENING       888
  TCP    10.0.0.2:5000          10.0.0.9:5001          ESTABLISHED     999
  UDP    0.0.0.0:5353           *:*                                    1200
  UDP    127.0.0.1:1900         *:*                                    1300
"""


class ParseTests(unittest.TestCase):
    def test_parses_listening_tcp_and_udp_only(self):
        ls = parse_netstat(SAMPLE)
        keys = {(l.proto, l.address, l.port) for l in ls}
        self.assertIn(("TCP", "127.0.0.1", 1080), keys)
        self.assertIn(("TCP", "[::]", 445), keys)
        self.assertIn(("UDP", "0.0.0.0", 5353), keys)
        self.assertNotIn(("TCP", "10.0.0.2", 5000), keys)  # ESTABLISHED, not a listener

    def test_process_names_attached(self):
        ls = attach_process_names(parse_netstat(SAMPLE), {4321: "ssh.exe"})
        ssh = [l for l in ls if l.port == 1080][0]
        self.assertEqual(ssh.process, "ssh.exe")
        other = [l for l in ls if l.port == 135][0]
        self.assertEqual(other.process, "unknown")


class ScopeTests(unittest.TestCase):
    def test_scopes(self):
        self.assertEqual(classify_scope("127.0.0.1"), "localhost")
        self.assertEqual(classify_scope("[::1]"), "localhost")
        self.assertEqual(classify_scope("192.168.1.50"), "lan")
        self.assertEqual(classify_scope("10.0.0.2"), "lan")
        self.assertEqual(classify_scope("0.0.0.0"), "all-interfaces")
        self.assertEqual(classify_scope("[::]"), "all-interfaces")
        self.assertEqual(classify_scope("8.8.8.8"), "external")

    def test_flags_only_beyond_localhost_and_lan(self):
        self.assertFalse(flag_for_scope("localhost"))
        self.assertFalse(flag_for_scope("lan"))
        self.assertTrue(flag_for_scope("all-interfaces"))
        self.assertTrue(flag_for_scope("external"))

    def test_report_flags_all_interface_bindings(self):
        rows = build_report(parse_netstat(SAMPLE))
        by_port = {(r["port"], r["address"]): r for r in rows}
        self.assertTrue(by_port[(135, "0.0.0.0")]["flagged"])
        self.assertTrue(by_port[(445, "[::]")]["flagged"])
        self.assertFalse(by_port[(1080, "127.0.0.1")]["flagged"])
        self.assertFalse(by_port[(8000, "192.168.1.50")]["flagged"])


if __name__ == "__main__":
    unittest.main()
