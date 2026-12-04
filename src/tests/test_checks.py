import socket
import struct
import threading
import unittest

from proxy_gui.checks import (
    ProbeError, check_clash_core, check_clash_port, check_clash_service,
    check_ssh_tunnel, check_system_proxy, check_warp_route, parse_trace_warp,
    run_all_checks, socks5_http_get,
)
from proxy_gui.config import Config
from proxy_gui.audit import Listener
from proxy_gui.system import SSH


class FakeFacts:
    def __init__(self, ports=(), listeners=(), images=(), services=None, proxy=(False, ""), open_ports=()):
        self._listeners = list(listeners)
        self._images = set(images)
        self._services = services or {}
        self._proxy = proxy
        self._open = set(open_ports)

    def tcp_open(self, host, port):
        return (host, port) in self._open

    def listeners(self):
        return self._listeners

    def running_images(self):
        return self._images

    def service_state(self, name):
        return self._services.get(name)

    def system_proxy(self):
        return self._proxy

    def established(self):
        return list(getattr(self, "_conns", [])), dict(getattr(self, "_names", {}))

    def dns_servers(self):
        return list(getattr(self, "_dns", []))

    def mullvad_status_text(self):
        return getattr(self, "_mullvad", None)


def healthy_facts(cfg):
    return FakeFacts(
        listeners=[
            Listener("TCP", "127.0.0.1", cfg.socks_port, 10, SSH),
            Listener("TCP", "127.0.0.1", cfg.warp_forward_port, 10, SSH),
        ],
        images={cfg.clash_core_images[0], "explorer.exe"},
        services={cfg.clash_service_names[0]: "RUNNING"},
        proxy=(True, "127.0.0.1:7897"),
        open_ports={("127.0.0.1", cfg.clash_mixed_port)},
    )


def fake_socks_server(trace_body: bytes, status: bytes = b"HTTP/1.1 200 OK"):
    """One-shot SOCKS5 server that answers any HTTP GET with the given body."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)

    def serve():
        conn, _ = srv.accept()
        with conn:
            assert conn.recv(3) == b"\x05\x01\x00"
            conn.sendall(b"\x05\x00")
            head = conn.recv(4)
            assert head[:2] == b"\x05\x01"
            atyp = head[3]
            if atyp == 3:
                n = conn.recv(1)[0]
                conn.recv(n + 2)
            conn.sendall(b"\x05\x00\x00\x01" + b"\x00" * 4 + b"\x00\x00")
            data = b""
            while b"\r\n\r\n" not in data:
                data += conn.recv(1024)
            assert data.startswith(b"GET /cdn-cgi/trace HTTP/1.1")
            body = status + b"\r\nContent-Length: %d\r\n\r\n" % len(trace_body) + trace_body
            conn.sendall(body)
        srv.close()

    threading.Thread(target=serve, daemon=True).start()
    return srv.getsockname()[1]


class ParseTraceTests(unittest.TestCase):
    def test_warp_on(self):
        raw = b"HTTP/1.1 200 OK\r\n\r\nfl=1\nwarp=on\nloc=US\n"
        self.assertEqual(parse_trace_warp(raw), "on")

    def test_warp_off(self):
        raw = b"HTTP/1.1 200 OK\r\n\r\nwarp=off\n"
        self.assertEqual(parse_trace_warp(raw), "off")

    def test_non_200_rejected(self):
        with self.assertRaises(ProbeError):
            parse_trace_warp(b"HTTP/1.1 502 Bad Gateway\r\n\r\nwarp=on\n")

    def test_missing_warp_line(self):
        with self.assertRaises(ProbeError):
            parse_trace_warp(b"HTTP/1.1 200 OK\r\n\r\nloc=US\n")


class SocksProbeTests(unittest.TestCase):
    def test_probe_reads_warp_on_through_socks5(self):
        port = fake_socks_server(b"fl=1\nwarp=on\n")
        raw = socks5_http_get("127.0.0.1", port, "www.cloudflare.com", "/cdn-cgi/trace", timeout=3)
        self.assertEqual(parse_trace_warp(raw), "on")

    def test_rejects_bad_path(self):
        with self.assertRaises(ProbeError):
            socks5_http_get("127.0.0.1", 1, "www.cloudflare.com", "/x y")

    def test_rejects_bad_host(self):
        with self.assertRaises(ProbeError):
            socks5_http_get("127.0.0.1", 1, "bad host;rm", "/")


class IndividualChecksTests(unittest.TestCase):
    def setUp(self):
        self.cfg = Config(pi_host="192.168.1.10").validate()

    def test_ssh_tunnel_ok_when_ssh_owns_both_ports(self):
        r = check_ssh_tunnel(self.cfg, healthy_facts(self.cfg))
        self.assertTrue(r.ok)
        self.assertEqual(r.explanation, "")
        self.assertIsNone(r.action)

    def test_ssh_tunnel_fails_with_explanation_and_action(self):
        r = check_ssh_tunnel(self.cfg, FakeFacts())
        self.assertFalse(r.ok)
        self.assertIn("SSH tunnel", r.explanation)
        self.assertEqual(r.action, "start_ssh_tunnel")

    def test_ssh_tunnel_requires_ssh_owner_not_just_any_process(self):
        facts = FakeFacts(listeners=[
            Listener("TCP", "127.0.0.1", self.cfg.socks_port, 1, "other.exe"),
            Listener("TCP", "127.0.0.1", self.cfg.warp_forward_port, 1, "ssh.exe"),
        ])
        self.assertFalse(check_ssh_tunnel(self.cfg, facts).ok)

    def test_warp_route_ok_via_socks(self):
        port = fake_socks_server(b"warp=on\n")
        cfg = Config(pi_host="192.168.1.10", warp_forward_port=port).validate()
        from proxy_gui.checks import default_trace_fetcher
        r = check_warp_route(cfg, default_trace_fetcher(cfg))
        self.assertTrue(r.ok)
        self.assertIn("warp=on", r.detail)

    def test_warp_route_fails_when_warp_off(self):
        r = check_warp_route(self.cfg, lambda: b"HTTP/1.1 200 OK\r\n\r\nwarp=off\n")
        self.assertFalse(r.ok)
        self.assertEqual(r.action, "guide_pi_warp")

    def test_warp_route_fails_when_probe_errors(self):
        def boom():
            raise ProbeError("SOCKS5 proxy refused the connection")
        r = check_warp_route(self.cfg, boom)
        self.assertFalse(r.ok)
        self.assertIn("refused", r.detail)

    def test_clash_port(self):
        self.assertTrue(check_clash_port(self.cfg, healthy_facts(self.cfg)).ok)
        r = check_clash_port(self.cfg, FakeFacts())
        self.assertFalse(r.ok)
        self.assertEqual(r.action, "launch_clash_gui")

    def test_clash_service_states(self):
        name = self.cfg.clash_service_names[0]
        running = FakeFacts(services={name: "RUNNING"})
        self.assertTrue(check_clash_service(self.cfg, running).ok)
        stopped = FakeFacts(services={name: "STOPPED"})
        r = check_clash_service(self.cfg, stopped)
        self.assertFalse(r.ok)
        self.assertIn("installed but not running", r.detail)
        self.assertEqual(r.action, "guide_clash_service")
        missing = check_clash_service(self.cfg, FakeFacts())
        self.assertIn("not installed", missing.detail)

    def test_clash_core(self):
        self.assertTrue(check_clash_core(self.cfg, healthy_facts(self.cfg)).ok)
        self.assertFalse(check_clash_core(self.cfg, FakeFacts()).ok)

    def test_system_proxy_requires_enabled_and_exact_server(self):
        self.assertTrue(check_system_proxy(self.cfg, healthy_facts(self.cfg)).ok)
        off = FakeFacts(proxy=(False, "127.0.0.1:7897"))
        self.assertFalse(check_system_proxy(self.cfg, off).ok)
        other = FakeFacts(proxy=(True, "10.0.0.5:8080"))
        r = check_system_proxy(self.cfg, other)
        self.assertFalse(r.ok)
        self.assertEqual(r.action, "set_system_proxy_clash")


class RunAllTests(unittest.TestCase):
    def test_all_healthy(self):
        cfg = Config(pi_host="192.168.1.10").validate()
        results = run_all_checks(cfg, healthy_facts(cfg), lambda: b"HTTP/1.1 200 OK\r\n\r\nwarp=on\n")
        self.assertEqual(len(results), 6)
        self.assertTrue(all(r.ok for r in results))

    def test_nothing_running_gives_six_failures_each_with_text(self):
        cfg = Config(pi_host="192.168.1.10").validate()
        results = run_all_checks(cfg, FakeFacts(), lambda: (_ for _ in ()).throw(OSError("down")))
        self.assertFalse(any(r.ok for r in results))
        for r in results:
            self.assertTrue(r.explanation, r.id)


if __name__ == "__main__":
    unittest.main()
