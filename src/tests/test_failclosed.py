"""A route that is gone must block, and TUN must not drop the other protections before it is blocking."""
import json
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from proxy_gui import home, hops, routing, tunservice
from proxy_gui.config import Config
from proxy_gui.core import CoreManager

SETUP = {"servers": [{"name": "HOME", "type": "socks5", "server": "127.0.0.1", "port": 1080}],
         "chains": [], "active": "DIRECT", "direct_rules": []}
HOPS = {"version": 1, "active": "A", "presets": [],
        "hops": [{"name": "A", "enabled": True, "detour": ""}]}


def first(active: str) -> str:
    return json.loads(routing.build_core_config(SETUP, 7897, extra=[], active=active))["proxy-groups"][0]["proxies"][0]


class RouteTests(unittest.TestCase):
    def test_a_missing_route_blocks_instead_of_going_direct(self):
        self.assertEqual(first("Gone"), "REJECT")
        self.assertEqual(first(""), "DIRECT")          # nothing chosen on the hop card: the setup's own route

    def test_the_hop_in_use_cannot_be_switched_off_or_removed(self):
        for change in (lambda: hops.set_enabled(HOPS, "A", False), lambda: hops.remove_hop(HOPS, "A")):
            with self.assertRaisesRegex(ValueError, "route in use"):
                change()


class NoticeTests(unittest.TestCase):
    def test_the_core_says_so_when_the_route_is_blocked(self):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, True)
        cfg = Config(data_dir=str(tmp), clash_mixed_port=47133)
        routing.save(routing.setup_path(cfg), routing.first_setup(cfg))
        manager = CoreManager(cfg, None)
        manager._build_config(routing.setup_path(cfg), None, (47134, "x"))
        self.assertEqual(manager.blocked, "")
        with mock.patch.object(hops, "load", return_value={**hops.empty(), "active": "Gone"}):
            manager._build_config(routing.setup_path(cfg), None, (47134, "x"))
        self.assertIn("blocked", manager.blocked)


class HandOverTests(unittest.TestCase):
    def view(self):
        view = home.HomeView.__new__(home.HomeView)
        view.app = mock.Mock()
        view.app.tun_hand_over = {"vpn", "proxy"}
        view._restore_vpn = view._restore_proxy = False
        view._proxy_is_ours = lambda: True
        return view

    def test_nothing_is_dropped_before_tun_blocks(self):
        view = self.view()
        for state in ("off", "starting", "error", "unknown"):
            view._maybe_hand_over({"state": state})
        view.app.do_action.assert_not_called()
        view.app._proxy_off.assert_not_called()

    def test_dropped_once_tun_blocks(self):
        view = self.view()
        view._maybe_hand_over({"state": "on"})
        view.app.do_action.assert_called_once_with("mullvad_disconnect")
        view.app._proxy_off.assert_called_once_with()
        self.assertTrue(view._restore_vpn and view._restore_proxy)


class OlderServiceTests(unittest.TestCase):
    def test_a_service_without_allow_pc_is_stopped_instead(self):
        exe = Path(tempfile.mkdtemp()) / "droxy-tun.exe"
        for content, command in ((b"usage: stop | unblock", "stop"), (b"usage: stop | allow-pc", "allow-pc")):
            exe.write_bytes(content)
            shell = mock.Mock(return_value=42)
            with mock.patch.object(tunservice, "EXE", exe):
                tunservice.allow_pc_elevated(shell)
            self.assertEqual(shell.call_args[0][3], command)


if __name__ == "__main__":
    unittest.main()
