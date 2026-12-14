"""WireGuard profiles: reading .conf files, keys never saved or logged in plain text, chains."""
import base64
import json
import shutil
import sys
import tempfile
import tkinter as tk
import unittest
from pathlib import Path
from unittest import mock

from proxy_gui import editor, exposure, routing, wireguard
from proxy_gui.config import Config
from proxy_gui.core import CoreManager, redact
from tests import test_startup
from tests.test_editor import walk
from tests.test_routing import setup_with

# made-up test keys: repeated bytes, no real account
PRIVATE = base64.b64encode(b"\x11" * 32).decode()
PUBLIC = base64.b64encode(b"\x22" * 32).decode()
SHARED = base64.b64encode(b"\x33" * 32).decode()
CONF = f"""[Interface]
PrivateKey = {PRIVATE}
Address = 10.64.0.2/32, fc00:bbbb::2/128
DNS = 10.64.0.1
MTU = 1380
PostUp = calc.exe

[Peer]
PublicKey = {PUBLIC}
PresharedKey = {SHARED}
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = vpn.example.com:51820
"""

# stands in for Windows encryption so these tests run anywhere
lock = lambda text: "locked:" + text[::-1]
unlock = lambda text: text[len("locked:"):][::-1]


def server(name="WG"):
    return wireguard.parse(CONF, name, protect=lock)[0]


class ParseTests(unittest.TestCase):
    def test_fields_are_read_and_keys_are_not_kept_in_plain_text(self):
        entry, ignored = wireguard.parse(CONF, "WG", protect=lock)
        self.assertEqual((entry["server"], entry["port"], entry["ip"], entry["ipv6"], entry["mtu"]),
                         ("vpn.example.com", 51820, "10.64.0.2", "fc00:bbbb::2", 1380))
        self.assertNotIn(PRIVATE, json.dumps(entry))
        self.assertNotIn(SHARED, json.dumps(entry))
        self.assertEqual(ignored, ["PostUp"])           # commands are reported and never run

    def test_bad_files_are_refused(self):
        for bad in (CONF.replace(PRIVATE, "short"), CONF.replace("vpn.example.com:51820", "nohost"),
                    CONF.replace("Address = 10.64.0.2/32, fc00:bbbb::2/128\n", ""),
                    CONF + f"\n[Peer]\nPublicKey = {PUBLIC}\nEndpoint = a.com:1\n", "hello"):
            with self.assertRaises(ValueError):
                wireguard.parse(bad, "WG", protect=lock)

    def test_setup_with_wireguard_validates(self):
        data = setup_with()
        data["servers"].append(server())
        routing.validate(data)
        data["servers"][-1]["post-up"] = "calc"
        with self.assertRaises(ValueError):
            routing.validate(data)


class CoreConfigTests(unittest.TestCase):
    def test_key_is_unlocked_only_into_the_core_config(self):
        data = setup_with(active="WG")
        data["servers"].append(server())
        out = json.loads(routing.build_core_config(data, 7897, unprotect=unlock))
        node = next(p for p in out["proxies"] if p["name"] == "WG")
        self.assertEqual((node["type"], node["private-key"], node["pre-shared-key"], node["udp"]),
                         ("wireguard", PRIVATE, SHARED, True))
        self.assertNotIn("private-key-protected", node)

    def test_wireguard_behind_the_ssh_tunnel_is_warned_about(self):
        data = setup_with()
        data["servers"].append(server())
        notes = routing.chain_warnings(data, ["HOME-DIRECT", "WG"])
        self.assertTrue(any("UDP" in n for n in notes), notes)
        self.assertFalse(any("UDP" in n for n in routing.chain_warnings(data, ["WG", "Far"])))

    def test_bare_keys_are_hidden_in_logs(self):
        for line in (f"pre-shared-key: {SHARED}", f"error near {PRIVATE} in config"):
            self.assertNotIn(PRIVATE, redact(line))
            self.assertNotIn(SHARED, redact(line))


class ScrubTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.core = self.tmp / "verge-mihomo.exe"
        self.core.write_bytes(b"MZ")
        self.cfg = Config(homerelay_host="192.168.1.10", data_dir=str(self.tmp), core_path=str(self.core), clash_mixed_port=47131)
        data = setup_with(active="WG")
        data["servers"].append(server())
        routing.save(routing.setup_path(self.cfg), data)
        self.written = self.tmp / "core" / "config.yaml"

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def manager(self, test_code=0, popen=None):
        class Result:
            returncode, stdout, stderr = test_code, "", ""

        def launch(*a, **k):
            raise OSError("no launch in tests")

        return CoreManager(self.cfg, None, popen=popen or launch, run=lambda *a, **k: Result(),
                           admin_check=lambda: False)

    def start(self, manager):
        with mock.patch.object(wireguard, "unprotect", unlock):
            return manager.start()

    def assert_scrubbed(self):
        self.assertNotIn(PRIVATE, self.written.read_text(encoding="utf-8"))

    def test_key_file_is_wiped_when_the_config_test_fails(self):
        self.start(self.manager(test_code=1))
        self.assert_scrubbed()

    def test_key_file_is_wiped_when_the_launch_fails(self):
        self.start(self.manager())
        self.assert_scrubbed()

    def test_key_file_is_wiped_once_the_core_has_loaded_it(self):
        proc = mock.Mock(pid=5, stdout=iter(()), poll=lambda: None, spec=["pid", "stdout", "poll", "terminate", "wait"])
        manager = self.manager(popen=lambda *a, **k: proc)
        self.start(manager)
        self.assertIn(PRIVATE, self.written.read_text(encoding="utf-8"))  # the core still has to read it
        with mock.patch.object(manager, "health_ok", return_value=True):
            manager.supervise()
        self.assert_scrubbed()
        self.assertNotIn(PRIVATE, routing.setup_path(self.cfg).read_text(encoding="utf-8"))


@unittest.skipUnless(sys.platform == "win32", "Windows encryption")
class WindowsProtectionTests(unittest.TestCase):
    def test_round_trip_and_tamper(self):
        sealed = wireguard.protect(PRIVATE)
        self.assertNotIn(PRIVATE, sealed)
        self.assertEqual(wireguard.unprotect(sealed), PRIVATE)
        with self.assertRaises(ValueError):
            wireguard.unprotect(sealed[:-8] + "AAAAAAA=")


class ImportFormTests(test_startup.WindowBase):
    def setUp(self):
        super().setUp()
        self.win.show_tab("setup")
        next(b for b in walk(self.win.inner, tk.Button) if b.cget("text") == "Create my setup").invoke()
        self.win.update()

    def test_import_saves_an_encrypted_server(self):
        source = Path(self.win.cfg.data_dir) / "My VPN!!.conf"
        source.write_text(CONF, encoding="utf-8")
        with mock.patch.object(editor.filedialog, "askopenfilename", return_value=str(source)), \
                mock.patch.object(editor.messagebox, "showinfo") as told, \
                mock.patch.object(wireguard, "protect", lock):
            next(b for b in walk(self.win.inner, tk.Button) if b.cget("text") == "Import WireGuard file").invoke()
        saved = routing.setup_path(self.win.cfg).read_text(encoding="utf-8")
        self.assertNotIn(PRIVATE, saved)
        self.assertEqual(routing.load(routing.setup_path(self.win.cfg))["servers"][-1]["name"], "My VPN")
        self.assertIn("PostUp", told.call_args[0][1])
        self.assertTrue(source.is_file())    # Doxy never deletes your file


class ExposureTests(unittest.TestCase):
    def test_wireguard_is_only_called_hidden_after_a_test_got_through(self):
        base = dict(running=True, direct=False, ssh_leg=False, warp="", wireguard_leg=True)
        untested = exposure.Facts(**base)
        proven = exposure.Facts(**base, route_ok=True)
        self.assertNotIn("hidden", {c[0] for row in exposure.matrix(untested) for c in row.cells})
        rows = {r.observer: r.cells for r in exposure.matrix(proven)}
        self.assertEqual((rows["Internet provider"][0][0], rows["WireGuard server"][1][0]), ("hidden", "seen"))
        self.assertEqual(exposure.link_tags(proven)["first"][1], "hidden")


if __name__ == "__main__":
    unittest.main()
