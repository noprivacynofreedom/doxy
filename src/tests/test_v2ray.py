"""V2Ray hops (VMess, VLESS) and their share links. Every ID and key here is made up."""
import base64
import json
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from proxy_gui import editor, hops, hopsui, routing, v2ray
from proxy_gui.config import Config
from proxy_gui.core import CoreManager
from tests import test_startup
from tests.test_hops import build, seal, unseal

ID = "12345678-1234-1234-1234-123456789abc"
PBK = "A" * 43


def vmess_link(**change):
    data = {"v": "2", "ps": "My server", "add": "example.com", "port": "443", "id": ID, "aid": "0", "net": "ws",
            "type": "none", "host": "front.example.com", "path": "/ray", "tls": "tls"}
    data.update(change)
    return "vmess://" + base64.b64encode(json.dumps(data).encode()).decode()


def vless_link(query="security=reality&pbk=" + PBK + "&sid=ab12&flow=xtls-rprx-vision&sni=example.org", name="Node%201"):
    return f"vless://{ID}@example.com:443?{query}#{name}"


def compiled(link):
    data = hops.put_hop(build(), v2ray.parse_link(link), seal=seal)
    return data, hops.compile_proxies(data, unseal)[0]


class LinkTests(unittest.TestCase):
    def test_vmess_link_becomes_a_core_server(self):
        data, proxy = compiled(vmess_link())
        self.assertEqual((proxy["type"], proxy["uuid"], proxy["alterId"], proxy["cipher"]), ("vmess", ID, 0, "auto"))
        self.assertEqual((proxy["tls"], proxy["skip-cert-verify"], proxy["servername"]), (True, False, "front.example.com"))
        self.assertEqual(proxy["ws-opts"], {"path": "/ray", "headers": {"Host": "front.example.com"}})
        self.assertNotIn(ID, json.dumps(data))      # only the sealed form is stored

    def test_vless_reality_link(self):
        _, proxy = compiled(vless_link())
        self.assertEqual((proxy["type"], proxy["flow"], proxy["servername"], proxy["network"]),
                         ("vless", "xtls-rprx-vision", "example.org", "tcp"))
        self.assertEqual(proxy["reality-opts"], {"public-key": PBK, "short-id": "ab12"})
        self.assertEqual(proxy["client-fingerprint"], "chrome")

    def test_vless_grpc_uses_the_service_name(self):
        _, proxy = compiled(vless_link("security=tls&type=grpc&serviceName=tun", "g"))
        self.assertEqual(proxy["grpc-opts"], {"grpc-service-name": "tun"})

    def test_names_are_made_safe(self):
        self.assertEqual(v2ray.parse_link(vless_link(name="%F0%9F%87%AB%F0%9F%87%AE%20Fin%2F1"))["name"], "Fin 1")
        self.assertEqual(v2ray.parse_link(vless_link(name=""))["name"], "VLESS")

    def test_unsafe_or_unsupported_links_are_refused_without_repeating_them(self):
        bad = ["https://example.com", "vmess://!!!notbase64", vmess_link(aid="64"), vmess_link(net="kcp"),
               vmess_link(net="tcp", type="http"), vless_link("security=none"), vless_link("security=tls&allowInsecure=1"),
               vless_link("security=reality"), vless_link("security=tls&type=xhttp"), f"vless://{ID}@example.com?security=tls"]
        for link in bad:
            with self.assertRaises(ValueError) as caught:
                hops.put_hop(build(), v2ray.parse_link(link), seal=seal)
            self.assertNotIn(ID, str(caught.exception), link)


class ReviewTests(unittest.TestCase):
    def test_an_unknown_tls_value_is_refused_not_switched_off(self):
        for value in (True, "reality", "xtls"):
            with self.assertRaises(ValueError):
                v2ray.parse_link(vmess_link(tls=value))
        self.assertTrue(v2ray.parse_link(vmess_link(tls="TLS"))["tls"])

    def test_the_certificate_name_is_kept_without_websocket(self):
        self.assertEqual(v2ray.parse_link(vmess_link(net="tcp"))["sni"], "front.example.com")
        self.assertEqual(v2ray.parse_link(vless_link("security=tls&host=a.example.org"))["sni"], "a.example.org")

    def test_a_broken_link_gives_a_message_not_a_crash(self):
        deep = "vmess://" + base64.b64encode(("[" * 100000).encode()).decode()
        for link in (vmess_link(port=float("inf")), deep):
            with self.assertRaises(ValueError):
                v2ray.parse_link(link)


class ScrubTests(unittest.TestCase):
    def test_the_id_is_wiped_from_the_written_config(self):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, True)
        (tmp / "mihomo.exe").write_bytes(b"MZ")
        cfg = Config(data_dir=str(tmp), core_path=str(tmp / "mihomo.exe"), clash_mixed_port=47132)
        routing.save(routing.setup_path(cfg), routing.first_setup(cfg))

        class Failed:
            returncode, stdout, stderr = 1, "", ""

        manager = CoreManager(cfg, None, run=lambda *a, **k: Failed(), admin_check=lambda: False)
        with mock.patch.object(manager, "_build_config", lambda *a: json.dumps({"proxies": [{"uuid": ID}]})):
            manager.start()
        self.assertNotIn(ID, (tmp / "core" / "config.yaml").read_text(encoding="utf-8"))


class ModelTests(unittest.TestCase):
    def form(self, protocol="vmess", **change):
        return {"name": "V", "protocol": protocol, "server": "example.com", "port": 443, "uuid": ID, **change}

    def test_refused_settings(self):
        bad = [self.form(uuid=""), self.form(uuid="hello"), self.form(cipher="none", tls=False), self.form(transport="kcp"),
               self.form(path="a\nb"), self.form("vless", tls=False), self.form("vless", flow="xtls-rprx-vision", transport="ws"),
               self.form("vless", reality_key="short"), self.form("vless", short_id="ab"),
               self.form("vless", reality_key=PBK, short_id="abc")]
        for form in bad:
            with self.assertRaises(ValueError, msg=form):
                hops.put_hop(build(), form, seal=seal)

    def test_editing_with_a_blank_id_keeps_the_saved_one(self):
        data = hops.put_hop(build(), self.form(), seal=seal)
        data = hops.put_hop(data, self.form(uuid="", port=8443), "V", seal=seal)
        proxy = hops.compile_proxies(hops.validate(data), unseal)[0]
        self.assertEqual((proxy["uuid"], proxy["port"]), (ID, 8443))


class DialogTests(test_startup.WindowBase):
    def run_dialog(self, open_it, fill=lambda entries: None) -> dict:
        saved, saves = [], []
        with mock.patch.object(hopsui, "_commit", lambda app, change: saved.append(change()) or True),                 mock.patch.object(editor, "_buttons", lambda win, body, row, save: saves.append((win, save))):
            open_it()
            ((top, save),) = saves
            entries, todo = [], [top]
            while todo:
                widget = todo.pop(0)
                todo += widget.winfo_children()
                if widget.winfo_class() == "Entry":
                    entries.append(widget)
            fill(entries)
            save()
        self.assertEqual(len(saved), 1)
        return saved[0]

    def test_pasting_a_link_twice_numbers_the_second(self):
        paste = lambda data: self.run_dialog(lambda: hopsui._link_dialog(self.win, data),
                                             lambda entries: entries[0].insert(0, vless_link()))
        data = paste(paste(hops.empty()))
        self.assertEqual([h["name"] for h in data["hops"]], ["Node 1", "Node 1 2"])
        data["hops"][0]["name"] = "NODE 1"      # a different case is still the same name
        self.assertEqual(len(paste(data)["hops"]), 3)

    def test_editing_each_kind_keeps_its_settings(self):
        for link in (vmess_link(), vless_link()):
            data = hops.put_hop(hops.empty(), v2ray.parse_link(link))
            (hop,) = data["hops"]
            again = self.run_dialog(lambda: hopsui.dialog(self.win, data, hop))
            self.assertEqual(again["hops"], data["hops"])


if __name__ == "__main__":
    unittest.main()
