import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from proxy_gui import chainmode, linktype

BASH = shutil.which("bash") if os.name != "nt" else None
UUID = "0f8a2b3c-1d2e-4f50-8a9b-0c1d2e3f4a5b"
PUB = "B" * 43
LINE = f"DOXYVLESS {UUID} {PUB} 0123abcd www.microsoft.com"


class PlanTests(unittest.TestCase):
    def test_vless_installs_on_the_relay_then_hands_keys_to_the_homerelay(self):
        steps = linktype.plan("vless", "homerelay@192.168.1.10", "ubuntu@203.0.113.5", "www.microsoft.com")
        titles = [s["title"] for s in steps]
        self.assertTrue(titles[0].startswith("Relay: install"))
        self.assertEqual(steps[2]["capture_secret"], "vless")
        self.assertEqual(steps[3]["stdin_secret"], "vless")
        self.assertTrue(titles[-1].startswith("Home relay:"))
        # the keys never go on a command line
        self.assertNotIn("DOXYVLESS", " ".join(" ".join(s["argv"]) for s in steps))

    def test_back_to_shadowsocks_and_refusals(self):
        steps = linktype.plan("ss", "homerelay@192.168.1.10", "ubuntu@203.0.113.5")
        self.assertEqual(len(steps), 2)
        with self.assertRaises(ValueError):
            linktype.plan("wireguard", "homerelay@192.168.1.10", "ubuntu@203.0.113.5")
        with self.assertRaises(ValueError):
            linktype.check_sni("bad name;reboot")
        self.assertEqual(linktype.check_sni(""), "www.microsoft.com")

    def test_chain_plan_changes_the_link_first(self):
        p = chainmode.plan("nested", "homerelay@192.168.1.10", "ubuntu@203.0.113.5", None, link="vless")
        self.assertTrue(p["steps"][0]["title"].startswith("Relay: install"))
        self.assertIn("Home relay: start Mullvad", " ".join(s["title"] for s in p["steps"]))
        plain = chainmode.plan("nested", "homerelay@192.168.1.10", "ubuntu@203.0.113.5", None)
        self.assertFalse(any(s.get("capture_secret") for s in plain["steps"]))

    def test_runner_pattern_reads_only_a_good_line(self):
        pattern = re.search(r'"vless": r"(\^DOXYVLESS.*?)",', chainmode.RUNNER).group(1)
        self.assertTrue(re.search(pattern, LINE + "\n", re.M))
        self.assertFalse(re.search(pattern, LINE.replace(UUID, "x; reboot"), re.M))
        self.assertRegex(LINE, linktype.CLIENT_RE)

    def test_hop2_switch_moves_the_homerelay_then_sets_vless_keys_again(self):
        p = chainmode.plan("separate", "homerelay@192.168.1.10", "ubuntu@198.51.100.7", None, link="vless", new_relay=True)
        titles = [s["title"] for s in p["steps"]]
        self.assertTrue(titles[0].startswith("New relay"))
        self.assertEqual(p["steps"][1]["capture_secret"], "ss")
        self.assertTrue(titles[3].startswith("Home relay: point the link"))
        self.assertTrue(titles[4].startswith("Relay: install"))
        self.assertNotIn("DOXYSS", " ".join(" ".join(s["argv"]) for s in p["steps"]))
        with self.assertRaises(ValueError):
            linktype.relay_plan("homerelay@192.168.1.10", "ubuntu@relay.example.com")

    def test_auto_pick_takes_the_fastest_relay_that_answers(self):
        import time
        delay = {"1.1.1.1": 0.05, "2.2.2.2": 0.0, "3.3.3.3": None}

        def connect(host):
            if delay[host] is None:
                raise OSError("down")
            time.sleep(delay[host])
        best, times = chainmode.fastest_relay(["a@1.1.1.1", "b@2.2.2.2", "c@3.3.3.3", "b@2.2.2.2"], connect)
        self.assertEqual(best, "b@2.2.2.2")
        self.assertIsNone(times["c@3.3.3.3"])
        self.assertEqual(len(times), 3)
        self.assertEqual(chainmode.fastest_relay(["c@3.3.3.3"], connect)[0], None)

    def test_words_follow_the_link(self):
        self.assertEqual(linktype.words("Shadowsocks-2022 out (AES-256-GCM)", "ss"), "Shadowsocks-2022 out (AES-256-GCM)")
        self.assertEqual(linktype.words("Shadowsocks-2022 out (AES-256-GCM)", "vless"), "VLESS + Reality out (Reality TLS 1.3)")
        text = " ".join(t for t, _ in chainmode.chain_text("nested", "vless"))
        self.assertNotIn("Shadowsocks", text)


@unittest.skipIf(BASH is None, "needs bash")
class ScriptTests(unittest.TestCase):
    """Both link scripts against a fake root; system commands are stubs."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.root = self.tmp / "root"
        bin_ = self.tmp / "bin"
        for d in ("etc/wireguard", "etc/systemd/system/doxy-ss.service.d", "etc/shadowsocks", "etc/doxy-ss",
                  "usr/local/bin", "home/u"):
            (self.root / d).mkdir(parents=True)
        bin_.mkdir()
        self.log = self.tmp / "systemctl.log"
        stubs = {
            "systemctl": f'echo "$@" >> {self.log}; echo active',
            "chown": "true", "shred": 'rm -f "$2"', "getent": "echo u:x:1000:1000::/home/u:/bin/sh",
            "install": 'while [ $# -gt 1 ]; do shift; done; mkdir -p "$1"',
            "openssl": 'if [ "$1" = rand ]; then echo 0123abcd0123abcd; exit 0; fi\n'
                       'while [ $# -gt 0 ]; do case "$1" in -keyout|-out) touch "$2"; shift ;; esac; shift; done',
        }
        for name, body in stubs.items():
            (bin_ / name).write_text(f"#!/bin/bash\n{body}\nexit 0\n")
        xray = self.root / "usr/local/bin/xray"
        xray.write_text(f'#!/bin/bash\ncase "$1" in\n x25519) echo "PrivateKey: {"C" * 43}"; echo "Password: {PUB}"; '
                        f'echo "Hash32: x" ;;\n uuid) echo {UUID} ;;\nesac\n')
        for f in [*bin_.iterdir(), xray]:
            f.chmod(0o755)
        self.env = {**os.environ, "PATH": f"{bin_}:{os.environ['PATH']}", "DOXY_ROOT": str(self.root), "SUDO_USER": "u"}

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_script(self, script, *args):
        path = self.tmp / "s.sh"
        path.write_text(script)
        return subprocess.run([BASH, str(path), *args], env=self.env, capture_output=True, text=True, timeout=30)

    def relay_setup(self):
        (self.root / "etc/shadowsocks/config.json").write_text(json.dumps(
            {"server": "::", "server_port": 40123, "outbound_bind_addr": "10.66.0.5", "dns": "10.64.0.1"}))
        (self.root / "etc/systemd/system/doxy-ss.service.d/mullvad.conf").write_text("[Unit]\nRequires=doxy-mv-fw.service\n")
        (self.root / "etc/wireguard/mullvad.conf").write_text(
            "PostUp = ip rule add from 10.66.0.5 lookup 51822 priority 200; systemctl --no-block start doxy-ss\n")
        r = self.run_script(linktype.EXITRELAY_LINK_SCRIPT, "install", "www.microsoft.com")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_relay_install_keeps_the_mullvad_binding_and_kill_switch(self):
        self.relay_setup()
        c = json.loads((self.root / "etc/doxy-xray/config.json").read_text())
        vless = c["inbounds"][0]
        self.assertEqual(vless["port"], 40123)
        self.assertEqual(vless["streamSettings"]["realitySettings"]["dest"], "127.0.0.1:8443")
        self.assertEqual(c["outbounds"][0]["sendThrough"], "10.66.0.5")
        self.assertEqual(c["dns"]["servers"], ["10.64.0.1"])
        self.assertIn({"inboundTag": ["decoy"], "outboundTag": "block"}, c["routing"]["rules"])
        self.assertTrue((self.root / "etc/systemd/system/doxy-xray.service.d/mullvad.conf").exists())
        unit = (self.root / "etc/systemd/system/doxy-xray.service").read_text()
        self.assertIn("User=ss", unit)
        self.assertIn("/usr/local/sbin/doxy-link-start", (self.root / "etc/wireguard/mullvad.conf").read_text())
        self.assertRegex((self.root / "home/u/.doxy-vless-client").read_text(), linktype.CLIENT_RE)

    def test_relay_nested_unbinds_xray_and_restarts_the_link_in_use(self):
        self.relay_setup()
        r = self.run_script(linktype.EXITRELAY_LINK_SCRIPT, "use", "vless")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual((self.root / "etc/doxy-link").read_text().strip(), "vless")
        (self.root / "etc/systemd/system/doxy-mv-fw.service").write_text("[Service]\nExecStart=/usr/sbin/nft -f /x\n")
        for name, body in (("nft", "exit 0"), ("id", "echo 999")):
            stub = self.tmp / "bin" / name
            stub.write_text(f"#!/bin/bash\n{body}\n")
            stub.chmod(0o755)
        self.log.write_text("")
        r = self.run_script(chainmode.EXITRELAY_SCRIPT, "nested", "203.0.113.9", "51820")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("restart doxy-xray", self.log.read_text())
        self.assertNotIn("restart doxy-ss", self.log.read_text())
        # the sync (run by the service on start) now writes no Mullvad binding
        subprocess.run([str(self.root / "usr/local/sbin/doxy-xray-sync")], env=self.env, check=True)
        c = json.loads((self.root / "etc/doxy-xray/config.json").read_text())
        self.assertNotIn("sendThrough", c["outbounds"][0])

    def test_relay_export_then_homerelay_moves_to_it(self):
        self.relay_setup()
        (self.root / "etc/shadowsocks/config.json").write_text(json.dumps(
            {"server": "::", "server_port": 40999, "method": "2022-blake3-aes-256-gcm", "password": "Q" * 43 + "="}))
        r = self.run_script(linktype.EXITRELAY_LINK_SCRIPT, "export")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        line = (self.root / "home/u/.doxy-ss-client").read_text()
        self.assertTrue(re.match(re.search(r'"ss": r"(\^DOXYSS.*?)",', chainmode.RUNNER).group(1), line))
        homerelay_conf = self.root / "etc/doxy-ss/config.json"
        homerelay_conf.write_text(json.dumps({"server": "203.0.113.5", "server_port": 1, "method": "x", "password": "y",
                                       "locals": [{"protocol": "tun"}]}))
        r = self.run_script(linktype.HOME_LINK_SCRIPT, "relay", "198.51.100.7")
        c = json.loads(homerelay_conf.read_text())
        self.assertEqual((c["server"], c["server_port"]), ("198.51.100.7", 40999))
        self.assertEqual(c["locals"], [{"protocol": "tun"}])
        self.assertFalse((self.root / "home/u/.doxy-ss-client").exists())
        self.assertIn("restart doxy-sslocal", self.log.read_text())
        r = self.run_script(linktype.HOME_LINK_SCRIPT, "relay", "198.51.100.7;reboot")
        self.assertNotEqual(r.returncode, 0)

    def test_homerelay_takes_the_keys_once_and_builds_the_same_tunnel(self):
        (self.root / "etc/doxy-ss/config.json").write_text(json.dumps({"server": "203.0.113.5", "server_port": 40123}))
        client = self.root / "home/u/.doxy-vless-client"
        client.write_text("DOXYVLESS bad\n")
        r = self.run_script(linktype.HOME_LINK_SCRIPT, "use", "vless")
        self.assertNotEqual(r.returncode, 0)
        self.assertFalse(client.exists())
        client.write_text(LINE + "\n")
        r = self.run_script(linktype.HOME_LINK_SCRIPT, "use", "vless")
        self.assertFalse(client.exists())
        c = json.loads((self.root / "etc/doxy-xray/config.json").read_text())
        self.assertEqual(c["inbounds"][0]["settings"]["name"], "ss0")
        out = c["outbounds"][0]
        self.assertEqual(out["settings"]["vnext"][0]["address"], "203.0.113.5")
        self.assertEqual(out["settings"]["vnext"][0]["users"][0]["id"], UUID)
        self.assertEqual(out["streamSettings"]["realitySettings"]["publicKey"], PUB)
        unit = (self.root / "etc/systemd/system/doxy-xray.service").read_text()
        self.assertIn("ip route replace default dev ss0 table 100", unit)
        self.assertIn("Conflicts=doxy-sslocal.service", unit)
        self.assertEqual((self.root / "etc/doxy-link").read_text().strip(), "vless")
        r = self.run_script(linktype.HOME_LINK_SCRIPT, "use", "ss")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("restart doxy-sslocal", self.log.read_text())


if __name__ == "__main__":
    unittest.main()
