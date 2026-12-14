import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from proxy_gui import chainmode

BASH = shutil.which("bash") if os.name != "nt" else None
NFT = shutil.which("nft")
KEY = "A" * 43 + "="


class PlanTests(unittest.TestCase):
    def test_nested_sets_relay_before_homerelay_and_separate_sets_homerelay_first(self):
        nested = [s["title"] for s in chainmode.plan("nested", "homerelay@192.168.1.10", "ubuntu@203.0.113.5", None)["steps"]]
        self.assertLess(next(i for i, t in enumerate(nested) if t.startswith("Relay")),
                        next(i for i, t in enumerate(nested) if t.startswith("Home relay: start")))
        separate = [s["title"] for s in chainmode.plan("separate", "homerelay@192.168.1.10", "ubuntu@203.0.113.5", None)["steps"]]
        self.assertTrue(separate[0].startswith("Home relay"))
        self.assertTrue(separate[1].startswith("Relay"))
        self.assertEqual(separate[-1], "Leak test from this PC")

    def test_refuses_bad_logins_modes_and_arguments(self):
        for homerelay, relay in (("USER@1.2.3.4", "a@b"), ("a@b; reboot", "a@b"), ("a@b", "-oProxyCommand=x@h")):
            with self.assertRaises(ValueError):
                chainmode.plan("nested", homerelay, relay, None)
        with self.assertRaises(ValueError):
            chainmode.plan("other", "a@b", "c@d", None)
        with self.assertRaises(ValueError):
            chainmode.remote(chainmode.HOME_SCRIPT, "nested; reboot")

    def test_route_exit_label_follows_the_mode(self):
        class Cfg:
            data_dir = tempfile.mkdtemp()
        self.assertEqual(chainmode.exit_label(Cfg), "ROUTE EXIT : Mullvad via exit relay")
        chainmode.save_settings(Cfg, {"mode": "nested"})
        self.assertEqual(chainmode.exit_label(Cfg), "ROUTE EXIT : Mullvad via the home relay (nested)")
        shutil.rmtree(Cfg.data_dir)

    def test_separate_warns_that_exitrelay_sees_sites_and_nested_does_not(self):
        sep = " ".join(t for t, level in chainmode.chain_text("separate") if level == "warn")
        nest = dict((t.split(":")[0], level) for t, level in chainmode.chain_text("nested"))
        self.assertIn("Exit relay: SEES YOUR SITES", sep)
        self.assertEqual(nest["Exit relay"], "ok")
        self.assertTrue(any("kill switch" in t for t, _ in chainmode.chain_text("nested")))

    def test_relay_ip_is_kept_for_the_leak_test(self):
        self.assertEqual(chainmode.plan("separate", "a@b", "ubuntu@203.0.113.5", None)["relay_ip"], "203.0.113.5")


@unittest.skipUnless(BASH and NFT, "needs bash and nft")
class ScriptTests(unittest.TestCase):
    """Run both scripts against a fake root; system commands are stubs, nft -c is the real rule check."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.root = self.tmp / "root"
        bin_ = self.tmp / "bin"
        for d in ("etc/wireguard", "etc/systemd/system", "etc/shadowsocks"):
            (self.root / d).mkdir(parents=True)
        bin_.mkdir()
        (bin_ / "nft").write_text(f'#!/bin/bash\nif [ "$1" = -c ]; then exec {NFT} "$@"; fi\nexit 0\n')
        for name, out in (("systemctl", "active"), ("ip", ""), ("sysctl", ""), ("chown", ""), ("id", "999")):
            (bin_ / name).write_text(f"#!/bin/bash\necho {out}\nexit 0\n")
        for f in bin_.iterdir():
            f.chmod(0o755)
        self.env = {**os.environ, "PATH": f"{bin_}:{os.environ['PATH']}", "DOXY_ROOT": str(self.root)}

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_script(self, script, *args):
        path = self.tmp / "s.sh"
        path.write_text(script)
        return subprocess.run([BASH, str(path), *args], env=self.env, capture_output=True, text=True, timeout=30)

    def test_homerelay_install_nested_and_back(self):
        rules = self.root / "etc/wireguard/doxy-nft.rules"
        rules.write_text("table inet doxy_wg {\n chain input {\n  udp dport 51820 ip saddr != 192.168.1.0/24 drop\n }\n}\n")
        original = rules.read_text()
        conf = self.tmp / "mv.conf"
        conf.write_text(f"[Interface]\nPrivateKey = {KEY}\nAddress = 10.66.1.2/32,fc00::1/128\n[Peer]\n"
                        f"PublicKey = {KEY}\nEndpoint = 203.0.113.9:51820\n")
        r = self.run_script(chainmode.HOME_SCRIPT, "install", str(conf))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertFalse(conf.exists())
        self.assertEqual((self.root / "etc/doxy-mv-endpoint").read_text().strip(), "203.0.113.9 51820")
        mv = (self.root / "etc/wireguard/mv0.conf").read_text()
        self.assertIn("Table = off", mv)
        self.assertIn("FwMark = 0x6e", mv)
        self.assertNotIn("fc00", mv)
        r = self.run_script(chainmode.HOME_SCRIPT, "nested")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        nested = rules.read_text()
        self.assertIn('iifname "wg0" oifname != "mv0" drop', nested)
        self.assertIn("dnat ip to 10.64.0.1", nested)
        self.assertIn("192.168.1.0/24", nested)
        r = self.run_script(chainmode.HOME_SCRIPT, "nested")     # again: the saved separate rules must survive
        r = self.run_script(chainmode.HOME_SCRIPT, "separate")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(rules.read_text(), original)

    def test_relay_nested_and_back(self):
        ss = self.root / "etc/shadowsocks/config.json"
        ss.write_text(json.dumps({"server": "0.0.0.0", "outbound_bind_addr": "10.66.0.5", "dns": "10.64.0.1"}))
        original = ss.read_text()
        (self.root / "etc/systemd/system/doxy-mv-fw.service").write_text("[Service]\nExecStart=/usr/sbin/nft -f /etc/doxy-mv.nft\n")
        r = self.run_script(chainmode.EXITRELAY_SCRIPT, "nested", "203.0.113.9", "51820")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertNotIn("outbound_bind_addr", ss.read_text())
        self.assertIn("ip daddr 203.0.113.9 udp dport 51820 accept", (self.root / "etc/doxy-mv-nested.nft").read_text())
        self.run_script(chainmode.EXITRELAY_SCRIPT, "nested", "203.0.113.9", "51821")
        r = self.run_script(chainmode.EXITRELAY_SCRIPT, "separate")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(ss.read_text(), original)
        self.assertFalse((self.root / "etc/systemd/system/doxy-mv-fw.service.d/nested.conf").exists())

    def test_relay_refuses_bad_endpoint(self):
        r = self.run_script(chainmode.EXITRELAY_SCRIPT, "nested", "1.2.3.4;reboot", "1")
        self.assertNotEqual(r.returncode, 0)


if __name__ == "__main__":
    unittest.main()
