import base64
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from proxy_gui import exitpick

KEY = "A" * 43 + "="
NEW = "B" * 43 + "="
SERVER = {"name": "au-bne-wg-302", "type": "wireguard", "server": "203.0.113.7", "port": 51820, "public-key": NEW}
CONF = f"[Interface]\nPrivateKey = {KEY}\nAddress = 10.64.0.2/32\n[Peer]\nPublicKey = {KEY}\nEndpoint = 198.51.100.1:51820\n"
NFT = "table ip doxy_mv {\n    meta skuid 999 ip daddr 198.51.100.1 udp dport 51820 accept\n}\n"
BASH = shutil.which("bash") if os.name != "nt" else next(
    (p for p in (r"C:\Program Files\Git\bin\bash.exe",) if Path(p).is_file()), None)


class PickTests(unittest.TestCase):
    def test_only_numbered_mullvad_wireguard_servers_are_offered(self):
        others = [{**SERVER, "name": "HOME-WARP", "type": "socks5"}, {**SERVER, "name": "home"},
                  {**SERVER, "server": "relay.example.com"}]
        self.assertEqual(exitpick.servers({"servers": others + [SERVER]}), [SERVER])

    def test_command_carries_no_private_key_and_refuses_injected_values(self):
        command = exitpick.remote_command(SERVER)
        self.assertIn(f"{NEW} 203.0.113.7 51820", command)
        packed = command.split("echo ")[1].split(" |")[0]
        self.assertEqual(base64.b64decode(packed).decode(), exitpick.SCRIPT)
        for bad in ({"server": "1.2.3.4; reboot"}, {"public-key": "x; reboot"}, {"port": 0}):
            with self.assertRaises(ValueError):
                exitpick.remote_command({**SERVER, **bad})

    def test_login_must_be_name_at_address(self):
        self.assertEqual(exitpick.check_target(" ubuntu@203.0.113.9 "), "ubuntu@203.0.113.9")
        for bad in ("USER@203.0.113.9", "-oProxyCommand=x@h", "ubuntu@h; reboot", "ubuntu"):
            with self.assertRaises(ValueError):
                exitpick.check_target(bad)


@unittest.skipUnless(BASH, "no bash")
class ScriptTests(unittest.TestCase):
    """The exit relay script against a fake machine: stand-in nft, systemctl, curl and sleep."""

    def run_script(self, curl_status: int):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        root = Path(folder.name)
        for sub in ("etc/wireguard", "etc/doxy", "etc/systemd/system", "bin"):
            (root / sub).mkdir(parents=True)
        files = {"etc/wireguard/mullvad.conf": CONF, "etc/doxy/mv.nft": NFT, "set.sh": exitpick.SCRIPT,
                 "etc/systemd/system/doxy-mv-fw.service": "ExecStart=/usr/sbin/nft -f /etc/doxy/mv.nft\n",
                 "bin/nft": "#!/bin/sh\nexit 0\n", "bin/systemctl": "#!/bin/sh\nexit 0\n",
                 "bin/sleep": "#!/bin/sh\nexit 0\n", "bin/curl": f"#!/bin/sh\nexit {curl_status}\n"}
        for name, text in files.items():
            (root / name).write_bytes(text.encode())
            (root / name).chmod(0o755)
        done = subprocess.run([BASH, "-c", 'export PATH="$(cd bin && pwd):$PATH" DOXY_ROOT=.; bash set.sh "$@"',
                               "x", NEW, "203.0.113.7", "51820"], cwd=root, capture_output=True, text=True, timeout=60)
        return done, (root / "etc/wireguard/mullvad.conf").read_text(), (root / "etc/doxy/mv.nft").read_text()

    def test_switch_updates_the_peer_and_the_kill_switch_and_keeps_the_private_key(self):
        done, conf, nft = self.run_script(0)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn(f"PublicKey = {NEW}\nEndpoint = 203.0.113.7:51820", conf)
        self.assertIn(f"PrivateKey = {KEY}", conf)
        self.assertIn("ip daddr 203.0.113.7 udp dport 51820 accept", nft)

    def test_a_server_that_does_not_answer_is_rolled_back(self):
        done, conf, nft = self.run_script(7)
        self.assertEqual(done.returncode, 1)
        self.assertEqual((conf, nft), (CONF, NFT))
        self.assertIn("Old exit restored.", done.stdout)


if __name__ == "__main__":
    unittest.main()
