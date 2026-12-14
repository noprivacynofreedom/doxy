"""Rolling delay and loss per route, and which routes auto ping may probe."""
import unittest

from proxy_gui import home


class RollingTests(unittest.TestCase):
    def test_middle_delay_and_share_lost(self):
        self.assertEqual(home.rolling([40, 50, None, 90]), (50, 25))
        self.assertEqual(home.rolling([None, None]), (None, 100))

    def test_one_result_is_not_a_trend(self):
        self.assertIsNone(home.rolling([40]))
        self.assertIsNone(home.rolling([]))


class ProbeTests(unittest.TestCase):
    setup_data = {"servers": [{"name": "HOME-WARP", "type": "ssh"}, {"name": "se-got", "type": "wireguard"}],
                  "chains": [{"name": "via-mel", "hops": ["HOME-WARP", "se-got"]}]}
    hop_data = {"hops": [{"name": "my-wg", "protocol": "wireguard"}, {"name": "my-ss", "protocol": "shadowsocks"}]}
    options = ["DIRECT", "Auto", "HOME-WARP", "se-got", "via-mel", "my-wg", "my-ss"]

    def test_direct_and_wireguard_are_left_alone(self):
        self.assertEqual(home.probe_names(self.options, "HOME-WARP", self.setup_data, self.hop_data),
                         ["HOME-WARP", "my-ss"])

    def test_the_route_in_use_is_always_probed(self):
        self.assertEqual(home.probe_names(self.options, "se-got", self.setup_data, self.hop_data),
                         ["HOME-WARP", "se-got", "my-ss"])
        self.assertIn("DIRECT", home.probe_names(self.options, "DIRECT", None, {}))


if __name__ == "__main__":
    unittest.main()
