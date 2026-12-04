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
    setup_data = {"servers": [{"name": "PI-WARP", "type": "ssh"}, {"name": "es-mad", "type": "wireguard"}],
                  "chains": [{"name": "via-two", "hops": ["PI-WARP", "es-mad"]}]}
    hop_data = {"hops": [{"name": "my-wg", "protocol": "wireguard"}, {"name": "my-ss", "protocol": "shadowsocks"}]}
    options = ["DIRECT", "Auto", "PI-WARP", "es-mad", "via-two", "my-wg", "my-ss"]

    def test_direct_and_wireguard_are_left_alone(self):
        self.assertEqual(home.probe_names(self.options, "PI-WARP", self.setup_data, self.hop_data),
                         ["PI-WARP", "my-ss"])

    def test_the_route_in_use_is_always_probed(self):
        self.assertEqual(home.probe_names(self.options, "es-mad", self.setup_data, self.hop_data),
                         ["PI-WARP", "es-mad", "my-ss"])
        self.assertIn("DIRECT", home.probe_names(self.options, "DIRECT", None, {}))


if __name__ == "__main__":
    unittest.main()
