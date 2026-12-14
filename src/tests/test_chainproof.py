import unittest

from proxy_gui import chainproof

EXITRELAY = "198.51.100.7"
HOME = "192.0.2.44"


class ExitRelayStepTests(unittest.TestCase):
    def test_switched_off_relay_is_not_tested(self):
        hop = chainproof.exitrelay_step("203.0.113.9", EXITRELAY, HOME, relay_on=False)
        self.assertEqual(hop.status, "unknown")
        self.assertIn("off or not named", hop.detail)

    def test_no_measurement_is_not_tested(self):
        hop = chainproof.exitrelay_step(None, EXITRELAY, HOME, relay_on=True)
        self.assertEqual(hop.status, "unknown")
        self.assertIn("not tested", hop.detail.lower())

    def test_exitrelays_own_address_fails(self):
        hop = chainproof.exitrelay_step(EXITRELAY, EXITRELAY, HOME, relay_on=True)
        self.assertEqual(hop.status, "down")
        self.assertIn("Mullvad leg is not being used", hop.detail)

    def test_home_address_fails(self):
        hop = chainproof.exitrelay_step(HOME, EXITRELAY, HOME, relay_on=True)
        self.assertEqual(hop.status, "down")
        self.assertIn("relay is not in the path", hop.detail)

    def test_other_address_passes_but_says_mullvad_is_not_checked(self):
        hop = chainproof.exitrelay_step("203.0.113.9", EXITRELAY, HOME, relay_on=True)
        self.assertEqual(hop.status, "up")
        self.assertEqual(hop.exit_ip, "203.0.113.9")
        self.assertIn("Mullvad itself is not checked", hop.detail)


if __name__ == "__main__":
    unittest.main()
