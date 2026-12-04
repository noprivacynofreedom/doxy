"""The exit address is asked for over IPv4 first, so it is shown as an IPv4 address."""
import unittest
from unittest import mock

from proxy_gui import api

TRACE = b"fl=1\nh=1.1.1.1\nip=203.0.113.7\nts=1\nloc=NO\ncolo=OSL\nwarp=on\n"


class FakeReply:
    def __init__(self, data):
        self.data = data

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def read(self, size):
        return self.data[:size]


class ExitIpTests(unittest.TestCase):
    def run_with(self, replies):
        asked = []

        def open_(url, timeout):
            asked.append(url)
            result = replies.get(url)
            if isinstance(result, Exception):
                raise result
            return FakeReply(result or b"")
        opener = mock.Mock()
        opener.open.side_effect = open_
        with mock.patch.object(api, "_opener", return_value=opener):
            return api.ip_info(7897), asked

    def test_the_number_is_asked_first_and_its_address_is_used(self):
        info, asked = self.run_with({api.TRACE_URL_V4: TRACE})
        self.assertEqual(asked, ["https://1.1.1.1/cdn-cgi/trace"])
        self.assertEqual((info["ip"], info["warp"]), ("203.0.113.7", "on"))

    def test_the_name_is_only_the_fallback(self):
        info, asked = self.run_with({api.TRACE_URL_V4: OSError("no"), api.TRACE_URL: TRACE})
        self.assertEqual(asked, [api.TRACE_URL_V4, api.TRACE_URL])
        self.assertEqual(info["ip"], "203.0.113.7")

    def test_nothing_reachable_gives_an_empty_answer(self):
        info, _ = self.run_with({api.TRACE_URL_V4: OSError("no"), api.TRACE_URL: OSError("no")})
        self.assertEqual(info, {})

    def test_an_explicit_url_is_used_as_given(self):
        opener = mock.Mock()
        opener.open.return_value = FakeReply(TRACE)
        with mock.patch.object(api, "_opener", return_value=opener):
            api.ip_info(7897, "https://example.invalid/trace")
        opener.open.assert_called_once()
        self.assertEqual(opener.open.call_args[0][0], "https://example.invalid/trace")


if __name__ == "__main__":
    unittest.main()
