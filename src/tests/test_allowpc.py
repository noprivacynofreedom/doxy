import json
import tempfile
import unittest
from pathlib import Path

from proxy_gui import allowpc


class ConsequencesTest(unittest.TestCase):
    def test_names_the_route_and_each_vector(self):
        lines = allowpc.consequences("P1 wireguard")
        text = "\n".join(lines)
        self.assertIn("P1 wireguard", text)
        for label in ("WHAT HAPPENS", "TRAFFIC", "VECTOR, ISP", "VECTOR, LEAKS", "NOT GUARANTEED", "RECORDED"):
            self.assertTrue(any(line.startswith(label) for line in lines), label)

    def test_empty_route_still_reads_plainly(self):
        self.assertIn("your route", "\n".join(allowpc.consequences("")))


class AllowThisPcOnlyTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()

    def tearDown(self):
        self.dir.cleanup()

    def history_lines(self):
        path = Path(self.dir.name) / "history.jsonl"
        return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()] if path.exists() else []

    def test_not_confirmed_changes_nothing(self):
        calls = []
        done, text = allowpc.allow_this_pc_only(self.dir.name, None, "R", False,
                                                run=lambda hwnd=None: calls.append(1) or (True, "x"))
        self.assertFalse(done)
        self.assertEqual(calls, [])
        self.assertEqual(self.history_lines(), [])

    def test_confirmed_runs_once_and_records_opened_prompt(self):
        calls = []
        done, _ = allowpc.allow_this_pc_only(self.dir.name, None, "R", True,
                                             run=lambda hwnd=None: calls.append(hwnd) or (True, "prompt"), hwnd=7)
        self.assertTrue(done)
        self.assertEqual(calls, [7])
        entries = self.history_lines()
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0]["event"], "tun_allow_pc")
        self.assertIn("administrator prompt opened", entries[0]["detail"])

    def test_refused_prompt_is_recorded_as_refused(self):
        done, _ = allowpc.allow_this_pc_only(self.dir.name, None, "R", True,
                                             run=lambda hwnd=None: (False, "Windows did not open the prompt"))
        self.assertFalse(done)
        self.assertIn("refused", self.history_lines()[0]["detail"])


if __name__ == "__main__":
    unittest.main()
