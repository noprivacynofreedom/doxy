import json
import tempfile
import unittest
from pathlib import Path

from proxy_gui.config import find_core, load_config


class RetiredKeysTests(unittest.TestCase):
    def test_old_clash_keys_still_load(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "config.json"
            p.write_text(json.dumps({"clash_gui_path": "x", "clash_service_names": ["a"], "socks_port": 1081}))
            self.assertEqual(load_config(p).socks_port, 1081)

    def test_other_unknown_keys_are_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "config.json"
            p.write_text(json.dumps({"no_such_key": 1}))
            with self.assertRaises(ValueError):
                load_config(p)

    def test_core_folder_is_found_first(self):
        with tempfile.TemporaryDirectory() as d:
            core = Path(d) / "core"
            core.mkdir()
            name = "mihomo.exe" if find_core(Path(d)).endswith(".exe") else "mihomo"
            (core / name).write_bytes(b"")
            self.assertEqual(find_core(Path(d)), str(core / name))


if __name__ == "__main__":
    unittest.main()
