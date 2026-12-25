import base64
import json
import tempfile
import unittest
from pathlib import Path

from scripts.validate_candidate_semantics import load_fixtures


class CandidateSemanticCliTests(unittest.TestCase):
    def test_loads_bounded_synthetic_event_and_binary_fixtures(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "fixtures.json"
            binary = b"harmless synthetic bytes"
            path.write_text(json.dumps({
                "positive_events": [{"Image": "powershell.exe"}],
                "negative_events": [{"Image": "notepad.exe"}],
                "positive_fixture": base64.b64encode(binary).decode("ascii"),
            }), encoding="utf-8")
            fixtures = load_fixtures(path)
        self.assertEqual(fixtures["positive_fixture"], binary)
        self.assertEqual(fixtures["positive_events"][0]["Image"], "powershell.exe")

    def test_rejects_invalid_base64(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "fixtures.json"
            path.write_text(json.dumps({"positive_pcap": "not base64!"}), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "valid base64"):
                load_fixtures(path)

    def test_rejects_oversized_and_non_object_documents(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "fixtures.json"
            path.write_bytes(b" " * (1024 * 1024 + 1))
            with self.assertRaisesRegex(ValueError, "1 MiB"):
                load_fixtures(path)
            path.write_text(json.dumps([]), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "JSON object"):
                load_fixtures(path)

    def test_rejects_symlink_fixture_path(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "target.json"
            target.write_text("{}", encoding="utf-8")
            link = root / "link.json"
            try:
                link.symlink_to(target)
            except (OSError, NotImplementedError):
                self.skipTest("symlinks are unavailable")
            with self.assertRaisesRegex(ValueError, "non-symlink"):
                load_fixtures(link)


if __name__ == "__main__":
    unittest.main()
