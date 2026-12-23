import tempfile
import unittest
from pathlib import Path

from altron.case_memory import CaseMemoryStore


class CaseMemoryStoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = str(Path(self.temp.name) / "case-memory.sqlite3")
        self.now = [1_800_000_000.0]
        self.store = CaseMemoryStore(self.path, clock=lambda: self.now[0])

    def tearDown(self):
        self.temp.cleanup()

    def test_persists_reviewed_outcomes_across_instances(self):
        saved = self.store.record_reviewed_outcome(
            "INC-100", "true_positive", "analyst-1",
            "Confirmed credential misuse", ["identity", "lateral-movement"],
            ["evidence/manifest-1.json"],
        )
        reopened = CaseMemoryStore(self.path, clock=lambda: self.now[0])
        result = reopened.search("credential")
        self.assertEqual(result["count"], 1)
        self.assertEqual(result["records"][0]["id"], saved["id"])
        self.assertEqual(result["records"][0]["verdict"], "true_positive")

    def test_rejects_unreviewed_or_invalid_verdicts(self):
        with self.assertRaises(ValueError):
            self.store.record_reviewed_outcome("INC-1", "malicious", "analyst", "summary")
        with self.assertRaises(ValueError):
            self.store.record_reviewed_outcome("INC-1", "true_positive", "", "summary")

    def test_redacts_credentials_and_bounds_fields(self):
        result = self.store.record_reviewed_outcome(
            "INC-2", "false_positive", "analyst",
            "Reviewed token=supersecret and Authorization: Bearer abc123",
        )
        self.assertNotIn("supersecret", result["summary"])
        self.assertNotIn("abc123", result["summary"])
        self.assertIn("[REDACTED]", result["summary"])

    def test_search_filter_and_result_limit(self):
        for index in range(3):
            self.store.record_reviewed_outcome(
                f"INC-{index}", "benign", "analyst", f"Routine scan {index}",
                ["scanner"],
            )
        result = self.store.search("scanner", verdict="benign", limit=2)
        self.assertEqual(result["count"], 2)
        self.assertEqual(result["authority"], "analyst_reviewed_context_only")

    def test_retention_removes_expired_records(self):
        self.store.record_reviewed_outcome("INC-old", "undetermined", "analyst", "Old case")
        self.now[0] += CaseMemoryStore.RETENTION_SECONDS + 1
        self.store.record_reviewed_outcome("INC-new", "benign", "analyst", "New case")
        self.assertEqual(self.store.status()["records"], 1)


if __name__ == "__main__":
    unittest.main()
