import tempfile
import unittest
from pathlib import Path

from altron.action_approvals import ActionApprovalService
from altron.brain import AltronBrain, AltronPolicy


class ApprovalServiceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        root = Path(self.temp.name)
        self.policy = AltronPolicy(str(root / "policy.json"))
        self.policy.update({"enabled": True, "automation_level": "assisted"})
        self.brain = AltronBrain(
            self.policy, str(root / "audit.jsonl"), str(root / "incidents.sqlite3")
        )
        self.incident = self.brain.ingest_incident({
            "source_ip": "8.8.8.8", "severity": "HIGH",
            "signature": "Repeated suspicious connection", "threat_score": 91,
        })
        self.blocked = set()
        self.executed = []

        def execute(ip, reason, duration):
            self.executed.append((ip, reason, duration))
            self.blocked.add(ip)
            return True

        self.service = ActionApprovalService(
            self.brain, self.policy, execute, lambda ip: ip in self.blocked,
            str(root / "approvals.sqlite3"),
        )

    def tearDown(self):
        self.brain.store.close()
        self.temp.cleanup()

    def test_approval_executes_verified_temporary_block(self):
        pending = self.service.request_temp_block(self.incident["id"], "analyst-1", 300)
        self.assertEqual(pending["status"], "pending")
        self.assertEqual(len(self.service.list_pending()), 1)
        result = self.service.approve(pending["approval_id"], "admin-1")
        self.assertEqual(result["status"], "executed")
        self.assertEqual(self.executed[0][0], "8.8.8.8")
        self.assertTrue(self.service.is_blocked("8.8.8.8"))

    def test_duplicate_pending_approval_is_rejected(self):
        self.service.request_temp_block(self.incident["id"])
        with self.assertRaisesRegex(ValueError, "already exists"):
            self.service.request_temp_block(self.incident["id"])

    def test_protected_network_never_gets_approval_request(self):
        incident = self.brain.ingest_incident({
            "source_ip": "127.0.0.1", "severity": "CRITICAL", "threat_score": 100,
        })
        with self.assertRaises(PermissionError):
            self.service.request_temp_block(incident["id"])

    def test_non_global_reserved_address_never_gets_approval_request(self):
        incident = self.brain.ingest_incident({
            "source_ip": "203.0.113.45", "severity": "CRITICAL", "threat_score": 100,
        })
        with self.assertRaisesRegex(PermissionError, "globally routable"):
            self.service.request_temp_block(incident["id"])

    def test_expired_approval_cannot_execute(self):
        clock = [1000.0]
        root = Path(self.temp.name)
        service = ActionApprovalService(
            self.brain, self.policy,
            lambda ip, reason, duration: self.blocked.add(ip) or True,
            lambda ip: ip in self.blocked,
            str(root / "expiry.sqlite3"), clock=lambda: clock[0], ttl_seconds=60,
        )
        pending = service.request_temp_block(self.incident["id"])
        clock[0] += 61
        with self.assertRaisesRegex(ValueError, "expired"):
            service.approve(pending["approval_id"])
        self.assertEqual(service.get(pending["approval_id"])["status"], "expired")
        self.assertEqual(self.executed, [])

    def test_rejection_never_executes_action(self):
        pending = self.service.request_temp_block(self.incident["id"])
        result = self.service.reject(pending["approval_id"], "admin-1", "False positive")
        self.assertEqual(result["status"], "rejected")
        self.assertEqual(self.executed, [])

    def test_policy_is_rechecked_at_approval_time(self):
        pending = self.service.request_temp_block(self.incident["id"])
        self.policy.update({"enabled": False})
        with self.assertRaisesRegex(PermissionError, "disabled"):
            self.service.approve(pending["approval_id"], "admin-1")
        self.assertEqual(self.service.get(pending["approval_id"])["status"], "failed")
        self.assertEqual(self.executed, [])

    def test_failed_executor_is_not_reported_as_executed(self):
        root = Path(self.temp.name)
        service = ActionApprovalService(
            self.brain, self.policy, lambda ip, reason, duration: False,
            lambda ip: False, str(root / "failure.sqlite3"),
        )
        pending = service.request_temp_block(self.incident["id"])
        with self.assertRaisesRegex(RuntimeError, "did not confirm"):
            service.approve(pending["approval_id"])
        self.assertEqual(service.get(pending["approval_id"])["status"], "failed")


if __name__ == "__main__":
    unittest.main()
