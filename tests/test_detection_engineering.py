import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path
from altron.detection_engineering import DetectionEngineeringRegistry

SIGMA = """title: Suspicious PowerShell
id: 123e4567-e89b-12d3-a456-426614174000
status: test
logsource:
  category: process_creation
detection:
  selection:
    Image|endswith: '\\powershell.exe'
  condition: selection
"""
YARA = """rule suspicious_pe {
  strings:
    $mz = "MZ"
  condition:
    $mz at 0
}
"""
SURICATA = 'alert tcp any any -> any 443 (msg:"Fixture TLS marker"; flow:to_server; sid:900001; rev:1;)'

class DetectionEngineeringTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.registry=DetectionEngineeringRegistry(str(Path(self.temp.name)/"rules.sqlite3"))
    def tearDown(self): self.temp.cleanup()
    def test_sigma_requires_validation_before_export_review(self):
        item=self.registry.create_candidate("Sigma test","sigma",SIGMA)
        with self.assertRaises(ValueError): self.registry.review_candidate(item["rule_id"],"approve_export","analyst","review")
        checked=self.registry.validate_candidate(item["rule_id"])
        self.assertTrue(checked["validation"]["valid"])
        self.assertEqual(checked["status"],"structurally_validated")
        with self.assertRaises(ValueError):
            self.registry.review_candidate(item["rule_id"],"approve_export","analyst","structural only")
        native_report={"valid":True,"available":True,"engine":"sigma","validator":"native",
                       "native_engine_executed":True,"deployment_performed":False,
                       "target_scanned":False}
        with patch("altron.native_rule_validation.NativeRuleValidator.validate", return_value=native_report):
            self.registry.validate_candidate_native(item["rule_id"],"analyst")
        approved=self.registry.review_candidate(item["rule_id"],"approve_export","analyst","native check passed")
        self.assertEqual(approved["status"],"approved_for_export_only")
        self.assertFalse(approved["validation"]["deployment_performed"])
    def test_yara_and_suricata_structural_lint(self):
        y=self.registry.create_candidate("YARA","yara",YARA)
        s=self.registry.create_candidate("Suricata","suricata",SURICATA)
        self.assertTrue(self.registry.validate_candidate(y["rule_id"])["validation"]["valid"])
        self.assertTrue(self.registry.validate_candidate(s["rule_id"])["validation"]["valid"])
    def test_invalid_rule_remains_draft(self):
        item=self.registry.create_candidate("Bad YARA","yara","rule bad {")
        result=self.registry.validate_candidate(item["rule_id"])
        self.assertFalse(result["validation"]["valid"])
        self.assertEqual(result["status"],"draft")
    def test_revision_and_rollback_create_new_immutable_versions(self):
        item=self.registry.create_candidate("Versioned","sigma",SIGMA); rid=item["rule_id"]
        revised=self.registry.revise_candidate(rid,SIGMA.replace("Suspicious","Changed"),"analyst")
        self.assertEqual(revised["version"],2)
        self.assertEqual(revised["status"],"draft")
        result=self.registry.rollback_candidate(rid,1,"analyst","restore previous text")
        self.assertEqual(result["version"],3); self.assertEqual(result["content"],SIGMA.strip())
        self.assertEqual(result["status"],"draft")
        actions=[entry["action"] for entry in self.registry.audit_history(rid)]
        self.assertEqual(actions[:2],["rollback_to_version","candidate_revised"])
    def test_native_validation_is_connected_to_candidate_review_gate(self):
        item=self.registry.create_candidate("Native Sigma","sigma",SIGMA)
        native_report={"valid":True,"available":True,"engine":"sigma","validator":"native",
                       "native_engine_executed":True,"deployment_performed":False,
                       "target_scanned":False}
        with patch("altron.native_rule_validation.NativeRuleValidator.validate", return_value=native_report):
            checked=self.registry.validate_candidate_native(item["rule_id"],"analyst")
        self.assertEqual(checked["status"],"validated")
        self.assertEqual(checked["validation"]["validation_level"],"native")
        self.assertTrue(checked["validation"]["native_engine_executed"])
        approved=self.registry.review_candidate(item["rule_id"],"approve_export","reviewer","export only")
        self.assertEqual(approved["status"],"approved_for_export_only")

    def test_missing_native_validator_keeps_candidate_in_draft(self):
        item=self.registry.create_candidate("Unavailable Sigma","sigma",SIGMA)
        unavailable={"valid":False,"available":False,"engine":"sigma","validator":"native",
                     "native_engine_executed":False,"deployment_performed":False,
                     "target_scanned":False,"error":"not installed"}
        with patch("altron.native_rule_validation.NativeRuleValidator.validate", return_value=unavailable):
            checked=self.registry.validate_candidate_native(item["rule_id"],"analyst")
        self.assertEqual(checked["status"],"draft")
        with self.assertRaises(ValueError):
            self.registry.review_candidate(item["rule_id"],"approve_export","reviewer","not valid")

    def test_fixture_validation_is_offline_and_scope_is_enforced(self):
        report=self.registry.run_fixture_validation([{"events":[],"expected_rules":[]}],"offline-unit")
        self.assertEqual(report["lab_scope"],"offline_fixture")
        self.assertFalse(report["live_targets_contacted"])
        with self.assertRaises(ValueError):
            self.registry.run_fixture_validation([{"events":[]}],"bad",lab_scope="internet")
    def test_static_artifact_inspection_never_executes(self):
        result=self.registry.inspect_artifact_metadata(b"MZ"+b"\x00"*10)
        self.assertEqual(result["type_hint"],"windows_pe_candidate")
        self.assertFalse(result["execution_performed"]); self.assertFalse(result["archive_extracted"])
        with self.assertRaises(ValueError): self.registry.inspect_artifact_metadata(b"")
    def test_input_bounds_and_format_allowlist(self):
        with self.assertRaises(ValueError): self.registry.create_candidate("bad","python","print(1)")
        with self.assertRaises(ValueError): self.registry.create_candidate("large","yara","x"*70000)
        with self.assertRaises(ValueError): self.registry.list_candidates(0)


    def test_structural_validation_rejects_candidate_changed_mid_validation(self):
        item = self.registry.create_candidate("Concurrent", "sigma", SIGMA)
        from altron import detection_engineering
        original_lint = detection_engineering._lint

        def revise_during_validation(rule_format, rule_content):
            self.registry.revise_candidate(
                item["rule_id"], rule_content.replace("Suspicious", "Revised"), "editor"
            )
            return original_lint(rule_format, rule_content)

        with patch("altron.detection_engineering._lint", side_effect=revise_during_validation):
            with self.assertRaisesRegex(ValueError, "changed during validation"):
                self.registry.validate_candidate(item["rule_id"], "analyst")
        current = self.registry.get_candidate(item["rule_id"])
        self.assertEqual(current["version"], 2)
        self.assertEqual(current["status"], "draft")

    def test_review_requires_native_validation_hash_for_current_content(self):
        item = self.registry.create_candidate("Hash-bound", "sigma", SIGMA)
        native_report = {
            "valid": True, "available": True, "engine": "sigma",
            "validator": "native", "native_engine_executed": True,
            "deployment_performed": False, "target_scanned": False,
        }
        with patch("altron.native_rule_validation.NativeRuleValidator.validate",
                   return_value=native_report):
            checked = self.registry.validate_candidate_native(item["rule_id"], "analyst")
        self.assertEqual(checked["validation"]["candidate_sha256"], item["content_sha256"])
        import json
        import sqlite3
        with sqlite3.connect(self.registry.database_path) as db:
            report = dict(checked["validation"])
            report["candidate_sha256"] = "0" * 64
            db.execute(
                "UPDATE detection_candidates SET validation_json=? WHERE rule_id=?",
                (json.dumps(report), item["rule_id"]),
            )
        with self.assertRaisesRegex(ValueError, "Matching successful native engine validation"):
            self.registry.review_candidate(
                item["rule_id"], "approve_export", "reviewer", "hash mismatch"
            )


    def test_reviewer_can_reject_an_unvalidated_candidate(self):
        item = self.registry.create_candidate("Rejectable", "sigma", SIGMA)
        rejected = self.registry.review_candidate(
            item["rule_id"], "reject", "reviewer", "Candidate is out of scope"
        )
        self.assertEqual(rejected["status"], "rejected")
        self.assertFalse(rejected["validation"].get("native_engine_executed", False))

    def test_review_rejects_candidate_revised_after_validation_read(self):
        item = self.registry.create_candidate("Concurrent review", "sigma", SIGMA)
        native_report = {
            "valid": True, "available": True, "engine": "sigma",
            "validator": "native", "native_engine_executed": True,
            "deployment_performed": False, "target_scanned": False,
        }
        with patch("altron.native_rule_validation.NativeRuleValidator.validate",
                   return_value=native_report):
            self.registry.validate_candidate_native(item["rule_id"], "analyst")
        original_get = self.registry.get_candidate

        def read_then_revise(rule_id):
            candidate = original_get(rule_id)
            if candidate["version"] == 1:
                import sqlite3
                revised_content = candidate["content"].replace("Suspicious", "Changed")
                with sqlite3.connect(self.registry.database_path) as db:
                    db.execute(
                        "INSERT INTO detection_candidate_versions VALUES(?,?,?,?,?)",
                        (rule_id, 2, revised_content, "2026-01-01T00:00:00+00:00", "editor"),
                    )
                    db.execute(
                        """UPDATE detection_candidates SET version=2,content=?,status='draft',
                           validation_json='{}' WHERE rule_id=?""",
                        (revised_content, rule_id),
                    )
            return candidate

        with patch.object(self.registry, "get_candidate", side_effect=read_then_revise):
            with self.assertRaisesRegex(ValueError, "changed during review"):
                self.registry.review_candidate(
                    item["rule_id"], "approve_deploy", "reviewer", "review"
                )
        current = original_get(item["rule_id"])
        self.assertEqual(current["version"], 2)
        self.assertEqual(current["status"], "draft")


    def test_deployment_approval_requires_hash_bound_semantic_fixtures(self):
        item = self.registry.create_candidate("Semantic gate", "sigma", SIGMA)
        native_report = {
            "valid": True, "available": True, "engine": "sigma",
            "validator": "native", "native_engine_executed": True,
            "deployment_performed": False, "target_scanned": False,
        }
        with patch("altron.native_rule_validation.NativeRuleValidator.validate",
                   return_value=native_report):
            self.registry.validate_candidate_native(item["rule_id"], "analyst")
        with self.assertRaisesRegex(ValueError, "semantic positive/negative fixtures"):
            self.registry.review_candidate(
                item["rule_id"], "approve_deploy", "reviewer", "native only"
            )
        with self.assertRaisesRegex(ValueError, "fields do not match"):
            self.registry.validate_candidate_semantics(
                item["rule_id"],
                {
                    "positive_events": [{"Image": r"C:\\Windows\\powershell.exe"}],
                    "negative_events": [{"Image": r"C:\\Windows\\notepad.exe"}],
                    "untrusted_extra": "ignored fields are not accepted",
                },
                actor="analyst",
            )
        report = self.registry.validate_candidate_semantics(
            item["rule_id"],
            {
                "positive_events": [{"Image": r"C:\\Windows\\powershell.exe"}],
                "negative_events": [{"Image": r"C:\\Windows\\notepad.exe"}],
            },
            actor="analyst",
        )
        self.assertTrue(report["valid"], report)
        self.assertEqual(report["candidate_sha256"], item["content_sha256"])
        self.assertEqual(len(report["fixture_sha256"]), 64)
        self.assertTrue(self.registry.semantic_validation_status(item["rule_id"])["passed"])
        approved = self.registry.review_candidate(
            item["rule_id"], "approve_deploy", "reviewer", "native and semantic checks passed"
        )
        self.assertEqual(approved["status"], "approved_for_deployment")

    def test_semantic_fixture_result_cannot_be_reused_after_revision(self):
        item = self.registry.create_candidate("Semantic version", "sigma", SIGMA)
        native_report = {
            "valid": True, "available": True, "engine": "sigma",
            "validator": "native", "native_engine_executed": True,
            "deployment_performed": False, "target_scanned": False,
        }
        with patch("altron.native_rule_validation.NativeRuleValidator.validate",
                   return_value=native_report):
            self.registry.validate_candidate_native(item["rule_id"], "analyst")
        self.registry.validate_candidate_semantics(
            item["rule_id"],
            {
                "positive_events": [{"Image": r"C:\\Windows\\powershell.exe"}],
                "negative_events": [{"Image": r"C:\\Windows\\notepad.exe"}],
            },
        )
        self.registry.revise_candidate(
            item["rule_id"], SIGMA.replace("Suspicious", "Revised"), "editor"
        )
        status = self.registry.semantic_validation_status(item["rule_id"])
        self.assertFalse(status["passed"])
        self.assertEqual(status["reason"], "semantic_fixtures_missing")

if __name__=="__main__": unittest.main()
