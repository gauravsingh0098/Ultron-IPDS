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

if __name__=="__main__": unittest.main()
