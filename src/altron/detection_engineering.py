"""Versioned detection engineering, validation, review and deployment authorization."""
from __future__ import annotations
import hashlib, json, re, sqlite3, uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from threading import RLock

FORMATS = {"sigma", "yara", "suricata"}
MAX_RULE_BYTES = 64 * 1024
MAX_RULES = 1000
MAX_ARTIFACT_BYTES = 10 * 1024 * 1024

def _utc():
    return datetime.now(timezone.utc).isoformat()

def _required(value, field, limit):
    if not isinstance(value, str) or not value.strip() or len(value) > limit or "\x00" in value:
        raise ValueError(f"{field} is invalid or exceeds its limit.")
    return value.strip()

def _lint(fmt, content):
    errors = []
    if fmt == "sigma":
        for key in ("title", "id", "logsource", "detection", "condition"):
            if not re.search(rf"(?m)^\s*{key}\s*:", content):
                errors.append(f"Missing Sigma key: {key}.")
        if not re.search(r"(?m)^\s*selection(?:_[A-Za-z0-9_-]+)?\s*:", content):
            errors.append("A selection mapping is required.")
        match = re.search(r'(?m)^\s*id\s*:\s*["\']?([^\s#"\']+)', content, re.I)
        if match:
            try: uuid.UUID(match.group(1))
            except ValueError: errors.append("Sigma id must be a UUID.")
        else:
            errors.append("Sigma id must be a UUID.")
    elif fmt == "yara":
        if re.search(r"(?im)^\s*(?:include|import)\b", content):
            errors.append("YARA include/import directives are not accepted.")
        if not re.search(r"(?m)^\s*rule\s+[A-Za-z_][A-Za-z0-9_]*\s*(?::[^{]+)?\{", content):
            errors.append("A YARA rule declaration is required.")
        if content.count("{") != content.count("}"):
            errors.append("YARA braces are unbalanced.")
        for key in ("strings", "condition"):
            if not re.search(rf"(?m)^\s*{key}\s*:", content):
                errors.append(f"YARA {key} section is required.")
    elif fmt == "suricata":
        text = content.strip()
        if "\n" in text: errors.append("Submit exactly one Suricata rule.")
        if not re.match(r"^(?:alert|pass|drop|reject)\s+\S+\s+\S+\s+\S+\s+\S+\s+\S+\s+\S+\s+\(", text):
            errors.append("A supported Suricata rule header is required.")
        if not re.search(r"\)\s*$", text): errors.append("Suricata rule must end with a closing parenthesis.")
        if not re.search(r'\bmsg\s*:\s*"[^"]+"', text): errors.append("A non-empty msg option is required.")
        sid = re.search(r"\bsid\s*:\s*(\d+)\s*;", text)
        if not sid or not 1 <= int(sid.group(1)) <= 9999999: errors.append("A valid sid is required.")
        if not re.search(r"\brev\s*:\s*\d+\s*;", text): errors.append("A numeric rev option is required.")
    else:
        raise ValueError("Rule format must be Sigma, YARA or Suricata.")
    return {"valid": not errors, "errors": errors, "validator": "bounded_structural_lint",
            "native_engine_executed": False, "deployment_performed": False,
            "note": "Structural checks only; native engine validation is still required."}

class DetectionEngineeringRegistry:
    """Versioned candidate registry with review-only approval and immutable audit records."""
    def __init__(self, database_path="logs/ultron_detection_engineering.sqlite3"):
        self.database_path = str(database_path)
        self._lock = RLock()
        Path(self.database_path).parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as db:
            db.executescript("""
            CREATE TABLE IF NOT EXISTS detection_candidates(
              rule_id TEXT PRIMARY KEY,name TEXT NOT NULL,format TEXT NOT NULL,version INTEGER NOT NULL,
              content TEXT NOT NULL,status TEXT NOT NULL,validation_json TEXT NOT NULL DEFAULT '{}',
              created_at TEXT NOT NULL,updated_at TEXT NOT NULL,created_by TEXT NOT NULL,
              reviewed_by TEXT NOT NULL DEFAULT '',review_rationale TEXT NOT NULL DEFAULT '');
            CREATE TABLE IF NOT EXISTS detection_candidate_versions(
              rule_id TEXT NOT NULL,version INTEGER NOT NULL,content TEXT NOT NULL,created_at TEXT NOT NULL,
              actor TEXT NOT NULL,PRIMARY KEY(rule_id,version));
            CREATE TABLE IF NOT EXISTS detection_engineering_audit(
              audit_id TEXT PRIMARY KEY,rule_id TEXT NOT NULL,action TEXT NOT NULL,version INTEGER NOT NULL,
              actor TEXT NOT NULL,details_json TEXT NOT NULL,created_at TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS detection_candidate_semantic_validations(
              rule_id TEXT NOT NULL,version INTEGER NOT NULL,candidate_sha256 TEXT NOT NULL,
              report_json TEXT NOT NULL,actor TEXT NOT NULL,created_at TEXT NOT NULL,
              PRIMARY KEY(rule_id,version));
            """)
    @contextmanager
    def _connect(self):
        db = sqlite3.connect(self.database_path, timeout=5)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        try:
            yield db
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()
    def _audit(self, db, rule_id, action, version, actor, details):
        db.execute("INSERT INTO detection_engineering_audit VALUES(?,?,?,?,?,?,?)",
                   (str(uuid.uuid4()),rule_id,action,version,actor,json.dumps(details,sort_keys=True)[:4000],_utc()))
    def create_candidate(self, name, rule_format, content, actor="operator"):
        name = _required(name,"name",120); actor = _required(actor,"actor",80)
        content = _required(content,"content",MAX_RULE_BYTES)
        fmt = str(rule_format or "").strip().lower()
        if fmt not in FORMATS: raise ValueError("Rule format must be Sigma, YARA or Suricata.")
        if len(content.encode("utf-8")) > MAX_RULE_BYTES: raise ValueError("Rule content exceeds 64 KiB.")
        rid = str(uuid.uuid4()); now = _utc()
        with self._lock, self._connect() as db:
            if db.execute("SELECT COUNT(*) FROM detection_candidates").fetchone()[0] >= MAX_RULES:
                raise ValueError("Candidate registry is full.")
            db.execute("""INSERT INTO detection_candidates
              (rule_id,name,format,version,content,status,validation_json,created_at,updated_at,created_by)
              VALUES(?,?,?,?,?,'draft','{}',?,?,?)""",(rid,name,fmt,1,content,now,now,actor))
            db.execute("INSERT INTO detection_candidate_versions VALUES(?,?,?,?,?)",(rid,1,content,now,actor))
            self._audit(db,rid,"candidate_created",1,actor,{"format":fmt})
        return self.get_candidate(rid)
    def revise_candidate(self, rule_id, content, actor="operator"):
        """Append a new immutable candidate version; never modify an existing version."""
        item = self.get_candidate(rule_id)
        content = _required(content, "content", MAX_RULE_BYTES)
        if len(content.encode("utf-8")) > MAX_RULE_BYTES:
            raise ValueError("Rule content exceeds 64 KiB.")
        actor = _required(actor, "actor", 80)
        version = item["version"] + 1
        now = _utc()
        with self._lock, self._connect() as db:
            current = db.execute(
                "SELECT version FROM detection_candidates WHERE rule_id=?", (rule_id,)
            ).fetchone()
            if current is None or current["version"] != item["version"]:
                raise ValueError("Candidate changed during revision; reload and retry.")
            db.execute(
                "INSERT INTO detection_candidate_versions VALUES(?,?,?,?,?)",
                (rule_id, version, content, now, actor),
            )
            db.execute(
                """UPDATE detection_candidates SET version=?,content=?,status='draft',
                   validation_json='{}',updated_at=?,reviewed_by='',review_rationale=''
                   WHERE rule_id=?""",
                (version, content, now, rule_id),
            )
            self._audit(db, rule_id, "candidate_revised", version, actor,
                        {"previous_version": item["version"], "deployment_performed": False})
        return self.get_candidate(rule_id)

    def validate_candidate_native(self, rule_id, actor="operator", suricata_config=None):
        """Validate a candidate with its native parser/compiler; never deploy it."""
        from .native_rule_validation import NativeRuleValidator
        item = self.get_candidate(rule_id)
        report = NativeRuleValidator().validate(
            item["format"], item["content"], suricata_config=suricata_config
        )
        report["validation_level"] = "native"
        report["candidate_sha256"] = item["content_sha256"]
        status = "validated" if report.get("available") and report.get("valid") else "draft"
        reviewer = _required(actor, "actor", 80)
        with self._lock, self._connect() as db:
            current = db.execute(
                "SELECT version FROM detection_candidates WHERE rule_id=?", (rule_id,)
            ).fetchone()
            if current is None or current["version"] != item["version"]:
                raise ValueError("Candidate changed during validation; reload and retry.")
            db.execute(
                """UPDATE detection_candidates SET status=?,validation_json=?,updated_at=?,
                   reviewed_by='',review_rationale='' WHERE rule_id=?""",
                (status, json.dumps(report, sort_keys=True), _utc(), rule_id),
            )
            self._audit(
                db, rule_id, "candidate_native_validated", item["version"], reviewer, report
            )
        return self.get_candidate(rule_id)

    def get_candidate(self, rule_id):
        rid = _required(rule_id,"rule_id",64)
        with self._connect() as db: row = db.execute("SELECT * FROM detection_candidates WHERE rule_id=?",(rid,)).fetchone()
        if row is None: raise ValueError("Detection candidate was not found.")
        result = dict(row); result["validation"] = json.loads(result.pop("validation_json") or "{}")
        result["content_sha256"] = hashlib.sha256(result["content"].encode()).hexdigest()
        return result
    def validate_candidate(self, rule_id, actor="operator"):
        item = self.get_candidate(rule_id)
        reviewer = _required(actor, "actor", 80)
        report = _lint(item["format"], item["content"])
        report["candidate_sha256"] = item["content_sha256"]
        status = "structurally_validated" if report["valid"] else "draft"
        with self._lock, self._connect() as db:
            current = db.execute(
                "SELECT version FROM detection_candidates WHERE rule_id=?", (rule_id,)
            ).fetchone()
            if current is None or current["version"] != item["version"]:
                raise ValueError("Candidate changed during validation; reload and retry.")
            db.execute(
                """UPDATE detection_candidates SET status=?,validation_json=?,updated_at=?,
                   reviewed_by='',review_rationale='' WHERE rule_id=?""",
                (status, json.dumps(report, sort_keys=True), _utc(), rule_id),
            )
            self._audit(
                db, rule_id, "candidate_validated", item["version"], reviewer, report
            )
        return self.get_candidate(rule_id)
    def validate_candidate_semantics(self, rule_id, fixtures, actor="operator",
                                     suricata_config=None):
        """Run format-specific offline positive/negative fixtures for the current native-validated version."""
        from .semantic_rule_validation import (
            validate_sigma_semantics, validate_yara_semantics,
            validate_suricata_semantics,
        )
        item = self.get_candidate(rule_id)
        actor = _required(actor, "actor", 80)
        if (item["status"] != "validated"
                or item["validation"].get("validation_level") != "native"
                or item["validation"].get("candidate_sha256") != item["content_sha256"]
                or item["validation"].get("native_engine_executed") is not True
                or item["validation"].get("valid") is not True):
            raise ValueError("Matching successful native validation is required before semantic fixtures.")
        if not isinstance(fixtures, dict):
            raise ValueError("Semantic fixtures must be an object.")
        allowed_fixture_fields = {
            "sigma": {"positive_events", "negative_events"},
            "yara": {"positive_fixture", "negative_fixture"},
            "suricata": {"positive_pcap", "negative_pcap"},
        }[item["format"]]
        if set(fixtures) != allowed_fixture_fields:
            raise ValueError("Semantic fixture fields do not match the candidate format.")
        if item["format"] == "sigma":
            positive_events = fixtures.get("positive_events")
            negative_events = fixtures.get("negative_events")
            if not isinstance(positive_events, list) or not isinstance(negative_events, list):
                raise ValueError("Sigma semantic fixtures require positive_events and negative_events arrays.")
            report = validate_sigma_semantics(
                item["content"], positive_events, negative_events,
            )
        elif item["format"] == "yara":
            report = validate_yara_semantics(
                item["content"], fixtures.get("positive_fixture"),
                fixtures.get("negative_fixture"),
            )
        else:
            report = validate_suricata_semantics(
                item["content"], fixtures.get("positive_pcap"),
                fixtures.get("negative_pcap"), config_path=suricata_config,
            )
        fixture_hasher = hashlib.sha256()
        for field in sorted(allowed_fixture_fields):
            value = fixtures[field]
            encoded = value if isinstance(value, bytes) else json.dumps(
                value, sort_keys=True, separators=(",", ":"), ensure_ascii=True
            ).encode("utf-8")
            fixture_hasher.update(field.encode("utf-8") + b"\\0")
            fixture_hasher.update(len(encoded).to_bytes(8, "big"))
            fixture_hasher.update(encoded)
        report.update({
            "validation_level": "semantic_fixture",
            "fixture_sha256": fixture_hasher.hexdigest(),
            "candidate_sha256": item["content_sha256"],
            "candidate_version": item["version"],
            "deployment_performed": False,
            "live_targets_contacted": False,
            "response_actions_performed": False,
        })
        with self._lock, self._connect() as db:
            current = db.execute(
                "SELECT version FROM detection_candidates WHERE rule_id=?", (rule_id,)
            ).fetchone()
            if current is None or current["version"] != item["version"]:
                raise ValueError("Candidate changed during semantic validation; reload and retry.")
            db.execute(
                """INSERT OR REPLACE INTO detection_candidate_semantic_validations
                   (rule_id,version,candidate_sha256,report_json,actor,created_at)
                   VALUES(?,?,?,?,?,?)""",
                (rule_id, item["version"], item["content_sha256"],
                 json.dumps(report, sort_keys=True), actor, _utc()),
            )
            self._audit(
                db, rule_id, "candidate_semantic_validated", item["version"], actor, report
            )
        return report

    def semantic_validation_status(self, rule_id):
        """Return whether the exact current candidate version has passing semantic fixtures."""
        item = self.get_candidate(rule_id)
        with self._connect() as db:
            row = db.execute(
                """SELECT candidate_sha256,report_json,actor,created_at
                   FROM detection_candidate_semantic_validations
                   WHERE rule_id=? AND version=?""",
                (rule_id, item["version"]),
            ).fetchone()
        if row is None:
            return {"required": True, "passed": False, "reason": "semantic_fixtures_missing"}
        report = json.loads(row["report_json"] or "{}")
        passed = (
            row["candidate_sha256"] == item["content_sha256"]
            and report.get("candidate_sha256") == item["content_sha256"]
            and report.get("candidate_version") == item["version"]
            and report.get("validation_level") == "semantic_fixture"
            and bool(re.fullmatch(r"[0-9a-f]{64}", str(report.get("fixture_sha256", ""))))
            and report.get("available") is True
            and report.get("valid") is True
        )
        return {
            "required": True, "passed": passed,
            "reason": "" if passed else "semantic_fixtures_failed_or_stale",
            "engine": report.get("engine", ""),
            "candidate_sha256": row["candidate_sha256"],
            "created_at": row["created_at"],
        }

    def review_candidate(self, rule_id, decision, reviewer, rationale):
        decision = str(decision or "").strip().lower()
        reviewer = _required(reviewer,"reviewer",80); rationale = _required(rationale,"rationale",500)
        if decision not in {"approve_export","approve_deploy","reject"}: raise ValueError("Decision must be approve_export, approve_deploy or reject.")
        item = self.get_candidate(rule_id)
        if decision != "reject" and (
                item["status"] != "validated" or not item["validation"].get("valid")
                or item["validation"].get("validation_level") != "native"
                or item["validation"].get("native_engine_executed") is not True
                or item["validation"].get("candidate_sha256") != item["content_sha256"]):
            raise ValueError("Matching successful native engine validation must pass before approval.")
        status = ("approved_for_export_only" if decision == "approve_export" else
                  "approved_for_deployment" if decision == "approve_deploy" else "rejected")
        with self._lock, self._connect() as db:
            current = db.execute(
                "SELECT version,status,validation_json FROM detection_candidates WHERE rule_id=?",
                (rule_id,),
            ).fetchone()
            if current is None or current["version"] != item["version"]:
                raise ValueError("Candidate changed during review; reload and retry.")
            current_validation = json.loads(current["validation_json"] or "{}")
            if decision != "reject" and (
                    current["status"] != "validated"
                    or current_validation.get("validation_level") != "native"
                    or current_validation.get("candidate_sha256") != item["content_sha256"]
                    or current_validation.get("native_engine_executed") is not True
                    or current_validation.get("valid") is not True):
                raise ValueError("Current candidate version does not have matching successful native validation.")
            if decision == "approve_deploy":
                semantic_row = db.execute(
                    """SELECT candidate_sha256,report_json FROM detection_candidate_semantic_validations
                       WHERE rule_id=? AND version=?""",
                    (rule_id, item["version"]),
                ).fetchone()
                semantic_report = json.loads(semantic_row["report_json"] or "{}") if semantic_row else {}
                if (semantic_row is None
                        or semantic_row["candidate_sha256"] != item["content_sha256"]
                        or semantic_report.get("candidate_sha256") != item["content_sha256"]
                        or semantic_report.get("candidate_version") != item["version"]
                        or semantic_report.get("validation_level") != "semantic_fixture"
                        or not re.fullmatch(r"[0-9a-f]{64}", str(semantic_report.get("fixture_sha256", "")))
                        or semantic_report.get("available") is not True
                        or semantic_report.get("valid") is not True):
                    raise ValueError("Passing semantic positive/negative fixtures are required before deployment approval.")
            db.execute(
                """UPDATE detection_candidates SET status=?,updated_at=?,reviewed_by=?,
                   review_rationale=? WHERE rule_id=?""",
                (status, _utc(), reviewer, rationale, rule_id),
            )
            self._audit(
                db, rule_id, decision, item["version"], reviewer,
                {"rationale": rationale, "deployment_performed": False,
                 "deployment_authorized": decision == "approve_deploy",
                 "candidate_sha256": item["content_sha256"]},
            )
        return self.get_candidate(rule_id)
    def rollback_candidate(self, rule_id, target_version, reviewer, rationale):
        reviewer = _required(reviewer,"reviewer",80); rationale = _required(rationale,"rationale",500)
        if isinstance(target_version,bool) or not isinstance(target_version,int) or target_version < 1:
            raise ValueError("target_version must be a positive integer.")
        item = self.get_candidate(rule_id)
        if target_version >= item["version"]: raise ValueError("Rollback target must be an earlier version.")
        with self._lock, self._connect() as db:
            current = db.execute(
                "SELECT version FROM detection_candidates WHERE rule_id=?", (rule_id,)
            ).fetchone()
            if current is None or current["version"] != item["version"]:
                raise ValueError("Candidate changed during rollback; reload and retry.")
            prior = db.execute("SELECT content FROM detection_candidate_versions WHERE rule_id=? AND version=?",
                               (rule_id,target_version)).fetchone()
            if prior is None: raise ValueError("Requested candidate version does not exist.")
            version = item["version"] + 1; now = _utc(); content = prior["content"]
            db.execute("INSERT INTO detection_candidate_versions VALUES(?,?,?,?,?)",(rule_id,version,content,now,reviewer))
            db.execute("""UPDATE detection_candidates SET version=?,content=?,status='draft',
              validation_json='{}',updated_at=?,reviewed_by='',review_rationale=? WHERE rule_id=?""",
                       (version,content,now,rationale,rule_id))
            self._audit(db,rule_id,"rollback_to_version",version,reviewer,{"source_version":target_version,"rationale":rationale,"deployment_performed":False})
        return self.get_candidate(rule_id)
    def list_candidates(self, limit=50, status=None):
        if isinstance(limit,bool) or not isinstance(limit,int) or not 1 <= limit <= 100:
            raise ValueError("limit must be between 1 and 100.")
        with self._connect() as db:
            if status:
                rows=db.execute("SELECT rule_id,name,format,version,status,updated_at,created_by,reviewed_by FROM detection_candidates WHERE status=? ORDER BY updated_at DESC LIMIT ?",(str(status)[:40],limit)).fetchall()
            else:
                rows=db.execute("SELECT rule_id,name,format,version,status,updated_at,created_by,reviewed_by FROM detection_candidates ORDER BY updated_at DESC LIMIT ?",(limit,)).fetchall()
        return [dict(row) for row in rows]
    def audit_history(self, rule_id, limit=50):
        if isinstance(limit,bool) or not isinstance(limit,int) or not 1 <= limit <= 100: raise ValueError("limit must be between 1 and 100.")
        with self._connect() as db:
            rows=db.execute("SELECT action,version,actor,details_json,created_at FROM detection_engineering_audit WHERE rule_id=? ORDER BY created_at DESC LIMIT ?",(_required(rule_id,"rule_id",64),limit)).fetchall()
        return [{**dict(row),"details":json.loads(row["details_json"])} for row in rows]
    @staticmethod
    def run_fixture_validation(scenarios, dataset_label, lab_scope="offline_fixture"):
        from .detection_intelligence import DetectionIntelligence
        label=_required(dataset_label,"dataset_label",120)
        if lab_scope != "offline_fixture": raise ValueError("Only offline_fixture validation is currently supported.")
        if not isinstance(scenarios,list) or not 1 <= len(scenarios) <= 100: raise ValueError("Provide 1 to 100 offline fixture scenarios.")
        report=DetectionIntelligence.evaluate_labeled_scenarios(scenarios)
        return {**report,"dataset_label":label,"lab_scope":"offline_fixture","live_targets_contacted":False,
                "scans_performed":False,"response_actions_performed":False}
    @staticmethod
    def inspect_artifact_metadata(data):
        if not isinstance(data,bytes) or not data: raise ValueError("Artifact input must be non-empty bytes.")
        if len(data)>MAX_ARTIFACT_BYTES: raise ValueError("Artifact exceeds the 10 MiB static-inspection limit.")
        if data.startswith(b"MZ"): kind="windows_pe_candidate"
        elif data.startswith(b"\x7fELF"): kind="linux_elf_candidate"
        elif data.startswith(b"PK\x03\x04"): kind="zip_container_candidate"
        elif data.startswith(b"%PDF"): kind="pdf_candidate"
        else: kind="unknown"
        return {"sha256":hashlib.sha256(data).hexdigest(),"size_bytes":len(data),"type_hint":kind,
                "inspection":"static_metadata_only","execution_performed":False,"archive_extracted":False,
                "network_access_performed":False,"sandbox_execution_available":False,
                "note":"Not malware detonation and not a sandbox verdict."}
    def status(self):
        with self._connect() as db:
            count=db.execute("SELECT COUNT(*) FROM detection_candidates").fetchone()[0]
            approved=db.execute("SELECT COUNT(*) FROM detection_candidates WHERE status='approved_for_export_only'").fetchone()[0]
        from .native_rule_validation import NativeRuleValidator
        from .malware_sandbox import MalwareSandbox
        engines = NativeRuleValidator.available_engines()
        sandbox = MalwareSandbox.status()
        return {"candidate_count":count,"approved_for_export_only":approved,"formats":sorted(FORMATS),
                "native_rule_engines_available":all(engines.values()),"native_engines":engines,
                "deployment_available":True,"malware_sandbox_execution_available":False,
                "malware_sandbox":sandbox,"validation_scope":"offline_fixtures_only"}

    def record_ai_draft_metadata(self, rule_id, actor, metadata):
        """Append bounded AI provenance to audit history; raw prompts are never stored."""
        rid = _required(rule_id, "rule_id", 64)
        actor = _required(actor, "actor", 80)
        if not isinstance(metadata, dict):
            raise ValueError("AI draft metadata must be an object.")
        techniques = metadata.get("mitre_techniques", [])
        if not isinstance(techniques, list) or len(techniques) > 10:
            raise ValueError("MITRE suggestions must be a bounded list.")
        safe_techniques = [
            item for item in techniques
            if isinstance(item, str) and re.fullmatch(r"T[0-9]{4}(?:\\.[0-9]{3})?", item)
        ]
        details = {
            "provider": _required(str(metadata.get("provider", "")), "provider", 40),
            "model": _required(str(metadata.get("model", "")), "model", 128),
            "rationale": _required(str(metadata.get("rationale", "")), "rationale", 1000),
            "mitre_techniques": safe_techniques,
            "mitre_mapping_status": "ai_suggested_unverified",
            "request_sha256": str(metadata.get("request_sha256", ""))[:64],
            "evidence_context_sha256": str(metadata.get("evidence_context_sha256", ""))[:64],
            "generation_mode": "ai_assisted_candidate_only",
            "deployment_performed": False,
            "live_sensor_modified": False,
        }
        with self._lock, self._connect() as db:
            row = db.execute("SELECT version FROM detection_candidates WHERE rule_id=?", (rid,)).fetchone()
            if row is None:
                raise ValueError("Detection candidate was not found.")
            self._audit(db, rid, "ai_draft_generated", row["version"], actor, details)
        return details
