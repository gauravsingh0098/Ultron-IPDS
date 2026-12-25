"""Controlled deployment of natively validated detection rules.

Rules are published only after an explicit reviewer decision. Sigma/YARA files are
published to a configured managed directory; Suricata can additionally be reloaded
through its local Unix control socket when that option is explicitly enabled.
"""
from __future__ import annotations

import hashlib
import os
import sqlite3
import subprocess
import tempfile
import uuid
import stat
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path


_EXTENSIONS = {"sigma": ".yml", "yara": ".yar", "suricata": ".rules"}
_MAX_RULE_BYTES = 64 * 1024


def _utc() -> str:
    return datetime.now(timezone.utc).isoformat()


class RuleDeploymentService:
    """Publish approved, native-validated rules into an operator-managed directory."""

    def __init__(self, registry, settings_getter, runner=subprocess.run):
        if registry is None or not callable(getattr(registry, "get_candidate", None)):
            raise ValueError("A detection engineering registry is required.")
        if not callable(settings_getter):
            raise ValueError("settings_getter must be callable.")
        self.registry = registry
        self.settings_getter = settings_getter
        self.runner = runner
        self.database_path = str(registry.database_path)
        with self._connect() as db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS detection_deployments (
                    deployment_id TEXT PRIMARY KEY,
                    rule_id TEXT NOT NULL,
                    version INTEGER NOT NULL,
                    format TEXT NOT NULL,
                    target_path TEXT NOT NULL,
                    backup_path TEXT NOT NULL DEFAULT '',
                    content_sha256 TEXT NOT NULL,
                    status TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
            """)

    @contextmanager
    def _connect(self):
        db = sqlite3.connect(self.database_path, timeout=5)
        db.row_factory = sqlite3.Row
        try:
            yield db
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def _settings(self):
        settings = self.settings_getter()
        if not isinstance(settings, dict):
            raise ValueError("Rule deployment settings are unavailable.")
        if settings.get("rule_deployment_enabled") is not True:
            raise RuntimeError("Rule deployment is disabled in settings.")
        root = settings.get("rule_deployment_root")
        if not isinstance(root, str) or not root.strip():
            raise ValueError("Configure an absolute managed rule deployment directory.")
        path = Path(root).expanduser()
        if not path.is_absolute() or path == Path("/") or path == Path.home():
            raise ValueError("Deployment directory must be an absolute, dedicated directory.")
        return settings, path

    @staticmethod
    def _atomic_write(target: Path, data: bytes):
        fd, temporary = tempfile.mkstemp(prefix=".ultron-rule-", dir=str(target.parent))
        try:
            with os.fdopen(fd, "wb") as stream:
                if hasattr(os, "fchmod"):
                    os.fchmod(stream.fileno(), 0o640)
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, target)
            if os.name != "nt":
                dir_fd = os.open(str(target.parent), os.O_RDONLY)
                try:
                    os.fsync(dir_fd)
                finally:
                    os.close(dir_fd)
        finally:
            try:
                os.unlink(temporary)
            except FileNotFoundError:
                pass

    @staticmethod
    def _read_regular_file(path: Path) -> bytes:
        flags = os.O_RDONLY
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        fd = os.open(str(path), flags)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise ValueError("Existing deployment target is not a regular file.")
            with os.fdopen(fd, "rb", closefd=False) as stream:
                data = stream.read(_MAX_RULE_BYTES + 1)
            if len(data) > _MAX_RULE_BYTES:
                raise ValueError("Existing deployment target exceeds the rule size limit.")
            return data
        finally:
            os.close(fd)

    def _suricata_reload(self, settings):
        if settings.get("suricata_rule_reload_enabled") is not True:
            return {"attempted": False, "reloaded": False, "note": "Suricata reload is not enabled."}
        binary = settings.get("suricatasc_path", "/usr/bin/suricatasc")
        socket_path = settings.get("suricata_socket", "")
        if (not isinstance(binary, str) or not Path(binary).is_absolute()
                or not isinstance(socket_path, str) or not Path(socket_path).is_absolute()):
            raise ValueError("Suricata control binary and socket must be absolute paths.")
        if (not Path(binary).is_file() or not os.access(binary, os.X_OK)
                or not Path(socket_path).is_socket()):
            raise ValueError("Configured Suricata control binary or Unix socket is unavailable.")
        result = self.runner(
            [binary, "-s", socket_path, "-c", "reload-rules"],
            capture_output=True, text=True, timeout=10, check=False,
        )
        if result.returncode != 0:
            detail = (getattr(result, "stderr", "") or getattr(result, "stdout", "") or "")[:300]
            raise RuntimeError("Suricata reload failed: " + detail)
        return {"attempted": True, "reloaded": True, "note": "Suricata acknowledged reload-rules."}

    def deploy_candidate(self, rule_id, actor="operator", automatic=False):
        if not isinstance(automatic, bool):
            raise ValueError("automatic must be boolean.")
        actor = str(actor or "").strip()
        if not actor or len(actor) > 80:
            raise ValueError("actor is invalid.")
        settings, configured_root = self._settings()
        candidate = self.registry.get_candidate(rule_id)
        validation = candidate.get("validation") or {}
        semantic = self.registry.semantic_validation_status(rule_id)
        if semantic.get("passed") is not True:
            raise ValueError("Current candidate version must pass semantic positive/negative fixtures before deployment.")
        if automatic:
            if settings.get("rule_auto_deploy_enabled") is not True:
                raise RuntimeError("Automatic AI rule deployment is disabled in settings.")
            if candidate.get("status") != "validated":
                raise ValueError("Automatic deployment requires a currently native-validated candidate.")
            history = self.registry.audit_history(candidate["rule_id"])
            if not any(entry.get("action") == "ai_draft_generated"
                       and entry.get("version") == candidate.get("version") for entry in history):
                raise ValueError("Automatic deployment is restricted to the current AI-generated candidate version.")
        elif candidate.get("status") != "approved_for_deployment":
            raise ValueError("A reviewer must explicitly approve this exact candidate version for deployment.")
        if (validation.get("validation_level") != "native" or validation.get("valid") is not True
                or validation.get("native_engine_executed") is not True
                or validation.get("candidate_sha256") != candidate.get("content_sha256")):
            raise ValueError("Current candidate version must pass native validation before deployment.")
        rule_format = candidate.get("format")
        if rule_format not in _EXTENSIONS:
            raise ValueError("Unsupported detection rule format.")
        try:
            normalized_rule_id = str(uuid.UUID(candidate["rule_id"]))
        except (ValueError, TypeError, KeyError, AttributeError):
            raise ValueError("Candidate ID is not a canonical UUID.") from None
        if normalized_rule_id != candidate["rule_id"]:
            raise ValueError("Candidate ID is not a canonical UUID.")
        content = candidate.get("content", "").encode("utf-8")
        if not content or len(content) > _MAX_RULE_BYTES:
            raise ValueError("Candidate rule content is empty or exceeds the size limit.")

        configured_root.mkdir(mode=0o750, parents=True, exist_ok=True)
        if configured_root.is_symlink():
            raise ValueError("Deployment root cannot be a symbolic link.")
        root = configured_root.resolve(strict=True)
        if root == Path("/") or root == Path.home().resolve():
            raise ValueError("Deployment root must be a dedicated directory.")
        target_dir = root / rule_format
        target_dir.mkdir(mode=0o750, exist_ok=True)
        if target_dir.is_symlink() or target_dir.resolve(strict=True).parent != root:
            raise ValueError("Deployment format directory escaped the configured root.")
        target = target_dir / (candidate["rule_id"] + _EXTENSIONS[rule_format])
        if target.is_symlink():
            raise ValueError("Deployment target cannot be a symbolic link.")

        backup_path = ""
        if target.exists():
            previous = self._read_regular_file(target)
            backup_dir = root / ".backups"
            backup_dir.mkdir(mode=0o700, exist_ok=True)
            if backup_dir.is_symlink():
                raise ValueError("Deployment backup directory cannot be a symbolic link.")
            backup = backup_dir / (candidate["rule_id"] + f".v{candidate['version']}."
                                   + uuid.uuid4().hex + ".bak")
            self._atomic_write(backup, previous)
            backup_path = str(backup)

        digest = hashlib.sha256(content).hexdigest()
        self._atomic_write(target, content)
        reload_result = {"attempted": False, "reloaded": False,
                         "note": "Rule file published; runtime reload is engine-specific."}
        try:
            if rule_format == "suricata":
                reload_result = self._suricata_reload(settings)
        except Exception:
            if backup_path:
                self._atomic_write(target, self._read_regular_file(Path(backup_path)))
            else:
                target.unlink(missing_ok=True)
            raise

        deployment_id = str(uuid.uuid4())
        now = _utc()
        with self._connect() as db:
            db.execute(
                """INSERT INTO detection_deployments
                   (deployment_id,rule_id,version,format,target_path,backup_path,
                    content_sha256,status,actor,created_at,updated_at)
                   VALUES(?,?,?,?,?,?,?,'deployed',?,?,?)""",
                (deployment_id, candidate["rule_id"], candidate["version"], rule_format,
                 str(target), backup_path, digest, actor, now, now),
            )
        return {
            "deployment_id": deployment_id, "rule_id": candidate["rule_id"],
            "version": candidate["version"], "format": rule_format,
            "status": "deployed", "content_sha256": digest,
            "runtime_reload": reload_result, "deployment_performed": True,
            "target_path": str(target),
        }

    def auto_deploy_candidate(self, rule_id, actor="ultron-auto"):
        """Automatically publish only an AI-generated candidate after native validation.

        This path is disabled by default and requires both deployment policy switches.
        """
        return self.deploy_candidate(rule_id, actor=actor, automatic=True)

    def rollback_latest(self, rule_id, actor="operator"):
        actor = str(actor or "").strip()
        if not actor or len(actor) > 80:
            raise ValueError("actor is invalid.")
        settings = self.settings_getter()
        if not isinstance(settings, dict):
            raise ValueError("Rule deployment settings are unavailable.")
        with self._connect() as db:
            row = db.execute(
                """SELECT * FROM detection_deployments
                   WHERE rule_id=? AND status='deployed'
                   ORDER BY created_at DESC LIMIT 1""", (str(rule_id),)
            ).fetchone()
        if row is None:
            raise ValueError("No active deployment is available to roll back.")
        root_value = settings.get("rule_deployment_root")
        if not isinstance(root_value, str) or not root_value.strip():
            raise ValueError("The original managed deployment directory must remain configured for rollback.")
        configured_root = Path(root_value).expanduser()
        if not configured_root.is_absolute() or configured_root.is_symlink() or not configured_root.is_dir():
            raise ValueError("Configured deployment root is unavailable or unsafe.")
        root = configured_root.resolve(strict=True)
        if row["format"] not in _EXTENSIONS:
            raise ValueError("Stored deployment format is invalid.")
        try:
            normalized_rule_id = str(uuid.UUID(row["rule_id"]))
        except (ValueError, TypeError, AttributeError):
            raise ValueError("Stored deployment candidate ID is invalid.") from None
        target = Path(row["target_path"])
        expected_target = root / row["format"] / (normalized_rule_id + _EXTENSIONS[row["format"]])
        if (not target.is_absolute() or target != expected_target
                or target.parent.is_symlink() or target.parent.resolve(strict=True) != expected_target.parent.resolve(strict=True)
                or target.is_symlink() or not target.is_file()):
            raise ValueError("Deployment target is missing or outside the configured managed directory.")
        current = self._read_regular_file(target)
        if hashlib.sha256(current).hexdigest() != row["content_sha256"]:
            raise ValueError("Deployment target changed outside ULTRON; refusing to overwrite it.")
        backup = row["backup_path"]
        if backup:
            backup_file = Path(backup)
            expected_backup_parent = root / ".backups"
            if (not backup_file.is_absolute() or backup_file.parent != expected_backup_parent
                    or backup_file.parent.is_symlink() or not backup_file.parent.is_dir()):
                raise ValueError("Stored deployment backup path is invalid.")
            backup_data = self._read_regular_file(backup_file)
            self._atomic_write(target, backup_data)
        else:
            target.unlink()
        reload_result = {"attempted": False, "reloaded": False,
                         "note": "File rollback completed; runtime reload is engine-specific."}
        if row["format"] == "suricata":
            try:
                reload_result = self._suricata_reload(settings)
            except Exception as exc:
                reload_result = {"attempted": True, "reloaded": False,
                                  "error": str(exc)[:300],
                                  "note": "Rule file rollback completed; engine reload needs operator attention."}
        with self._connect() as db:
            db.execute(
                "UPDATE detection_deployments SET status='rolled_back',actor=?,updated_at=? WHERE deployment_id=?",
                (actor, _utc(), row["deployment_id"]),
            )
        return {"deployment_id": row["deployment_id"], "rule_id": str(rule_id),
                "status": "rolled_back", "runtime_reload": reload_result,
                "deployment_performed": False}

    def status(self):
        settings = self.settings_getter()
        if not isinstance(settings, dict):
            settings = {}
        with self._connect() as db:
            deployed = db.execute(
                "SELECT COUNT(*) FROM detection_deployments WHERE status='deployed'"
            ).fetchone()[0]
        return {
            "deployment_enabled": settings.get("rule_deployment_enabled") is True,
            "auto_deploy_enabled": settings.get("rule_auto_deploy_enabled") is True,
            "managed_directory_configured": bool(settings.get("rule_deployment_root")),
            "managed_directory": str(settings.get("rule_deployment_root") or ""),
            "active_deployments": int(deployed),
            "suricata_runtime_reload_enabled": settings.get("suricata_rule_reload_enabled") is True,
            "suricata_socket": str(settings.get("suricata_socket") or ""),
            "suricatasc_path": str(settings.get("suricatasc_path") or "/usr/bin/suricatasc"),
            "supported_formats": sorted(_EXTENSIONS),
            "approval_required": True,
            "native_validation_required": True,
            "semantic_fixture_validation_required": True,
        }
