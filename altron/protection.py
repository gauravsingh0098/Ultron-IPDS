"""Approval-first planners for ALTRON host and data protection domains."""
from dataclasses import dataclass

@dataclass(frozen=True)
class ProtectionProposal:
    domain: str
    action: str
    reason: str
    approval_required: bool = True
    reversible: bool = False

class ProtectionPlanner:
    """Plans controls; actual OS/database changes belong to reviewed adapters."""
    def propose(self, domain, reason):
        allowed = {
            "database": ("DATABASE_READ_ONLY", True),
            "credentials": ("CREDENTIAL_ROTATION", True),
            "process": ("PROCESS_TERMINATION", True),
            "lateral_movement": ("PARTIAL_ISOLATION", False),
            "backup": ("BACKUP_RESTORE", True),
            "server": ("FULL_ISOLATION", True),
            "emergency": ("EMERGENCY_LOCKDOWN", True),
        }
        key = str(domain).lower()
        if key not in allowed: raise ValueError("Unknown protection domain.")
        action, approval = allowed[key]
        return ProtectionProposal(key, action, str(reason)[:400], approval_required=approval,
                                  reversible=action == "PARTIAL_ISOLATION")
