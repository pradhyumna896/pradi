"""Structured Pydantic models for safe, typed PRADI remediation workflows."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from pradi.core.models import utc_now


class RiskLevel(StrEnum):
    """Risk classification governing approval and policy enforcement."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    RESTRICTED = "RESTRICTED"


class ActionType(StrEnum):
    """Closed allowlist of typed remediation actions. Arbitrary shell execution is forbidden."""

    SET_JSON_CONFIG_KEY = "set_json_config_key"
    SET_ENV_CONFIG_KEY = "set_env_config_key"
    CREATE_DIRECTORY = "create_directory"
    DOCKER_RESTART_CONTAINER = "docker_restart_container"
    COMPOSE_RESTART_SERVICE = "compose_restart_service"
    COMPOSE_REBUILD_SERVICE = "compose_rebuild_service"
    MANUAL_ACTION = "manual_action"
    # Explicitly typed restricted actions so policy checks always block them clearly.
    RESTRICTED_DELETE = "restricted_delete"
    RESTRICTED_SHELL = "restricted_shell"


class ApprovalDecision(StrEnum):
    """Recorded user decision on a proposed remediation plan."""

    APPROVED = "approved"
    REJECTED = "rejected"
    AUTO_POLICY = "auto_policy"
    BLOCKED = "blocked"
    OBSERVE_ONLY = "observe_only"


class RemediationPlan(BaseModel):
    """Complete structured proposal shown to the user before requesting approval."""

    model_config = ConfigDict(extra="forbid")

    action_id: str
    incident_id: str
    identified_cause: str
    action_type: ActionType
    target_resource: str
    parameters: dict[str, Any] = Field(default_factory=dict)
    exact_change: str
    preview_diff: str = ""
    reason: str
    expected_outcome: str
    risk_level: RiskLevel
    required_permissions: list[str] = Field(default_factory=list)
    preconditions: list[str] = Field(default_factory=list)
    backup_required: bool = True
    verification_steps: list[str] = Field(default_factory=list)
    rollback_procedure: str
    potential_impact: str
    plan_hash: str = ""
    created_at: datetime = Field(default_factory=utc_now)

    def compute_hash(self) -> str:
        """Compute a deterministic SHA-256 hash over immutable plan fields."""
        canonical = json.dumps(
            {
                "action_id": self.action_id,
                "incident_id": self.incident_id,
                "action_type": self.action_type.value,
                "target_resource": self.target_resource,
                "parameters": self.parameters,
                "risk_level": self.risk_level.value,
            },
            sort_keys=True,
        )
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class PolicyDecision(BaseModel):
    """Outcome of checking a RemediationPlan against active security policies."""

    model_config = ConfigDict(extra="forbid")

    allowed: bool
    requires_approval: bool
    reason: str
    blocked_code: str | None = None


class VerificationResult(BaseModel):
    """Independent verification outcome after executing a remediation."""

    model_config = ConfigDict(extra="forbid")

    passed: bool
    evidence: str
    checked_at: datetime = Field(default_factory=utc_now)


class RollbackResult(BaseModel):
    """Result of attempting safe rollback after a failed verification."""

    model_config = ConfigDict(extra="forbid")

    attempted: bool
    succeeded: bool
    verified_restored: bool = False
    backup_path: str | None = None
    message: str


class ExecutionResult(BaseModel):
    """End-to-end record of planning, approval, execution, verification, and rollback."""

    model_config = ConfigDict(extra="forbid")

    action_id: str
    incident_id: str
    status: str  # verified, rejected, blocked, observe_only, rolled_back, failed
    decision: ApprovalDecision
    backup_path: str | None = None
    executed: bool = False
    execution_message: str = ""
    verification: VerificationResult | None = None
    rollback: RollbackResult | None = None
    manual_guidance: str | None = None
