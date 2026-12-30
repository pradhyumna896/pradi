"""Remediation policy engine enforcing least privilege, allowlists, and safe paths."""

from __future__ import annotations

import os
from pathlib import Path

from pradi.core.config import PradiConfig
from pradi.core.exceptions import ConnectorError
from pradi.core.models import RemediationMode
from pradi.integrations.docker.client import validate_docker_name
from pradi.remediation.models import ActionType, PolicyDecision, RemediationPlan, RiskLevel

# Only these action types may ever be executed by PRADI's executor.
EXECUTABLE_ACTION_TYPES: frozenset[ActionType] = frozenset(
    {
        ActionType.SET_JSON_CONFIG_KEY,
        ActionType.SET_ENV_CONFIG_KEY,
        ActionType.CREATE_DIRECTORY,
        ActionType.DOCKER_RESTART_CONTAINER,
        ActionType.COMPOSE_RESTART_SERVICE,
        ActionType.COMPOSE_REBUILD_SERVICE,
    }
)

# Docker/Compose actions always require explicit user approval.
DOCKER_ACTION_TYPES: frozenset[ActionType] = frozenset(
    {
        ActionType.DOCKER_RESTART_CONTAINER,
        ActionType.COMPOSE_RESTART_SERVICE,
        ActionType.COMPOSE_REBUILD_SERVICE,
    }
)

# Predefined low-risk actions allowed under policy-controlled automation mode.
POLICY_AUTO_ALLOWED_ACTIONS: frozenset[ActionType] = frozenset(
    {
        ActionType.CREATE_DIRECTORY,
    }
)

# Explicitly restricted action types blocked unconditionally.
RESTRICTED_ACTION_TYPES: frozenset[ActionType] = frozenset(
    {
        ActionType.RESTRICTED_DELETE,
        ActionType.RESTRICTED_SHELL,
    }
)


def validate_target_path(
    target_path: str,
    *,
    allowed_roots: list[Path] | None = None,
) -> tuple[bool, str]:
    """Validate that target_path is safe and stays inside allowed_roots if specified."""
    if not target_path or target_path.strip() == "":
        return False, "Target path cannot be empty."

    if "\x00" in target_path:
        return False, "Target path contains null bytes."

    try:
        resolved = Path(target_path).expanduser().resolve()
    except OSError as exc:
        return False, f"Invalid target path '{target_path}': {exc}"

    # Refuse touching dangerous system root paths directly.
    forbidden_roots = {Path("/"), Path("/etc/shadow"), Path("/etc/passwd"), Path("/boot")}
    if resolved in forbidden_roots:
        return False, f"Target path '{resolved}' is protected and blocked by safety policy."

    if allowed_roots:
        allowed_resolved = [root.expanduser().resolve() for root in allowed_roots]
        if not any(resolved == root or root in resolved.parents for root in allowed_resolved):
            return (
                False,
                f"Target path '{resolved}' is outside authorized root directory scope.",
            )

    return True, str(resolved)


def verify_plan_integrity(plan: RemediationPlan, approved_hash: str) -> bool:
    """Confirm the remediation plan has not changed since the user approved it."""
    if not approved_hash:
        return False
    return plan.compute_hash() == approved_hash


def evaluate_policy(
    plan: RemediationPlan,
    config: PradiConfig,
    *,
    allowed_roots: list[Path] | None = None,
) -> PolicyDecision:
    """Evaluate a RemediationPlan against mode, risk level, allowlist, and path checks."""
    # 1. Always block restricted or non-allowlisted operations.
    if plan.risk_level == RiskLevel.RESTRICTED or plan.action_type in RESTRICTED_ACTION_TYPES:
        return PolicyDecision(
            allowed=False,
            requires_approval=False,
            reason=(
                f"Blocked: action '{plan.action_type.value}' with risk '{plan.risk_level.value}' "
                "is RESTRICTED by PRADI safety policy."
            ),
            blocked_code="RESTRICTED_ACTION",
        )

    if plan.action_type == ActionType.MANUAL_ACTION:
        return PolicyDecision(
            allowed=False,
            requires_approval=False,
            reason="This issue requires manual human review rather than automated execution.",
            blocked_code="MANUAL_ONLY",
        )

    if plan.action_type not in EXECUTABLE_ACTION_TYPES:
        return PolicyDecision(
            allowed=False,
            requires_approval=False,
            reason=f"Blocked: action type '{plan.action_type.value}' is not in the allowlist.",
            blocked_code="NOT_ALLOWLISTED",
        )

    # 2. Prevent running automated modifications as root unless explicitly enabled.
    is_root = hasattr(os, "geteuid") and os.geteuid() == 0
    if is_root and not config.security.allow_root_execution:
        return PolicyDecision(
            allowed=False,
            requires_approval=False,
            reason="Blocked: root remediation execution is disabled by security policy.",
            blocked_code="ROOT_BLOCKED",
        )

    # 3. Validate target safety and scope.
    if plan.action_type in DOCKER_ACTION_TYPES:
        try:
            validate_docker_name(plan.target_resource)
        except ConnectorError as exc:
            return PolicyDecision(
                allowed=False,
                requires_approval=False,
                reason=f"Blocked: {exc.message}",
                blocked_code="UNAUTHORIZED_TARGET",
            )
    else:
        path_ok, path_msg = validate_target_path(plan.target_resource, allowed_roots=allowed_roots)
        if not path_ok:
            return PolicyDecision(
                allowed=False,
                requires_approval=False,
                reason=f"Blocked: {path_msg}",
                blocked_code="UNAUTHORIZED_TARGET",
            )

    # 4. Enforce operational mode.
    mode = config.security.remediation_mode
    if mode == RemediationMode.OBSERVE:
        return PolicyDecision(
            allowed=False,
            requires_approval=False,
            reason="Observe mode is active (read-only; no modifications permitted).",
            blocked_code="OBSERVE_MODE",
        )

    if mode == RemediationMode.POLICY:
        if plan.risk_level == RiskLevel.LOW and plan.action_type in POLICY_AUTO_ALLOWED_ACTIONS:
            return PolicyDecision(
                allowed=True,
                requires_approval=False,
                reason="Permitted by policy mode: predefined LOW-risk allowlisted operation.",
            )
        return PolicyDecision(
            allowed=True,
            requires_approval=True,
            reason=(
                "Policy mode permits auto-execution only for allowlisted LOW-risk actions; "
                "explicit approval is required."
            ),
        )

    # Default: APPROVAL MODE
    return PolicyDecision(
        allowed=True,
        requires_approval=True,
        reason="Approval mode (default): explicit user approval is required before execution.",
    )
