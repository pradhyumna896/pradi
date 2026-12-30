"""Structured remediation planner generating typed, previewable plans."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from pradi.core.exceptions import PradiError
from pradi.remediation.models import ActionType, RemediationPlan, RiskLevel


def plan_json_config_fix(
    *,
    action_id: str,
    incident_id: str,
    config_file: Path,
    key: str,
    new_value: Any,
    reason: str,
    identified_cause: str = "Incorrect or invalid JSON configuration value.",
) -> RemediationPlan:
    """Create a MEDIUM-risk plan to update a single top-level or dotted JSON key."""
    resolved = config_file.expanduser().resolve()
    old_value: Any = "<missing>"
    if resolved.exists():
        try:
            data = json.loads(resolved.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise PradiError(
                f"Cannot plan JSON update for '{resolved}': {exc}",
                exit_code=2,
            ) from exc
        if not isinstance(data, dict):
            raise PradiError(f"JSON file '{resolved}' must contain a top-level object.")
        cur: Any = data
        for part in key.split("."):
            if isinstance(cur, dict) and part in cur:
                cur = cur[part]
            else:
                cur = "<missing>"
                break
        old_value = cur

    diff_preview = (
        f"--- {resolved} (before)\n"
        f"+++ {resolved} (after)\n"
        f"- {key}: {json.dumps(old_value)}\n"
        f"+ {key}: {json.dumps(new_value)}"
    )

    plan = RemediationPlan(
        action_id=action_id,
        incident_id=incident_id,
        identified_cause=identified_cause,
        action_type=ActionType.SET_JSON_CONFIG_KEY,
        target_resource=str(resolved),
        parameters={"key": key, "new_value": new_value, "expected_old_value": old_value},
        exact_change=f"Update JSON key '{key}' from {old_value!r} to {new_value!r}.",
        preview_diff=diff_preview,
        reason=reason,
        expected_outcome=f"Key '{key}' in '{resolved}' holds validated value {new_value!r}.",
        risk_level=RiskLevel.MEDIUM,
        required_permissions=["file_read", "file_write"],
        preconditions=[
            f"Target file '{resolved}' exists and is valid JSON.",
            "Current user has write permission to the target file.",
        ],
        backup_required=True,
        verification_steps=[
            f"Re-parse '{resolved}' as JSON.",
            f"Confirm key '{key}' equals {new_value!r}.",
        ],
        rollback_procedure=(
            "Restore the timestamped backup file if verification fails and verify restored hash."
        ),
        potential_impact=(
            "Dependent application reading this config may need a manual reload after verification."
        ),
    )
    plan.plan_hash = plan.compute_hash()
    return plan


def plan_create_directory(
    *,
    action_id: str,
    incident_id: str,
    directory: Path,
    reason: str,
) -> RemediationPlan:
    """Create a LOW-risk plan to create a missing directory inside an authorized path."""
    resolved = directory.expanduser().resolve()
    plan = RemediationPlan(
        action_id=action_id,
        incident_id=incident_id,
        identified_cause="Required directory does not exist.",
        action_type=ActionType.CREATE_DIRECTORY,
        target_resource=str(resolved),
        parameters={"path": str(resolved)},
        exact_change=f"Create directory '{resolved}'.",
        preview_diff=f"+ mkdir {resolved}",
        reason=reason,
        expected_outcome=f"Directory '{resolved}' exists and is accessible.",
        risk_level=RiskLevel.LOW,
        required_permissions=["parent_dir_write"],
        preconditions=["Parent directory exists and is writable."],
        backup_required=False,
        verification_steps=[f"Confirm '{resolved}' exists and is a directory."],
        rollback_procedure="Remove only the newly created empty directory if verification fails.",
        potential_impact="Minimal: adds a single directory without altering existing files.",
    )
    plan.plan_hash = plan.compute_hash()
    return plan


def plan_manual_guidance(
    *,
    action_id: str,
    incident_id: str,
    category: str,
    target_resource: str,
    reason: str,
) -> RemediationPlan:
    """Create a safe non-executing plan explaining manual investigation/fix steps."""
    plan = RemediationPlan(
        action_id=action_id,
        incident_id=incident_id,
        identified_cause=f"Category '{category}' requires manual operator review.",
        action_type=ActionType.MANUAL_ACTION,
        target_resource=target_resource,
        exact_change="No automated change proposed (manual guidance only).",
        reason=reason,
        expected_outcome="Operator safely investigates and resolves the issue.",
        risk_level=RiskLevel.LOW,
        required_permissions=[],
        preconditions=[],
        backup_required=False,
        verification_steps=["Re-run 'pradi diagnose' or 'pradi scan' after manual resolution."],
        rollback_procedure="Not applicable (no automated modification performed).",
        potential_impact="None.",
    )
    plan.plan_hash = plan.compute_hash()
    return plan


def plan_restricted_placeholder(
    *,
    action_id: str,
    incident_id: str,
    action_type: ActionType,
    target_resource: str,
    exact_change: str,
) -> RemediationPlan:
    """Construct an explicitly RESTRICTED plan (always blocked by policy)."""
    plan = RemediationPlan(
        action_id=action_id,
        incident_id=incident_id,
        identified_cause="Requested destructive or arbitrary command operation.",
        action_type=action_type,
        target_resource=target_resource,
        exact_change=exact_change,
        reason="Constructed to demonstrate deterministic safety policy blocking.",
        expected_outcome="Blocked before any execution occurs.",
        risk_level=RiskLevel.RESTRICTED,
        required_permissions=["blocked"],
        preconditions=[],
        backup_required=True,
        verification_steps=[],
        rollback_procedure="Not applicable (execution blocked).",
        potential_impact="Potentially destructive — blocked by default.",
    )
    plan.plan_hash = plan.compute_hash()
    return plan
