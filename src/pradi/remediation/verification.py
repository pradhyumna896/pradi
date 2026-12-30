"""Independent post-remediation verification against actual system/file state."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from pradi.remediation.models import ActionType, RemediationPlan, VerificationResult


def _lookup_dotted(data: dict[str, Any], key: str) -> tuple[bool, Any]:
    cur: Any = data
    for part in key.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return False, None
    return True, cur


def verify_remediation(plan: RemediationPlan) -> VerificationResult:
    """Verify the actual resulting target state rather than trusting exit status."""
    target = Path(plan.target_resource)

    if plan.action_type == ActionType.SET_JSON_CONFIG_KEY:
        key = str(plan.parameters.get("key", ""))
        expected = plan.parameters.get("new_value")
        if not target.exists():
            return VerificationResult(
                passed=False,
                evidence=f"Target file '{target}' does not exist.",
            )
        try:
            data = json.loads(target.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            return VerificationResult(
                passed=False,
                evidence=f"Target JSON file '{target}' failed to parse: {exc}",
            )
        if not isinstance(data, dict):
            return VerificationResult(
                passed=False,
                evidence=f"Target JSON file '{target}' is not a JSON object.",
            )
        found, actual = _lookup_dotted(data, key)
        if not found:
            return VerificationResult(
                passed=False,
                evidence=f"Expected key '{key}' is missing in '{target}'.",
            )
        if actual != expected:
            return VerificationResult(
                passed=False,
                evidence=f"Key '{key}' in '{target}' is {actual!r}, expected {expected!r}.",
            )
        return VerificationResult(
            passed=True,
            evidence=f"Verified '{target}' parses cleanly and '{key}' == {actual!r}.",
        )

    if plan.action_type == ActionType.CREATE_DIRECTORY:
        if target.exists() and target.is_dir():
            return VerificationResult(
                passed=True,
                evidence=f"Verified directory '{target}' exists and is accessible.",
            )
        return VerificationResult(
            passed=False,
            evidence=f"Directory '{target}' was not found after execution.",
        )

    return VerificationResult(
        passed=False,
        evidence=f"No automated verifier implemented for action type '{plan.action_type.value}'.",
    )
