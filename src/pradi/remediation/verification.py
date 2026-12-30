"""Independent post-remediation verification against actual system/file state."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from pradi.core.exceptions import PradiError
from pradi.integrations.docker.client import inspect_container
from pradi.integrations.docker.compose import list_compose_services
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

    if plan.action_type == ActionType.DOCKER_RESTART_CONTAINER:
        container_name = str(plan.parameters.get("container") or plan.target_resource)
        try:
            detail = inspect_container(container_name)
        except PradiError as exc:
            return VerificationResult(passed=False, evidence=exc.message)
        if detail.state == "running" and detail.health != "unhealthy":
            return VerificationResult(
                passed=True,
                evidence=(
                    f"Verified container '{detail.name}' is '{detail.status}' "
                    f"(restarts={detail.restart_count})."
                ),
            )
        return VerificationResult(
            passed=False,
            evidence=(
                f"Container '{detail.name}' is '{detail.status}' "
                f"(exit_code={detail.exit_code}, health={detail.health})."
            ),
        )

    if plan.action_type in {
        ActionType.COMPOSE_RESTART_SERVICE,
        ActionType.COMPOSE_REBUILD_SERVICE,
    }:
        service_name = str(plan.parameters.get("service") or plan.target_resource)
        project = plan.parameters.get("project")
        raw_file = plan.parameters.get("file_path")
        file_path = Path(raw_file) if raw_file else None
        try:
            services = list_compose_services(project=project, file_path=file_path)
        except PradiError as exc:
            return VerificationResult(passed=False, evidence=exc.message)
        matched = [s for s in services if s.service == service_name]
        if not matched:
            return VerificationResult(
                passed=False,
                evidence=f"Compose service '{service_name}' was not found after execution.",
            )
        svc = matched[0]
        if svc.state == "running" and svc.health != "unhealthy":
            return VerificationResult(
                passed=True,
                evidence=f"Verified Compose service '{svc.service}' is '{svc.status}'.",
            )
        return VerificationResult(
            passed=False,
            evidence=f"Compose service '{svc.service}' is '{svc.status}' (exit={svc.exit_code}).",
        )

    return VerificationResult(
        passed=False,
        evidence=f"No automated verifier implemented for action type '{plan.action_type.value}'.",
    )
