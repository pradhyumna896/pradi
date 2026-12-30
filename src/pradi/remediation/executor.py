"""Safe remediation executor enforcing approval, revalidation, backup, verify, and rollback."""

from __future__ import annotations

import json
import os
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import Any

from pradi.core.config import PradiConfig
from pradi.core.exceptions import PradiError
from pradi.integrations.docker.client import run_docker_cmd, validate_docker_name
from pradi.integrations.docker.compose import _compose_prefix
from pradi.remediation.models import (
    ActionType,
    ApprovalDecision,
    ExecutionResult,
    RemediationPlan,
)
from pradi.remediation.policies import evaluate_policy, verify_plan_integrity
from pradi.remediation.rollback import create_backup, perform_rollback
from pradi.remediation.verification import verify_remediation

VerifierFn = Callable[[RemediationPlan], Any]


def _set_dotted_json(data: dict[str, Any], key: str, value: Any) -> dict[str, Any]:
    parts = [p for p in key.split(".") if p]
    cur = data
    for part in parts[:-1]:
        if part not in cur or not isinstance(cur[part], dict):
            cur[part] = {}
        cur = cur[part]
    cur[parts[-1]] = value
    return data


def _write_json_atomic(path: Path, payload: dict[str, Any]) -> None:
    text = json.dumps(payload, indent=2) + "\n"
    temp_path: Path | None = None
    existing_mode = path.stat().st_mode & 0o777 if path.exists() else 0o600
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=path.parent,
            prefix=".pradi-edit-",
            suffix=".tmp",
            delete=False,
        ) as handle:
            temp_path = Path(handle.name)
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temp_path, existing_mode)
        os.replace(temp_path, path)
    except OSError:
        if temp_path is not None and temp_path.exists():
            temp_path.unlink(missing_ok=True)
        raise


def execute_remediation_plan(
    plan: RemediationPlan,
    config: PradiConfig,
    *,
    decision: ApprovalDecision,
    approved_plan_hash: str | None,
    backup_root: Path,
    allowed_roots: list[Path] | None = None,
    verifier: VerifierFn | None = None,
) -> ExecutionResult:
    """Execute only an explicitly approved or policy-authorized typed remediation plan."""
    policy = evaluate_policy(plan, config, allowed_roots=allowed_roots)

    if not policy.allowed:
        blocked_decision = (
            ApprovalDecision.OBSERVE_ONLY
            if policy.blocked_code == "OBSERVE_MODE"
            else ApprovalDecision.BLOCKED
        )
        return ExecutionResult(
            action_id=plan.action_id,
            incident_id=plan.incident_id,
            status="observe_only" if policy.blocked_code == "OBSERVE_MODE" else "blocked",
            decision=blocked_decision,
            executed=False,
            execution_message=policy.reason,
            manual_guidance=f"Manual step: {plan.exact_change}",
        )

    if decision == ApprovalDecision.REJECTED:
        return ExecutionResult(
            action_id=plan.action_id,
            incident_id=plan.incident_id,
            status="rejected",
            decision=ApprovalDecision.REJECTED,
            executed=False,
            execution_message="User rejected the proposed remediation. No changes were made.",
            manual_guidance=f"Manual correction: {plan.exact_change}",
        )

    if policy.requires_approval and decision != ApprovalDecision.APPROVED:
        return ExecutionResult(
            action_id=plan.action_id,
            incident_id=plan.incident_id,
            status="blocked",
            decision=ApprovalDecision.BLOCKED,
            executed=False,
            execution_message="Explicit approval is required before executing this action.",
        )

    # Revalidate integrity hash so post-approval tampering is always caught.
    if decision == ApprovalDecision.APPROVED and not verify_plan_integrity(
        plan, approved_plan_hash or ""
    ):
        return ExecutionResult(
            action_id=plan.action_id,
            incident_id=plan.incident_id,
            status="blocked",
            decision=ApprovalDecision.BLOCKED,
            executed=False,
            execution_message=(
                "Remediation plan changed after approval (hash mismatch). Re-approval is required."
            ),
        )

    target = Path(plan.target_resource)
    backup_path: Path | None = None
    created_directory = False

    # Step 1: Backup when required
    if plan.backup_required and target.exists() and target.is_file():
        backup_path = create_backup(target, backup_root, plan.action_id)

    # Step 2: Execute only allowlisted typed operation (zero shell=True)
    try:
        if plan.action_type == ActionType.SET_JSON_CONFIG_KEY:
            data = json.loads(target.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                raise ValueError("Target JSON file must contain a top-level object.")
            updated = _set_dotted_json(
                data,
                str(plan.parameters["key"]),
                plan.parameters["new_value"],
            )
            _write_json_atomic(target, updated)
            exec_msg = f"Updated '{plan.parameters['key']}' in '{target}'."
        elif plan.action_type == ActionType.CREATE_DIRECTORY:
            if not target.exists():
                target.mkdir(parents=False, exist_ok=False)
                created_directory = True
                exec_msg = f"Created directory '{target}'."
            else:
                exec_msg = f"Directory '{target}' already existed."
        elif plan.action_type == ActionType.DOCKER_RESTART_CONTAINER:
            container = validate_docker_name(
                str(plan.parameters.get("container") or plan.target_resource)
            )
            proc = run_docker_cmd(["restart", container], timeout=30)
            if proc.returncode != 0:
                raise ValueError((proc.stderr or proc.stdout).strip() or "docker restart failed")
            exec_msg = f"Restarted Docker container '{container}'."
        elif plan.action_type == ActionType.COMPOSE_RESTART_SERVICE:
            service = validate_docker_name(
                str(plan.parameters.get("service") or plan.target_resource)
            )
            project = plan.parameters.get("project")
            raw_file = plan.parameters.get("file_path")
            prefix = _compose_prefix(
                project=str(project) if project else None,
                file_path=Path(raw_file) if raw_file else None,
            )
            proc = run_docker_cmd([*prefix, "restart", service], timeout=60)
            if proc.returncode != 0:
                raise ValueError(
                    (proc.stderr or proc.stdout).strip() or "docker compose restart failed"
                )
            exec_msg = f"Restarted Compose service '{service}'."
        elif plan.action_type == ActionType.COMPOSE_REBUILD_SERVICE:
            service = validate_docker_name(
                str(plan.parameters.get("service") or plan.target_resource)
            )
            project = plan.parameters.get("project")
            raw_file = plan.parameters.get("file_path")
            prefix = _compose_prefix(
                project=str(project) if project else None,
                file_path=Path(raw_file) if raw_file else None,
            )
            proc = run_docker_cmd([*prefix, "up", "-d", "--build", service], timeout=120)
            if proc.returncode != 0:
                raise ValueError(
                    (proc.stderr or proc.stdout).strip() or "docker compose up --build failed"
                )
            exec_msg = f"Rebuilt and started Compose service '{service}'."
        else:
            return ExecutionResult(
                action_id=plan.action_id,
                incident_id=plan.incident_id,
                status="blocked",
                decision=ApprovalDecision.BLOCKED,
                executed=False,
                execution_message=f"Unsupported executable action '{plan.action_type.value}'.",
            )
    except (OSError, ValueError, json.JSONDecodeError, KeyError, PradiError) as exc:
        rb = perform_rollback(plan, backup_path=backup_path, created_directory=created_directory)
        return ExecutionResult(
            action_id=plan.action_id,
            incident_id=plan.incident_id,
            status="rolled_back" if rb.succeeded else "failed",
            decision=decision,
            backup_path=str(backup_path) if backup_path else None,
            executed=True,
            execution_message=f"Execution failed: {exc}",
            rollback=rb,
        )

    # Step 3: Independent actual verification
    active_verifier = verifier or verify_remediation
    verification = active_verifier(plan)
    if verification.passed:
        return ExecutionResult(
            action_id=plan.action_id,
            incident_id=plan.incident_id,
            status="verified",
            decision=decision,
            backup_path=str(backup_path) if backup_path else None,
            executed=True,
            execution_message=exec_msg,
            verification=verification,
        )

    # Step 4: Verification failed -> safe rollback + verify restored state
    rb = perform_rollback(plan, backup_path=backup_path, created_directory=created_directory)
    return ExecutionResult(
        action_id=plan.action_id,
        incident_id=plan.incident_id,
        status="rolled_back" if rb.succeeded else "failed",
        decision=decision,
        backup_path=str(backup_path) if backup_path else None,
        executed=True,
        execution_message=f"{exec_msg} Verification failed; initiated rollback.",
        verification=verification,
        rollback=rb,
        manual_guidance="Review the verification evidence and inspect the target manually.",
    )
