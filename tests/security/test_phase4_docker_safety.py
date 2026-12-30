"""Security tests for Phase 4 Docker redaction, policy enforcement, and verification."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from unittest.mock import patch

from pradi.core.config import PradiConfig
from pradi.core.models import RemediationMode
from pradi.integrations.docker.diagnosis import analyze_container_logs_with_phase2
from pradi.integrations.docker.models import ContainerDetail
from pradi.remediation.executor import execute_remediation_plan
from pradi.remediation.models import ActionType, ApprovalDecision, VerificationResult
from pradi.remediation.planner import plan_docker_restart, plan_restricted_placeholder
from pradi.remediation.policies import evaluate_policy
from pradi.security.audit import write_audit_event


def test_container_log_secret_redaction() -> None:
    cfg = PradiConfig()
    raw = [
        "2026-12-30T01:00:00Z ERROR auth failed for Bearer eyJhbGciOiJIUzI1NiJ9.abc.def",
        "2026-12-30T01:00:01Z INFO DATABASE_URL=postgres://admin:SuperSecretPass@db:5432/prod",
    ]
    report = analyze_container_logs_with_phase2("api", cfg, raw_lines=raw, warnings=[])
    serialized = report.model_dump_json()
    assert "SuperSecretPass" not in serialized
    assert "eyJhbGciOiJIUzI1NiJ9" not in serialized
    assert report.redaction_count >= 2


def test_unauthorized_docker_remediation_blocked() -> None:
    plan = plan_docker_restart(
        action_id="ACT-D001",
        incident_id="PRADI-0001",
        container="demo-app",
        reason="Container is restarting.",
    )

    # 1. Observe mode blocks execution
    obs_cfg = PradiConfig()
    obs_cfg.security.remediation_mode = RemediationMode.OBSERVE
    res_obs = execute_remediation_plan(
        plan,
        obs_cfg,
        decision=ApprovalDecision.APPROVED,
        approved_plan_hash=plan.plan_hash,
        backup_root=Path("/tmp"),
    )
    assert res_obs.status == "observe_only"
    assert res_obs.executed is False

    # 2. Policy mode still requires explicit approval for Docker restarts
    pol_cfg = PradiConfig()
    pol_cfg.security.remediation_mode = RemediationMode.POLICY
    decision = evaluate_policy(plan, pol_cfg)
    assert decision.allowed is True
    assert decision.requires_approval is True

    # 3. Restricted destructive Docker command is blocked unconditionally
    restricted = plan_restricted_placeholder(
        action_id="ACT-D002",
        incident_id="PRADI-0001",
        action_type=ActionType.RESTRICTED_DELETE,
        target_resource="demo-app",
        exact_change="docker rm -f demo-app && docker system prune -af",
    )
    res_restricted = execute_remediation_plan(
        restricted,
        PradiConfig(),
        decision=ApprovalDecision.APPROVED,
        approved_plan_hash=restricted.plan_hash,
        backup_root=Path("/tmp"),
    )
    assert res_restricted.status == "blocked"
    assert res_restricted.executed is False


def test_approved_docker_restart_verifies_and_audits(pradi_home: Path) -> None:
    plan = plan_docker_restart(
        action_id="ACT-D003",
        incident_id="PRADI-0002",
        container="demo-app",
        reason="Container exited unexpectedly.",
    )
    running_detail = ContainerDetail(
        container_id="abc123456789",
        name="demo-app",
        image="nginx:1.27",
        status="running (healthy)",
        state="running",
        health="healthy",
    )

    with (
        patch(
            "pradi.remediation.executor.run_docker_cmd",
            return_value=subprocess.CompletedProcess(["docker", "restart"], 0, "demo-app\n", ""),
        ),
        patch("pradi.remediation.verification.inspect_container", return_value=running_detail),
    ):
        res = execute_remediation_plan(
            plan,
            PradiConfig(),
            decision=ApprovalDecision.APPROVED,
            approved_plan_hash=plan.plan_hash,
            backup_root=pradi_home / "backups",
        )

    assert res.status == "verified"
    assert res.executed is True
    assert res.verification is not None and res.verification.passed is True

    audit_path = write_audit_event(
        "docker_remediation",
        {
            "action_id": res.action_id,
            "incident_id": res.incident_id,
            "decision": res.decision.value,
            "status": res.status,
            "target": plan.target_resource,
        },
        audit_path=pradi_home / "audit.jsonl",
    )
    assert audit_path is not None
    record = json.loads(audit_path.read_text(encoding="utf-8").strip().splitlines()[-1])
    assert record["details"]["status"] == "verified"
    assert record["details"]["target"] == "demo-app"


def test_docker_verification_failure_handled_safely(pradi_home: Path) -> None:
    plan = plan_docker_restart(
        action_id="ACT-D004",
        incident_id="PRADI-0003",
        container="broken-app",
        reason="Restart test.",
    )

    with patch(
        "pradi.remediation.executor.run_docker_cmd",
        return_value=subprocess.CompletedProcess(["docker", "restart"], 0, "broken-app\n", ""),
    ):
        res = execute_remediation_plan(
            plan,
            PradiConfig(),
            decision=ApprovalDecision.APPROVED,
            approved_plan_hash=plan.plan_hash,
            backup_root=pradi_home / "backups",
            verifier=lambda _p: VerificationResult(
                passed=False, evidence="Container exited again with code 1."
            ),
        )

    assert res.executed is True
    assert res.verification is not None and res.verification.passed is False
    assert res.status == "failed"
