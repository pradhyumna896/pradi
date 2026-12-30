"""Unit tests for Phase 3 diagnosis, remediation planner, approvals, and audit logging."""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path

from rich.console import Console

from pradi.core.config import PradiConfig
from pradi.core.models import RemediationMode
from pradi.diagnosis.analyzer import build_diagnosis
from pradi.remediation.approvals import request_user_approval
from pradi.remediation.executor import execute_remediation_plan
from pradi.remediation.models import ApprovalDecision
from pradi.remediation.planner import plan_create_directory, plan_json_config_fix
from pradi.security.audit import write_audit_event


def test_diagnosis_separates_facts_causes_and_unknowns() -> None:
    diag = build_diagnosis(
        incident_id="PRADI-0001",
        category="INVALID_CONFIGURATION",
        severity="ERROR",
        observed_problem="Invalid port value",
        evidence=["ERROR invalid configuration: port"],
        possible_causes=["Typo in port setting"],
        historical_matches=2,
        prompt_injection_detected=True,
    )
    assert any("2 prior incident" in f for f in diag.confirmed_facts)
    assert diag.possible_causes == ["Typo in port setting"]
    assert len(diag.unknown_information) >= 1
    assert diag.untrusted_data_warning is not None


def test_approval_prompt_preview_details_and_reject(tmp_path: Path) -> None:
    cfg_file = tmp_path / "service.json"
    cfg_file.write_text('{"timeout": 5}\n', encoding="utf-8")
    plan = plan_json_config_fix(
        action_id="ACT-0001",
        incident_id="PRADI-0001",
        config_file=cfg_file,
        key="timeout",
        new_value=30,
        reason="Increase timeout",
    )
    answers = iter(["P", "D", "N"])
    with open(os.devnull, "w", encoding="utf-8") as sink:
        decision = request_user_approval(
            plan,
            console=Console(file=sink),
            prompt_fn=lambda _prompt: next(answers),
        )
    assert decision == ApprovalDecision.REJECTED

    outcome = execute_remediation_plan(
        plan,
        PradiConfig(),
        decision=decision,
        approved_plan_hash=None,
        backup_root=tmp_path / "backups",
    )
    assert outcome.status == "rejected"
    assert outcome.executed is False
    assert json.loads(cfg_file.read_text(encoding="utf-8"))["timeout"] == 5


def test_approve_json_fix_creates_backup_and_verifies(tmp_path: Path) -> None:
    cfg_file = tmp_path / "service.json"
    cfg_file.write_text('{"server": {"port": 99999}}\n', encoding="utf-8")
    plan = plan_json_config_fix(
        action_id="ACT-0002",
        incident_id="PRADI-0002",
        config_file=cfg_file,
        key="server.port",
        new_value=8080,
        reason="Fix invalid port",
    )
    outcome = execute_remediation_plan(
        plan,
        PradiConfig(),
        decision=ApprovalDecision.APPROVED,
        approved_plan_hash=plan.plan_hash,
        backup_root=tmp_path / "backups",
    )
    assert outcome.status == "verified"
    assert outcome.backup_path is not None
    assert Path(outcome.backup_path).exists()
    assert json.loads(cfg_file.read_text(encoding="utf-8"))["server"]["port"] == 8080


def test_observe_mode_and_policy_mode_behaviour(tmp_path: Path) -> None:
    new_dir = tmp_path / "logs_dir"
    plan = plan_create_directory(
        action_id="ACT-DIR",
        incident_id="PRADI-0003",
        directory=new_dir,
        reason="Create missing dir",
    )

    observe_cfg = PradiConfig()
    observe_cfg.security.remediation_mode = RemediationMode.OBSERVE
    obs_res = execute_remediation_plan(
        plan,
        observe_cfg,
        decision=ApprovalDecision.APPROVED,
        approved_plan_hash=plan.plan_hash,
        backup_root=tmp_path / "backups",
    )
    assert obs_res.status == "observe_only"
    assert not new_dir.exists()

    policy_cfg = PradiConfig()
    policy_cfg.security.remediation_mode = RemediationMode.POLICY
    pol_res = execute_remediation_plan(
        plan,
        policy_cfg,
        decision=ApprovalDecision.AUTO_POLICY,
        approved_plan_hash=None,
        backup_root=tmp_path / "backups",
    )
    assert pol_res.status == "verified"
    assert new_dir.is_dir()


def test_audit_log_written_with_owner_only_permissions(tmp_path: Path) -> None:
    audit_path = tmp_path / "audit.jsonl"
    written = write_audit_event("test_event", {"action_id": "ACT-1"}, audit_path=audit_path)
    assert written == audit_path
    assert stat.S_IMODE(os.stat(audit_path).st_mode) == 0o600
    line = json.loads(audit_path.read_text(encoding="utf-8").strip())
    assert line["event_type"] == "test_event"
