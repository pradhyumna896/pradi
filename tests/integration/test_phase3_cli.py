"""End-to-end integration tests for Phase 3 CLI workflow (diagnose -> fix -> verify -> history)."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from pradi.cli import app

runner = CliRunner()


def test_cli_full_remediation_lifecycle(pradi_home: Path, tmp_path: Path) -> None:
    # 1. Create a disposable sample app config with an invalid port value.
    app_cfg = tmp_path / "sample_app.json"
    app_cfg.write_text('{"port": 99999}\n', encoding="utf-8")

    # 2. Diagnose the simulated config error log.
    diag = runner.invoke(
        app,
        [
            "diagnose",
            "-",
            "--json",
        ],
        input="2026-12-29T12:00:00Z ERROR app: Invalid configuration: port 99999 out of range\n",
    )
    assert diag.exit_code == 0
    diag_data = json.loads(diag.stdout)
    incident_id = diag_data["error_groups"][0]["incident_id"]
    assert incident_id.startswith("PRADI-")

    # 3. Preview fix with --dry-run (no modification).
    dry = runner.invoke(
        app,
        [
            "fix",
            "--incident",
            incident_id,
            "--config-file",
            str(app_cfg),
            "--key",
            "port",
            "--value",
            "8080",
            "--dry-run",
        ],
    )
    assert dry.exit_code == 0
    assert json.loads(app_cfg.read_text(encoding="utf-8"))["port"] == 99999

    # 4. Reject interactively -> original file remains unchanged.
    rej = runner.invoke(
        app,
        [
            "fix",
            "--incident",
            incident_id,
            "--config-file",
            str(app_cfg),
            "--key",
            "port",
            "--value",
            "8080",
        ],
        input="P\nN\n",
    )
    assert rej.exit_code == 0
    assert "REJECTED" in rej.stdout
    assert json.loads(app_cfg.read_text(encoding="utf-8"))["port"] == 99999

    # 5. Approve interactively -> file updated, backed up, verified, and audited.
    appr = runner.invoke(
        app,
        [
            "fix",
            "--incident",
            incident_id,
            "--config-file",
            str(app_cfg),
            "--key",
            "port",
            "--value",
            "8080",
        ],
        input="Y\n",
    )
    assert appr.exit_code == 0
    assert "VERIFIED" in appr.stdout
    assert json.loads(app_cfg.read_text(encoding="utf-8"))["port"] == 8080

    # 6. Verify explicitly via CLI.
    ver = runner.invoke(
        app,
        [
            "verify",
            "--config-file",
            str(app_cfg),
            "--key",
            "port",
            "--expected",
            "8080",
        ],
    )
    assert ver.exit_code == 0
    assert "PASSED" in ver.stdout

    # 7. Confirm history and audit log recorded both decisions.
    hist = runner.invoke(app, ["history", "--type", "remediations", "--json"])
    assert hist.exit_code == 0
    rem_rows = json.loads(hist.stdout)["remediations"]
    assert len(rem_rows) == 2
    assert {r["status"] for r in rem_rows} == {"rejected", "verified"}

    audit_file = pradi_home / "audit.jsonl"
    assert audit_file.exists()
    assert len(audit_file.read_text(encoding="utf-8").splitlines()) == 2
