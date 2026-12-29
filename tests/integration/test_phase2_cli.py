"""Integration tests for Phase 2 CLI commands (pradi logs and pradi diagnose)."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from pradi.cli import app

runner = CliRunner()
EXAMPLES_DIR = Path(__file__).resolve().parents[2] / "examples" / "sample_logs"


def test_cli_logs_file_and_last(pradi_home: Path) -> None:
    log_file = EXAMPLES_DIR / "all_categories.log"
    result = runner.invoke(app, ["logs", "--file", str(log_file), "--last", "5", "--json"])
    assert result.exit_code == 0
    payload = json.loads(result.stdout)
    assert len(payload["entries"]) == 5
    assert payload["truncated"] is True


def test_cli_diagnose_file_saves_incidents_to_history(pradi_home: Path) -> None:
    log_file = EXAMPLES_DIR / "mixed_structured.log"
    diag_res = runner.invoke(app, ["diagnose", "--file", str(log_file), "--json"])
    assert diag_res.exit_code == 0
    report = json.loads(diag_res.stdout)
    assert report["modifications_performed"] is False
    assert report["redaction_count"] >= 1
    assert "sk-TESTFAKEKEY0123456789ABCDEF" not in diag_res.stdout
    assert len(report["error_groups"]) >= 2
    assert report["error_groups"][0]["incident_id"].startswith("PRADI-")

    hist_res = runner.invoke(app, ["history", "--type", "incidents", "--json"])
    assert hist_res.exit_code == 0
    hist = json.loads(hist_res.stdout)
    assert len(hist["incidents"]) == len(report["error_groups"])


def test_cli_diagnose_stdin_pipe(pradi_home: Path) -> None:
    piped = (
        "2026-12-29T10:00:00Z ERROR container: Connection refused to 127.0.0.1:8080\n"
        "2026-12-29T10:00:01Z ERROR container: Connection refused to 127.0.0.1:8080\n"
    )
    result = runner.invoke(app, ["diagnose", "-", "--no-save"], input=piped)
    assert result.exit_code == 0
    assert "PRADI DIAGNOSTIC REPORT" in result.stdout
    assert "CONNECTION_REFUSED" in result.stdout
    assert "No system modifications have been performed." in result.stdout


def test_cli_diagnose_handles_rich_markup_in_untrusted_logs(pradi_home: Path) -> None:
    piped = "2026-12-29T10:00:00Z ERROR app: Crash in [bold]module[/unknown] state\n"
    result = runner.invoke(app, ["diagnose", "-", "--no-save"], input=piped)
    assert result.exit_code == 0
    assert "PRADI DIAGNOSTIC REPORT" in result.stdout
