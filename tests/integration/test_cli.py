"""Integration tests verifying Phase 1 CLI commands end to end."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from pradi import __version__
from pradi.cli import app

runner = CliRunner()


def test_cli_help() -> None:
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0
    for cmd in ("version", "status", "scan", "config", "history"):
        assert cmd in result.stdout


def test_cli_version_json(pradi_home: Path) -> None:
    result = runner.invoke(app, ["version", "--json"])
    assert result.exit_code == 0
    payload = json.loads(result.stdout)
    assert payload["version"] == __version__


def test_cli_config_lifecycle(pradi_home: Path) -> None:
    init_res = runner.invoke(app, ["config", "init"])
    assert init_res.exit_code == 0
    assert (pradi_home / "config.json").exists()

    # Refuses overwrite without --force.
    second_init = runner.invoke(app, ["config", "init"])
    assert second_init.exit_code != 0

    set_res = runner.invoke(app, ["config", "set", "diagnostics.max_processes", "7"])
    assert set_res.exit_code == 0

    get_res = runner.invoke(app, ["config", "get", "diagnostics.max_processes"])
    assert get_res.exit_code == 0
    assert get_res.stdout.strip() == "7"

    show_res = runner.invoke(app, ["config"])
    assert show_res.exit_code == 0
    assert "diagnostics.max_processes" in show_res.stdout


def test_cli_status_scan_and_history(pradi_home: Path) -> None:
    status_res = runner.invoke(app, ["status", "--json"])
    assert status_res.exit_code == 0
    status_data = json.loads(status_res.stdout)
    assert status_data["version"] == __version__
    assert "connectors" in status_data
    assert status_data["privacy"]["local_only"] == "Enabled"

    # Disable process listing to keep integration test quick and quiet.
    runner.invoke(app, ["config", "set", "diagnostics.include_processes", "false"])

    scan_res = runner.invoke(app, ["scan", "--json"])
    assert scan_res.exit_code in {0, 1}  # 1 only if real host hits CRITICAL threshold
    scan_data = json.loads(scan_res.stdout)
    assert scan_data["scan_id"] == "SCAN-0001"

    hist_res = runner.invoke(app, ["history", "--json"])
    assert hist_res.exit_code == 0
    hist_data = json.loads(hist_res.stdout)
    assert len(hist_data["scans"]) == 1
    assert hist_data["scans"][0]["scan_id"] == "SCAN-0001"

    detail_res = runner.invoke(app, ["history", "--scan-id", "SCAN-0001"])
    assert detail_res.exit_code == 0
    assert "SCAN-0001" in detail_res.stdout


def test_cli_invalid_command_handled_gracefully() -> None:
    result = runner.invoke(app, ["does-not-exist"])
    assert result.exit_code != 0
    assert "Traceback" not in result.output


def test_cli_entrypoint_handles_config_error_without_traceback(pradi_home: Path) -> None:
    import subprocess
    import sys

    env = {"PATH": "", "PRADI_HOME": str(pradi_home)}
    first = subprocess.run(
        [sys.executable, "-m", "pradi.main", "config", "init"],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert first.returncode == 0

    second = subprocess.run(
        [sys.executable, "-m", "pradi.main", "config", "init"],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert second.returncode == 2
    assert "already exists" in second.stderr
    assert "Traceback" not in second.stderr
