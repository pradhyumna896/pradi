"""Integration tests for Phase 4 Docker & Docker Compose CLI commands."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest
from typer.testing import CliRunner

from pradi.cli import app
from pradi.integrations.docker.models import (
    ComposeProjectSummary,
    ComposeServiceStatus,
    ContainerDetail,
    ContainerSummary,
    DockerAccessState,
    DockerEnvironmentStatus,
)

runner = CliRunner()


def test_cli_docker_status_ps_inspect_logs(pradi_home: Path) -> None:
    env = DockerEnvironmentStatus(
        cli_installed=True,
        cli_path="/usr/bin/docker",
        docker_version="Docker version 28.5.2",
        compose_available=True,
        compose_version="Docker Compose version v2.40.3",
        daemon_accessible=True,
        access_state=DockerAccessState.AVAILABLE,
        message="Docker CLI and daemon are accessible.",
    )
    container = ContainerSummary(
        container_id="1234567890ab",
        name="demo-web",
        image="nginx:1.27",
        status="running (healthy)",
        state="running",
        health="healthy",
        restart_count=0,
        exit_code=0,
    )
    detail = ContainerDetail(**container.model_dump(), env_keys=["PORT"], networks=["bridge"])

    with (
        patch("pradi.cli.detect_docker_environment", return_value=env),
        patch("pradi.cli.list_containers", return_value=[container]),
        patch("pradi.cli.inspect_container", return_value=detail),
        patch(
            "pradi.cli.fetch_container_logs",
            return_value=(
                ["2026-12-30T01:00:00Z ERROR connection refused to 127.0.0.1:5432"],
                [],
            ),
        ),
    ):
        r_status = runner.invoke(app, ["docker", "status", "--json"])
        assert r_status.exit_code == 0
        assert json.loads(r_status.stdout)["daemon_accessible"] is True

        r_ps = runner.invoke(app, ["docker", "ps", "--json"])
        assert r_ps.exit_code == 0
        assert json.loads(r_ps.stdout)[0]["name"] == "demo-web"

        r_inspect = runner.invoke(app, ["docker", "inspect", "demo-web", "--json"])
        assert r_inspect.exit_code == 0
        assert json.loads(r_inspect.stdout)["env_keys"] == ["PORT"]

        r_logs = runner.invoke(app, ["docker", "logs", "demo-web", "--last", "10", "--json"])
        assert r_logs.exit_code == 0
        assert json.loads(r_logs.stdout)["error_groups"][0]["category"] == "CONNECTION_REFUSED"


def test_cli_compose_status_ps_diagnose(pradi_home: Path) -> None:
    env = DockerEnvironmentStatus(
        cli_installed=True,
        cli_path="/usr/bin/docker",
        docker_version="Docker version 28.5.2",
        compose_available=True,
        compose_version="Docker Compose version v2.40.3",
        daemon_accessible=True,
        access_state=DockerAccessState.AVAILABLE,
        message="Docker CLI and daemon are accessible.",
    )
    proj = ComposeProjectSummary(name="demo", status="running(1)", config_files=["compose.yaml"])
    svc = ComposeServiceStatus(
        project="demo",
        service="api",
        container_name="demo-api-1",
        container_id="abcdef123456",
        image="demo-api:latest",
        state="restarting",
        status="Restarting (1) 3 seconds ago",
        exit_code=1,
        restart_count=3,
    )

    with (
        patch("pradi.cli.detect_docker_environment", return_value=env),
        patch("pradi.cli.list_compose_projects", return_value=[proj]),
        patch("pradi.cli.list_compose_services", return_value=[svc]),
        patch(
            "pradi.integrations.docker.diagnosis.detect_docker_environment",
            return_value=env,
        ),
        patch(
            "pradi.integrations.docker.diagnosis.list_compose_services",
            return_value=[svc],
        ),
        patch(
            "pradi.integrations.docker.diagnosis.fetch_compose_service_logs",
            return_value=(["2026-12-30T01:00:00Z ERROR missing env var API_KEY"], []),
        ),
    ):
        r_cstatus = runner.invoke(app, ["compose", "status", "--json"])
        assert r_cstatus.exit_code == 0
        assert json.loads(r_cstatus.stdout)["projects"][0]["name"] == "demo"

        r_cps = runner.invoke(app, ["compose", "ps", "--json"])
        assert r_cps.exit_code == 0
        assert json.loads(r_cps.stdout)[0]["service"] == "api"

        r_cdiag = runner.invoke(app, ["compose", "diagnose", "--json"])
        assert r_cdiag.exit_code == 0
        data = json.loads(r_cdiag.stdout)
        assert len(data["findings"]) >= 1
        assert data["findings"][0]["incident_id"].startswith("PRADI-")


def test_disposable_local_container_smoke_if_available(pradi_home: Path) -> None:
    """Run a real read-only inspect & log check on a disposable local container if possible."""
    if shutil.which("docker") is None:
        pytest.skip("Docker CLI not installed")

    imgs = subprocess.run(
        ["docker", "images", "-q"], capture_output=True, text=True, check=False, timeout=5
    )
    if imgs.returncode != 0 or not imgs.stdout.strip():
        pytest.skip("No local Docker images or daemon available for disposable container test")

    # Use an already-cached local image with a harmless read-only create/inspect.
    tag_proc = subprocess.run(
        ["docker", "images", "--format", "{{.Repository}}:{{.Tag}}"],
        capture_output=True,
        text=True,
        check=False,
        timeout=5,
    )
    candidates = [
        line.strip()
        for line in tag_proc.stdout.splitlines()
        if line.strip() and "<none>" not in line
    ]
    if not candidates:
        pytest.skip("No tagged local image available")

    name = "pradi-disposable-test"
    subprocess.run(["docker", "rm", "-f", name], capture_output=True, check=False)
    try:
        # Run a disposable container that exits immediately or inspect whatever it emits.
        created = subprocess.run(
            ["docker", "create", "--name", name, candidates[0]],
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
        if created.returncode != 0:
            pytest.skip("Could not create disposable test container")

        r_inspect = runner.invoke(app, ["docker", "inspect", name, "--json"])
        assert r_inspect.exit_code == 0
        assert json.loads(r_inspect.stdout)["name"] == name
    finally:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True, check=False)
