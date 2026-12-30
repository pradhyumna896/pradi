"""Unit tests for Phase 4 Docker & Docker Compose detection, inspection, and diagnosis."""

from __future__ import annotations

import json
import subprocess
from unittest.mock import patch

import pytest

from pradi.core.config import PradiConfig
from pradi.core.exceptions import ConnectorError
from pradi.integrations.docker import client as docker_client
from pradi.integrations.docker.connector import DockerConnector
from pradi.integrations.docker.diagnosis import (
    analyze_container_logs_with_phase2,
    diagnose_compose_environment,
)
from pradi.integrations.docker.models import DockerAccessState


def _cp(returncode: int, stdout: str = "", stderr: str = "") -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(
        args=["docker"], returncode=returncode, stdout=stdout, stderr=stderr
    )


def test_docker_unavailable_cli_missing() -> None:
    with patch("shutil.which", return_value=None):
        env = docker_client.detect_docker_environment()
        detected = DockerConnector().detect()
    assert env.cli_installed is False
    assert env.daemon_accessible is False
    assert env.access_state == DockerAccessState.CLI_MISSING
    assert detected is False


def test_docker_daemon_unavailable() -> None:
    def fake_run(args: list[str], *, timeout: int = 15) -> subprocess.CompletedProcess[str]:
        if args == ["--version"]:
            return _cp(0, "Docker version 28.5.2\n")
        if args == ["compose", "version"]:
            return _cp(0, "Docker Compose version v2.40.3\n")
        return _cp(
            1,
            "",
            "Cannot connect to the Docker daemon at unix:///var/run/docker.sock. "
            "Is the docker daemon running?",
        )

    with (
        patch("shutil.which", return_value="/usr/bin/docker"),
        patch("pradi.integrations.docker.client.run_docker_cmd", side_effect=fake_run),
    ):
        env = docker_client.detect_docker_environment()
    assert env.cli_installed is True
    assert env.compose_available is True
    assert env.daemon_accessible is False
    assert env.access_state == DockerAccessState.DAEMON_UNAVAILABLE


def test_docker_permission_denied() -> None:
    def fake_run(args: list[str], *, timeout: int = 15) -> subprocess.CompletedProcess[str]:
        if args == ["--version"]:
            return _cp(0, "Docker version 28.5.2\n")
        if args == ["compose", "version"]:
            return _cp(1, "", "unknown shorthand flag")
        return _cp(1, "", "permission denied while trying to connect to the Docker daemon socket")

    with (
        patch("shutil.which", return_value="/usr/bin/docker"),
        patch("pradi.integrations.docker.client.run_docker_cmd", side_effect=fake_run),
    ):
        env = docker_client.detect_docker_environment()
    assert env.access_state == DockerAccessState.PERMISSION_DENIED
    assert env.hint is not None


def test_docker_installed_and_accessible() -> None:
    def fake_run(args: list[str], *, timeout: int = 15) -> subprocess.CompletedProcess[str]:
        if args == ["--version"]:
            return _cp(0, "Docker version 28.5.2\n")
        if args == ["compose", "version"]:
            return _cp(0, "Docker Compose version v2.40.3\n")
        if args[:2] == ["info", "--format"]:
            return _cp(0, "28.5.2\n")
        return _cp(1, "", "unexpected")

    with (
        patch("shutil.which", return_value="/usr/bin/docker"),
        patch("pradi.integrations.docker.client.run_docker_cmd", side_effect=fake_run),
    ):
        env = docker_client.detect_docker_environment()
    assert env.access_state == DockerAccessState.AVAILABLE
    assert env.daemon_accessible is True
    assert env.compose_available is True


def test_running_and_stopped_containers_and_inspect_hides_env_values() -> None:
    inspect_payload = [
        {
            "Id": "abc123456789ffff",
            "Name": "/web-app",
            "Created": "2026-12-30T00:00:00Z",
            "RestartCount": 4,
            "State": {
                "Status": "running",
                "ExitCode": 0,
                "OOMKilled": False,
                "Health": {"Status": "healthy"},
            },
            "Config": {
                "Image": "nginx:1.27",
                "Env": ["DB_PASSWORD=super_secret_password", "PORT=8080"],
                "Cmd": ["nginx", "-g", "daemon off;"],
            },
            "NetworkSettings": {
                "Ports": {"80/tcp": [{"HostIp": "127.0.0.1", "HostPort": "8080"}]},
                "Networks": {"bridge": {}},
            },
            "Mounts": [],
        },
        {
            "Id": "def9876543210000",
            "Name": "/worker-stopped",
            "Created": "2026-12-30T00:00:00Z",
            "RestartCount": 1,
            "State": {"Status": "exited", "ExitCode": 137, "OOMKilled": True},
            "Config": {"Image": "python:3.12-slim", "Env": []},
            "NetworkSettings": {"Ports": {}, "Networks": {}},
            "Mounts": [],
        },
    ]

    def fake_run(args: list[str], *, timeout: int = 15) -> subprocess.CompletedProcess[str]:
        if args[:2] == ["ps", "-q"]:
            return _cp(0, "abc123456789ffff\ndef9876543210000\n")
        if args[0] == "inspect" and len(args) == 3:
            return _cp(0, json.dumps(inspect_payload))
        if args == ["inspect", "web-app"]:
            return _cp(0, json.dumps([inspect_payload[0]]))
        if args[:2] == ["stats", "--no-stream"]:
            return _cp(
                0, '{"CPUPerc":"0.5%","MemUsage":"12MiB / 1GiB","MemPerc":"1.2%","PIDs":"4"}\n'
            )
        return _cp(1, "", "unexpected")

    with patch("pradi.integrations.docker.client.run_docker_cmd", side_effect=fake_run):
        containers = docker_client.list_containers(all_containers=True)
        assert len(containers) == 2
        assert containers[0].state == "running"
        assert containers[0].restart_count == 4
        assert containers[1].state == "exited"
        assert containers[1].oom_killed is True

        detail = docker_client.inspect_container("web-app")
        assert detail.env_keys == ["DB_PASSWORD", "PORT"]
        assert "super_secret_password" not in detail.model_dump_json()
        assert detail.cpu_percent == "0.5%"


def test_empty_container_logs_and_error_classifications() -> None:
    with patch("pradi.integrations.docker.client.run_docker_cmd", return_value=_cp(0, "", "")):
        lines, warnings = docker_client.fetch_container_logs("my-app", last=50)
    assert lines == []
    assert any("no log lines" in w.lower() for w in warnings)

    cfg = PradiConfig()
    sample_logs = [
        "2026-12-30T01:00:00Z ERROR missing required environment variable DATABASE_URL",
        "2026-12-30T01:00:01Z ERROR bind: address already in use 0.0.0.0:8080",
        "2026-12-30T01:00:02Z ERROR Error response from daemon: pull access denied for private/app",
    ]
    report = analyze_container_logs_with_phase2("my-app", cfg, raw_lines=sample_logs, warnings=[])
    categories = {g.category for g in report.error_groups}
    assert "MISSING_ENV_VAR" in categories
    assert "ADDRESS_IN_USE" in categories


def test_compose_service_failures_and_dependency_diagnosis() -> None:
    cfg = PradiConfig()
    services_ps = [
        {
            "ID": "111111111111",
            "Name": "app-db-1",
            "Service": "db",
            "Project": "app",
            "Image": "postgres:16",
            "State": "exited",
            "Status": "Exited (1) 5 seconds ago",
            "ExitCode": 1,
        },
        {
            "ID": "222222222222",
            "Name": "app-api-1",
            "Service": "api",
            "Project": "app",
            "Image": "myapi:latest",
            "State": "restarting",
            "Status": "Restarting (1) 2 seconds ago",
            "ExitCode": 1,
        },
    ]
    compose_cfg = {
        "services": {"api": {"depends_on": {"db": {"condition": "service_healthy"}}}, "db": {}}
    }

    def fake_run(args: list[str], *, timeout: int = 15) -> subprocess.CompletedProcess[str]:
        if args == ["--version"]:
            return _cp(0, "Docker version 28.5.2\n")
        if args == ["compose", "version"]:
            return _cp(0, "Docker Compose version v2.40.3\n")
        if args[:2] == ["info", "--format"]:
            return _cp(0, "28.5.2\n")
        if args[:2] == ["ps", "-q"]:
            return _cp(0, "")
        if "ps" in args and "compose" in args:
            return _cp(0, json.dumps(services_ps))
        if "config" in args and "compose" in args:
            return _cp(0, json.dumps(compose_cfg))
        if "logs" in args and "compose" in args:
            return _cp(0, "2026-12-30T01:00:00Z ERROR connection refused to db:5432\n")
        return _cp(0, "")

    with (
        patch("shutil.which", return_value="/usr/bin/docker"),
        patch("pradi.integrations.docker.client.run_docker_cmd", side_effect=fake_run),
        patch("pradi.integrations.docker.compose.run_docker_cmd", side_effect=fake_run),
    ):
        services, findings = diagnose_compose_environment(project="app", config=cfg, last=20)

    assert len(services) == 2
    categories = {f.category for f in findings}
    assert "DEPENDENCY_FAILURE" in categories
    assert "UNEXPECTED_EXIT" in categories
    assert "CRASH_LOOP" in categories
    assert "CONNECTION_REFUSED" in categories


def test_invalid_docker_identifier_rejected() -> None:
    with pytest.raises(ConnectorError, match="Invalid Docker identifier"):
        docker_client.validate_docker_name("--privileged")
    with pytest.raises(ConnectorError, match="Invalid Docker identifier"):
        docker_client.validate_docker_name("app; rm -rf /")
