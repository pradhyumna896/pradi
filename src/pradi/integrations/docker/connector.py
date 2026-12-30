"""DockerConnector implementing PRADI's BaseConnector contract."""

from __future__ import annotations

from typing import Any

from pradi.integrations.docker.client import (
    detect_docker_environment,
    fetch_container_logs,
    list_containers,
)
from pradi.integrations.docker.models import DockerAccessState
from pradi.integrations.interfaces import BaseConnector, ConnectorMetadata


class DockerConnector(BaseConnector):
    """Modular Docker & Docker Compose connector."""

    metadata = ConnectorMetadata(
        name="docker",
        display_name="Docker",
        description="Container & Docker Compose environment inspection, logs, and diagnostics.",
        capabilities=[
            "detect",
            "health_check",
            "collect_diagnostics",
            "collect_logs",
            "describe_resources",
        ],
        required_permissions=["docker_socket_read"],
        implemented=True,
    )

    def detect(self) -> bool:
        """Return True if Docker CLI is installed and daemon is accessible."""
        env = detect_docker_environment()
        return env.cli_installed and env.daemon_accessible

    def health_check(self) -> dict[str, Any]:
        """Return structured Docker CLI, Compose, and daemon accessibility status."""
        env = detect_docker_environment()
        return {
            "healthy": env.access_state == DockerAccessState.AVAILABLE,
            "access_state": env.access_state.value,
            "docker_version": env.docker_version,
            "compose_available": env.compose_available,
            "compose_version": env.compose_version,
            "message": env.message,
            "hint": env.hint,
        }

    def collect_diagnostics(self) -> dict[str, Any]:
        """Collect read-only Docker environment and container state summary."""
        env = detect_docker_environment()
        if not env.daemon_accessible:
            return {"environment": env.model_dump(), "containers": []}
        containers = list_containers(all_containers=True)
        return {
            "environment": env.model_dump(),
            "containers": [c.model_dump() for c in containers],
        }

    def collect_logs(self, *, limit: int = 100, target: str | None = None) -> list[str]:
        """Collect up to ``limit`` log lines from an explicitly specified container."""
        if not target:
            return []
        lines, _warnings = fetch_container_logs(target, last=limit, timestamps=True)
        return lines

    def describe_resources(self) -> list[dict[str, Any]]:
        """Describe accessible containers."""
        env = detect_docker_environment()
        if not env.daemon_accessible:
            return []
        return [c.model_dump() for c in list_containers(all_containers=True)]
