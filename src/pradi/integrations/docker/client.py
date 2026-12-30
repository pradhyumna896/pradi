"""Safe Docker CLI wrapper using subprocess (never shell=True)."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from typing import Any

from pradi.core.exceptions import ConnectorError, PermissionBoundaryError
from pradi.integrations.docker.models import (
    ContainerDetail,
    ContainerSummary,
    DockerAccessState,
    DockerEnvironmentStatus,
    PortMapping,
)

_DOCKER_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$")


def validate_docker_name(target: str) -> str:
    """Validate container, image, or service identifiers to prevent flag injection."""
    cleaned = target.strip()
    if not cleaned or not _DOCKER_NAME_RE.match(cleaned):
        raise ConnectorError(
            f"Invalid Docker identifier '{target}'.",
            hint="Use a valid container name, ID, or Compose service name.",
        )
    return cleaned


def run_docker_cmd(
    args: list[str],
    *,
    timeout: int = 15,
) -> subprocess.CompletedProcess[str]:
    """Execute a fixed Docker CLI command safely without shell=True."""
    binary = shutil.which("docker")
    if binary is None:
        raise ConnectorError(
            "Docker CLI is not installed or not in PATH.",
            hint="Install Docker or run 'pradi docker status' to verify your environment.",
        )
    try:
        return subprocess.run(
            [binary, *args],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise ConnectorError(
            f"Docker command timed out after {timeout}s: docker {' '.join(args)}",
            hint="Check whether the Docker daemon is responsive.",
        ) from exc
    except OSError as exc:
        raise ConnectorError(f"Failed to execute Docker CLI: {exc}") from exc


def classify_docker_error(stderr: str) -> tuple[DockerAccessState, str, str | None]:
    """Classify common Docker daemon and socket permission errors."""
    lowered = (stderr or "").lower()
    if "permission denied" in lowered or "eacces" in lowered:
        return (
            DockerAccessState.PERMISSION_DENIED,
            "Permission denied while connecting to the Docker daemon.",
            "Ensure your user is authorized to access the Docker socket (e.g. 'docker' group).",
        )
    if (
        "cannot connect to the docker daemon" in lowered
        or "is the docker daemon running" in lowered
        or "connection refused" in lowered
        or "docker.sock" in lowered
    ):
        return (
            DockerAccessState.DAEMON_UNAVAILABLE,
            "Docker daemon is stopped or unreachable.",
            "Start the Docker service (e.g. 'sudo systemctl start docker') and try again.",
        )
    msg = stderr.strip().splitlines()[0] if stderr and stderr.strip() else "Docker command failed."
    return DockerAccessState.ERROR, msg, None


def _raise_for_docker_failure(proc: subprocess.CompletedProcess[str], context: str) -> None:
    """Raise a structured PRADI error when a Docker CLI call fails."""
    state, msg, hint = classify_docker_error(proc.stderr or proc.stdout)
    if state == DockerAccessState.PERMISSION_DENIED:
        raise PermissionBoundaryError(f"{context}: {msg}", hint=hint)
    raise ConnectorError(f"{context}: {msg}", hint=hint)


def detect_docker_environment() -> DockerEnvironmentStatus:
    """Detect Docker CLI, Docker version, Compose plugin, and daemon accessibility."""
    cli_path = shutil.which("docker")
    if cli_path is None:
        return DockerEnvironmentStatus(
            cli_installed=False,
            access_state=DockerAccessState.CLI_MISSING,
            message="Docker CLI is not installed or not on PATH.",
            hint="Install Docker Engine / Docker CLI to enable container diagnostics.",
        )

    ver_proc = run_docker_cmd(["--version"], timeout=5)
    docker_version = (
        ver_proc.stdout.strip().splitlines()[0]
        if ver_proc.returncode == 0 and ver_proc.stdout.strip()
        else None
    )

    comp_proc = run_docker_cmd(["compose", "version"], timeout=5)
    compose_available = comp_proc.returncode == 0
    compose_version = (
        comp_proc.stdout.strip().splitlines()[0]
        if compose_available and comp_proc.stdout.strip()
        else None
    )

    info_proc = run_docker_cmd(["info", "--format", "{{.ServerVersion}}"], timeout=8)
    if info_proc.returncode == 0:
        server_ver = info_proc.stdout.strip()
        if server_ver and not docker_version:
            docker_version = server_ver
        return DockerEnvironmentStatus(
            cli_installed=True,
            cli_path=cli_path,
            docker_version=docker_version,
            compose_available=compose_available,
            compose_version=compose_version,
            daemon_accessible=True,
            access_state=DockerAccessState.AVAILABLE,
            message="Docker CLI and daemon are accessible.",
        )

    state, msg, hint = classify_docker_error(info_proc.stderr or info_proc.stdout)
    return DockerEnvironmentStatus(
        cli_installed=True,
        cli_path=cli_path,
        docker_version=docker_version,
        compose_available=compose_available,
        compose_version=compose_version,
        daemon_accessible=False,
        access_state=state,
        message=msg,
        hint=hint,
    )


def _parse_inspect_ports(network_settings: dict[str, Any]) -> list[PortMapping]:
    """Extract PortMapping objects from docker inspect NetworkSettings.Ports."""
    raw_ports = network_settings.get("Ports") or {}
    mappings: list[PortMapping] = []
    for container_port, bindings in raw_ports.items():
        if not bindings:
            mappings.append(PortMapping(container_port=str(container_port)))
            continue
        for binding in bindings:
            mappings.append(
                PortMapping(
                    container_port=str(container_port),
                    host_ip=str(binding.get("HostIp") or ""),
                    host_port=str(binding.get("HostPort") or ""),
                )
            )
    return mappings


def _summary_from_inspect(item: dict[str, Any]) -> ContainerSummary:
    """Build ContainerSummary from a `docker inspect` JSON object."""
    state_obj = item.get("State") or {}
    health_obj = state_obj.get("Health") or {}
    config_obj = item.get("Config") or {}
    labels = config_obj.get("Labels") or {}
    network_settings = item.get("NetworkSettings") or {}

    name = str(item.get("Name") or "").lstrip("/")
    cid = str(item.get("Id") or "")[:12]
    status_text = str(state_obj.get("Status") or "unknown")
    health_status = health_obj.get("Status")
    display_status = f"{status_text} ({health_status})" if health_status else status_text

    return ContainerSummary(
        container_id=cid,
        name=name or cid,
        image=str(config_obj.get("Image") or item.get("Image") or ""),
        status=display_status,
        state=str(state_obj.get("Status") or "unknown").lower(),
        health=str(health_status).lower() if health_status else None,
        restart_count=int(item.get("RestartCount") or 0),
        exit_code=state_obj.get("ExitCode"),
        oom_killed=bool(state_obj.get("OOMKilled", False)),
        ports=_parse_inspect_ports(network_settings),
        compose_project=labels.get("com.docker.compose.project"),
        compose_service=labels.get("com.docker.compose.service"),
        created=str(item.get("Created") or ""),
    )


def list_containers(*, all_containers: bool = True) -> list[ContainerSummary]:
    """List containers with full state, restart count, health, exit code, and ports."""
    ps_args = ["ps", "-q"]
    if all_containers:
        ps_args.append("-a")
    ps_proc = run_docker_cmd(ps_args, timeout=10)
    if ps_proc.returncode != 0:
        _raise_for_docker_failure(ps_proc, "Failed to list Docker containers")

    ids = [line.strip() for line in ps_proc.stdout.splitlines() if line.strip()]
    if not ids:
        return []

    insp_proc = run_docker_cmd(["inspect", *ids], timeout=15)
    if insp_proc.returncode != 0:
        _raise_for_docker_failure(insp_proc, "Failed to inspect Docker containers")

    try:
        items = json.loads(insp_proc.stdout)
    except json.JSONDecodeError as exc:
        raise ConnectorError(f"Failed to parse Docker inspect output: {exc}") from exc

    return [_summary_from_inspect(item) for item in items]


def inspect_container(target: str) -> ContainerDetail:
    """Inspect a single explicitly selected container with optional live resource stats."""
    safe_target = validate_docker_name(target)
    proc = run_docker_cmd(["inspect", safe_target], timeout=10)
    if proc.returncode != 0:
        _raise_for_docker_failure(proc, f"Failed to inspect container '{safe_target}'")

    try:
        items = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise ConnectorError(f"Failed to parse inspect JSON for '{safe_target}': {exc}") from exc

    if not items:
        raise ConnectorError(f"Container '{safe_target}' was not found.")

    item = items[0]
    summary = _summary_from_inspect(item)
    state_obj = item.get("State") or {}
    config_obj = item.get("Config") or {}
    network_settings = item.get("NetworkSettings") or {}

    # Extract only environment variable KEY names — never values (privacy protection).
    env_keys = sorted(
        {
            entry.split("=", 1)[0]
            for entry in (config_obj.get("Env") or [])
            if isinstance(entry, str) and "=" in entry
        }
    )
    mounts = [
        f"{m.get('Source', '')} -> {m.get('Destination', '')} ({m.get('Mode', 'rw')})"
        for m in (item.get("Mounts") or [])
    ]
    networks = sorted((network_settings.get("Networks") or {}).keys())
    cmd_parts = config_obj.get("Cmd") or []
    entry_parts = config_obj.get("Entrypoint") or []

    cpu_pct: str | None = None
    mem_usage: str | None = None
    mem_pct: str | None = None
    pids: str | None = None

    if summary.state == "running":
        stats_proc = run_docker_cmd(
            ["stats", "--no-stream", "--format", "{{json .}}", safe_target],
            timeout=10,
        )
        if stats_proc.returncode == 0 and stats_proc.stdout.strip():
            first_line = stats_proc.stdout.strip().splitlines()[0]
            try:
                stats_obj = json.loads(first_line)
                cpu_pct = stats_obj.get("CPUPerc")
                mem_usage = stats_obj.get("MemUsage")
                mem_pct = stats_obj.get("MemPerc")
                pids = stats_obj.get("PIDs")
            except json.JSONDecodeError:
                pass

    return ContainerDetail(
        **summary.model_dump(),
        command=" ".join(str(p) for p in cmd_parts) if isinstance(cmd_parts, list) else "",
        entrypoint=" ".join(str(p) for p in entry_parts) if isinstance(entry_parts, list) else "",
        started_at=str(state_obj.get("StartedAt") or ""),
        finished_at=str(state_obj.get("FinishedAt") or ""),
        env_keys=env_keys,
        mounts=mounts,
        networks=networks,
        cpu_percent=cpu_pct,
        memory_usage=mem_usage,
        memory_percent=mem_pct,
        pids=pids,
    )


def fetch_container_logs(
    target: str,
    *,
    last: int = 100,
    timestamps: bool = True,
) -> tuple[list[str], list[str]]:
    """Collect stdout and stderr log lines from a single selected container."""
    safe_target = validate_docker_name(target)
    tail_n = max(1, min(last, 10000))
    args = ["logs", "--tail", str(tail_n)]
    if timestamps:
        args.append("--timestamps")
    args.append(safe_target)

    proc = run_docker_cmd(args, timeout=15)
    if proc.returncode != 0:
        _raise_for_docker_failure(proc, f"Failed to collect logs for '{safe_target}'")

    # Docker sends container stdout to proc.stdout and container stderr to proc.stderr.
    combined: list[str] = []
    if proc.stdout:
        combined.extend(proc.stdout.splitlines())
    if proc.stderr:
        combined.extend(proc.stderr.splitlines())

    warnings: list[str] = []
    if not combined:
        warnings.append(f"Container '{safe_target}' produced no log lines in the requested range.")
    return combined, warnings
