"""Docker Compose project, service inspection, and read-only log collection."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from pradi.core.exceptions import ConnectorError
from pradi.integrations.docker.client import (
    _raise_for_docker_failure,
    list_containers,
    run_docker_cmd,
    validate_docker_name,
)
from pradi.integrations.docker.models import (
    ComposeProjectSummary,
    ComposeServiceStatus,
    ContainerSummary,
    PortMapping,
)


def _parse_json_lines_or_array(raw: str) -> list[dict[str, Any]]:
    """Parse Docker Compose JSON output whether emitted as an array or NDJSON."""
    text = raw.strip()
    if not text:
        return []
    try:
        parsed = json.loads(text)
        if isinstance(parsed, list):
            return [item for item in parsed if isinstance(item, dict)]
        if isinstance(parsed, dict):
            return [parsed]
    except json.JSONDecodeError:
        pass

    items: list[dict[str, Any]] = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
            if isinstance(obj, dict):
                items.append(obj)
        except json.JSONDecodeError:
            continue
    return items


def _compose_prefix(
    *,
    project: str | None = None,
    file_path: Path | None = None,
) -> list[str]:
    """Build safe base arguments for `docker compose` without mutating operations."""
    args = ["compose"]
    if project:
        args.extend(["-p", validate_docker_name(project)])
    if file_path is not None:
        resolved = file_path.expanduser().resolve()
        if not resolved.exists() or not resolved.is_file():
            raise ConnectorError(
                f"Compose file '{resolved}' was not found.",
                hint="Provide a valid compose.yaml / docker-compose.yml file path.",
            )
        args.extend(["-f", str(resolved)])
    return args


def list_compose_projects() -> list[ComposeProjectSummary]:
    """List running or known Docker Compose projects."""
    proc = run_docker_cmd(["compose", "ls", "--all", "--format", "json"], timeout=10)
    if proc.returncode != 0:
        _raise_for_docker_failure(proc, "Failed to list Docker Compose projects")

    rows = _parse_json_lines_or_array(proc.stdout)
    projects: list[ComposeProjectSummary] = []
    for row in rows:
        raw_files = str(row.get("ConfigFiles") or "")
        files = [f.strip() for f in raw_files.split(",") if f.strip()]
        projects.append(
            ComposeProjectSummary(
                name=str(row.get("Name") or ""),
                status=str(row.get("Status") or "unknown"),
                config_files=files,
            )
        )
    return projects


def read_compose_dependencies(
    *,
    project: str | None = None,
    file_path: Path | None = None,
) -> dict[str, list[str]]:
    """Read service `depends_on` edges via `docker compose config --format json`."""
    if project is None and file_path is None:
        return {}
    args = [*_compose_prefix(project=project, file_path=file_path), "config", "--format", "json"]
    proc = run_docker_cmd(args, timeout=10)
    if proc.returncode != 0 or not proc.stdout.strip():
        return {}
    try:
        cfg = json.loads(proc.stdout)
    except json.JSONDecodeError:
        return {}

    deps: dict[str, list[str]] = {}
    services = cfg.get("services") or {}
    if isinstance(services, dict):
        for svc_name, svc_cfg in services.items():
            if not isinstance(svc_cfg, dict):
                continue
            raw_deps = svc_cfg.get("depends_on")
            if isinstance(raw_deps, list):
                deps[str(svc_name)] = [str(d) for d in raw_deps]
            elif isinstance(raw_deps, dict):
                deps[str(svc_name)] = [str(k) for k in raw_deps]
    return deps


def list_compose_services(
    *,
    project: str | None = None,
    file_path: Path | None = None,
) -> list[ComposeServiceStatus]:
    """List Compose services enriched with container health, exit code, and restart count."""
    containers = list_containers(all_containers=True)
    by_id: dict[str, ContainerSummary] = {c.container_id: c for c in containers}
    by_name: dict[str, ContainerSummary] = {c.name: c for c in containers}

    # If neither project nor file_path is specified, discover from Compose-labeled containers.
    if project is None and file_path is None:
        services: list[ComposeServiceStatus] = []
        for c in containers:
            if c.compose_project and c.compose_service:
                services.append(
                    ComposeServiceStatus(
                        project=c.compose_project,
                        service=c.compose_service,
                        container_name=c.name,
                        container_id=c.container_id,
                        image=c.image,
                        state=c.state,
                        status=c.status,
                        health=c.health,
                        exit_code=c.exit_code,
                        restart_count=c.restart_count,
                        oom_killed=c.oom_killed,
                        ports=c.ports,
                    )
                )
        return services

    args = [*_compose_prefix(project=project, file_path=file_path), "ps", "-a", "--format", "json"]
    proc = run_docker_cmd(args, timeout=12)
    if proc.returncode != 0:
        _raise_for_docker_failure(proc, "Failed to list Docker Compose services")

    deps_map = read_compose_dependencies(project=project, file_path=file_path)
    rows = _parse_json_lines_or_array(proc.stdout)
    services = []
    for row in rows:
        cid = str(row.get("ID") or "")[:12]
        cname = str(row.get("Name") or "")
        svc_name = str(row.get("Service") or cname)
        proj_name = str(row.get("Project") or project or "")
        matched = by_id.get(cid) or by_name.get(cname)

        ports: list[PortMapping] = matched.ports if matched else []
        services.append(
            ComposeServiceStatus(
                project=proj_name,
                service=svc_name,
                container_name=cname or (matched.name if matched else svc_name),
                container_id=cid or (matched.container_id if matched else ""),
                image=str(row.get("Image") or (matched.image if matched else "")),
                state=str(row.get("State") or (matched.state if matched else "unknown")).lower(),
                status=str(row.get("Status") or (matched.status if matched else "unknown")),
                health=(
                    str(row.get("Health")).lower()
                    if row.get("Health")
                    else (matched.health if matched else None)
                ),
                exit_code=(
                    row.get("ExitCode")
                    if row.get("ExitCode") is not None
                    else (matched.exit_code if matched else None)
                ),
                restart_count=matched.restart_count if matched else 0,
                oom_killed=matched.oom_killed if matched else False,
                ports=ports,
                depends_on=deps_map.get(svc_name, []),
            )
        )
    return services


def fetch_compose_service_logs(
    service: str,
    *,
    project: str | None = None,
    file_path: Path | None = None,
    last: int = 100,
) -> tuple[list[str], list[str]]:
    """Collect read-only timestamped logs for a single Compose service."""
    safe_service = validate_docker_name(service)
    tail_n = max(1, min(last, 10000))
    args = [
        *_compose_prefix(project=project, file_path=file_path),
        "logs",
        "--no-color",
        "--timestamps",
        "--tail",
        str(tail_n),
        safe_service,
    ]
    proc = run_docker_cmd(args, timeout=15)
    if proc.returncode != 0:
        _raise_for_docker_failure(proc, f"Failed to collect logs for service '{safe_service}'")

    lines: list[str] = []
    if proc.stdout:
        lines.extend(proc.stdout.splitlines())
    if proc.stderr:
        lines.extend(proc.stderr.splitlines())

    warnings: list[str] = []
    if not lines:
        warnings.append(f"Service '{safe_service}' produced no log lines in the requested range.")
    return lines, warnings
