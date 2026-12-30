"""Intelligent Docker & Docker Compose diagnosis bridging Phase 2 and Phase 3."""

from __future__ import annotations

from pathlib import Path

from pradi.collectors.logs import collect_logs_from_lines
from pradi.core.config import PradiConfig
from pradi.integrations.docker.client import (
    detect_docker_environment,
    fetch_container_logs,
    inspect_container,
)
from pradi.integrations.docker.compose import fetch_compose_service_logs, list_compose_services
from pradi.integrations.docker.models import (
    ComposeServiceStatus,
    ContainerSummary,
    DockerAccessState,
    DockerDiagnosticFinding,
)
from pradi.log_engine.classifier import analyze_logs
from pradi.log_engine.models import DiagnosticReport, ErrorGroup

# Map Phase 2 log error categories to Docker-specific investigation & remediation guidance.
_CATEGORY_ACTIONS: dict[str, tuple[str, str]] = {
    "ADDRESS_IN_USE": (
        "Check host port bindings with 'pradi docker ps' and 'ss -tulpn'.",
        "Update the conflicting host port mapping or stop the duplicate service after approval.",
    ),
    "PORT_CONFLICT": (
        "Check host port bindings with 'pradi docker ps' and 'ss -tulpn'.",
        "Update the conflicting host port mapping or stop the duplicate service after approval.",
    ),
    "MISSING_ENV_VAR": (
        "Inspect required environment keys via 'pradi docker inspect <container>' "
        "(values are never printed).",
        "Add the missing environment variable to your Compose/env config (never hardcode secrets).",
    ),
    "DATABASE_CONNECTION_FAILURE": (
        "Verify the database container is healthy and on the same Docker network.",
        "Ensure DB service is healthy/running and verify DB host/port/credentials configuration.",
    ),
    "CONNECTION_REFUSED": (
        "Check target container health, listening port, and Compose network connectivity.",
        "Start or restart the upstream dependency container after user approval.",
    ),
    "OUT_OF_MEMORY": (
        "Check container memory limits and live usage with 'pradi docker inspect <container>'.",
        "Increase container memory limit or investigate memory leak before restarting.",
    ),
    "PERMISSION_DENIED": (
        "Inspect mounted volume paths and container user UID/GID permissions.",
        "Align volume/file ownership or container user permissions safely.",
    ),
    "FILE_NOT_FOUND": (
        "Verify bind mounts and container working directory paths.",
        "Create the missing authorized directory or fix the mount/config path.",
    ),
    "INVALID_CONFIGURATION": (
        "Review recent application/container config changes and startup logs.",
        "Correct the invalid configuration key and verify before restarting.",
    ),
}


def _findings_from_container_state(
    container: ContainerSummary,
    *,
    target_type: str = "container",
) -> list[DockerDiagnosticFinding]:
    """Derive evidence-backed findings directly from Docker container inspect state."""
    findings: list[DockerDiagnosticFinding] = []
    target = container.compose_service or container.name

    if container.oom_killed or container.exit_code == 137:
        findings.append(
            DockerDiagnosticFinding(
                target=target,
                target_type=target_type,
                category="OUT_OF_MEMORY",
                title="Container killed due to out-of-memory (OOMKilled / exit 137)",
                problem_description=(
                    f"Container '{container.name}' experienced an OOM kill "
                    f"(oom_killed={container.oom_killed}, exit_code={container.exit_code})."
                ),
                evidence=[
                    f"State={container.state}, ExitCode={container.exit_code}, "
                    f"OOMKilled={container.oom_killed}, RestartCount={container.restart_count}"
                ],
                possible_root_cause=(
                    "Process exceeded its container memory limit or host memory was exhausted."
                ),
                confidence="HIGH",
                severity="CRITICAL",
                recommended_investigation=[
                    f"Run 'pradi docker inspect {container.name}' to review memory usage.",
                    f"Run 'pradi docker logs {container.name} --last 100' for pre-crash context.",
                ],
                proposed_correction=(
                    "Increase memory limits or reduce workload memory footprint, then restart."
                ),
            )
        )

    if state_restarting := (container.state == "restarting" or container.restart_count >= 3):
        findings.append(
            DockerDiagnosticFinding(
                target=target,
                target_type=target_type,
                category="CRASH_LOOP",
                title="Container repeatedly restarting",
                problem_description=(
                    f"Container '{container.name}' is in state '{container.state}' "
                    f"with restart_count={container.restart_count}."
                ),
                evidence=[
                    f"Status='{container.status}', State='{container.state}', "
                    f"RestartCount={container.restart_count}, ExitCode={container.exit_code}"
                ],
                possible_root_cause=(
                    "Application process is crashing shortly after startup or failing dependencies."
                ),
                confidence="HIGH" if state_restarting else "MEDIUM",
                severity="CRITICAL",
                recommended_investigation=[
                    f"Inspect logs with 'pradi docker logs {container.name} --last 100'.",
                    f"Check exit code and env keys with 'pradi docker inspect {container.name}'.",
                ],
                proposed_correction=(
                    "Resolve the startup error shown in container logs before restarting."
                ),
            )
        )
    elif (
        container.state == "exited" and (container.exit_code or 0) != 0 and not container.oom_killed
    ):
        findings.append(
            DockerDiagnosticFinding(
                target=target,
                target_type=target_type,
                category="UNEXPECTED_EXIT",
                title=f"Container exited unexpectedly with code {container.exit_code}",
                problem_description=(
                    f"Container '{container.name}' exited with non-zero code {container.exit_code}."
                ),
                evidence=[
                    f"Status='{container.status}', ExitCode={container.exit_code}, "
                    f"Image='{container.image}'"
                ],
                possible_root_cause=(
                    "Startup command failed, required config/dependency was missing, "
                    "or unhandled runtime exception occurred."
                ),
                confidence="MEDIUM",
                severity="HIGH",
                recommended_investigation=[
                    f"Run 'pradi docker logs {container.name} --last 100'.",
                ],
                proposed_correction=(
                    "Fix the underlying error in logs, then restart the container with approval."
                ),
            )
        )

    if container.health == "unhealthy":
        findings.append(
            DockerDiagnosticFinding(
                target=target,
                target_type=target_type,
                category="HEALTHCHECK_FAILING",
                title="Container health check failing",
                problem_description=(
                    f"Container '{container.name}' is marked unhealthy ({container.status})."
                ),
                evidence=[f"Health='{container.health}', Status='{container.status}'"],
                possible_root_cause=(
                    "Application health endpoint is failing, unreachable, or timing out."
                ),
                confidence="HIGH",
                severity="HIGH",
                recommended_investigation=[
                    f"Check recent logs with 'pradi docker logs {container.name} --last 100'.",
                ],
                proposed_correction=(
                    "Verify the service port/endpoint and restart the container after approval."
                ),
            )
        )

    return findings


def _findings_from_log_report(
    target: str,
    target_type: str,
    report: DiagnosticReport,
) -> list[DockerDiagnosticFinding]:
    """Translate Phase 2 ErrorGroups into DockerDiagnosticFindings."""
    findings: list[DockerDiagnosticFinding] = []
    for group in report.error_groups:
        inv, fix = _CATEGORY_ACTIONS.get(
            group.category,
            (
                f"Review redacted log evidence for '{target}'.",
                "Inspect the affected container configuration and apply a targeted fix.",
            ),
        )
        cause_text = (
            "; ".join(group.possible_causes[:2]) if group.possible_causes else group.observed_error
        )
        findings.append(
            DockerDiagnosticFinding(
                incident_id=getattr(group, "incident_id", None),
                target=target,
                target_type=target_type,
                category=group.category,
                title=f"{group.category_label}: {group.observed_error[:120]}",
                problem_description=group.observed_error,
                evidence=list(group.evidence_lines[:5]),
                possible_root_cause=cause_text,
                confidence=group.confidence.value,
                severity=group.severity.value,
                recommended_investigation=[inv, *group.investigation_steps[:2]],
                proposed_correction=fix,
            )
        )

    # Also surface Docker image pull/not-found errors if present in error evidence.
    for group in report.error_groups:
        for line in group.evidence_lines:
            lowered = line.lower()
            if (
                "pull access denied" in lowered
                or "manifest unknown" in lowered
                or "no such image" in lowered
            ):
                findings.append(
                    DockerDiagnosticFinding(
                        target=target,
                        target_type=target_type,
                        category="IMAGE_UNAVAILABLE",
                        title="Docker image unavailable locally or pull failed",
                        problem_description=(
                            "Required container image could not be found or pulled."
                        ),
                        evidence=[line],
                        possible_root_cause=(
                            "Image tag does not exist locally, registry auth is missing, "
                            "or image name is misspelled."
                        ),
                        confidence="HIGH",
                        severity="HIGH",
                        recommended_investigation=[
                            "Verify image name/tag and run 'docker images' to check local images.",
                        ],
                        proposed_correction=(
                            "Correct the image tag or build/pull the image after explicit approval."
                        ),
                    )
                )
                return findings

    return findings


def analyze_container_logs_with_phase2(
    target: str,
    config: PradiConfig,
    *,
    raw_lines: list[str] | None = None,
    warnings: list[str] | None = None,
    last: int = 100,
) -> DiagnosticReport:
    """Run container logs through Phase 2 redaction, normalization, and classification."""
    if raw_lines is None:
        raw_lines, warnings = fetch_container_logs(target, last=last, timestamps=True)
    collected = collect_logs_from_lines(
        raw_lines,
        config,
        source=f"docker:{target}",
        source_type="docker_container",
        last=last,
    )
    if warnings:
        collected.warnings.extend(warnings)
    return analyze_logs(collected)


def diagnose_container(
    target: str,
    config: PradiConfig,
    *,
    last: int = 100,
) -> tuple[ContainerSummary, DiagnosticReport, list[DockerDiagnosticFinding]]:
    """Inspect a container, analyze its logs via Phase 2, and return findings."""
    detail = inspect_container(target)
    report = analyze_container_logs_with_phase2(detail.name, config, last=last)
    findings = _findings_from_container_state(detail, target_type="container")
    findings.extend(_findings_from_log_report(detail.name, "container", report))
    return detail, report, findings


def diagnose_compose_environment(
    *,
    project: str | None = None,
    file_path: Path | None = None,
    config: PradiConfig,
    last: int = 50,
) -> tuple[list[ComposeServiceStatus], list[DockerDiagnosticFinding]]:
    """Diagnose Compose services, dependencies, and service logs."""
    env = detect_docker_environment()
    if env.access_state != DockerAccessState.AVAILABLE:
        return [], [
            DockerDiagnosticFinding(
                target="docker-daemon",
                target_type="docker_daemon",
                category=env.access_state.value.upper(),
                title="Docker daemon unavailable",
                problem_description=env.message,
                evidence=[env.message],
                possible_root_cause=env.message,
                confidence="HIGH",
                severity="CRITICAL",
                recommended_investigation=[env.hint or "Check Docker service status."],
                proposed_correction=env.hint or "Start or authorize access to the Docker daemon.",
            )
        ]

    services = list_compose_services(project=project, file_path=file_path)
    by_service = {s.service: s for s in services}
    findings: list[DockerDiagnosticFinding] = []

    for svc in services:
        # 1. Dependency/startup-order checks
        for dep_name in svc.depends_on:
            dep = by_service.get(dep_name)
            if dep is None or dep.state != "running" or dep.health == "unhealthy":
                dep_state = dep.status if dep else "missing"
                findings.append(
                    DockerDiagnosticFinding(
                        target=svc.service,
                        target_type="compose_service",
                        category="DEPENDENCY_FAILURE",
                        title=f"Service '{svc.service}' dependency '{dep_name}' is {dep_state}",
                        problem_description=(
                            f"Compose service '{svc.service}' depends on '{dep_name}', "
                            f"which is currently '{dep_state}'."
                        ),
                        evidence=[
                            f"depends_on={svc.depends_on}; dependency '{dep_name}' -> {dep_state}"
                        ],
                        possible_root_cause=(
                            f"Upstream dependency '{dep_name}' failed to start or is unhealthy."
                        ),
                        confidence="HIGH",
                        severity="HIGH",
                        recommended_investigation=[
                            f"Run 'pradi compose logs {dep_name}' to inspect dependency logs.",
                        ],
                        proposed_correction=(
                            f"Resolve '{dep_name}' failure first, then restart '{svc.service}'."
                        ),
                    )
                )

        # 2. Container state findings
        summary = ContainerSummary(
            container_id=svc.container_id,
            name=svc.container_name,
            image=svc.image,
            status=svc.status,
            state=svc.state,
            health=svc.health,
            restart_count=svc.restart_count,
            exit_code=svc.exit_code,
            oom_killed=svc.oom_killed,
            ports=svc.ports,
            compose_project=svc.project,
            compose_service=svc.service,
        )
        findings.extend(_findings_from_container_state(summary, target_type="compose_service"))

        # 3. Log findings for unhealthy/failed/restarting services (or all if small)
        if svc.container_id:
            try:
                raw_lines, warnings = fetch_compose_service_logs(
                    svc.service,
                    project=svc.project or project,
                    file_path=file_path,
                    last=last,
                )
                report = analyze_container_logs_with_phase2(
                    svc.service,
                    config,
                    raw_lines=raw_lines,
                    warnings=warnings,
                    last=last,
                )
                findings.extend(_findings_from_log_report(svc.service, "compose_service", report))
            except Exception:
                # Never crash Compose diagnosis if one service's logs are inaccessible.
                pass

    return services, findings


def assign_finding_incident_ids(
    findings: list[DockerDiagnosticFinding],
    groups: list[ErrorGroup] | None = None,
) -> list[DockerDiagnosticFinding]:
    """Attach incident IDs from persisted ErrorGroups when available."""
    if not groups:
        return findings
    by_cat = {
        g.category: getattr(g, "incident_id", None)
        for g in groups
        if getattr(g, "incident_id", None)
    }
    for finding in findings:
        if not finding.incident_id and finding.category in by_cat:
            finding.incident_id = by_cat[finding.category]
    return findings
