"""Command-line interface for PRADI built with Typer and Rich."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from pradi import __app_name__, __version__
from pradi.ai.assistant import DiagnosticAssistant
from pradi.collectors.logs import (
    collect_logs_from_file,
    collect_logs_from_lines,
    collect_logs_from_stream,
    collect_logs_from_text,
    collect_system_journal_logs,
)
from pradi.collectors.system import collect_system_snapshot, run_health_scan
from pradi.core.config import (
    PradiConfig,
    get_config_value,
    load_config,
    resolve_config_path,
    resolve_database_path,
    save_config,
    set_config_value,
)
from pradi.core.environment import check_ai_status, detect_environment, detect_tools
from pradi.core.exceptions import ConfigError, PradiError
from pradi.core.models import Severity
from pradi.diagnosis.analyzer import build_diagnosis
from pradi.integrations.discovery import build_default_registry
from pradi.integrations.docker.client import (
    detect_docker_environment,
    fetch_container_logs,
    inspect_container,
    list_containers,
)
from pradi.integrations.docker.compose import (
    fetch_compose_service_logs,
    list_compose_projects,
    list_compose_services,
)
from pradi.integrations.docker.diagnosis import (
    analyze_container_logs_with_phase2,
    assign_finding_incident_ids,
    diagnose_compose_environment,
    diagnose_container,
)
from pradi.integrations.docker.models import DockerAccessState, DockerDiagnosticFinding
from pradi.log_engine.classifier import analyze_logs
from pradi.log_engine.models import (
    ConfidenceLevel,
    DiagnosticReport,
    ErrorGroup,
    LogCollectionResult,
    LogSeverity,
)
from pradi.log_engine.normalizer import normalize_logs
from pradi.remediation.approvals import request_user_approval
from pradi.remediation.executor import execute_remediation_plan
from pradi.remediation.models import ApprovalDecision
from pradi.remediation.planner import (
    plan_compose_rebuild,
    plan_compose_restart,
    plan_create_directory,
    plan_docker_restart,
    plan_json_config_fix,
    plan_manual_guidance,
)
from pradi.remediation.policies import evaluate_policy
from pradi.security.audit import write_audit_event
from pradi.security.privacy import describe_privacy_posture
from pradi.storage.database import get_database_status, init_database
from pradi.storage.repository import (
    count_incidents_by_category,
    get_incident_by_id,
    get_remediation_by_id,
    get_scan_by_id,
    list_incidents,
    list_remediations,
    list_scans,
    next_action_id,
    next_scan_id,
    save_incident,
    save_remediation_outcome,
    save_scan_report,
)

console = Console()
err_console = Console(stderr=True)

app = typer.Typer(
    name="pradi",
    help=(
        "PRADI — Intelligent DevOps Troubleshooting, Root-Cause Analysis, and "
        "Permission-Based Auto-Remediation CLI."
    ),
    no_args_is_help=True,
    add_completion=False,
)

config_app = typer.Typer(
    name="config",
    help="Inspect, initialize, and update local PRADI configuration.",
    invoke_without_command=True,
)
app.add_typer(config_app, name="config")

docker_app = typer.Typer(
    name="docker",
    help="Inspect authorized Docker environment, containers, and container logs.",
    no_args_is_help=True,
)
app.add_typer(docker_app, name="docker")

compose_app = typer.Typer(
    name="compose",
    help="Inspect Docker Compose projects, services, logs, and diagnostics.",
    no_args_is_help=True,
)
app.add_typer(compose_app, name="compose")


def _format_bytes(num_bytes: int) -> str:
    """Format byte counts into readable binary units."""
    value = float(num_bytes)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if value < 1024.0 or unit == "TiB":
            return f"{value:.1f} {unit}" if unit != "B" else f"{int(value)} B"
        value /= 1024.0
    return f"{value:.1f} TiB"


def _severity_style(severity: str) -> str:
    """Return a consistent Rich style string for a severity label."""
    upper = severity.upper()
    if upper == Severity.CRITICAL.value:
        return "bold red"
    if upper == Severity.WARNING.value:
        return "bold yellow"
    return "bold green"


def _print_config_table(config: PradiConfig, config_path: str, exists: bool) -> None:
    """Render validated PRADI configuration as a readable Rich table."""
    table = Table(title=f"PRADI Configuration ({config_path})", show_lines=False)
    table.add_column("Key", style="cyan", no_wrap=True)
    table.add_column("Value", style="white")

    data = config.model_dump(mode="json")
    for section, fields in data.items():
        if isinstance(fields, dict):
            for key, value in fields.items():
                rendered = json.dumps(value) if isinstance(value, list) else str(value)
                table.add_row(f"{section}.{key}", rendered)

    console.print(table)
    if not exists:
        console.print(
            "[dim]Using built-in defaults (no config file saved yet). "
            "Run 'pradi config init' to write a local config file.[/dim]"
        )


def _render_scan_report(report: Any, *, saved: bool) -> None:
    """Display a structured health scan report using Rich."""
    sev_style = _severity_style(report.overall_severity.value)
    header = Text()
    header.append(f"Scan ID: {report.scan_id}\n", style="bold")
    header.append("Overall: ")
    header.append(report.overall_severity.value, style=sev_style)
    header.append(f"\nSummary: {report.summary}\n")
    header.append(
        "Persistence: "
        + ("Saved to local SQLite database." if saved else "Not saved (--no-save)."),
        style="dim",
    )
    console.print(Panel(header, title="PRADI SYSTEM HEALTH SCAN", border_style="cyan"))

    findings_table = Table(title="Findings", show_lines=False)
    findings_table.add_column("Severity", no_wrap=True)
    findings_table.add_column("Status", no_wrap=True)
    findings_table.add_column("Category", style="cyan", no_wrap=True)
    findings_table.add_column("Finding")
    findings_table.add_column("Recommendation", style="dim")

    for finding in report.findings:
        status_label = "Confirmed" if finding.confirmed else "Warning/Advisory"
        findings_table.add_row(
            Text(finding.severity.value, style=_severity_style(finding.severity.value)),
            status_label,
            finding.category,
            f"[bold]{finding.title}[/bold]\n{finding.message}",
            finding.recommendation or "-",
        )

    console.print(findings_table)

    if report.snapshot.collection_warnings:
        warn_text = "\n".join(f"- {w}" for w in report.snapshot.collection_warnings)
        console.print(Panel(warn_text, title="Collection Notes (Read-Only)", border_style="yellow"))


@app.command("version")
def version_command(
    as_json: bool = typer.Option(False, "--json", help="Print version details as JSON."),
) -> None:
    """Show the installed PRADI version."""
    env = detect_environment(include_hostname=False)
    if as_json:
        typer.echo(
            json.dumps(
                {
                    "name": __app_name__,
                    "version": __version__,
                    "python": env.python_version,
                    "os": env.distro_name,
                }
            )
        )
        return
    console.print(
        f"[bold cyan]{__app_name__}[/bold cyan] version [bold]{__version__}[/bold] "
        f"(Python {env.python_version} on {env.distro_name})"
    )


@app.command("status")
def status_command(
    as_json: bool = typer.Option(False, "--json", help="Print status output as JSON."),
) -> None:
    """Display environment, resource, tool, database, AI, and connector status."""
    config = load_config()
    config_path = resolve_config_path()
    snapshot = collect_system_snapshot(config)
    db_status = get_database_status()
    ai_status = check_ai_status(config.ai, config.privacy)
    registry = build_default_registry()
    connectors = registry.list_summaries()
    privacy = describe_privacy_posture(config)

    if as_json:
        payload = {
            "version": __version__,
            "environment": snapshot.environment.model_dump(mode="json"),
            "cpu": snapshot.cpu.model_dump(mode="json"),
            "memory": snapshot.memory.model_dump(mode="json"),
            "disks": [d.model_dump(mode="json") for d in snapshot.disks],
            "tools": [t.model_dump(mode="json") for t in snapshot.tools],
            "database": db_status,
            "config": {"path": str(config_path), "exists": config_path.exists()},
            "privacy": privacy,
            "ai": ai_status.model_dump(mode="json"),
            "connectors": [c.model_dump(mode="json") for c in connectors],
            "collection_warnings": snapshot.collection_warnings,
        }
        typer.echo(json.dumps(payload, indent=2))
        return

    env = snapshot.environment
    env_table = Table(title=f"{__app_name__} v{__version__} — Environment Status")
    env_table.add_column("Item", style="cyan", no_wrap=True)
    env_table.add_column("Value")
    env_table.add_row("Operating System", f"{env.distro_name} (Kernel {env.kernel})")
    env_table.add_row("Architecture", env.architecture)
    env_table.add_row("Hostname", env.hostname or "Hidden (privacy.include_hostname=false)")
    env_table.add_row(
        "User / Privilege",
        f"{env.user} ({'root — caution' if env.is_root else 'non-root'})",
    )
    env_table.add_row("Session", "SSH Remote" if env.is_ssh_session else "Local")
    env_table.add_row("Shell", env.shell)
    env_table.add_row("Python", env.python_version)
    env_table.add_row("Working Directory", env.working_directory)
    console.print(env_table)

    res_table = Table(title="System Resources")
    res_table.add_column("Resource", style="cyan", no_wrap=True)
    res_table.add_column("Details")
    load_str = (
        f" | Load avg: {snapshot.cpu.load_average[0]}, "
        f"{snapshot.cpu.load_average[1]}, {snapshot.cpu.load_average[2]}"
        if snapshot.cpu.load_average
        else ""
    )
    res_table.add_row(
        "CPU",
        f"{snapshot.cpu.usage_percent:.1f}% used | "
        f"{snapshot.cpu.logical_cores} logical / {snapshot.cpu.physical_cores or '?'} physical"
        f"{load_str}",
    )
    res_table.add_row(
        "Memory",
        f"{snapshot.memory.usage_percent:.1f}% used | "
        f"{_format_bytes(snapshot.memory.available_bytes)} available of "
        f"{_format_bytes(snapshot.memory.total_bytes)}",
    )
    for disk in snapshot.disks:
        res_table.add_row(
            f"Disk ({disk.path})",
            f"{disk.usage_percent:.1f}% used | "
            f"{_format_bytes(disk.free_bytes)} free of {_format_bytes(disk.total_bytes)}",
        )
    if snapshot.network_interfaces:
        up_ifs = [i.name for i in snapshot.network_interfaces if i.is_up]
        res_table.add_row(
            "Network Interfaces",
            f"{len(up_ifs)} up ({', '.join(up_ifs)})" if up_ifs else "No active interfaces found",
        )
    console.print(res_table)

    tools_table = Table(title="Detected DevOps Utilities")
    tools_table.add_column("Tool", style="cyan", no_wrap=True)
    tools_table.add_column("Status", no_wrap=True)
    tools_table.add_column("Version")
    tools_table.add_column("Permission / Note", style="dim")
    for tool in snapshot.tools:
        badge = "[green]Found[/green]" if tool.available else "[yellow]Missing[/yellow]"
        tools_table.add_row(tool.name, badge, tool.version or "-", tool.note)
    console.print(tools_table)

    state_table = Table(title="PRADI Runtime State")
    state_table.add_column("Component", style="cyan", no_wrap=True)
    state_table.add_column("Status")
    state_table.add_row(
        "Configuration",
        f"{'Loaded' if config_path.exists() else 'Defaults'} ({config_path})",
    )
    state_table.add_row(
        "Database",
        f"{db_status['status_message']} | Scans: {db_status['scan_count']}, "
        f"Incidents: {db_status['incident_count']} ({db_status['path']})",
    )
    state_table.add_row(
        "Privacy / Mode",
        f"Local-only: {privacy['local_only']} | Remediation mode: {privacy['remediation_mode']}",
    )
    state_table.add_row("AI Provider", ai_status.status_message)
    console.print(state_table)

    conn_table = Table(title="Connector Registry (Future Integrations)")
    conn_table.add_column("Connector", style="cyan", no_wrap=True)
    conn_table.add_column("Status", no_wrap=True)
    conn_table.add_column("Required Permissions", style="dim")
    conn_table.add_column("Details", style="dim")
    for conn in connectors:
        conn_table.add_row(
            conn.display_name,
            conn.status,
            ", ".join(conn.required_permissions) or "-",
            conn.details,
        )
    console.print(conn_table)

    if snapshot.collection_warnings:
        warn_text = "\n".join(f"- {w}" for w in snapshot.collection_warnings)
        console.print(Panel(warn_text, title="Collection Notes", border_style="yellow"))


@app.command("scan")
def scan_command(
    no_save: bool = typer.Option(
        False, "--no-save", help="Run the scan without persisting it to SQLite."
    ),
    as_json: bool = typer.Option(False, "--json", help="Print the full scan report as JSON."),
) -> None:
    """Inspect system health, identify conditions, and save findings locally."""
    config = load_config()
    engine = None
    saved = False

    if not no_save:
        engine, _db_path = init_database()
        scan_id = next_scan_id(engine)
    else:
        scan_id = "SCAN-UNSAVED"

    try:
        report = run_health_scan(config, scan_id=scan_id)
        if engine is not None:
            save_scan_report(engine, report)
            saved = True
    finally:
        if engine is not None:
            engine.dispose()

    if as_json:
        typer.echo(json.dumps(report.model_dump(mode="json"), indent=2))
    else:
        _render_scan_report(report, saved=saved)

    if report.overall_severity == Severity.CRITICAL:
        raise typer.Exit(code=1)


@config_app.callback()
def config_callback(ctx: typer.Context) -> None:
    """Show current configuration when 'pradi config' is run without a subcommand."""
    if ctx.invoked_subcommand is None:
        config_path = resolve_config_path()
        config = load_config()
        _print_config_table(config, str(config_path), config_path.exists())


@config_app.command("show")
def config_show(
    as_json: bool = typer.Option(False, "--json", help="Print configuration as JSON."),
) -> None:
    """Display the active PRADI configuration."""
    config_path = resolve_config_path()
    config = load_config()
    if as_json:
        typer.echo(json.dumps(config.model_dump(mode="json"), indent=2))
        return
    _print_config_table(config, str(config_path), config_path.exists())


@config_app.command("path")
def config_path_command() -> None:
    """Print resolved config and SQLite database paths."""
    console.print(f"Config file:   [cyan]{resolve_config_path()}[/cyan]")
    console.print(f"Database file: [cyan]{resolve_database_path()}[/cyan]")


@config_app.command("init")
def config_init(
    force: bool = typer.Option(
        False, "--force", help="Overwrite an existing configuration file with defaults."
    ),
) -> None:
    """Create a default PRADI configuration file safely."""
    path = resolve_config_path()
    if path.exists() and not force:
        raise ConfigError(
            f"Configuration file already exists at '{path}'.",
            hint="Use 'pradi config show' to inspect it or pass '--force' to reset.",
        )
    saved_path = save_config(PradiConfig(), path)
    console.print(
        f"[green]Initialized default PRADI configuration at[/green] [cyan]{saved_path}[/cyan]"
    )


@config_app.command("get")
def config_get(
    key: str = typer.Argument(..., help="Dotted key, e.g. privacy.local_only"),
) -> None:
    """Read a single configuration value."""
    config = load_config()
    value = get_config_value(config, key)
    if isinstance(value, list):
        typer.echo(json.dumps(value))
    else:
        typer.echo(str(value))


@config_app.command("set")
def config_set(
    key: str = typer.Argument(..., help="Dotted key, e.g. privacy.local_only"),
    value: str = typer.Argument(..., help="New value to validate and persist."),
) -> None:
    """Validate and update a single configuration value."""
    config = load_config(apply_env=False)
    updated = set_config_value(config, key, value)
    saved_path = save_config(updated)
    new_val = get_config_value(updated, key)
    console.print(
        f"[green]Updated[/green] [cyan]{key}[/cyan] = [bold]{new_val}[/bold] "
        f"[dim]({saved_path})[/dim]"
    )


@app.command("history")
def history_command(
    record_type: str = typer.Option(
        "all",
        "--type",
        help="Filter record type: all, scans, or incidents.",
    ),
    limit: int = typer.Option(20, "--limit", min=1, max=200, help="Max rows per section."),
    severity: str | None = typer.Option(
        None, "--severity", help="Filter by severity (INFO, WARNING, CRITICAL)."
    ),
    search: str | None = typer.Option(
        None, "--search", help="Search incidents by title, category, or source."
    ),
    scan_id: str | None = typer.Option(
        None, "--scan-id", help="Show detailed findings for a specific scan ID."
    ),
    as_json: bool = typer.Option(False, "--json", help="Print history as JSON."),
) -> None:
    """Inspect persisted scan and incident history from the local SQLite database."""
    normalized_type = record_type.strip().lower()
    if normalized_type not in {"all", "scans", "incidents", "remediations"}:
        raise PradiError(
            f"Invalid --type value '{record_type}'.",
            hint="Use one of: all, scans, incidents, remediations.",
            exit_code=2,
        )

    db_path = resolve_database_path()
    if not db_path.exists():
        if as_json:
            typer.echo(json.dumps({"scans": [], "incidents": [], "initialized": False}))
            return
        console.print(
            "[dim]No local history database exists yet. "
            "Run 'pradi scan' to create your first recorded scan.[/dim]"
        )
        return

    engine, _ = init_database(db_path)
    try:
        if scan_id:
            record = get_scan_by_id(engine, scan_id)
            if record is None:
                raise PradiError(
                    f"Scan '{scan_id}' was not found in history.",
                    hint="Run 'pradi history --type scans' to see recorded scan IDs.",
                    exit_code=1,
                )
            findings = json.loads(record.findings_json)
            if as_json:
                typer.echo(
                    json.dumps(
                        {
                            "scan_id": record.scan_id,
                            "started_at": record.started_at.isoformat(),
                            "completed_at": record.completed_at.isoformat(),
                            "overall_severity": record.overall_severity,
                            "summary": record.summary,
                            "findings": findings,
                        },
                        indent=2,
                    )
                )
                return

            console.print(
                Panel(
                    f"Scan ID: [bold]{record.scan_id}[/bold]\n"
                    f"Timestamp: {record.completed_at.isoformat()}\n"
                    f"Overall: [{_severity_style(record.overall_severity)}]"
                    f"{record.overall_severity}[/]\n"
                    f"Summary: {record.summary}",
                    title="Scan Detail",
                    border_style="cyan",
                )
            )
            detail_table = Table(title="Recorded Findings")
            detail_table.add_column("Severity", no_wrap=True)
            detail_table.add_column("Category", style="cyan", no_wrap=True)
            detail_table.add_column("Title")
            detail_table.add_column("Message")
            for item in findings:
                sev = str(item.get("severity", "INFO"))
                detail_table.add_row(
                    Text(sev, style=_severity_style(sev)),
                    str(item.get("category", "-")),
                    str(item.get("title", "-")),
                    str(item.get("message", "-")),
                )
            console.print(detail_table)
            return

        scans = (
            list_scans(engine, limit=limit, severity=severity)
            if normalized_type in {"all", "scans"}
            else []
        )
        incidents = (
            list_incidents(engine, limit=limit, severity=severity, query=search)
            if normalized_type in {"all", "incidents"}
            else []
        )
        remediations = (
            list_remediations(engine, limit=limit)
            if normalized_type in {"all", "remediations"}
            else []
        )
    finally:
        engine.dispose()

    if as_json:
        typer.echo(
            json.dumps(
                {
                    "scans": [
                        {
                            "scan_id": s.scan_id,
                            "completed_at": s.completed_at.isoformat(),
                            "overall_severity": s.overall_severity,
                            "summary": s.summary,
                        }
                        for s in scans
                    ],
                    "incidents": [
                        {
                            "incident_id": i.incident_id,
                            "created_at": i.created_at.isoformat(),
                            "severity": i.severity,
                            "category": i.category,
                            "source": i.source,
                            "title": i.title,
                            "status": i.status,
                        }
                        for i in incidents
                    ],
                    "remediations": [
                        {
                            "action_id": r.action_id,
                            "incident_id": r.incident_id,
                            "created_at": r.created_at.isoformat(),
                            "risk_level": r.risk_level,
                            "status": r.status,
                            "target": r.target,
                            "rollback_result": r.rollback_result,
                        }
                        for r in remediations
                    ],
                },
                indent=2,
            )
        )
        return

    if normalized_type in {"all", "scans"}:
        if scans:
            scan_table = Table(title="Scan History")
            scan_table.add_column("Scan ID", style="cyan", no_wrap=True)
            scan_table.add_column("Timestamp (UTC)", no_wrap=True)
            scan_table.add_column("Severity", no_wrap=True)
            scan_table.add_column("Summary")
            for s in scans:
                scan_table.add_row(
                    s.scan_id,
                    s.completed_at.strftime("%Y-%m-%d %H:%M:%S"),
                    Text(s.overall_severity, style=_severity_style(s.overall_severity)),
                    s.summary,
                )
            console.print(scan_table)
        else:
            console.print("[dim]No scan records match the current filter.[/dim]")

    if normalized_type in {"all", "incidents"}:
        if incidents:
            inc_table = Table(title="Incident History")
            inc_table.add_column("Incident ID", style="cyan", no_wrap=True)
            inc_table.add_column("Timestamp (UTC)", no_wrap=True)
            inc_table.add_column("Severity", no_wrap=True)
            inc_table.add_column("Category")
            inc_table.add_column("Source")
            inc_table.add_column("Title")
            inc_table.add_column("Status")
            for inc in incidents:
                inc_table.add_row(
                    inc.incident_id,
                    inc.created_at.strftime("%Y-%m-%d %H:%M:%S"),
                    Text(inc.severity, style=_severity_style(inc.severity)),
                    inc.category,
                    inc.source,
                    inc.title,
                    inc.status,
                )
            console.print(inc_table)
        else:
            console.print(
                "[dim]No incident records yet. Run 'pradi diagnose' to record incidents.[/dim]"
            )

    if normalized_type in {"all", "remediations"}:
        if remediations:
            rem_table = Table(title="Remediation History")
            rem_table.add_column("Action ID", style="cyan", no_wrap=True)
            rem_table.add_column("Incident", no_wrap=True)
            rem_table.add_column("Risk", no_wrap=True)
            rem_table.add_column("Status", no_wrap=True)
            rem_table.add_column("Target")
            rem_table.add_column("Rollback", style="dim")
            for rem in remediations:
                rem_table.add_row(
                    rem.action_id,
                    rem.incident_id,
                    rem.risk_level,
                    rem.status.upper(),
                    rem.target,
                    rem.rollback_result or "-",
                )
            console.print(rem_table)
        else:
            console.print("[dim]No remediation records yet.[/dim]")


def _collect_requested_logs(
    config: PradiConfig,
    *,
    target: str | None = None,
    log_file: Path | None = None,
    text: str | None = None,
    system: bool = False,
    unit: str | None = None,
    last: int | None = None,
) -> LogCollectionResult:
    """Resolve a single explicit log source without scanning unrelated directories."""
    import sys

    selected = sum(
        [
            bool(log_file is not None),
            bool(text is not None),
            bool(system),
            bool(target is not None),
        ]
    )
    if selected > 1:
        raise PradiError(
            "Specify only one log source at a time (--file, --text, --system, or '-').",
            exit_code=2,
        )

    if target == "-":
        return collect_logs_from_stream(sys.stdin, config, source="stdin", last=last)
    if target is not None:
        return collect_logs_from_file(Path(target), config, last=last)
    if log_file is not None:
        return collect_logs_from_file(log_file, config, last=last)
    if text is not None:
        return collect_logs_from_text(text, config, last=last)
    if system:
        return collect_system_journal_logs(config, unit=unit, last=last)
    if not sys.stdin.isatty():
        return collect_logs_from_stream(sys.stdin, config, source="stdin", last=last)

    raise PradiError(
        "No log source provided.",
        hint=(
            "Pass '--file /path/to/file.log', '--text \"...\"', '--system', "
            "or pipe input with '-' (e.g. docker logs app 2>&1 | pradi diagnose -)."
        ),
        exit_code=2,
    )


def _log_severity_style(severity: str) -> str:
    upper = severity.upper()
    if upper in {LogSeverity.CRITICAL.value, LogSeverity.ERROR.value}:
        return "bold red"
    if upper == LogSeverity.WARNING.value:
        return "bold yellow"
    if upper == LogSeverity.INFO.value:
        return "cyan"
    return "dim"


def _render_error_group(group: ErrorGroup, *, source: str) -> None:
    content = Text()
    content.append(f"Incident: {group.incident_id or 'Not saved'}\n", style="bold")
    content.append("Severity: ")
    content.append(group.severity.value, style=_log_severity_style(group.severity.value))
    content.append(f"  |  Confidence: {group.confidence.value}\n")
    content.append(f"Category: {group.category_label} ({group.category})\n", style="cyan")
    content.append(f"Source: {source}  |  Occurrences: {group.occurrence_count}\n")
    if group.first_seen:
        span = (
            group.first_seen
            if not group.last_seen or group.last_seen == group.first_seen
            else f"{group.first_seen} -> {group.last_seen}"
        )
        content.append(f"Timestamp: {span}\n")

    content.append("\nObserved error:\n", style="bold")
    content.append(f"{group.observed_error}\n")

    content.append("\nEvidence:\n", style="bold")
    for line in group.evidence_lines:
        content.append(f"  {line}\n")

    if group.context_lines:
        content.append("\nContext:\n", style="bold")
        for line in group.context_lines:
            content.append(f"  {line}\n", style="dim")

    content.append("\nPossible causes:\n", style="bold")
    for idx, cause in enumerate(group.possible_causes, start=1):
        content.append(f"  {idx}. {cause}\n")

    content.append("\nRecommended investigation:\n", style="bold")
    for idx, step in enumerate(group.investigation_steps, start=1):
        content.append(f"  {idx}. {step}\n")

    if group.confidence_note:
        content.append(f"\n{group.confidence_note}", style="dim")

    border = "red" if group.severity in {LogSeverity.ERROR, LogSeverity.CRITICAL} else "yellow"
    console.print(
        Panel(
            content,
            title=f"PRADI DIAGNOSTIC REPORT — {group.group_id}",
            border_style=border,
        )
    )


def _render_diagnostic_report(report: DiagnosticReport) -> None:
    summary_text = Text()
    summary_text.append("Source: ", style="bold")
    summary_text.append(f"{report.source} ({report.source_type})\n")
    summary_text.append("Summary: ", style="bold")
    summary_text.append(f"{report.summary}\n")
    summary_text.append("Redactions: ", style="bold")
    summary_text.append(f"{report.redaction_count} potential secret span(s)\n")
    summary_text.append("No system modifications have been performed.", style="dim")
    console.print(
        Panel(
            summary_text,
            title="PRADI LOG ANALYSIS SUMMARY",
            border_style="cyan",
        )
    )

    for group in report.error_groups:
        _render_error_group(group, source=report.source)

    if report.warning_groups:
        warn_table = Table(title="Grouped Warnings (Separate from Errors)")
        warn_table.add_column("Group", style="cyan", no_wrap=True)
        warn_table.add_column("Category", no_wrap=True)
        warn_table.add_column("Count", no_wrap=True)
        warn_table.add_column("Message")
        for grp in report.warning_groups:
            warn_table.add_row(
                grp.group_id,
                grp.category_label,
                str(grp.occurrence_count),
                grp.observed_error,
            )
        console.print(warn_table)

    if report.collection_warnings:
        notes = "\n".join(f"- {note}" for note in report.collection_warnings)
        console.print(Panel(notes, title="Collection & Privacy Notes", border_style="yellow"))


@app.command("logs")
def logs_command(
    file: Path | None = typer.Option(None, "--file", "-f", help="Path to an authorized log file."),
    text: str | None = typer.Option(None, "--text", help="Analyze pasted log text directly."),
    system: bool = typer.Option(
        False, "--system", help="Read recent logs from journalctl (requires permission)."
    ),
    unit: str | None = typer.Option(
        None, "--unit", help="Optional systemd unit filter when using '--system'."
    ),
    last: int | None = typer.Option(
        None, "--last", "-n", min=1, max=10000, help="Number of trailing lines to collect."
    ),
    as_json: bool = typer.Option(False, "--json", help="Print normalized log entries as JSON."),
) -> None:
    """Collect, redact, and normalize logs from an explicit authorized source."""
    config = load_config()
    collection = _collect_requested_logs(
        config,
        log_file=file,
        text=text,
        system=system,
        unit=unit,
        last=last,
    )
    entries = normalize_logs(collection)

    if as_json:
        typer.echo(
            json.dumps(
                {
                    "source": collection.source,
                    "source_type": collection.source_type,
                    "total_lines_seen": collection.total_lines_seen,
                    "truncated": collection.truncated,
                    "redaction_count": collection.redaction_count,
                    "warnings": collection.warnings,
                    "entries": [e.model_dump(mode="json") for e in entries],
                },
                indent=2,
            )
        )
        return

    table = Table(title=f"Normalized Logs — {collection.source} ({len(entries)} line(s))")
    table.add_column("#", style="dim", no_wrap=True)
    table.add_column("Timestamp", style="cyan", no_wrap=True)
    table.add_column("Severity", no_wrap=True)
    table.add_column("Service")
    table.add_column("Message")

    for entry in entries:
        table.add_row(
            str(entry.line_number),
            entry.timestamp or "-",
            Text(entry.severity.value, style=_log_severity_style(entry.severity.value)),
            entry.service or "-",
            Text(entry.message),
        )

    console.print(table)
    if collection.warnings:
        notes = "\n".join(f"- {note}" for note in collection.warnings)
        console.print(Panel(notes, title="Collection & Privacy Notes", border_style="yellow"))


@app.command("diagnose")
def diagnose_command(
    target: str | None = typer.Argument(
        None,
        help="Optional log file path, or '-' to read from stdin.",
    ),
    file: Path | None = typer.Option(None, "--file", "-f", help="Path to an authorized log file."),
    text: str | None = typer.Option(None, "--text", help="Diagnose pasted log text directly."),
    system: bool = typer.Option(
        False, "--system", help="Read recent logs from journalctl (requires permission)."
    ),
    unit: str | None = typer.Option(
        None, "--unit", help="Optional systemd unit filter when using '--system'."
    ),
    last: int | None = typer.Option(
        None, "--last", "-n", min=1, max=10000, help="Number of trailing lines to analyze."
    ),
    no_save: bool = typer.Option(
        False, "--no-save", help="Analyze logs without saving incidents to SQLite."
    ),
    as_json: bool = typer.Option(False, "--json", help="Print diagnostic report as JSON."),
) -> None:
    """Analyze logs, redact secrets, classify and group errors, and record incidents."""
    config = load_config()
    collection = _collect_requested_logs(
        config,
        target=target,
        log_file=file,
        text=text,
        system=system,
        unit=unit,
        last=last,
    )
    report = analyze_logs(collection)

    if report.error_groups and not no_save:
        engine, _ = init_database()
        try:
            for group in report.error_groups:
                saved = save_incident(
                    engine,
                    source=report.source,
                    severity=group.severity.value,
                    category=group.category,
                    title=f"{group.category_label}: {group.observed_error[:180]}",
                    evidence=group.evidence_lines,
                    diagnosed_cause="; ".join(group.possible_causes[:1])
                    if group.possible_causes
                    else None,
                    confidence=group.confidence.value.lower(),
                    status="open",
                )
                group.incident_id = saved.incident_id
        finally:
            engine.dispose()

    if as_json:
        typer.echo(json.dumps(report.model_dump(mode="json"), indent=2))
        return

    _render_diagnostic_report(report)


def _parse_json_scalar(raw: str) -> Any:
    """Parse a JSON scalar/value from CLI input, falling back to plain string."""
    stripped = raw.strip()
    try:
        return json.loads(stripped)
    except json.JSONDecodeError:
        return stripped


@app.command("fix")
def fix_command(
    incident_id: str = typer.Option(
        ..., "--incident", "-i", help="Incident ID (e.g. PRADI-0001) to remediate."
    ),
    config_file: Path | None = typer.Option(
        None,
        "--config-file",
        help="Authorized JSON config file for a targeted key correction.",
    ),
    key: str | None = typer.Option(
        None, "--key", help="JSON key (supports dot notation) to update."
    ),
    value: str | None = typer.Option(
        None, "--value", help="Validated replacement value (JSON literal or string)."
    ),
    create_dir: Path | None = typer.Option(
        None, "--create-dir", help="Create a single missing directory (LOW risk)."
    ),
    docker_restart: str | None = typer.Option(
        None, "--docker-restart", help="Restart an approved Docker container (MEDIUM risk)."
    ),
    compose_restart: str | None = typer.Option(
        None, "--compose-restart", help="Restart an approved Compose service (MEDIUM risk)."
    ),
    compose_rebuild: str | None = typer.Option(
        None, "--compose-rebuild", help="Rebuild & restart an approved Compose service (HIGH risk)."
    ),
    project: str | None = typer.Option(
        None, "--project", "-p", help="Compose project name for Compose remediation."
    ),
    compose_file: Path | None = typer.Option(
        None, "--compose-file", "-f", help="Compose file path for Compose remediation."
    ),
    dry_run: bool = typer.Option(
        False, "--dry-run", help="Show diagnosis and proposed plan without executing."
    ),
    auto_approve: bool = typer.Option(
        False,
        "--yes",
        help="Approve the exact displayed plan non-interactively (still policy-checked).",
    ),
) -> None:
    """Generate a remediation plan, request approval, execute safely, and verify."""
    config = load_config()
    engine, _ = init_database()
    try:
        incident = get_incident_by_id(engine, incident_id)
        if incident is None:
            raise PradiError(
                f"Incident '{incident_id}' not found.",
                hint="Run 'pradi history --type incidents' to see recorded incident IDs.",
                exit_code=1,
            )

        evidence = json.loads(incident.evidence_json) if incident.evidence_json else []
        history_count = max(0, count_incidents_by_category(engine, incident.category) - 1)
        assistant = DiagnosticAssistant()
        advisory, injection_detected = assistant.request_advisory(
            config=config,
            incident_id=incident.incident_id,
            category=incident.category,
            observed_problem=incident.title,
            evidence_lines=evidence,
            external_consent=False,
        )
        diagnosis = build_diagnosis(
            incident_id=incident.incident_id,
            category=incident.category,
            severity=incident.severity,
            observed_problem=incident.title,
            evidence=evidence,
            possible_causes=[incident.diagnosed_cause] if incident.diagnosed_cause else [],
            historical_matches=history_count,
            base_confidence=ConfidenceLevel((incident.confidence or "low").upper()),
            ai_note=advisory.summary,
            prompt_injection_detected=injection_detected,
        )
        if diagnosis.untrusted_data_warning:
            console.print(
                Panel(
                    Text(diagnosis.untrusted_data_warning),
                    title="Security Notice — Untrusted Log Data",
                    border_style="red",
                )
            )

        action_id = next_action_id(engine)
        if config_file is not None:
            if not key or value is None:
                raise PradiError(
                    "Both '--key' and '--value' are required with '--config-file'.",
                    exit_code=2,
                )
            plan = plan_json_config_fix(
                action_id=action_id,
                incident_id=incident.incident_id,
                config_file=config_file,
                key=key,
                new_value=_parse_json_scalar(value),
                reason=diagnosis.recommended_fix,
                identified_cause=diagnosis.likely_root_cause,
            )
        elif create_dir is not None:
            plan = plan_create_directory(
                action_id=action_id,
                incident_id=incident.incident_id,
                directory=create_dir,
                reason=diagnosis.recommended_fix,
            )
        elif docker_restart is not None:
            plan = plan_docker_restart(
                action_id=action_id,
                incident_id=incident.incident_id,
                container=docker_restart,
                reason=diagnosis.recommended_fix,
                identified_cause=diagnosis.likely_root_cause,
            )
        elif compose_restart is not None:
            plan = plan_compose_restart(
                action_id=action_id,
                incident_id=incident.incident_id,
                service=compose_restart,
                project=project,
                file_path=compose_file,
                reason=diagnosis.recommended_fix,
                identified_cause=diagnosis.likely_root_cause,
            )
        elif compose_rebuild is not None:
            plan = plan_compose_rebuild(
                action_id=action_id,
                incident_id=incident.incident_id,
                service=compose_rebuild,
                project=project,
                file_path=compose_file,
                reason=diagnosis.recommended_fix,
                identified_cause=diagnosis.likely_root_cause,
            )
        else:
            plan = plan_manual_guidance(
                action_id=action_id,
                incident_id=incident.incident_id,
                category=incident.category,
                target_resource=incident.source,
                reason=diagnosis.recommended_fix,
            )

        policy = evaluate_policy(plan, config)
        if dry_run:
            from pradi.remediation.approvals import render_plan_summary

            render_plan_summary(plan, console)
            console.print(f"[dim]Policy check: {policy.reason} (dry-run; no changes made)[/dim]")
            return

        if not policy.allowed:
            decision = (
                ApprovalDecision.OBSERVE_ONLY
                if policy.blocked_code == "OBSERVE_MODE"
                else ApprovalDecision.BLOCKED
            )
        elif not policy.requires_approval:
            decision = ApprovalDecision.AUTO_POLICY
        elif auto_approve:
            decision = ApprovalDecision.APPROVED
        else:
            decision = request_user_approval(plan, console=console)

        backup_root = resolve_database_path().parent / "backups"
        outcome = execute_remediation_plan(
            plan,
            config,
            decision=decision,
            approved_plan_hash=plan.plan_hash if decision == ApprovalDecision.APPROVED else None,
            backup_root=backup_root,
        )

        actor = detect_environment(include_hostname=False).user
        save_remediation_outcome(
            engine,
            action_id=plan.action_id,
            incident_id=plan.incident_id,
            target=plan.target_resource,
            proposed_change=plan.exact_change,
            risk_level=plan.risk_level.value,
            status=outcome.status,
            decision=outcome.decision.value,
            actor=actor,
            rollback_available=bool(outcome.backup_path),
            rollback_result=outcome.rollback.message if outcome.rollback else None,
            verification_passed=outcome.verification.passed if outcome.verification else None,
            verification_evidence=outcome.verification.evidence if outcome.verification else None,
            note=outcome.execution_message,
        )
        write_audit_event(
            "remediation_outcome",
            {
                "action_id": outcome.action_id,
                "incident_id": outcome.incident_id,
                "status": outcome.status,
                "decision": outcome.decision.value,
                "risk_level": plan.risk_level.value,
                "target": plan.target_resource,
                "executed": outcome.executed,
            },
            enabled=config.security.audit_enabled,
        )

        color = (
            "green"
            if outcome.status == "verified"
            else ("yellow" if outcome.status in {"rejected", "observe_only"} else "red")
        )
        body = Text()
        body.append(f"Action ID: {outcome.action_id}\n", style="bold")
        body.append(f"Status: {outcome.status.upper()}\n", style=color)
        body.append(f"Message: {outcome.execution_message}\n")
        if outcome.verification:
            body.append(f"Verification: {outcome.verification.evidence}\n")
        if outcome.rollback:
            body.append(f"Rollback: {outcome.rollback.message}\n")
        if outcome.manual_guidance:
            body.append(f"Guidance: {outcome.manual_guidance}\n")
        console.print(Panel(body, title="PRADI REMEDIATION RESULT", border_style=color))

        if outcome.status in {"failed", "blocked"}:
            raise typer.Exit(code=1)
    finally:
        engine.dispose()


@app.command("verify")
def verify_command(
    action_id: str | None = typer.Option(
        None, "--action-id", help="Recorded remediation action ID (e.g. ACT-0001)."
    ),
    config_file: Path | None = typer.Option(
        None, "--config-file", help="Verify a JSON config file parses and matches --key/--expected."
    ),
    key: str | None = typer.Option(None, "--key", help="JSON key to verify."),
    expected: str | None = typer.Option(None, "--expected", help="Expected value."),
) -> None:
    """Verify actual target state after remediation or run a targeted health check."""
    if config_file is not None:
        if not key or expected is None:
            raise PradiError(
                "Both '--key' and '--expected' are required with '--config-file'.",
                exit_code=2,
            )
        from pradi.remediation.verification import verify_remediation

        plan = plan_json_config_fix(
            action_id="VERIFY-ONLY",
            incident_id="MANUAL",
            config_file=config_file,
            key=key,
            new_value=_parse_json_scalar(expected),
            reason="Manual verification check.",
        )
        result = verify_remediation(plan)
        style = "green" if result.passed else "red"
        console.print(
            Panel(
                Text(result.evidence),
                title=f"VERIFICATION {'PASSED' if result.passed else 'FAILED'}",
                border_style=style,
            )
        )
        if not result.passed:
            raise typer.Exit(code=1)
        return

    if action_id is None:
        raise PradiError(
            "Provide '--action-id ACT-0001' or '--config-file <path> --key <k> --expected <v>'.",
            exit_code=2,
        )

    engine, _ = init_database()
    try:
        record = get_remediation_by_id(engine, action_id)
        if record is None:
            raise PradiError(f"Remediation action '{action_id}' not found.", exit_code=1)
        text = Text()
        text.append(f"Action ID: {record.action_id}\n", style="bold")
        text.append(f"Incident: {record.incident_id}\n")
        text.append(f"Target: {record.target}\n")
        text.append(f"Risk: {record.risk_level}\n")
        text.append(f"Recorded status: {record.status.upper()}\n")
        if record.rollback_result:
            text.append(f"Rollback: {record.rollback_result}\n")
        console.print(Panel(text, title="REMEDIATION VERIFICATION RECORD", border_style="cyan"))
    finally:
        engine.dispose()


def _format_ports(ports: list[Any]) -> str:
    """Format PortMapping list compactly for Rich tables."""
    if not ports:
        return "-"
    parts = []
    for p in ports[:4]:
        if p.host_port:
            host = f"{p.host_ip}:" if p.host_ip else ""
            parts.append(f"{host}{p.host_port}->{p.container_port}")
        else:
            parts.append(p.container_port)
    if len(ports) > 4:
        parts.append(f"+{len(ports) - 4}")
    return ", ".join(parts)


def _render_docker_findings(findings: list[DockerDiagnosticFinding]) -> None:
    """Render Docker/Compose diagnostic findings with evidence and proposed corrections."""
    if not findings:
        console.print("[green]No Docker/Compose issues detected.[/green]")
        return

    for idx, finding in enumerate(findings, start=1):
        body = Text()
        if finding.incident_id:
            body.append(f"Incident ID: {finding.incident_id}\n", style="bold")
        body.append(f"Target ({finding.target_type}): {finding.target}\n", style="bold")
        body.append(
            f"Severity: {finding.severity} | Confidence: {finding.confidence} | "
            f"Category: {finding.category}\n"
        )
        body.append(f"Problem: {finding.problem_description}\n")
        body.append(f"Possible root cause: {finding.possible_root_cause}\n")
        if finding.evidence:
            body.append("Evidence:\n", style="bold")
            for ev in finding.evidence[:5]:
                body.append(f"  - {ev}\n")
        if finding.recommended_investigation:
            body.append("Recommended investigation:\n", style="bold")
            for step in finding.recommended_investigation:
                body.append(f"  * {step}\n")
        body.append(f"Proposed correction: {finding.proposed_correction}")
        border = "red" if finding.severity in {"CRITICAL", "HIGH"} else "yellow"
        console.print(Panel(body, title=f"Finding #{idx}: {finding.title}", border_style=border))


def _persist_diagnostic_groups(report: DiagnosticReport) -> None:
    """Persist Phase 2 ErrorGroups as IncidentRecords when saving is enabled."""
    if not report.error_groups:
        return
    engine, _ = init_database()
    try:
        for group in report.error_groups:
            saved = save_incident(
                engine,
                source=report.source,
                severity=group.severity.value,
                category=group.category,
                title=f"{group.category_label}: {group.observed_error[:180]}",
                evidence=group.evidence_lines,
                diagnosed_cause="; ".join(group.possible_causes[:1])
                if group.possible_causes
                else None,
                confidence=group.confidence.value.lower(),
                status="open",
            )
            group.incident_id = saved.incident_id
    finally:
        engine.dispose()


@docker_app.command("status")
def docker_status_command(
    json_output: bool = typer.Option(False, "--json", help="Emit JSON output."),
) -> None:
    """Check Docker CLI, Docker Compose, and Docker daemon accessibility."""
    env = detect_docker_environment()
    if json_output:
        typer.echo(env.model_dump_json(indent=2))
        return

    table = Table(title="Docker Environment Status")
    table.add_column("Check", style="bold")
    table.add_column("Value")
    table.add_row("CLI Installed", "yes" if env.cli_installed else "no")
    table.add_row("Docker Version", env.docker_version or "unavailable")
    table.add_row(
        "Compose Plugin",
        env.compose_version if env.compose_available else "unavailable",
    )
    table.add_row("Daemon Accessible", "yes" if env.daemon_accessible else "no")
    table.add_row("Access State", env.access_state.value)
    table.add_row("Details", env.message)
    if env.hint:
        table.add_row("Hint", env.hint)
    console.print(table)


@docker_app.command("ps")
def docker_ps_command(
    all_containers: bool = typer.Option(
        True, "--all/--running", help="Include stopped containers (default) or only running."
    ),
    json_output: bool = typer.Option(False, "--json", help="Emit JSON output."),
) -> None:
    """List authorized Docker containers with state, health, restarts, exit code, and ports."""
    env = detect_docker_environment()
    if env.access_state != DockerAccessState.AVAILABLE:
        raise PradiError(env.message, hint=env.hint, exit_code=6)

    containers = list_containers(all_containers=all_containers)
    if json_output:
        typer.echo(json.dumps([c.model_dump() for c in containers], indent=2))
        return

    if not containers:
        console.print("[dim]No Docker containers found.[/dim]")
        return

    table = Table(title="Docker Containers")
    table.add_column("ID", style="dim")
    table.add_column("Name", style="bold")
    table.add_column("Image")
    table.add_column("Status")
    table.add_column("Restarts", justify="right")
    table.add_column("Exit", justify="right")
    table.add_column("Ports")
    for c in containers:
        table.add_row(
            c.container_id,
            c.name,
            c.image,
            c.status,
            str(c.restart_count),
            str(c.exit_code if c.exit_code is not None else "-"),
            _format_ports(c.ports),
        )
    console.print(table)


@docker_app.command("inspect")
def docker_inspect_command(
    container: str = typer.Argument(..., help="Container name or ID to inspect."),
    json_output: bool = typer.Option(False, "--json", help="Emit JSON output."),
) -> None:
    """Inspect a single container's state, mounts, ports, env keys, and resource usage."""
    detail = inspect_container(container)
    if json_output:
        typer.echo(detail.model_dump_json(indent=2))
        return

    text = Text()
    text.append(f"Container: {detail.name} ({detail.container_id})\n", style="bold")
    text.append(f"Image: {detail.image}\n")
    text.append(f"Status: {detail.status} (state={detail.state})\n")
    text.append(
        f"Restarts: {detail.restart_count} | Exit Code: {detail.exit_code} | "
        f"OOMKilled: {detail.oom_killed}\n"
    )
    if detail.compose_project:
        text.append(
            f"Compose: project={detail.compose_project}, service={detail.compose_service}\n"
        )
    text.append(f"Ports: {_format_ports(detail.ports)}\n")
    if detail.cpu_percent or detail.memory_usage:
        text.append(
            f"Resources: CPU={detail.cpu_percent or 'N/A'}, "
            f"Memory={detail.memory_usage or 'N/A'} ({detail.memory_percent or 'N/A'}), "
            f"PIDs={detail.pids or 'N/A'}\n"
        )
    text.append(f"Networks: {', '.join(detail.networks) or '-'}\n")
    text.append(f"Env Keys (values hidden): {', '.join(detail.env_keys) or '-'}\n")
    if detail.mounts:
        text.append("Mounts:\n")
        for m in detail.mounts[:8]:
            text.append(f"  - {m}\n")
    console.print(Panel(text, title=f"Docker Inspect: {detail.name}", border_style="cyan"))


@docker_app.command("logs")
def docker_logs_command(
    container: str = typer.Argument(..., help="Container name or ID."),
    last: int = typer.Option(100, "--last", "-n", min=1, max=10000, help="Last N log lines."),
    diagnose: bool = typer.Option(
        False, "--diagnose", "-d", help="Run Phase 2/3 diagnosis and record incidents."
    ),
    no_save: bool = typer.Option(
        False, "--no-save", help="When --diagnose is set, do not persist incidents to SQLite."
    ),
    json_output: bool = typer.Option(False, "--json", help="Emit JSON output."),
) -> None:
    """Collect, redact, and optionally diagnose logs from a selected Docker container."""
    config = load_config()
    raw_lines, warnings = fetch_container_logs(container, last=last, timestamps=True)
    report = analyze_container_logs_with_phase2(
        container, config, raw_lines=raw_lines, warnings=warnings, last=last
    )

    if diagnose:
        if not no_save:
            _persist_diagnostic_groups(report)
        detail, _r, state_findings = diagnose_container(container, config, last=last)
        assign_finding_incident_ids(state_findings, report.error_groups)
        if json_output:
            typer.echo(
                json.dumps(
                    {
                        "container": detail.model_dump(),
                        "diagnostic_report": report.model_dump(mode="json"),
                        "findings": [f.model_dump() for f in state_findings],
                    },
                    indent=2,
                )
            )
            return
        _render_diagnostic_report(report)
        _render_docker_findings(state_findings)
        return

    if json_output:
        typer.echo(report.model_dump_json(indent=2))
        return

    for warn in report.collection_warnings:
        console.print(f"[yellow]Notice:[/yellow] {warn}")
    collected = collect_logs_from_lines(
        raw_lines, config, source=f"docker:{container}", source_type="docker_container", last=last
    )
    entries = normalize_logs(collected)
    if not entries:
        console.print(f"[dim]No log lines found for container '{container}'.[/dim]")
        return

    table = Table(title=f"Container Logs: {container} (showing {len(entries)})")
    table.add_column("Timestamp", style="dim")
    table.add_column("Level")
    table.add_column("Message")
    for entry in entries:
        lvl_style = _log_severity_style(entry.severity.value)
        table.add_row(
            entry.timestamp or "-",
            f"[{lvl_style}]{entry.severity.value}[/{lvl_style}]",
            Text(entry.message),
        )
    console.print(table)


@compose_app.command("status")
def compose_status_command(
    json_output: bool = typer.Option(False, "--json", help="Emit JSON output."),
) -> None:
    """Detect Docker Compose availability and list Compose projects."""
    env = detect_docker_environment()
    if env.access_state != DockerAccessState.AVAILABLE:
        raise PradiError(env.message, hint=env.hint, exit_code=6)
    if not env.compose_available:
        raise PradiError(
            "Docker Compose plugin is not available.",
            hint="Install docker-compose-plugin and try again.",
            exit_code=6,
        )

    projects = list_compose_projects()
    if json_output:
        typer.echo(
            json.dumps(
                {
                    "compose_version": env.compose_version,
                    "projects": [p.model_dump() for p in projects],
                },
                indent=2,
            )
        )
        return

    console.print(f"[bold]Docker Compose:[/bold] {env.compose_version}")
    if not projects:
        console.print("[dim]No Docker Compose projects detected.[/dim]")
        return

    table = Table(title="Docker Compose Projects")
    table.add_column("Project", style="bold")
    table.add_column("Status")
    table.add_column("Config Files")
    for p in projects:
        table.add_row(p.name, p.status, ", ".join(p.config_files) or "-")
    console.print(table)


@compose_app.command("ps")
def compose_ps_command(
    project: str | None = typer.Option(None, "--project", "-p", help="Compose project name."),
    file_path: Path | None = typer.Option(None, "--file", "-f", help="Path to Compose file."),
    json_output: bool = typer.Option(False, "--json", help="Emit JSON output."),
) -> None:
    """List Docker Compose services and their status/health/exit codes."""
    services = list_compose_services(project=project, file_path=file_path)
    if json_output:
        typer.echo(json.dumps([s.model_dump() for s in services], indent=2))
        return

    if not services:
        console.print("[dim]No Docker Compose services found.[/dim]")
        return

    table = Table(title="Docker Compose Services")
    table.add_column("Project", style="dim")
    table.add_column("Service", style="bold")
    table.add_column("Container")
    table.add_column("Status")
    table.add_column("Restarts", justify="right")
    table.add_column("Exit", justify="right")
    table.add_column("Ports")
    for s in services:
        table.add_row(
            s.project,
            s.service,
            s.container_name,
            s.status,
            str(s.restart_count),
            str(s.exit_code if s.exit_code is not None else "-"),
            _format_ports(s.ports),
        )
    console.print(table)


@compose_app.command("logs")
def compose_logs_command(
    service: str = typer.Argument(..., help="Compose service name."),
    project: str | None = typer.Option(None, "--project", "-p", help="Compose project name."),
    file_path: Path | None = typer.Option(None, "--file", "-f", help="Path to Compose file."),
    last: int = typer.Option(100, "--last", "-n", min=1, max=10000, help="Last N log lines."),
    json_output: bool = typer.Option(False, "--json", help="Emit JSON output."),
) -> None:
    """Collect, redact, and normalize logs from a single Compose service."""
    config = load_config()
    raw_lines, warnings = fetch_compose_service_logs(
        service, project=project, file_path=file_path, last=last
    )
    report = analyze_container_logs_with_phase2(
        service, config, raw_lines=raw_lines, warnings=warnings, last=last
    )
    if json_output:
        typer.echo(report.model_dump_json(indent=2))
        return

    for warn in report.collection_warnings:
        console.print(f"[yellow]Notice:[/yellow] {warn}")
    collected = collect_logs_from_lines(
        raw_lines, config, source=f"compose:{service}", source_type="docker_compose", last=last
    )
    entries = normalize_logs(collected)
    if not entries:
        console.print(f"[dim]No log lines found for service '{service}'.[/dim]")
        return

    table = Table(title=f"Compose Service Logs: {service} (showing {len(entries)})")
    table.add_column("Timestamp", style="dim")
    table.add_column("Level")
    table.add_column("Message")
    for entry in entries:
        lvl_style = _log_severity_style(entry.severity.value)
        table.add_row(
            entry.timestamp or "-",
            f"[{lvl_style}]{entry.severity.value}[/{lvl_style}]",
            Text(entry.message),
        )
    console.print(table)


@compose_app.command("diagnose")
def compose_diagnose_command(
    project: str | None = typer.Option(None, "--project", "-p", help="Compose project name."),
    file_path: Path | None = typer.Option(None, "--file", "-f", help="Path to Compose file."),
    last: int = typer.Option(50, "--last", "-n", min=1, max=1000, help="Log lines per service."),
    no_save: bool = typer.Option(False, "--no-save", help="Do not persist incidents to SQLite."),
    json_output: bool = typer.Option(False, "--json", help="Emit JSON output."),
) -> None:
    """Diagnose Docker Compose services, dependencies, and redacted service logs."""
    config = load_config()
    services, findings = diagnose_compose_environment(
        project=project, file_path=file_path, config=config, last=last
    )

    if not no_save and findings:
        engine, _ = init_database()
        try:
            for f in findings:
                if not f.incident_id:
                    rec = save_incident(
                        engine,
                        severity=f.severity,
                        category=f.category,
                        title=f.title,
                        source=f"compose:{f.target}",
                        evidence=f.evidence,
                        diagnosed_cause=f.possible_root_cause,
                        confidence=f.confidence.lower(),
                    )
                    f.incident_id = rec.incident_id
        finally:
            engine.dispose()

    if json_output:
        typer.echo(
            json.dumps(
                {
                    "services": [s.model_dump() for s in services],
                    "findings": [f.model_dump() for f in findings],
                },
                indent=2,
            )
        )
        return

    _render_docker_findings(findings)


def render_error(exc: PradiError) -> None:
    """Display a clean user-facing error without a raw Python traceback."""
    body = exc.message
    if exc.hint:
        body += f"\n\n[dim]Hint: {exc.hint}[/dim]"
    err_console.print(Panel(body, title="PRADI Error", border_style="red"))


# Re-export detect_tools for convenience in callers/tests.
__all__ = ["app", "detect_tools", "render_error"]
