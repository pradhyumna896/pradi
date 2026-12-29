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
from pradi.collectors.logs import (
    collect_logs_from_file,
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
from pradi.integrations.discovery import build_default_registry
from pradi.log_engine.classifier import analyze_logs
from pradi.log_engine.models import DiagnosticReport, ErrorGroup, LogCollectionResult, LogSeverity
from pradi.log_engine.normalizer import normalize_logs
from pradi.security.privacy import describe_privacy_posture
from pradi.storage.database import get_database_status, init_database
from pradi.storage.repository import (
    get_scan_by_id,
    list_incidents,
    list_scans,
    next_scan_id,
    save_incident,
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
    if normalized_type not in {"all", "scans", "incidents"}:
        raise PradiError(
            f"Invalid --type value '{record_type}'.",
            hint="Use one of: all, scans, incidents.",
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
            console.print("[dim]No incident records yet (log analysis arrives in Phase 2).[/dim]")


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


def render_error(exc: PradiError) -> None:
    """Display a clean user-facing error without a raw Python traceback."""
    body = exc.message
    if exc.hint:
        body += f"\n\n[dim]Hint: {exc.hint}[/dim]"
    err_console.print(Panel(body, title="PRADI Error", border_style="red"))


# Re-export detect_tools for convenience in callers/tests.
__all__ = ["app", "detect_tools", "render_error"]
