"""Read-only system diagnostics collector and health scanner."""

from __future__ import annotations

import os
import socket
from pathlib import Path

import psutil

from pradi.core.config import PradiConfig
from pradi.core.environment import detect_environment, detect_tools
from pradi.core.models import (
    CpuMetrics,
    DiskMetrics,
    MemoryMetrics,
    NetworkInterfaceInfo,
    ProcessSummary,
    ScanFinding,
    ScanReport,
    Severity,
    SystemSnapshot,
    utc_now,
)

# Pseudo/container filesystems to skip during normal disk health inspection.
_IGNORED_FS_TYPES = {
    "tmpfs",
    "devtmpfs",
    "squashfs",
    "proc",
    "sysfs",
    "cgroup",
    "cgroup2",
    "overlay",
    "autofs",
    "debugfs",
    "tracefs",
}


def collect_cpu_metrics(warnings: list[str]) -> CpuMetrics:
    """Collect CPU counts, short utilization sample, and load average."""
    logical = psutil.cpu_count(logical=True) or 0
    physical = psutil.cpu_count(logical=False)
    try:
        usage = float(psutil.cpu_percent(interval=0.1))
    except (psutil.Error, OSError) as exc:
        warnings.append(f"CPU usage unavailable: {exc}")
        usage = 0.0

    load_avg: tuple[float, float, float] | None = None
    if hasattr(os, "getloadavg"):
        try:
            one, five, fifteen = os.getloadavg()
            load_avg = (round(one, 2), round(five, 2), round(fifteen, 2))
        except OSError:
            load_avg = None

    return CpuMetrics(
        logical_cores=logical,
        physical_cores=physical,
        usage_percent=round(min(max(usage, 0.0), 100.0), 1),
        load_average=load_avg,
    )


def collect_memory_metrics() -> MemoryMetrics:
    """Collect RAM and swap utilization metrics."""
    vm = psutil.virtual_memory()
    sm = psutil.swap_memory()
    return MemoryMetrics(
        total_bytes=int(vm.total),
        available_bytes=int(vm.available),
        used_bytes=int(vm.used),
        usage_percent=round(float(vm.percent), 1),
        swap_total_bytes=int(sm.total),
        swap_used_bytes=int(sm.used),
    )


def collect_disk_metrics(warnings: list[str]) -> list[DiskMetrics]:
    """Collect usage metrics for real mounted filesystems without duplicate mounts."""
    results: list[DiskMetrics] = []
    seen_paths: set[str] = set()

    try:
        partitions = psutil.disk_partitions(all=False)
    except (psutil.Error, OSError) as exc:
        warnings.append(f"Unable to enumerate disk partitions: {exc}")
        partitions = []

    for part in partitions:
        if part.fstype.lower() in _IGNORED_FS_TYPES or part.mountpoint in seen_paths:
            continue
        try:
            usage = psutil.disk_usage(part.mountpoint)
        except (PermissionError, OSError) as exc:
            warnings.append(f"Skipped disk '{part.mountpoint}': {exc}")
            continue
        seen_paths.add(part.mountpoint)
        results.append(
            DiskMetrics(
                path=part.mountpoint,
                total_bytes=int(usage.total),
                used_bytes=int(usage.used),
                free_bytes=int(usage.free),
                usage_percent=round(float(usage.percent), 1),
            )
        )

    # Fallback to root or current workspace if partition list was empty (e.g., containers).
    if not results:
        fallback = "/" if Path("/").exists() else str(Path.cwd())
        try:
            usage = psutil.disk_usage(fallback)
            results.append(
                DiskMetrics(
                    path=fallback,
                    total_bytes=int(usage.total),
                    used_bytes=int(usage.used),
                    free_bytes=int(usage.free),
                    usage_percent=round(float(usage.percent), 1),
                )
            )
        except (PermissionError, OSError) as exc:
            warnings.append(f"Fallback disk check failed for '{fallback}': {exc}")

    return results


def collect_network_interfaces(warnings: list[str]) -> list[NetworkInterfaceInfo]:
    """Collect basic up/down state and IP addresses (excludes MAC addresses)."""
    interfaces: list[NetworkInterfaceInfo] = []
    try:
        addrs_map = psutil.net_if_addrs()
        stats_map = psutil.net_if_stats()
    except (psutil.Error, OSError) as exc:
        warnings.append(f"Network interface inspection unavailable: {exc}")
        return interfaces

    for name in sorted(addrs_map.keys()):
        ip_addrs = [
            addr.address
            for addr in addrs_map[name]
            if addr.family in (socket.AF_INET, socket.AF_INET6)
        ]
        is_up = bool(stats_map[name].isup) if name in stats_map else False
        interfaces.append(NetworkInterfaceInfo(name=name, is_up=is_up, addresses=ip_addrs))

    return interfaces


def collect_top_processes(limit: int, warnings: list[str]) -> list[ProcessSummary]:
    """Collect a limited list of visible processes, handling permission errors cleanly."""
    processes: list[ProcessSummary] = []
    denied_count = 0

    try:
        iterator = psutil.process_iter(
            attrs=["pid", "name", "username", "cpu_percent", "memory_percent", "status"]
        )
        for proc in iterator:
            try:
                info = proc.info
                processes.append(
                    ProcessSummary(
                        pid=int(info["pid"]),
                        name=str(info.get("name") or "unknown"),
                        username=info.get("username"),
                        cpu_percent=(
                            round(float(info["cpu_percent"]), 1)
                            if info.get("cpu_percent") is not None
                            else None
                        ),
                        memory_percent=(
                            round(float(info["memory_percent"]), 1)
                            if info.get("memory_percent") is not None
                            else None
                        ),
                        status=info.get("status"),
                    )
                )
            except psutil.AccessDenied:
                denied_count += 1
            except (psutil.NoSuchProcess, psutil.ZombieProcess):
                continue
    except (psutil.Error, OSError) as exc:
        warnings.append(f"Process listing unavailable: {exc}")
        return []

    if denied_count > 0:
        warnings.append(
            f"Skipped {denied_count} process(es) due to normal OS permission restrictions."
        )

    processes.sort(key=lambda p: (p.memory_percent or 0.0, p.cpu_percent or 0.0), reverse=True)
    return processes[:limit]


def collect_system_snapshot(config: PradiConfig) -> SystemSnapshot:
    """Gather a complete read-only diagnostic snapshot honoring privacy settings."""
    warnings: list[str] = []
    env_info = detect_environment(include_hostname=config.privacy.include_hostname)
    cpu = collect_cpu_metrics(warnings)
    memory = collect_memory_metrics()
    disks = collect_disk_metrics(warnings)
    net_ifs = collect_network_interfaces(warnings)
    processes = (
        collect_top_processes(config.diagnostics.max_processes, warnings)
        if config.diagnostics.include_processes
        else []
    )
    tools = detect_tools(config.diagnostics.expected_tools)

    return SystemSnapshot(
        collected_at=utc_now(),
        environment=env_info,
        cpu=cpu,
        memory=memory,
        disks=disks,
        network_interfaces=net_ifs,
        top_processes=processes,
        tools=tools,
        collection_warnings=warnings,
    )


def _worst_severity(findings: list[ScanFinding]) -> Severity:
    """Return the highest severity present in a list of findings."""
    severities = {f.severity for f in findings}
    if Severity.CRITICAL in severities:
        return Severity.CRITICAL
    if Severity.WARNING in severities:
        return Severity.WARNING
    return Severity.INFO


def evaluate_snapshot(snapshot: SystemSnapshot, config: PradiConfig) -> list[ScanFinding]:
    """Evaluate a SystemSnapshot against configured thresholds and utility checks."""
    diag = config.diagnostics
    findings: list[ScanFinding] = []

    # CPU check
    cpu_pct = snapshot.cpu.usage_percent
    if cpu_pct >= diag.cpu_critical_percent:
        findings.append(
            ScanFinding(
                check_id="SYS-CPU-HIGH",
                category="resource",
                severity=Severity.CRITICAL,
                title="Critical CPU usage",
                message=(
                    f"CPU usage is {cpu_pct:.1f}% "
                    f"(critical threshold: {diag.cpu_critical_percent:.1f}%)."
                ),
                evidence=f"cpu={cpu_pct:.1f}%, cores={snapshot.cpu.logical_cores}",
                recommendation="Inspect top CPU-consuming processes before taking action.",
                confirmed=True,
            )
        )
    elif cpu_pct >= diag.cpu_warning_percent:
        findings.append(
            ScanFinding(
                check_id="SYS-CPU-WARN",
                category="resource",
                severity=Severity.WARNING,
                title="Elevated CPU usage",
                message=(
                    f"CPU usage is {cpu_pct:.1f}% "
                    f"(warning threshold: {diag.cpu_warning_percent:.1f}%)."
                ),
                evidence=f"cpu={cpu_pct:.1f}%, cores={snapshot.cpu.logical_cores}",
                recommendation="Monitor load to confirm whether this spike is sustained.",
                confirmed=False,
            )
        )
    else:
        findings.append(
            ScanFinding(
                check_id="SYS-CPU-OK",
                category="resource",
                severity=Severity.INFO,
                title="CPU usage normal",
                message=(
                    f"CPU usage is {cpu_pct:.1f}% across "
                    f"{snapshot.cpu.logical_cores} logical core(s)."
                ),
                confirmed=True,
            )
        )

    # Memory check
    mem_pct = snapshot.memory.usage_percent
    avail_gb = snapshot.memory.available_bytes / (1024**3)
    if mem_pct >= diag.memory_critical_percent:
        findings.append(
            ScanFinding(
                check_id="SYS-MEM-HIGH",
                category="resource",
                severity=Severity.CRITICAL,
                title="Critical memory pressure",
                message=(
                    f"Memory usage is {mem_pct:.1f}% with {avail_gb:.2f} GiB available "
                    f"(critical threshold: {diag.memory_critical_percent:.1f}%)."
                ),
                evidence=(
                    f"memory_percent={mem_pct:.1f}%, "
                    f"available_bytes={snapshot.memory.available_bytes}"
                ),
                recommendation="Identify high-memory processes; risk of OOM termination.",
                confirmed=True,
            )
        )
    elif mem_pct >= diag.memory_warning_percent:
        findings.append(
            ScanFinding(
                check_id="SYS-MEM-WARN",
                category="resource",
                severity=Severity.WARNING,
                title="Elevated memory usage",
                message=(
                    f"Memory usage is {mem_pct:.1f}% with {avail_gb:.2f} GiB available "
                    f"(warning threshold: {diag.memory_warning_percent:.1f}%)."
                ),
                evidence=(
                    f"memory_percent={mem_pct:.1f}%, "
                    f"available_bytes={snapshot.memory.available_bytes}"
                ),
                recommendation="Check whether memory usage continues climbing.",
                confirmed=False,
            )
        )
    else:
        findings.append(
            ScanFinding(
                check_id="SYS-MEM-OK",
                category="resource",
                severity=Severity.INFO,
                title="Memory usage normal",
                message=f"Memory usage is {mem_pct:.1f}% ({avail_gb:.2f} GiB available).",
                confirmed=True,
            )
        )

    # Disk checks
    for disk in snapshot.disks:
        free_gb = disk.free_bytes / (1024**3)
        if disk.usage_percent >= diag.disk_critical_percent:
            findings.append(
                ScanFinding(
                    check_id=f"SYS-DISK-HIGH:{disk.path}",
                    category="storage",
                    severity=Severity.CRITICAL,
                    title=f"Critical disk space pressure on {disk.path}",
                    message=(
                        f"Mount '{disk.path}' is {disk.usage_percent:.1f}% full "
                        f"({free_gb:.2f} GiB free)."
                    ),
                    evidence=f"mount={disk.path}, used_percent={disk.usage_percent:.1f}%",
                    recommendation=(
                        "Locate large temporary files or old logs; do not delete blindly."
                    ),
                    confirmed=True,
                )
            )
        elif disk.usage_percent >= diag.disk_warning_percent:
            findings.append(
                ScanFinding(
                    check_id=f"SYS-DISK-WARN:{disk.path}",
                    category="storage",
                    severity=Severity.WARNING,
                    title=f"Elevated disk usage on {disk.path}",
                    message=(
                        f"Mount '{disk.path}' is {disk.usage_percent:.1f}% full "
                        f"({free_gb:.2f} GiB free)."
                    ),
                    evidence=f"mount={disk.path}, used_percent={disk.usage_percent:.1f}%",
                    recommendation="Plan cleanup or capacity review before space runs low.",
                    confirmed=False,
                )
            )
        else:
            findings.append(
                ScanFinding(
                    check_id=f"SYS-DISK-OK:{disk.path}",
                    category="storage",
                    severity=Severity.INFO,
                    title=f"Disk usage normal on {disk.path}",
                    message=(
                        f"Mount '{disk.path}' is {disk.usage_percent:.1f}% full "
                        f"({free_gb:.2f} GiB free)."
                    ),
                    confirmed=True,
                )
            )

    # Expected utilities check (missing tool is a WARNING, never a confirmed system failure)
    for tool in snapshot.tools:
        if not tool.available:
            findings.append(
                ScanFinding(
                    check_id=f"TOOL-MISSING:{tool.name}",
                    category="tooling",
                    severity=Severity.WARNING,
                    title=f"Utility '{tool.name}' not found",
                    message=f"Expected utility '{tool.binary}' is not installed or not on PATH.",
                    evidence=tool.note,
                    recommendation=(
                        f"Install '{tool.name}' only if your environment requires it, "
                        "or adjust diagnostics.expected_tools in PRADI config."
                    ),
                    confirmed=False,
                )
            )
        elif not tool.accessible:
            findings.append(
                ScanFinding(
                    check_id=f"TOOL-PERM:{tool.name}",
                    category="tooling",
                    severity=Severity.INFO,
                    title=f"Utility '{tool.name}' detected with unverified access",
                    message=tool.note,
                    evidence=tool.path,
                    recommendation="Grant least-privilege access only when integrating this tool.",
                    confirmed=False,
                )
            )

    # Running as root notice
    if snapshot.environment.is_root:
        findings.append(
            ScanFinding(
                check_id="SEC-ROOT-USER",
                category="security",
                severity=Severity.WARNING,
                title="Running as root",
                message="PRADI is running with root privileges (uid 0).",
                recommendation="Run PRADI as a non-root user for least-privilege diagnostics.",
                confirmed=True,
            )
        )

    return findings


def run_health_scan(config: PradiConfig, *, scan_id: str) -> ScanReport:
    """Execute a full read-only health scan and return a structured ScanReport."""
    started_at = utc_now()
    snapshot = collect_system_snapshot(config)
    findings = evaluate_snapshot(snapshot, config)
    completed_at = utc_now()
    overall = _worst_severity(findings)

    critical_count = sum(1 for f in findings if f.severity == Severity.CRITICAL)
    warning_count = sum(1 for f in findings if f.severity == Severity.WARNING)
    info_count = sum(1 for f in findings if f.severity == Severity.INFO)
    summary = (
        f"Overall {overall.value}: {critical_count} critical, "
        f"{warning_count} warning(s), {info_count} info check(s)."
    )

    return ScanReport(
        scan_id=scan_id,
        started_at=started_at,
        completed_at=completed_at,
        overall_severity=overall,
        findings=findings,
        summary=summary,
        snapshot=snapshot,
    )
