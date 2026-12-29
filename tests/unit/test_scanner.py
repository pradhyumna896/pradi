"""Unit tests for health scan evaluation and privacy helpers."""

from __future__ import annotations

import pytest

from pradi.collectors.system import evaluate_snapshot, run_health_scan
from pradi.core.config import PradiConfig
from pradi.core.exceptions import PermissionBoundaryError
from pradi.core.models import (
    CpuMetrics,
    DiskMetrics,
    EnvironmentInfo,
    MemoryMetrics,
    Severity,
    SystemSnapshot,
    ToolStatus,
)
from pradi.security.privacy import describe_privacy_posture, enforce_local_only


def _sample_snapshot(
    *,
    cpu_pct: float = 20.0,
    mem_pct: float = 40.0,
    disk_pct: float = 30.0,
    missing_tool: bool = False,
) -> SystemSnapshot:
    tools = [
        ToolStatus(
            name="kubectl",
            binary="kubectl",
            available=not missing_tool,
            accessible=not missing_tool,
            note="missing" if missing_tool else "ok",
        )
    ]
    return SystemSnapshot(
        environment=EnvironmentInfo(
            os_name="Linux",
            distro_name="Kali GNU/Linux Rolling",
            distro_version="2026.3",
            kernel="7.0",
            architecture="x86_64",
            hostname="test-host",
            python_version="3.14.0",
            user="lob",
            is_root=False,
            shell="/bin/bash",
            is_ssh_session=True,
            working_directory="/tmp",
        ),
        cpu=CpuMetrics(logical_cores=2, physical_cores=2, usage_percent=cpu_pct),
        memory=MemoryMetrics(
            total_bytes=4 * 1024**3,
            available_bytes=2 * 1024**3,
            used_bytes=2 * 1024**3,
            usage_percent=mem_pct,
            swap_total_bytes=0,
            swap_used_bytes=0,
        ),
        disks=[
            DiskMetrics(
                path="/",
                total_bytes=100 * 1024**3,
                used_bytes=int(disk_pct * 1024**3),
                free_bytes=int((100 - disk_pct) * 1024**3),
                usage_percent=disk_pct,
            )
        ],
        tools=tools,
    )


def test_evaluate_distinguishes_warning_from_critical() -> None:
    cfg = PradiConfig()
    findings = evaluate_snapshot(
        _sample_snapshot(cpu_pct=85.0, mem_pct=96.0, disk_pct=30.0, missing_tool=True),
        cfg,
    )
    by_id = {f.check_id: f for f in findings}

    assert by_id["SYS-CPU-WARN"].severity == Severity.WARNING
    assert by_id["SYS-CPU-WARN"].confirmed is False

    assert by_id["SYS-MEM-HIGH"].severity == Severity.CRITICAL
    assert by_id["SYS-MEM-HIGH"].confirmed is True

    assert by_id["TOOL-MISSING:kubectl"].severity == Severity.WARNING
    assert by_id["TOOL-MISSING:kubectl"].confirmed is False


def test_run_health_scan_live() -> None:
    cfg = PradiConfig()
    cfg.diagnostics.include_processes = False
    report = run_health_scan(cfg, scan_id="SCAN-TEST")
    assert report.scan_id == "SCAN-TEST"
    assert len(report.findings) >= 3
    assert report.snapshot.cpu.logical_cores >= 1


def test_privacy_enforce_local_only() -> None:
    cfg = PradiConfig()
    with pytest.raises(PermissionBoundaryError, match="local_only=true"):
        enforce_local_only(cfg, "external_ai_request")

    posture = describe_privacy_posture(cfg)
    assert posture["local_only"] == "Enabled"
    assert posture["remediation_mode"] == "approval"
