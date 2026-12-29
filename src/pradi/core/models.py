"""Structured Pydantic data models shared across PRADI modules."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field


def utc_now() -> datetime:
    """Return the current timezone-aware UTC timestamp."""
    return datetime.now(UTC)


class Severity(StrEnum):
    """Severity level for diagnostic findings and scan summaries."""

    INFO = "INFO"
    WARNING = "WARNING"
    CRITICAL = "CRITICAL"


class RemediationMode(StrEnum):
    """Operating mode controlling whether PRADI may modify the system."""

    OBSERVE = "observe"
    APPROVAL = "approval"
    POLICY = "policy"


class ToolStatus(BaseModel):
    """Availability and permission summary for an external CLI utility."""

    model_config = ConfigDict(extra="forbid")

    name: str
    binary: str
    available: bool
    version: str | None = None
    path: str | None = None
    accessible: bool = False
    note: str = ""


class EnvironmentInfo(BaseModel):
    """Minimal OS and runtime context for the authorized host."""

    model_config = ConfigDict(extra="forbid")

    os_name: str
    distro_name: str
    distro_version: str
    kernel: str
    architecture: str
    hostname: str | None = None
    python_version: str
    user: str
    is_root: bool
    shell: str
    is_ssh_session: bool
    working_directory: str


class CpuMetrics(BaseModel):
    """CPU topology and utilization snapshot."""

    model_config = ConfigDict(extra="forbid")

    logical_cores: int = Field(ge=0)
    physical_cores: int | None = Field(default=None, ge=0)
    usage_percent: float = Field(ge=0.0, le=100.0)
    load_average: tuple[float, float, float] | None = None


class MemoryMetrics(BaseModel):
    """RAM and swap utilization snapshot."""

    model_config = ConfigDict(extra="forbid")

    total_bytes: int = Field(ge=0)
    available_bytes: int = Field(ge=0)
    used_bytes: int = Field(ge=0)
    usage_percent: float = Field(ge=0.0, le=100.0)
    swap_total_bytes: int = Field(ge=0)
    swap_used_bytes: int = Field(ge=0)


class DiskMetrics(BaseModel):
    """Filesystem usage snapshot for a single mount point."""

    model_config = ConfigDict(extra="forbid")

    path: str
    total_bytes: int = Field(ge=0)
    used_bytes: int = Field(ge=0)
    free_bytes: int = Field(ge=0)
    usage_percent: float = Field(ge=0.0, le=100.0)


class NetworkInterfaceInfo(BaseModel):
    """Basic non-sensitive network interface status."""

    model_config = ConfigDict(extra="forbid")

    name: str
    is_up: bool
    addresses: list[str] = Field(default_factory=list)


class ProcessSummary(BaseModel):
    """Minimal process details subject to OS permissions."""

    model_config = ConfigDict(extra="forbid")

    pid: int
    name: str
    username: str | None = None
    cpu_percent: float | None = None
    memory_percent: float | None = None
    status: str | None = None


class SystemSnapshot(BaseModel):
    """Complete read-only diagnostic snapshot collected from the host."""

    model_config = ConfigDict(extra="forbid")

    collected_at: datetime = Field(default_factory=utc_now)
    environment: EnvironmentInfo
    cpu: CpuMetrics
    memory: MemoryMetrics
    disks: list[DiskMetrics] = Field(default_factory=list)
    network_interfaces: list[NetworkInterfaceInfo] = Field(default_factory=list)
    top_processes: list[ProcessSummary] = Field(default_factory=list)
    tools: list[ToolStatus] = Field(default_factory=list)
    collection_warnings: list[str] = Field(default_factory=list)


class ScanFinding(BaseModel):
    """A single finding produced by a health scan."""

    model_config = ConfigDict(extra="forbid")

    check_id: str
    category: str
    severity: Severity
    title: str
    message: str
    evidence: str | None = None
    recommendation: str | None = None
    confirmed: bool = False


class ScanReport(BaseModel):
    """Aggregated health scan result persisted in SQLite."""

    model_config = ConfigDict(extra="forbid")

    scan_id: str
    started_at: datetime
    completed_at: datetime
    overall_severity: Severity
    findings: list[ScanFinding] = Field(default_factory=list)
    summary: str
    snapshot: SystemSnapshot


class AIStatus(BaseModel):
    """Local-only report of optional AI provider readiness."""

    model_config = ConfigDict(extra="forbid")

    configured: bool
    provider: str
    model: str | None = None
    local_only: bool
    external_allowed: bool
    api_key_present: bool
    status_message: str


class ConnectorSummary(BaseModel):
    """Summary of a registered or planned integration connector."""

    model_config = ConfigDict(extra="forbid")

    name: str
    display_name: str
    status: str
    capabilities: list[str] = Field(default_factory=list)
    required_permissions: list[str] = Field(default_factory=list)
    details: str = ""
