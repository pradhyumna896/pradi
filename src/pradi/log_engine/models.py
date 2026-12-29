"""Structured Pydantic models for Phase 2 log collection and analysis."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field

from pradi.core.models import utc_now


class LogSeverity(StrEnum):
    """Normalized severity levels across structured and unstructured logs."""

    DEBUG = "DEBUG"
    INFO = "INFO"
    WARNING = "WARNING"
    ERROR = "ERROR"
    CRITICAL = "CRITICAL"
    UNKNOWN = "UNKNOWN"


class ConfidenceLevel(StrEnum):
    """Explicit confidence rating for pattern-based diagnostic findings."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"


class LogCollectionResult(BaseModel):
    """Raw lines collected from an authorized log source before normalization."""

    model_config = ConfigDict(extra="forbid")

    source: str
    source_type: str  # file, stdin, text, system, connector
    lines: list[str] = Field(default_factory=list)
    total_lines_seen: int = Field(ge=0)
    truncated: bool = False
    bytes_read: int = Field(default=0, ge=0)
    redaction_count: int = Field(default=0, ge=0)
    warnings: list[str] = Field(default_factory=list)
    collected_at: datetime = Field(default_factory=utc_now)


class NormalizedLogEntry(BaseModel):
    """Unified internal representation of a single log entry."""

    model_config = ConfigDict(extra="forbid")

    line_number: int = Field(ge=1)
    timestamp: str | None = None
    severity: LogSeverity = LogSeverity.UNKNOWN
    source: str
    service: str | None = None
    message: str
    resource_ref: str | None = None
    raw_line: str
    context_lines: list[str] = Field(default_factory=list)
    structured: bool = False


class ErrorGroup(BaseModel):
    """Repeated or similar errors grouped together with evidence and correlation."""

    model_config = ConfigDict(extra="forbid")

    group_id: str
    category: str
    category_label: str
    severity: LogSeverity
    fingerprint: str
    observed_error: str
    occurrence_count: int = Field(ge=1)
    first_seen: str | None = None
    last_seen: str | None = None
    services: list[str] = Field(default_factory=list)
    evidence_lines: list[str] = Field(default_factory=list)
    context_lines: list[str] = Field(default_factory=list)
    possible_causes: list[str] = Field(default_factory=list)
    investigation_steps: list[str] = Field(default_factory=list)
    confidence: ConfidenceLevel = ConfidenceLevel.LOW
    confidence_note: str = ""
    incident_id: str | None = None


class DiagnosticReport(BaseModel):
    """Complete evidence-based log diagnostic report (read-only analysis)."""

    model_config = ConfigDict(extra="forbid")

    source: str
    source_type: str
    analyzed_at: datetime = Field(default_factory=utc_now)
    total_lines: int = Field(ge=0)
    error_count: int = Field(ge=0)
    warning_count: int = Field(ge=0)
    info_count: int = Field(ge=0)
    redaction_count: int = Field(default=0, ge=0)
    truncated: bool = False
    error_groups: list[ErrorGroup] = Field(default_factory=list)
    warning_groups: list[ErrorGroup] = Field(default_factory=list)
    summary: str
    collection_warnings: list[str] = Field(default_factory=list)
    modifications_performed: bool = False
