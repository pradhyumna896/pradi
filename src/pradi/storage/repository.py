"""Repository helpers for persisting and querying PRADI history records."""

from __future__ import annotations

import json
from datetime import datetime

from sqlalchemy import Engine, desc, func, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from pradi.core.exceptions import StorageError
from pradi.core.models import ScanReport, utc_now
from pradi.storage.models import (
    ApprovalRecord,
    IncidentRecord,
    RemediationRecord,
    ScanRecord,
    VerificationRecord,
)


def next_scan_id(engine: Engine) -> str:
    """Generate the next sequential human-readable scan ID (e.g., SCAN-0001)."""
    try:
        with Session(engine) as session:
            max_id = session.scalar(select(func.max(ScanRecord.id))) or 0
        return f"SCAN-{max_id + 1:04d}"
    except SQLAlchemyError as exc:
        raise StorageError(f"Failed to generate next scan ID: {exc}") from exc


def next_incident_id(engine: Engine) -> str:
    """Generate the next sequential human-readable incident ID (e.g., PRADI-0001)."""
    try:
        with Session(engine) as session:
            max_id = session.scalar(select(func.max(IncidentRecord.id))) or 0
        return f"PRADI-{max_id + 1:04d}"
    except SQLAlchemyError as exc:
        raise StorageError(f"Failed to generate next incident ID: {exc}") from exc


def save_scan_report(engine: Engine, report: ScanReport) -> ScanRecord:
    """Persist a completed ScanReport into SQLite."""
    record = ScanRecord(
        scan_id=report.scan_id,
        started_at=report.started_at,
        completed_at=report.completed_at,
        overall_severity=report.overall_severity.value,
        summary=report.summary,
        findings_json=json.dumps([f.model_dump(mode="json") for f in report.findings]),
        snapshot_json=json.dumps(report.snapshot.model_dump(mode="json")),
    )
    try:
        with Session(engine) as session:
            session.add(record)
            session.commit()
            session.refresh(record)
        return record
    except SQLAlchemyError as exc:
        raise StorageError(f"Failed to save scan report '{report.scan_id}': {exc}") from exc


def list_scans(
    engine: Engine,
    *,
    limit: int = 20,
    severity: str | None = None,
) -> list[ScanRecord]:
    """Return recent scan records ordered newest first."""
    try:
        with Session(engine) as session:
            stmt = select(ScanRecord).order_by(desc(ScanRecord.id)).limit(limit)
            if severity:
                stmt = (
                    select(ScanRecord)
                    .where(ScanRecord.overall_severity == severity.upper())
                    .order_by(desc(ScanRecord.id))
                    .limit(limit)
                )
            return list(session.scalars(stmt).all())
    except SQLAlchemyError as exc:
        raise StorageError(f"Failed to list scan history: {exc}") from exc


def get_scan_by_id(engine: Engine, scan_id: str) -> ScanRecord | None:
    """Fetch a single scan record by its public scan_id."""
    try:
        with Session(engine) as session:
            stmt = select(ScanRecord).where(ScanRecord.scan_id == scan_id.upper())
            return session.scalar(stmt)
    except SQLAlchemyError as exc:
        raise StorageError(f"Failed to fetch scan '{scan_id}': {exc}") from exc


def save_incident(
    engine: Engine,
    *,
    source: str,
    severity: str,
    category: str,
    title: str,
    evidence: list[str],
    diagnosed_cause: str | None = None,
    confidence: str | None = None,
    status: str = "open",
    incident_id: str | None = None,
    created_at: datetime | None = None,
) -> IncidentRecord:
    """Persist an incident record (used directly by Phase 2 and Phase 3)."""
    resolved_id = incident_id or next_incident_id(engine)
    record = IncidentRecord(
        incident_id=resolved_id,
        created_at=created_at or utc_now(),
        source=source,
        severity=severity.upper(),
        category=category,
        title=title,
        evidence_json=json.dumps(evidence),
        diagnosed_cause=diagnosed_cause,
        confidence=confidence,
        status=status,
    )
    try:
        with Session(engine) as session:
            session.add(record)
            session.commit()
            session.refresh(record)
        return record
    except SQLAlchemyError as exc:
        raise StorageError(f"Failed to save incident '{resolved_id}': {exc}") from exc


def list_incidents(
    engine: Engine,
    *,
    limit: int = 20,
    severity: str | None = None,
    query: str | None = None,
) -> list[IncidentRecord]:
    """Return recent incident records with optional severity and text filtering."""
    try:
        with Session(engine) as session:
            stmt = select(IncidentRecord)
            if severity:
                stmt = stmt.where(IncidentRecord.severity == severity.upper())
            if query:
                pattern = f"%{query}%"
                stmt = stmt.where(
                    IncidentRecord.title.ilike(pattern)
                    | IncidentRecord.category.ilike(pattern)
                    | IncidentRecord.source.ilike(pattern)
                )
            stmt = stmt.order_by(desc(IncidentRecord.id)).limit(limit)
            return list(session.scalars(stmt).all())
    except SQLAlchemyError as exc:
        raise StorageError(f"Failed to list incidents: {exc}") from exc


def get_incident_by_id(engine: Engine, incident_id: str) -> IncidentRecord | None:
    """Fetch a single incident record by its public incident_id."""
    try:
        with Session(engine) as session:
            stmt = select(IncidentRecord).where(IncidentRecord.incident_id == incident_id.upper())
            return session.scalar(stmt)
    except SQLAlchemyError as exc:
        raise StorageError(f"Failed to fetch incident '{incident_id}': {exc}") from exc


def count_incidents_by_category(engine: Engine, category: str) -> int:
    """Count prior incidents matching a diagnostic category."""
    try:
        with Session(engine) as session:
            return (
                session.scalar(
                    select(func.count())
                    .select_from(IncidentRecord)
                    .where(IncidentRecord.category == category)
                )
                or 0
            )
    except SQLAlchemyError as exc:
        raise StorageError(f"Failed to count incidents for '{category}': {exc}") from exc


def next_action_id(engine: Engine) -> str:
    """Generate the next sequential remediation action ID (e.g., ACT-0001)."""
    try:
        with Session(engine) as session:
            max_id = session.scalar(select(func.max(RemediationRecord.id))) or 0
        return f"ACT-{max_id + 1:04d}"
    except SQLAlchemyError as exc:
        raise StorageError(f"Failed to generate next action ID: {exc}") from exc


def save_remediation_outcome(
    engine: Engine,
    *,
    action_id: str,
    incident_id: str,
    target: str,
    proposed_change: str,
    risk_level: str,
    status: str,
    decision: str,
    actor: str,
    rollback_available: bool,
    rollback_result: str | None = None,
    verification_passed: bool | None = None,
    verification_evidence: str | None = None,
    note: str | None = None,
) -> RemediationRecord:
    """Persist remediation, approval, and optional verification records atomically."""
    now = utc_now()
    rem = RemediationRecord(
        action_id=action_id,
        incident_id=incident_id,
        created_at=now,
        target=target,
        proposed_change=proposed_change,
        risk_level=risk_level,
        status=status,
        rollback_available=rollback_available,
        rollback_result=rollback_result,
    )
    approval = ApprovalRecord(
        remediation_id=action_id,
        decided_at=now,
        decision=decision,
        actor=actor,
        note=note,
    )
    try:
        with Session(engine) as session:
            session.add(rem)
            session.flush()
            session.add(approval)
            if verification_passed is not None:
                session.add(
                    VerificationRecord(
                        remediation_id=action_id,
                        verified_at=now,
                        passed=verification_passed,
                        evidence=verification_evidence or "",
                        notes=note,
                    )
                )
            inc = session.scalar(
                select(IncidentRecord).where(IncidentRecord.incident_id == incident_id)
            )
            if inc is not None:
                if status == "verified":
                    inc.status = "resolved"
                elif status == "rolled_back":
                    inc.status = "rolled_back"
                elif status == "rejected":
                    inc.status = "awaiting_manual_fix"
            session.commit()
            session.refresh(rem)
        return rem
    except SQLAlchemyError as exc:
        raise StorageError(f"Failed to save remediation '{action_id}': {exc}") from exc


def list_remediations(engine: Engine, *, limit: int = 20) -> list[RemediationRecord]:
    """Return recent remediation records ordered newest first."""
    try:
        with Session(engine) as session:
            stmt = select(RemediationRecord).order_by(desc(RemediationRecord.id)).limit(limit)
            return list(session.scalars(stmt).all())
    except SQLAlchemyError as exc:
        raise StorageError(f"Failed to list remediations: {exc}") from exc


def get_remediation_by_id(engine: Engine, action_id: str) -> RemediationRecord | None:
    """Fetch a single remediation record by action_id."""
    try:
        with Session(engine) as session:
            stmt = select(RemediationRecord).where(RemediationRecord.action_id == action_id.upper())
            return session.scalar(stmt)
    except SQLAlchemyError as exc:
        raise StorageError(f"Failed to fetch remediation '{action_id}': {exc}") from exc
