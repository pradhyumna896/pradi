"""Structured models and hybrid analyzer for evidence-based root-cause diagnosis."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from pradi.core.models import SystemSnapshot, utc_now
from pradi.log_engine.models import ConfidenceLevel, ErrorGroup


class DiagnosisResult(BaseModel):
    """Evidence-based diagnosis distinguishing confirmed facts from hypotheses."""

    model_config = ConfigDict(extra="forbid")

    incident_id: str
    observed_problem: str
    category: str
    likely_root_cause: str
    supporting_evidence: list[str] = Field(default_factory=list)
    affected_resource: str
    severity: str
    confidence: ConfidenceLevel
    possible_impact: str
    recommended_fix: str
    verification_procedure: str
    confirmed_facts: list[str] = Field(default_factory=list)
    strongly_supported_causes: list[str] = Field(default_factory=list)
    possible_causes: list[str] = Field(default_factory=list)
    unknown_information: list[str] = Field(default_factory=list)
    historical_matches: int = Field(default=0, ge=0)
    ai_advisory_note: str | None = None
    untrusted_data_warning: str | None = None
    diagnosed_at: datetime = Field(default_factory=utc_now)


_CATEGORY_IMPACT: dict[str, str] = {
    "CONNECTION_REFUSED": (
        "Dependent requests or services fail until target connectivity is restored."
    ),
    "DATABASE_CONNECTION_FAILURE": "Application reads/writes fail and queued work may back up.",
    "OUT_OF_MEMORY": "Process crashes abruptly and may enter a restart loop.",
    "NO_SPACE_LEFT": "Writes, logging, databases, and builds fail until space is freed.",
    "ADDRESS_IN_USE": "New service instance cannot bind its port and fails to start.",
    "PERMISSION_DENIED": "Affected file or service operation is blocked for the current user.",
    "AUTH_FAILURE": "API, service, or database requests are rejected.",
    "MISSING_ENV_VAR": "Application initialization or runtime feature fails.",
    "FILE_NOT_FOUND": "Component cannot load required config, asset, or binary.",
    "TIMEOUT": "High latency, failed health checks, and cascading retries.",
    "SERVICE_STARTUP_FAILURE": "Service remains offline and unavailable.",
    "INVALID_CONFIGURATION": "Service refuses to start or behaves unpredictably.",
    "DEPENDENCY_FAILURE": "Code or binary execution halts immediately.",
    "RESOURCE_EXHAUSTION": "New connections/tasks are rejected under load.",
}


def build_diagnosis(
    *,
    incident_id: str,
    category: str,
    severity: str,
    observed_problem: str,
    evidence: list[str],
    affected_resource: str = "unspecified",
    possible_causes: list[str] | None = None,
    snapshot: SystemSnapshot | None = None,
    historical_matches: int = 0,
    base_confidence: ConfidenceLevel = ConfidenceLevel.MEDIUM,
    ai_note: str | None = None,
    prompt_injection_detected: bool = False,
) -> DiagnosisResult:
    """Correlate evidence, system metrics, and history into a DiagnosisResult."""
    confirmed_facts: list[str] = [
        f"Incident '{incident_id}' recorded with category '{category}' and severity '{severity}'.",
        f"Observed symptom in evidence: {observed_problem[:240]}",
    ]
    strongly_supported: list[str] = []
    possible: list[str] = list(possible_causes or [])
    unknowns: list[str] = []
    confidence = base_confidence

    if historical_matches > 0:
        confirmed_facts.append(
            f"Found {historical_matches} prior incident(s) in local history with the same category."
        )

    if snapshot is not None:
        if category == "NO_SPACE_LEFT":
            high_disks = [d for d in snapshot.disks if d.usage_percent >= 80.0]
            if high_disks:
                for d in high_disks:
                    confirmed_facts.append(
                        f"Live host check confirms mount '{d.path}' is {d.usage_percent:.1f}% full."
                    )
                strongly_supported.append(
                    "Host filesystem pressure aligns with NO_SPACE_LEFT log error."
                )
                confidence = ConfidenceLevel.HIGH
            else:
                unknowns.append(
                    "Live host disks are below 80%; error may be from a separate volume "
                    "or container."
                )

        elif category == "OUT_OF_MEMORY":
            mem = snapshot.memory
            confirmed_facts.append(f"Live host RAM usage is {mem.usage_percent:.1f}%.")
            if mem.usage_percent >= 85.0:
                strongly_supported.append("Current host memory pressure supports an OOM condition.")
                confidence = ConfidenceLevel.HIGH
            else:
                unknowns.append(
                    "Current host RAM is normal; OOM may have been transient or container-scoped."
                )

        elif category == "DEPENDENCY_FAILURE":
            missing_tools = [t.name for t in snapshot.tools if not t.available]
            if missing_tools:
                confirmed_facts.append(
                    f"Missing CLI tools detected on PATH: {', '.join(missing_tools)}."
                )
    else:
        unknowns.append("Live system snapshot was not correlated for this diagnosis.")

    if not possible and not strongly_supported:
        possible.append("Insufficient pattern evidence to isolate a specific root cause.")
        unknowns.append("Surrounding application config and runtime state have not been inspected.")

    likely_cause = (
        strongly_supported[0]
        if strongly_supported
        else (possible[0] if possible else "Undetermined root cause")
    )

    if category == "INVALID_CONFIGURATION":
        recommended_fix = (
            "Validate configuration syntax and update only the specific invalid key after backup."
        )
        verification_proc = (
            "Re-parse the configuration file, verify the expected value, and check service health."
        )
    elif category == "NO_SPACE_LEFT":
        recommended_fix = (
            "Review disk usage inside authorized directories and archive/remove "
            "only confirmed stale files."
        )
        verification_proc = "Re-run 'pradi scan' or 'df -h' to confirm free space increased."
    elif category == "MISSING_ENV_VAR":
        recommended_fix = (
            "Add the required variable to the authorized runtime environment "
            "(never hardcode secrets)."
        )
        verification_proc = (
            "Verify variable presence without printing its value and re-run startup check."
        )
    else:
        recommended_fix = (
            "Inspect the affected resource and apply a targeted, reversible "
            "correction after approval."
        )
        verification_proc = (
            "Re-check live resource state and confirm the error does not recur in fresh logs."
        )

    injection_warning = (
        "Potential prompt-injection text was detected in log evidence. "
        "It was quarantined strictly as untrusted data and ignored for instructions."
        if prompt_injection_detected
        else None
    )

    return DiagnosisResult(
        incident_id=incident_id,
        observed_problem=observed_problem,
        category=category,
        likely_root_cause=likely_cause,
        supporting_evidence=list(evidence[:5]),
        affected_resource=affected_resource,
        severity=severity,
        confidence=confidence,
        possible_impact=_CATEGORY_IMPACT.get(
            category, "Affected service or workflow may fail or degrade."
        ),
        recommended_fix=recommended_fix,
        verification_procedure=verification_proc,
        confirmed_facts=confirmed_facts,
        strongly_supported_causes=strongly_supported,
        possible_causes=possible,
        unknown_information=unknowns,
        historical_matches=historical_matches,
        ai_advisory_note=ai_note,
        untrusted_data_warning=injection_warning,
    )


def diagnose_error_group(
    group: ErrorGroup,
    *,
    snapshot: SystemSnapshot | None = None,
    historical_matches: int = 0,
    extra: dict[str, Any] | None = None,
) -> DiagnosisResult:
    """Build a DiagnosisResult from a Phase 2 ErrorGroup."""
    resource = group.services[0] if group.services else "unspecified"
    if extra and extra.get("affected_resource"):
        resource = str(extra["affected_resource"])
    return build_diagnosis(
        incident_id=group.incident_id or group.group_id,
        category=group.category,
        severity=group.severity.value,
        observed_problem=group.observed_error,
        evidence=group.evidence_lines,
        affected_resource=resource,
        possible_causes=group.possible_causes,
        snapshot=snapshot,
        historical_matches=historical_matches,
        base_confidence=group.confidence,
    )
