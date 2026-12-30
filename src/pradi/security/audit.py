"""Append-only local JSONL audit logging for remediation and security events."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from pradi.core.config import resolve_database_path
from pradi.core.models import utc_now


def resolve_audit_log_path(explicit_path: Path | None = None) -> Path:
    """Place audit.jsonl alongside PRADI's SQLite database."""
    if explicit_path is not None:
        return explicit_path.expanduser()
    return resolve_database_path().parent / "audit.jsonl"


def write_audit_event(
    event_type: str,
    details: dict[str, Any],
    *,
    audit_path: Path | None = None,
    enabled: bool = True,
) -> Path | None:
    """Append a structured audit event with owner-only (0600) permissions."""
    if not enabled:
        return None

    path = resolve_audit_log_path(audit_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(path.parent, 0o700)

    record = {
        "timestamp": utc_now().isoformat(),
        "event_type": event_type,
        "details": details,
    }
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(record) + "\n")
    os.chmod(path, 0o600)
    return path
