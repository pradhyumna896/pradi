"""Log line parser supporting JSON lines, syslog, bracketed, and unstructured logs."""

from __future__ import annotations

import json
import re
from typing import Any

from pradi.log_engine.models import LogSeverity

# ISO-8601 style timestamps (e.g. 2026-12-29T16:30:01Z or 2026-12-29 16:30:01,123)
_ISO_TS = (
    r"(?P<timestamp>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?)"
)
_SYSLOG_TS = r"(?P<timestamp>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})"
_SEVERITY = (
    r"(?P<severity>DEBUG|INFO|NOTICE|WARN(?:ING)?|ERR(?:OR)?|CRIT(?:ICAL)?|FATAL|EMERG|ALERT)"
)

_BRACKETED_RE = re.compile(
    rf"^\[?{_ISO_TS}\]?\s+\[?{_SEVERITY}\]?\s*(?:\[?(?P<service>[A-Za-z0-9_.\-/]+)(?:\[(?P<pid>\d+)\])?\]?\s*[:\-]\s*)?(?P<message>.*)$",
    re.IGNORECASE,
)

_LEVEL_FIRST_RE = re.compile(
    rf"^\[?{_SEVERITY}\]?\s*[:\-]?\s*(?:(?P<service>[A-Za-z0-9_.\-/]+)\s*[:\-]\s*)?(?P<message>.+)$",
    re.IGNORECASE,
)

_SYSLOG_RE = re.compile(
    rf"^{_SYSLOG_TS}\s+(?P<host>\S+)\s+(?P<service>[A-Za-z0-9_.\-/]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<message>.*)$"
)

_GENERIC_ISO_RE = re.compile(rf"^\[?{_ISO_TS}\]?\s+(?P<message>.*)$")

_RESOURCE_RE = re.compile(
    r"(?P<ref>(?:port\s+\d+|:\d{2,5}\b|/[A-Za-z0-9_.\-/]{3,}|pid[= ]\d+|"
    r"[A-Za-z_][A-Za-z0-9_]*_?(?:HOST|PORT|URL|URI|KEY|TOKEN|PASSWORD)))",
    re.IGNORECASE,
)

_INLINE_SEVERITY_RE = re.compile(rf"\b{_SEVERITY}\b", re.IGNORECASE)


def map_severity(raw: str | None) -> LogSeverity:
    """Map varied severity tokens into PRADI's normalized LogSeverity enum."""
    if not raw:
        return LogSeverity.UNKNOWN
    token = raw.strip().upper()
    if token in {"DEBUG", "TRACE"}:
        return LogSeverity.DEBUG
    if token in {"INFO", "NOTICE"}:
        return LogSeverity.INFO
    if token in {"WARN", "WARNING"}:
        return LogSeverity.WARNING
    if token in {"ERR", "ERROR"}:
        return LogSeverity.ERROR
    if token in {"CRIT", "CRITICAL", "FATAL", "EMERG", "EMERGENCY", "ALERT", "PANIC"}:
        return LogSeverity.CRITICAL
    return LogSeverity.UNKNOWN


def extract_resource_ref(text: str) -> str | None:
    """Extract the most likely referenced resource (path, port, PID, env var)."""
    match = _RESOURCE_RE.search(text)
    return match.group("ref") if match else None


def _parse_json_line(line: str) -> dict[str, Any] | None:
    stripped = line.strip()
    if not (stripped.startswith("{") and stripped.endswith("}")):
        return None
    try:
        payload = json.loads(stripped)
    except json.JSONDecodeError:
        return None
    if not isinstance(payload, dict):
        return None

    timestamp = (
        payload.get("timestamp")
        or payload.get("time")
        or payload.get("ts")
        or payload.get("@timestamp")
    )
    level = payload.get("level") or payload.get("severity") or payload.get("lvl")
    service = (
        payload.get("service")
        or payload.get("logger")
        or payload.get("component")
        or payload.get("app")
    )
    message = payload.get("message") or payload.get("msg") or payload.get("error") or stripped
    return {
        "timestamp": str(timestamp) if timestamp is not None else None,
        "severity": map_severity(str(level) if level is not None else None),
        "service": str(service) if service is not None else None,
        "message": str(message),
        "structured": True,
    }


def _infer_severity_from_message(message: str) -> LogSeverity:
    match = _INLINE_SEVERITY_RE.search(message)
    if match:
        return map_severity(match.group("severity"))
    lower = message.lower()
    if any(
        hint in lower
        for hint in (
            "traceback (most recent call last)",
            "exception:",
            "connection refused",
            "permission denied",
            "out of memory",
            "no space left on device",
            "address already in use",
            "authentication failed",
            "oom-killer",
            "killed process",
        )
    ):
        return LogSeverity.ERROR
    return LogSeverity.UNKNOWN


def parse_log_line(raw_line: str) -> dict[str, Any]:
    """Parse a single (already redacted) log line into normalized fields."""
    line = raw_line.rstrip("\r\n")
    json_result = _parse_json_line(line)
    if json_result is not None:
        if json_result["severity"] == LogSeverity.UNKNOWN:
            json_result["severity"] = _infer_severity_from_message(json_result["message"])
        json_result["resource_ref"] = extract_resource_ref(json_result["message"])
        return json_result

    match = _BRACKETED_RE.match(line)
    if match:
        msg = match.group("message").strip() or line
        return {
            "timestamp": match.group("timestamp"),
            "severity": map_severity(match.group("severity")),
            "service": match.group("service"),
            "message": msg,
            "resource_ref": extract_resource_ref(msg),
            "structured": False,
        }

    match = _SYSLOG_RE.match(line)
    if match:
        msg = match.group("message").strip() or line
        return {
            "timestamp": match.group("timestamp"),
            "severity": _infer_severity_from_message(msg),
            "service": match.group("service"),
            "message": msg,
            "resource_ref": extract_resource_ref(msg),
            "structured": False,
        }

    match = _LEVEL_FIRST_RE.match(line)
    if match:
        msg = match.group("message").strip() or line
        return {
            "timestamp": None,
            "severity": map_severity(match.group("severity")),
            "service": match.group("service"),
            "message": msg,
            "resource_ref": extract_resource_ref(msg),
            "structured": False,
        }

    match = _GENERIC_ISO_RE.match(line)
    if match:
        msg = match.group("message").strip() or line
        return {
            "timestamp": match.group("timestamp"),
            "severity": _infer_severity_from_message(msg),
            "service": None,
            "message": msg,
            "resource_ref": extract_resource_ref(msg),
            "structured": False,
        }

    return {
        "timestamp": None,
        "severity": _infer_severity_from_message(line),
        "service": None,
        "message": line.strip(),
        "resource_ref": extract_resource_ref(line),
        "structured": False,
    }
