"""Rule-based error classification, grouping, correlation, and diagnostic reporting."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass

from pradi.log_engine.models import (
    ConfidenceLevel,
    DiagnosticReport,
    ErrorGroup,
    LogCollectionResult,
    LogSeverity,
    NormalizedLogEntry,
)
from pradi.log_engine.normalizer import normalize_logs


@dataclass(frozen=True)
class ClassificationRule:
    """Declarative pattern rule mapping log text to a diagnostic category."""

    category: str
    label: str
    pattern: re.Pattern[str]
    possible_causes: tuple[str, ...]
    investigation_steps: tuple[str, ...]
    default_confidence: ConfidenceLevel = ConfidenceLevel.MEDIUM


# Ordered from more specific categories to broader ones to reduce mislabeling.
CLASSIFICATION_RULES: tuple[ClassificationRule, ...] = (
    ClassificationRule(
        category="DATABASE_CONNECTION_FAILURE",
        label="Database Connection Failure",
        pattern=re.compile(
            r"(?i)(?:could not connect to (?:server|database)|operationalerror.*(?:connect|db)|"
            r"(?:postgres|postgresql|mysql|mariadb|mongodb|redis|sqlite).*"
            r"(?:refused|unreachable|failed|timeout|error|denied)|"
            r"database connection (?:failed|lost|refused|error))"
        ),
        possible_causes=(
            "Database service is stopped or restarting.",
            "Incorrect database host, port, or credentials configuration.",
            "Network firewall or max_connections limit blocking access.",
        ),
        investigation_steps=(
            "Verify the database service status and listening port.",
            "Check database connection settings (without exposing raw passwords).",
            "Inspect database server logs for authentication or connection limit errors.",
        ),
        default_confidence=ConfidenceLevel.MEDIUM,
    ),
    ClassificationRule(
        category="OUT_OF_MEMORY",
        label="Out of Memory (OOM)",
        pattern=re.compile(
            r"(?i)(?:out of memory|oom[-_ ]?kill(?:er)?|killed process|memoryerror|"
            r"cannot allocate memory|javascript heap out of memory|java\.lang\.outofmemoryerror)"
        ),
        possible_causes=(
            "Process exceeded available host RAM or container memory limit.",
            "Memory leak or unbounded buffering/caching under load.",
            "Insufficient swap or undersized VM memory allocation.",
        ),
        investigation_steps=(
            "Check current memory usage with 'pradi status' or 'free -h'.",
            "Review recent kernel OOM events if permitted (e.g., 'journalctl -k').",
            "Inspect process memory growth and container memory limits.",
        ),
        default_confidence=ConfidenceLevel.MEDIUM,
    ),
    ClassificationRule(
        category="NO_SPACE_LEFT",
        label="Disk Full / No Space Left on Device",
        pattern=re.compile(
            r"(?i)(?:no space left on device|\benospc\b|disk full|disk quota exceeded|"
            r"cannot write.*no space)"
        ),
        possible_causes=(
            "Filesystem partition reached 100% block capacity.",
            "Filesystem ran out of available inodes.",
            "Large logs, caches, or container layers accumulated.",
        ),
        investigation_steps=(
            "Run 'pradi scan' or 'df -h' and 'df -i' to inspect space and inodes.",
            "Identify largest directories inside authorized paths before removing anything.",
            "Configure log rotation or retention limits.",
        ),
        default_confidence=ConfidenceLevel.HIGH,
    ),
    ClassificationRule(
        category="ADDRESS_IN_USE",
        label="Port / Address Already in Use",
        pattern=re.compile(
            r"(?i)(?:address already in use|\beaddrinuse\b|bind(?:\(\))? failed.*already in use|"
            r"port \d+ is already allocated)"
        ),
        possible_causes=(
            "Another instance of the service is already running.",
            "A different process is bound to the same host and port.",
            "Previous process has not yet released its listening socket.",
        ),
        investigation_steps=(
            "Check which process owns the port (e.g., 'ss -tulpn' if permitted).",
            "Verify the configured bind address and port.",
            "Stop duplicate instances gracefully before restarting.",
        ),
        default_confidence=ConfidenceLevel.HIGH,
    ),
    ClassificationRule(
        category="PERMISSION_DENIED",
        label="Permission Denied",
        pattern=re.compile(
            r"(?i)(?:permission denied|\beacces\b|\beperm\b|operation not permitted|"
            r"access denied to|forbidden.*path)"
        ),
        possible_causes=(
            "File or directory ownership/mode prevents access by the current user.",
            "Process lacks required OS group membership or capability.",
            "SELinux/AppArmor policy or read-only mount blocking writes.",
        ),
        investigation_steps=(
            "Inspect permissions on the referenced path ('ls -la <path>').",
            "Confirm which user/group the failing process runs under.",
            "Apply least-privilege permissions rather than running as root.",
        ),
        default_confidence=ConfidenceLevel.MEDIUM,
    ),
    ClassificationRule(
        category="AUTH_FAILURE",
        label="Authentication / Authorization Failure",
        pattern=re.compile(
            r"(?i)(?:authentication failed|auth(?:entication)? error|invalid credentials|"
            r"unauthorized|\b401\b.*unauthorized|\b403\b.*forbidden|"
            r"password authentication failed|invalid (?:api )?key|token expired)"
        ),
        possible_causes=(
            "Expired, revoked, or missing token/API key.",
            "Incorrect username, password, or credential reference.",
            "Insufficient role/scope for the requested resource.",
        ),
        investigation_steps=(
            "Verify the expected credential environment variable is set (without printing it).",
            "Check token expiration and IAM/RBAC scope permissions.",
            "Confirm the client is authenticating against the intended environment.",
        ),
        default_confidence=ConfidenceLevel.MEDIUM,
    ),
    ClassificationRule(
        category="MISSING_ENV_VAR",
        label="Missing Environment Variable",
        pattern=re.compile(
            r"(?i)(?:environment variable .+ (?:is )?(?:not set|missing|undefined)|"
            r"missing required env|keyerror:\s*['\"]?[A-Z][A-Z0-9_]{2,}['\"]?|"
            r"unset env(?:ironment)? var)"
        ),
        possible_causes=(
            "Required variable was omitted from the shell, systemd unit, or container env.",
            "Typo in the environment variable name.",
            "The .env file was not loaded before starting the application.",
        ),
        investigation_steps=(
            "Compare required variables against '.env.example' or deployment config.",
            "Verify environment injection in the service launcher or container definition.",
            "Do not log or hardcode secret variable values.",
        ),
        default_confidence=ConfidenceLevel.MEDIUM,
    ),
    ClassificationRule(
        category="FILE_NOT_FOUND",
        label="File or Path Not Found",
        pattern=re.compile(
            r"(?i)(?:no such file or directory|\benoent\b|filenotfounderror|"
            r"file not found|cannot open .+ no such file)"
        ),
        possible_causes=(
            "Referenced file, binary, or config path does not exist.",
            "Relative path resolved from an unexpected working directory.",
            "Missing volume mount or broken symlink.",
        ),
        investigation_steps=(
            "Verify the exact path and current working directory.",
            "Check volume mounts or symlink targets if applicable.",
            "Confirm the expected file was created during setup or build.",
        ),
        default_confidence=ConfidenceLevel.MEDIUM,
    ),
    ClassificationRule(
        category="CONNECTION_REFUSED",
        label="Service Connection Refused",
        pattern=re.compile(
            r"(?i)(?:connection refused|\beconnrefused\b|connectex:.*actively refused|"
            r"failed to establish a new connection.*refused)"
        ),
        possible_causes=(
            "Target service is not running or crashed.",
            "Incorrect host or port configuration.",
            "Firewall or service bind address (e.g., localhost vs 0.0.0.0) blocking access.",
        ),
        investigation_steps=(
            "Check whether the target service is running.",
            "Verify the configured host and port.",
            "Inspect the target service logs for startup failures.",
        ),
        default_confidence=ConfidenceLevel.MEDIUM,
    ),
    ClassificationRule(
        category="TIMEOUT",
        label="Operation Timeout",
        pattern=re.compile(
            r"(?i)(?:timed? ?out|\betimedout\b|deadline exceeded|"
            r"gateway timeout|\b504\b|read timeout|connect timeout)"
        ),
        possible_causes=(
            "Upstream service is overloaded, slow, or unresponsive.",
            "Network latency, DNS delay, or packet drop.",
            "Configured timeout threshold is too tight for the workload.",
        ),
        investigation_steps=(
            "Check health and resource usage of the upstream target.",
            "Test network reachability and DNS resolution where authorized.",
            "Review request latency trends before simply increasing timeouts.",
        ),
        default_confidence=ConfidenceLevel.LOW,
    ),
    ClassificationRule(
        category="SERVICE_STARTUP_FAILURE",
        label="Service Startup Failure",
        pattern=re.compile(
            r"(?i)(?:failed to start|startup failed|crashloopbackoff|"
            r"exited with (?:status|code) [1-9]\d*|bootstrap failed|service .* failed)"
        ),
        possible_causes=(
            "Invalid configuration or missing prerequisite during initialization.",
            "Required dependency or port unavailable at startup.",
            "Unhandled exception during application boot.",
        ),
        investigation_steps=(
            "Inspect lines immediately preceding the startup failure for the trigger.",
            "Validate configuration syntax and required environment variables.",
            "Check service dependencies and exit codes.",
        ),
        default_confidence=ConfidenceLevel.LOW,
    ),
    ClassificationRule(
        category="INVALID_CONFIGURATION",
        label="Invalid Configuration",
        pattern=re.compile(
            r"(?i)(?:invalid config(?:uration)?|configuration error|config(?:uration)? failed|"
            r"syntax error in .*conf|yaml\.scannererror|jsondecodeerror|"
            r"malformed config|unknown option|missing required field)"
        ),
        possible_causes=(
            "Syntax error (indentation, missing quote, trailing comma) in config file.",
            "Invalid option name or out-of-range value.",
            "Version mismatch between config schema and installed application.",
        ),
        investigation_steps=(
            "Run the application's built-in config validation check if available.",
            "Compare recent config changes against the last known good configuration.",
            "Back up the config file before editing any value.",
        ),
        default_confidence=ConfidenceLevel.MEDIUM,
    ),
    ClassificationRule(
        category="DEPENDENCY_FAILURE",
        label="Dependency / Module Failure",
        pattern=re.compile(
            r"(?i)(?:modulenotfounderror|importerror|cannot find module|"
            r"command not found|shared library .* cannot open|"
            r"dependency .* failed|package .* not found)"
        ),
        possible_causes=(
            "Required package, library, or binary is not installed in the active environment.",
            "Wrong virtual environment or PATH is active.",
            "Version conflict after a partial upgrade.",
        ),
        investigation_steps=(
            "Confirm which virtual environment and PATH the process uses.",
            "Check installed packages against the lockfile or pyproject.toml.",
            "Avoid blindly reinstalling packages globally.",
        ),
        default_confidence=ConfidenceLevel.MEDIUM,
    ),
    ClassificationRule(
        category="RESOURCE_EXHAUSTION",
        label="Resource Exhaustion",
        pattern=re.compile(
            r"(?i)(?:too many open files|\bemfile\b|\benfile\b|resource temporarily unavailable|"
            r"thread pool exhausted|connection pool exhausted|rate limit exceeded|"
            r"max_connections|cpu quota|throttled)"
        ),
        possible_causes=(
            "File descriptor, thread, or connection pool limits reached.",
            "Unclosed sockets/files or burst traffic exceeding capacity.",
            "API or upstream rate limiting triggered.",
        ),
        investigation_steps=(
            "Check open file/process limits ('ulimit -n') and pool metrics.",
            "Look for unclosed connections or runaway retry loops.",
            "Correlate spike timestamps with traffic or batch jobs.",
        ),
        default_confidence=ConfidenceLevel.LOW,
    ),
)

_VOLATILE_TOKEN_RE = re.compile(
    r"(?:\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?Z?\b|"
    r"\b\d{1,3}(?:\.\d{1,3}){3}\b|"
    r"\b[0-9a-f]{8,}\b|"
    r"\b\d+\b)"
)


def classify_entry(entry: NormalizedLogEntry) -> ClassificationRule | None:
    """Return the first matching classification rule for a log entry, or None."""
    target = f"{entry.message}"
    for rule in CLASSIFICATION_RULES:
        if rule.pattern.search(target):
            return rule
    return None


def _compute_fingerprint(category: str, message: str) -> str:
    """Build a stable grouping fingerprint by masking volatile numbers/IPs/timestamps."""
    normalized = _VOLATILE_TOKEN_RE.sub("<N>", message.lower().strip())
    normalized = re.sub(r"\s+", " ", normalized)
    digest = hashlib.sha256(f"{category}:{normalized}".encode()).hexdigest()[:12]
    return digest


def _is_error_severity(severity: LogSeverity) -> bool:
    return severity in {LogSeverity.ERROR, LogSeverity.CRITICAL}


def _is_warning_severity(severity: LogSeverity) -> bool:
    return severity == LogSeverity.WARNING


def _build_group(
    group_id: str,
    category: str,
    label: str,
    entries: list[NormalizedLogEntry],
    rule: ClassificationRule | None,
) -> ErrorGroup:
    first = entries[0]
    timestamps = [e.timestamp for e in entries if e.timestamp]
    services = sorted({e.service for e in entries if e.service})
    worst_sev = (
        LogSeverity.CRITICAL
        if any(e.severity == LogSeverity.CRITICAL for e in entries)
        else first.severity
    )

    # Deduplicate evidence lines while preserving order (capped at 5 lines).
    evidence: list[str] = []
    seen_ev: set[str] = set()
    for e in entries:
        if e.raw_line not in seen_ev:
            seen_ev.add(e.raw_line)
            evidence.append(e.raw_line)
        if len(evidence) >= 5:
            break

    context: list[str] = []
    seen_ctx: set[str] = set()
    for ctx_line in first.context_lines:
        if ctx_line not in seen_ctx and ctx_line not in seen_ev:
            seen_ctx.add(ctx_line)
            context.append(ctx_line)
        if len(context) >= 4:
            break

    if rule is not None:
        confidence = rule.default_confidence
        if len(entries) >= 3 and confidence == ConfidenceLevel.LOW:
            confidence = ConfidenceLevel.MEDIUM
        causes = list(rule.possible_causes)
        steps = list(rule.investigation_steps)
        conf_note = (
            f"Pattern match ({len(entries)} occurrence(s)). "
            "Treat as a hypothesis — verify against live system state before acting."
        )
    else:
        confidence = ConfidenceLevel.LOW
        causes = [
            "Unclassified application or system error.",
            "Custom service error requiring direct context inspection.",
        ]
        steps = [
            "Inspect the full surrounding log lines for additional clues.",
            "Check recent deployments or configuration changes on the affected service.",
        ]
        conf_note = "No specific error pattern matched; confidence is LOW."

    return ErrorGroup(
        group_id=group_id,
        category=category,
        category_label=label,
        severity=worst_sev,
        fingerprint=_compute_fingerprint(category, first.message),
        observed_error=first.message[:300],
        occurrence_count=len(entries),
        first_seen=timestamps[0] if timestamps else None,
        last_seen=timestamps[-1] if timestamps else None,
        services=services,
        evidence_lines=evidence,
        context_lines=context,
        possible_causes=causes,
        investigation_steps=steps,
        confidence=confidence,
        confidence_note=conf_note,
    )


def analyze_logs(collection: LogCollectionResult) -> DiagnosticReport:
    """Normalize, classify, group, and summarize collected logs without side effects."""
    entries = normalize_logs(collection)

    error_buckets: dict[
        str, tuple[str, str, ClassificationRule | None, list[NormalizedLogEntry]]
    ] = {}
    warning_buckets: dict[
        str, tuple[str, str, ClassificationRule | None, list[NormalizedLogEntry]]
    ] = {}

    error_count = 0
    warning_count = 0
    info_count = 0

    for entry in entries:
        rule = classify_entry(entry)
        if _is_error_severity(entry.severity) or (
            rule is not None and entry.severity == LogSeverity.UNKNOWN
        ):
            error_count += 1
            cat = rule.category if rule else "UNCLASSIFIED_ERROR"
            label = rule.label if rule else "Unclassified Error"
            fp = _compute_fingerprint(cat, entry.message)
            if fp not in error_buckets:
                error_buckets[fp] = (cat, label, rule, [])
            error_buckets[fp][3].append(entry)
        elif _is_warning_severity(entry.severity):
            warning_count += 1
            cat = rule.category if rule else "GENERAL_WARNING"
            label = rule.label if rule else "Warning"
            fp = _compute_fingerprint(cat, entry.message)
            if fp not in warning_buckets:
                warning_buckets[fp] = (cat, label, rule, [])
            warning_buckets[fp][3].append(entry)
        else:
            info_count += 1

    error_groups = [
        _build_group(f"ERR-{idx:02d}", cat, label, items, rule)
        for idx, (cat, label, rule, items) in enumerate(
            sorted(error_buckets.values(), key=lambda b: len(b[3]), reverse=True),
            start=1,
        )
    ]
    warning_groups = [
        _build_group(f"WARN-{idx:02d}", cat, label, items, rule)
        for idx, (cat, label, rule, items) in enumerate(
            sorted(warning_buckets.values(), key=lambda b: len(b[3]), reverse=True),
            start=1,
        )
    ]

    if not entries:
        summary = "No log lines to analyze (empty input)."
    elif not error_groups and not warning_groups:
        summary = f"Analyzed {len(entries)} line(s): no errors or warnings detected."
    else:
        summary = (
            f"Analyzed {len(entries)} line(s): {error_count} error line(s) in "
            f"{len(error_groups)} group(s), {warning_count} warning line(s) in "
            f"{len(warning_groups)} group(s)."
        )

    return DiagnosticReport(
        source=collection.source,
        source_type=collection.source_type,
        total_lines=len(entries),
        error_count=error_count,
        warning_count=warning_count,
        info_count=info_count,
        redaction_count=collection.redaction_count,
        truncated=collection.truncated,
        error_groups=error_groups,
        warning_groups=warning_groups,
        summary=summary,
        collection_warnings=list(collection.warnings),
        modifications_performed=False,
    )
