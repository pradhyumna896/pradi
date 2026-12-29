"""Authorized log collection from files, stdin, text, system journal, and connectors."""

from __future__ import annotations

import shutil
import subprocess
import sys
from collections import deque
from collections.abc import Iterable
from pathlib import Path
from typing import TextIO

from pradi.core.config import PradiConfig
from pradi.core.exceptions import DiagnosticError, PermissionBoundaryError
from pradi.log_engine.models import LogCollectionResult
from pradi.log_engine.redaction import redact_lines

# Guard against absurdly long single lines (e.g., minified blobs or binary noise).
_MAX_LINE_CHARS = 4096


def _clip_line(line: str) -> tuple[str, bool]:
    """Strip trailing newline and clip overly long lines to protect memory/output."""
    cleaned = line.rstrip("\r\n")
    if len(cleaned) > _MAX_LINE_CHARS:
        return cleaned[:_MAX_LINE_CHARS] + " ...[truncated line]", True
    return cleaned, False


def _enforce_allowed_path(path: Path, config: PradiConfig) -> None:
    """Optionally restrict file reads when security.allowed_log_paths is configured."""
    allowed = config.security.allowed_log_paths
    if not allowed:
        return

    resolved = path.resolve()
    for entry in allowed:
        allowed_path = Path(entry).expanduser().resolve()
        if resolved == allowed_path or allowed_path in resolved.parents:
            return

    raise PermissionBoundaryError(
        f"Log file '{resolved}' is outside security.allowed_log_paths.",
        hint=(
            "Add the authorized file or directory via "
            "'pradi config set security.allowed_log_paths ...'."
        ),
    )


def _finalize_collection(
    *,
    source: str,
    source_type: str,
    lines: list[str],
    total_lines_seen: int,
    truncated: bool,
    bytes_read: int,
    warnings: list[str],
    redact_secrets: bool,
) -> LogCollectionResult:
    """Apply optional secret redaction and return a structured LogCollectionResult."""
    safe_lines, redaction_count = redact_lines(lines, enabled=redact_secrets)
    if redaction_count > 0:
        warnings.append(
            f"Redacted {redaction_count} potential secret span(s). "
            "Regex redaction is best-effort — review output before sharing."
        )
    return LogCollectionResult(
        source=source,
        source_type=source_type,
        lines=safe_lines,
        total_lines_seen=total_lines_seen,
        truncated=truncated,
        bytes_read=bytes_read,
        redaction_count=redaction_count,
        warnings=warnings,
    )


def collect_logs_from_file(
    file_path: Path,
    config: PradiConfig,
    *,
    last: int | None = None,
) -> LogCollectionResult:
    """Stream and collect the last N lines of a single explicitly provided log file."""
    target = file_path.expanduser()
    if not target.exists():
        raise DiagnosticError(
            f"Log file '{target}' was not found.",
            hint="Check the path and try again.",
        )
    if target.is_dir():
        raise DiagnosticError(
            f"'{target}' is a directory. PRADI does not recursively scan directories.",
            hint="Pass a specific log file path with '--file /path/to/app.log'.",
        )

    _enforce_allowed_path(target, config)

    max_lines = last if last is not None else config.logs.default_tail_lines
    max_bytes = config.logs.max_file_size_mb * 1024 * 1024
    warnings: list[str] = []
    truncated = False
    clipped_any = False
    bytes_read = 0
    total_lines_seen = 0
    buffer: deque[str] = deque(maxlen=max_lines)

    try:
        file_size = target.stat().st_size
        with target.open("r", encoding="utf-8", errors="replace") as handle:
            if file_size > max_bytes:
                # Seek near the end so huge log files stay fast and within configured limits.
                handle.seek(file_size - max_bytes)
                # Drop the partial first line after seeking.
                handle.readline()
                truncated = True
                warnings.append(
                    f"File exceeds {config.logs.max_file_size_mb} MiB limit; "
                    f"inspected the final {config.logs.max_file_size_mb} MiB only."
                )

            for raw in handle:
                bytes_read += len(raw.encode("utf-8", errors="replace"))
                total_lines_seen += 1
                clipped, was_clipped = _clip_line(raw)
                clipped_any = clipped_any or was_clipped
                buffer.append(clipped)
    except PermissionError as exc:
        raise PermissionBoundaryError(
            f"Permission denied reading log file '{target}'.",
            hint="Verify file permissions or read only authorized logs you have access to.",
        ) from exc
    except OSError as exc:
        raise DiagnosticError(f"Failed to read log file '{target}': {exc}") from exc

    if total_lines_seen > max_lines:
        truncated = True
        warnings.append(f"Showing the last {max_lines} of {total_lines_seen} scanned line(s).")
    if clipped_any:
        warnings.append(
            f"One or more lines exceeded {_MAX_LINE_CHARS} characters and were clipped."
        )
    if not buffer:
        warnings.append("Log file is empty.")

    return _finalize_collection(
        source=str(target),
        source_type="file",
        lines=list(buffer),
        total_lines_seen=total_lines_seen,
        truncated=truncated,
        bytes_read=bytes_read,
        warnings=warnings,
        redact_secrets=config.privacy.redact_secrets,
    )


def collect_logs_from_stream(
    stream: TextIO | None,
    config: PradiConfig,
    *,
    source: str = "stdin",
    source_type: str = "stdin",
    last: int | None = None,
) -> LogCollectionResult:
    """Collect bounded log lines from standard input or any text stream."""
    active_stream = stream if stream is not None else sys.stdin
    max_lines = last if last is not None else config.logs.default_tail_lines
    max_bytes = config.logs.max_file_size_mb * 1024 * 1024

    warnings: list[str] = []
    truncated = False
    clipped_any = False
    bytes_read = 0
    total_lines_seen = 0
    buffer: deque[str] = deque(maxlen=max_lines)

    for raw in active_stream:
        chunk_bytes = len(raw.encode("utf-8", errors="replace"))
        if bytes_read + chunk_bytes > max_bytes:
            truncated = True
            warnings.append(
                f"Input stream exceeded {config.logs.max_file_size_mb} MiB limit; "
                "stopped reading further input."
            )
            break
        bytes_read += chunk_bytes
        total_lines_seen += 1
        clipped, was_clipped = _clip_line(raw)
        clipped_any = clipped_any or was_clipped
        buffer.append(clipped)

    if total_lines_seen > max_lines:
        truncated = True
        warnings.append(f"Retained the last {max_lines} of {total_lines_seen} streamed line(s).")
    if clipped_any:
        warnings.append(
            f"One or more lines exceeded {_MAX_LINE_CHARS} characters and were clipped."
        )
    if not buffer:
        warnings.append("Input stream was empty.")

    return _finalize_collection(
        source=source,
        source_type=source_type,
        lines=list(buffer),
        total_lines_seen=total_lines_seen,
        truncated=truncated,
        bytes_read=bytes_read,
        warnings=warnings,
        redact_secrets=config.privacy.redact_secrets,
    )


def collect_logs_from_text(
    text: str,
    config: PradiConfig,
    *,
    source: str = "pasted-text",
    last: int | None = None,
) -> LogCollectionResult:
    """Collect log lines from pasted text with configured limits and redaction."""
    from io import StringIO

    return collect_logs_from_stream(
        StringIO(text),
        config,
        source=source,
        source_type="text",
        last=last,
    )


def collect_logs_from_lines(
    lines: Iterable[str],
    config: PradiConfig,
    *,
    source: str = "connector",
    source_type: str = "connector",
    last: int | None = None,
) -> LogCollectionResult:
    """Collect log lines supplied by a future connector or programmatic caller."""
    max_lines = last if last is not None else config.logs.default_tail_lines
    buffer: deque[str] = deque(maxlen=max_lines)
    total_lines_seen = 0
    bytes_read = 0
    warnings: list[str] = []

    for raw in lines:
        total_lines_seen += 1
        clipped, _ = _clip_line(raw)
        bytes_read += len(clipped.encode("utf-8", errors="replace"))
        buffer.append(clipped)

    truncated = total_lines_seen > max_lines
    if truncated:
        warnings.append(f"Retained the last {max_lines} of {total_lines_seen} line(s).")

    return _finalize_collection(
        source=source,
        source_type=source_type,
        lines=list(buffer),
        total_lines_seen=total_lines_seen,
        truncated=truncated,
        bytes_read=bytes_read,
        warnings=warnings,
        redact_secrets=config.privacy.redact_secrets,
    )


def collect_system_journal_logs(
    config: PradiConfig,
    *,
    unit: str | None = None,
    last: int | None = None,
) -> LogCollectionResult:
    """Read explicitly requested systemd journal entries safely without shell=True."""
    journalctl_path = shutil.which("journalctl")
    if not journalctl_path:
        raise DiagnosticError(
            "journalctl is not available on this system.",
            hint="Use '--file /path/to/logfile.log' or pipe logs via stdin ('-').",
        )

    max_lines = last if last is not None else config.logs.default_tail_lines
    cmd = [journalctl_path, "--no-pager", "-n", str(max_lines)]
    if unit:
        clean_unit = unit.strip()
        if not clean_unit or clean_unit.startswith("-"):
            raise DiagnosticError(
                f"Invalid systemd unit name '{unit}'.",
                hint="Provide a valid unit name such as 'ssh.service' or 'nginx.service'.",
            )
        cmd.extend(["-u", clean_unit])

    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=10.0,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise DiagnosticError("Timed out reading logs from journalctl.") from exc
    except OSError as exc:
        raise DiagnosticError(f"Failed to invoke journalctl: {exc}") from exc

    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "").strip()
        lower = detail.lower()
        if "permission" in lower or "insufficient" in lower or "no journal files" in lower:
            raise PermissionBoundaryError(
                f"Unable to read systemd journal: {detail or 'permission denied'}",
                hint="Ensure your user is authorized to read journal logs, or pass '--file'.",
            )
        raise DiagnosticError(f"journalctl exited with code {result.returncode}: {detail}")

    source = f"journalctl:{unit}" if unit else "journalctl"
    raw_lines = result.stdout.splitlines()
    warnings: list[str] = []
    if not raw_lines:
        warnings.append("journalctl returned no matching log entries.")

    bytes_read = len(result.stdout.encode("utf-8", errors="replace"))
    return _finalize_collection(
        source=source,
        source_type="system",
        lines=raw_lines,
        total_lines_seen=len(raw_lines),
        truncated=len(raw_lines) >= max_lines,
        bytes_read=bytes_read,
        warnings=warnings,
        redact_secrets=config.privacy.redact_secrets,
    )
