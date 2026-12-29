"""Normalize collected log lines into unified entries with contextual evidence."""

from __future__ import annotations

from pradi.log_engine.models import LogCollectionResult, NormalizedLogEntry
from pradi.log_engine.parser import parse_log_line


def normalize_logs(
    collection: LogCollectionResult,
    *,
    context_radius: int = 2,
) -> list[NormalizedLogEntry]:
    """Convert raw (already redacted) log lines into NormalizedLogEntry records.

    Surrounding lines are preserved as context while keeping the original
    redacted raw line intact as evidence.
    """
    lines = collection.lines
    total = len(lines)
    entries: list[NormalizedLogEntry] = []

    for idx, raw_line in enumerate(lines):
        parsed = parse_log_line(raw_line)
        start = max(0, idx - context_radius)
        end = min(total, idx + context_radius + 1)
        context = [lines[pos] for pos in range(start, end) if pos != idx and lines[pos].strip()]

        entries.append(
            NormalizedLogEntry(
                line_number=idx + 1,
                timestamp=parsed["timestamp"],
                severity=parsed["severity"],
                source=collection.source,
                service=parsed["service"],
                message=parsed["message"],
                resource_ref=parsed["resource_ref"],
                raw_line=raw_line,
                context_lines=context,
                structured=parsed["structured"],
            )
        )

    return entries
