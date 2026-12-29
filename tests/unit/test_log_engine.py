"""Unit tests for log collection, parsing, normalization, classification, and grouping."""

from __future__ import annotations

import os
import stat
from pathlib import Path

import pytest

from pradi.collectors.logs import (
    collect_logs_from_file,
    collect_logs_from_lines,
    collect_logs_from_text,
)
from pradi.core.config import PradiConfig
from pradi.core.exceptions import DiagnosticError, PermissionBoundaryError
from pradi.log_engine.classifier import analyze_logs
from pradi.log_engine.models import LogSeverity
from pradi.log_engine.normalizer import normalize_logs
from pradi.log_engine.parser import parse_log_line

EXAMPLES_DIR = Path(__file__).resolve().parents[2] / "examples" / "sample_logs"


def test_parse_json_syslog_and_plain_lines() -> None:
    json_res = parse_log_line(
        '{"timestamp":"2026-12-29T10:00:00Z","level":"ERROR","service":"api","message":"boom"}'
    )
    assert json_res["structured"] is True
    assert json_res["severity"] == LogSeverity.ERROR
    assert json_res["service"] == "api"

    syslog_res = parse_log_line("Dec 29 10:00:05 kali sshd[123]: Connection refused on :22")
    assert syslog_res["service"] == "sshd"
    assert syslog_res["severity"] == LogSeverity.ERROR

    plain_res = parse_log_line("totally unstructured random text")
    assert plain_res["severity"] == LogSeverity.UNKNOWN
    assert plain_res["message"] == "totally unstructured random text"


def test_classify_all_major_error_categories() -> None:
    cfg = PradiConfig()
    sample_file = EXAMPLES_DIR / "all_categories.log"
    collection = collect_logs_from_file(sample_file, cfg)
    report = analyze_logs(collection)

    categories = {g.category for g in report.error_groups}
    expected = {
        "CONNECTION_REFUSED",
        "DATABASE_CONNECTION_FAILURE",
        "OUT_OF_MEMORY",
        "NO_SPACE_LEFT",
        "ADDRESS_IN_USE",
        "MISSING_ENV_VAR",
        "FILE_NOT_FOUND",
        "PERMISSION_DENIED",
        "TIMEOUT",
        "SERVICE_STARTUP_FAILURE",
        "INVALID_CONFIGURATION",
        "AUTH_FAILURE",
        "DEPENDENCY_FAILURE",
        "RESOURCE_EXHAUSTION",
    }
    assert expected.issubset(categories)
    assert report.modifications_performed is False
    assert report.warning_count >= 1
    assert len(report.warning_groups) >= 1


def test_repeated_errors_are_grouped_with_timestamps() -> None:
    cfg = PradiConfig()
    text = "\n".join(
        [
            "2026-12-29T10:00:01Z ERROR api: Connection refused to 127.0.0.1:9000",
            "2026-12-29T10:00:02Z ERROR api: Connection refused to 127.0.0.1:9000",
            "2026-12-29T10:00:05Z ERROR api: Connection refused to 127.0.0.1:9000",
            "2026-12-29T10:00:06Z WARNING api: Slow health check",
        ]
    )
    collection = collect_logs_from_text(text, cfg)
    report = analyze_logs(collection)

    assert len(report.error_groups) == 1
    group = report.error_groups[0]
    assert group.occurrence_count == 3
    assert group.first_seen == "2026-12-29T10:00:01Z"
    assert group.last_seen == "2026-12-29T10:00:05Z"
    assert len(report.warning_groups) == 1


def test_empty_and_malformed_logs_handled(tmp_path: Path) -> None:
    cfg = PradiConfig()
    empty = tmp_path / "empty.log"
    empty.write_text("", encoding="utf-8")
    col = collect_logs_from_file(empty, cfg)
    report = analyze_logs(col)
    assert report.total_lines == 0
    assert report.error_groups == []
    assert any("empty" in w.lower() for w in col.warnings)

    mixed = collect_logs_from_file(EXAMPLES_DIR / "mixed_structured.log", cfg)
    entries = normalize_logs(mixed)
    assert len(entries) == 5
    assert mixed.redaction_count >= 1


def test_directory_and_missing_file_rejected(tmp_path: Path) -> None:
    cfg = PradiConfig()
    with pytest.raises(DiagnosticError, match="directory"):
        collect_logs_from_file(tmp_path, cfg)

    with pytest.raises(DiagnosticError, match="not found"):
        collect_logs_from_file(tmp_path / "missing.log", cfg)


def test_restricted_allowed_log_paths_enforced(tmp_path: Path) -> None:
    allowed_dir = tmp_path / "allowed"
    allowed_dir.mkdir()
    blocked_file = tmp_path / "outside.log"
    blocked_file.write_text("ERROR test\n", encoding="utf-8")

    cfg = PradiConfig()
    cfg.security.allowed_log_paths = [str(allowed_dir)]
    with pytest.raises(PermissionBoundaryError, match="outside security.allowed_log_paths"):
        collect_logs_from_file(blocked_file, cfg)


def test_large_file_respects_tail_and_size_limits(tmp_path: Path) -> None:
    big = tmp_path / "big.log"
    line = "2026-12-29T10:00:00Z INFO app: " + ("x" * 200) + "\n"
    # ~1.3 MiB file with 1 MiB max_file_size_mb limit
    big.write_text(line * 6000, encoding="utf-8")

    cfg = PradiConfig()
    cfg.logs.max_file_size_mb = 1
    col = collect_logs_from_file(big, cfg, last=25)
    assert col.truncated is True
    assert len(col.lines) == 25
    assert any("limit" in w.lower() for w in col.warnings)


def test_unreadable_file_raises_permission_error(tmp_path: Path) -> None:
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        pytest.skip("chmod 000 does not restrict root")

    restricted = tmp_path / "secret.log"
    restricted.write_text("ERROR private\n", encoding="utf-8")
    os.chmod(restricted, 0o000)
    try:
        cfg = PradiConfig()
        with pytest.raises(PermissionBoundaryError, match="Permission denied"):
            collect_logs_from_file(restricted, cfg)
    finally:
        os.chmod(restricted, stat.S_IRUSR | stat.S_IWUSR)


def test_connector_lines_collection() -> None:
    cfg = PradiConfig()
    col = collect_logs_from_lines(
        ["INFO line 1", "ERROR Connection refused on port 5432"],
        cfg,
        source="connector:dummy",
    )
    assert col.source_type == "connector"
    report = analyze_logs(col)
    assert report.error_count == 1
