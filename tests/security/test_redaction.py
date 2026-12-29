"""Security tests for best-effort secret redaction across log formats."""

from __future__ import annotations

from pathlib import Path

from pradi.collectors.logs import collect_logs_from_file, collect_logs_from_text
from pradi.core.config import PradiConfig
from pradi.log_engine.classifier import analyze_logs
from pradi.log_engine.redaction import redact_lines, redact_text


def test_redact_common_secret_formats() -> None:
    samples = [
        ("password=SuperSecretValue1!", "SuperSecretValue1!"),
        (
            "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.abcdef12345",
            "eyJhbGciOiJIUzI1NiJ9.abcdef12345",
        ),
        ("postgresql://admin:MyDbPass99@db.internal:5432/app", "MyDbPass99"),
        ("token=abc123def456ghi789", "abc123def456ghi789"),
        ('{"api_key": "FAKE_API_KEY_VALUE_12345"}', "FAKE_API_KEY_VALUE_12345"),
        ("key=sk-TESTFAKEKEY0123456789ABCDEF", "sk-TESTFAKEKEY0123456789ABCDEF"),
    ]
    for raw, secret in samples:
        redacted, hits = redact_text(raw)
        assert hits >= 1, f"Expected redaction hit for: {raw}"
        assert secret not in redacted, f"Secret leaked in: {redacted}"
        assert "[REDACTED:" in redacted


def test_redact_multiline_pem_private_key() -> None:
    lines = [
        "INFO starting",
        "-----BEGIN RSA PRIVATE KEY-----",
        "FAKEKEYBODYLINE1",
        "FAKEKEYBODYLINE2",
        "-----END RSA PRIVATE KEY-----",
        "INFO done",
    ]
    cleaned, count = redact_lines(lines, enabled=True)
    assert count >= 4
    joined = "\n".join(cleaned)
    assert "FAKEKEYBODYLINE1" not in joined
    assert "FAKEKEYBODYLINE2" not in joined
    assert "INFO starting" in joined
    assert "INFO done" in joined


def test_redacted_secrets_never_enter_diagnostic_report(tmp_path: Path) -> None:
    sample = tmp_path / "sec.log"
    sample.write_text(
        "2026-12-29T10:00:00Z ERROR db: Failed postgres://user:LeakCheckPass42@127.0.0.1/db\n"
        "2026-12-29T10:00:01Z ERROR auth: Authorization: Bearer LeakCheckBearerToken99999\n",
        encoding="utf-8",
    )
    cfg = PradiConfig()
    collection = collect_logs_from_file(sample, cfg)
    report = analyze_logs(collection)
    serialized = report.model_dump_json()

    assert "LeakCheckPass42" not in serialized
    assert "LeakCheckBearerToken99999" not in serialized
    assert report.redaction_count >= 2


def test_markup_brackets_in_logs_are_safe() -> None:
    cfg = PradiConfig()
    collection = collect_logs_from_text(
        "2026-12-29T10:00:00Z ERROR app: Failed with [red]unclosed[/markup] token\n",
        cfg,
    )
    report = analyze_logs(collection)
    assert report.error_count == 1
