"""Unit tests for OS release parsing, tool detection, and AI status checks."""

from __future__ import annotations

from pathlib import Path

import pytest

from pradi.core.config import AISettings, PrivacySettings
from pradi.core.environment import (
    check_ai_status,
    detect_environment,
    detect_tool,
    parse_os_release,
)


def test_parse_os_release_reads_distro_and_version(tmp_path: Path) -> None:
    os_release = tmp_path / "os-release"
    os_release.write_text(
        'PRETTY_NAME="Kali GNU/Linux Rolling"\nVERSION_ID="2026.3"\n',
        encoding="utf-8",
    )
    name, version = parse_os_release(os_release)
    assert name == "Kali GNU/Linux Rolling"
    assert version == "2026.3"


def test_detect_environment_respects_hostname_privacy() -> None:
    env_hidden = detect_environment(include_hostname=False)
    assert env_hidden.hostname is None
    assert env_hidden.python_version

    env_shown = detect_environment(include_hostname=True)
    assert env_shown.hostname is not None


def test_detect_missing_tool_does_not_crash() -> None:
    status = detect_tool("definitely_missing_pradi_tool_xyz")
    assert status.available is False
    assert status.accessible is False
    assert status.path is None


def test_detect_python3_available() -> None:
    status = detect_tool("python3")
    assert status.available is True
    assert status.version is not None
    assert "Python" in status.version


def test_ai_status_default_and_local_only_blocking(monkeypatch: pytest.MonkeyPatch) -> None:
    none_status = check_ai_status(AISettings(), PrivacySettings())
    assert none_status.configured is False
    assert "rule-based" in none_status.status_message.lower()

    monkeypatch.setenv("PRADI_AI_API_KEY", "dummy-not-used")
    blocked = check_ai_status(
        AISettings(provider="openai", allow_external=False),
        PrivacySettings(local_only=True),
    )
    assert "blocked" in blocked.status_message.lower()

    monkeypatch.delenv("PRADI_AI_API_KEY")
    allowed_no_key = check_ai_status(
        AISettings(provider="openai", allow_external=True),
        PrivacySettings(local_only=False),
    )
    assert allowed_no_key.configured is False
    assert allowed_no_key.api_key_present is False
