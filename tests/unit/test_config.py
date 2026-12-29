"""Unit tests for PRADI configuration loading, validation, and permissions."""

from __future__ import annotations

import os
import stat
from pathlib import Path

import pytest

from pradi.core.config import (
    PradiConfig,
    get_config_value,
    load_config,
    save_config,
    set_config_value,
)
from pradi.core.exceptions import ConfigError


def test_load_defaults_when_file_missing(pradi_home: Path) -> None:
    config = load_config()
    assert config.privacy.local_only is True
    assert config.security.remediation_mode.value == "approval"
    assert config.ai.provider == "none"


def test_save_and_reload_config_with_private_permissions(pradi_home: Path) -> None:
    config = PradiConfig()
    config.diagnostics.max_processes = 5
    path = save_config(config)

    assert path.exists()
    mode = stat.S_IMODE(os.stat(path).st_mode)
    assert mode == 0o600

    reloaded = load_config()
    assert reloaded.diagnostics.max_processes == 5


def test_set_config_value_coerces_and_validates() -> None:
    cfg = PradiConfig()
    cfg = set_config_value(cfg, "privacy.local_only", "false")
    assert get_config_value(cfg, "privacy.local_only") is False

    cfg = set_config_value(cfg, "logs.max_file_size_mb", "25")
    assert cfg.logs.max_file_size_mb == 25

    cfg = set_config_value(cfg, "diagnostics.expected_tools", "git,python3")
    assert cfg.diagnostics.expected_tools == ["git", "python3"]


def test_reject_invalid_threshold_order() -> None:
    cfg = PradiConfig()
    with pytest.raises(ConfigError, match="cannot exceed critical"):
        set_config_value(cfg, "diagnostics.cpu_warning_percent", "99")


def test_reject_raw_api_key_field() -> None:
    cfg = PradiConfig()
    with pytest.raises(ConfigError, match="raw API keys"):
        set_config_value(cfg, "ai.api_key", "sk-secret")


def test_reject_invalid_json_file(pradi_home: Path) -> None:
    bad_file = pradi_home / "config.json"
    bad_file.write_text("{not valid json", encoding="utf-8")
    with pytest.raises(ConfigError, match="invalid JSON"):
        load_config()


def test_env_override_local_only(pradi_home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PRADI_LOCAL_ONLY", "false")
    cfg = load_config()
    assert cfg.privacy.local_only is False

    monkeypatch.setenv("PRADI_LOCAL_ONLY", "maybe")
    with pytest.raises(ConfigError, match="Invalid PRADI_LOCAL_ONLY"):
        load_config()


def test_unknown_config_key_raises() -> None:
    cfg = PradiConfig()
    with pytest.raises(ConfigError, match="Unknown configuration key"):
        get_config_value(cfg, "privacy.does_not_exist")
