"""Local configuration management with Pydantic validation and safe file permissions."""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from pradi.core.exceptions import ConfigError
from pradi.core.models import RemediationMode

DEFAULT_EXPECTED_TOOLS = ["git", "python3", "docker", "kubectl", "systemctl", "journalctl"]
ALLOWED_AI_PROVIDERS = {"none", "local", "openai", "anthropic", "gemini"}


class DiagnosticSettings(BaseModel):
    """Thresholds and collection settings for system diagnostics."""

    model_config = ConfigDict(extra="forbid")

    cpu_warning_percent: float = Field(default=80.0, ge=1.0, le=100.0)
    cpu_critical_percent: float = Field(default=95.0, ge=1.0, le=100.0)
    memory_warning_percent: float = Field(default=80.0, ge=1.0, le=100.0)
    memory_critical_percent: float = Field(default=92.0, ge=1.0, le=100.0)
    disk_warning_percent: float = Field(default=80.0, ge=1.0, le=100.0)
    disk_critical_percent: float = Field(default=92.0, ge=1.0, le=100.0)
    include_processes: bool = True
    max_processes: int = Field(default=10, ge=1, le=50)
    expected_tools: list[str] = Field(default_factory=lambda: list(DEFAULT_EXPECTED_TOOLS))


class LogSettings(BaseModel):
    """Size and retention limits for log handling (used in Phase 2+)."""

    model_config = ConfigDict(extra="forbid")

    max_file_size_mb: int = Field(default=10, ge=1, le=500)
    default_tail_lines: int = Field(default=100, ge=1, le=10000)
    retention_days: int = Field(default=30, ge=1, le=365)


class PrivacySettings(BaseModel):
    """Privacy controls governing local-only operation and redaction."""

    model_config = ConfigDict(extra="forbid")

    local_only: bool = True
    include_hostname: bool = True
    redact_secrets: bool = True
    require_external_consent: bool = True


class AISettings(BaseModel):
    """Provider-independent AI settings. API keys are never stored in config files."""

    model_config = ConfigDict(extra="forbid")

    provider: str = "none"
    model: str | None = None
    allow_external: bool = False
    api_key_env_var: str = "PRADI_AI_API_KEY"


class SecuritySettings(BaseModel):
    """Permission boundaries and remediation safety defaults."""

    model_config = ConfigDict(extra="forbid")

    remediation_mode: RemediationMode = RemediationMode.APPROVAL
    allow_root_execution: bool = False
    allowed_log_paths: list[str] = Field(default_factory=list)
    audit_enabled: bool = True


class PradiConfig(BaseModel):
    """Top-level validated PRADI configuration."""

    model_config = ConfigDict(extra="forbid")

    diagnostics: DiagnosticSettings = Field(default_factory=DiagnosticSettings)
    logs: LogSettings = Field(default_factory=LogSettings)
    privacy: PrivacySettings = Field(default_factory=PrivacySettings)
    ai: AISettings = Field(default_factory=AISettings)
    security: SecuritySettings = Field(default_factory=SecuritySettings)


def resolve_config_path(explicit_path: Path | None = None) -> Path:
    """Resolve the path to PRADI's JSON config file.

    Precedence:
    1. Explicit path argument
    2. PRADI_HOME/config.json
    3. XDG_CONFIG_HOME/pradi/config.json (or ~/.config/pradi/config.json)
    """
    if explicit_path is not None:
        return explicit_path.expanduser()

    pradi_home = os.environ.get("PRADI_HOME")
    if pradi_home:
        return Path(pradi_home).expanduser() / "config.json"

    xdg_config = os.environ.get("XDG_CONFIG_HOME")
    base = Path(xdg_config).expanduser() if xdg_config else Path.home() / ".config"
    return base / "pradi" / "config.json"


def resolve_database_path(explicit_path: Path | None = None) -> Path:
    """Resolve the path to PRADI's SQLite database file.

    Precedence:
    1. Explicit path argument
    2. PRADI_HOME/pradi.db
    3. XDG_DATA_HOME/pradi/pradi.db (or ~/.local/share/pradi/pradi.db)
    """
    if explicit_path is not None:
        return explicit_path.expanduser()

    pradi_home = os.environ.get("PRADI_HOME")
    if pradi_home:
        return Path(pradi_home).expanduser() / "pradi.db"

    xdg_data = os.environ.get("XDG_DATA_HOME")
    base = Path(xdg_data).expanduser() if xdg_data else Path.home() / ".local" / "share"
    return base / "pradi" / "pradi.db"


def _ensure_private_dir(directory: Path) -> None:
    """Create a directory if missing and apply owner-only permissions (0700)."""
    try:
        directory.mkdir(parents=True, exist_ok=True)
        os.chmod(directory, 0o700)
    except OSError as exc:
        raise ConfigError(
            f"Unable to prepare config directory '{directory}': {exc}",
            hint="Check directory permissions or set PRADI_HOME to a writable path.",
        ) from exc


def _apply_env_overrides(config: PradiConfig) -> PradiConfig:
    """Apply safe runtime environment variable overrides without mutating disk config."""
    local_only_env = os.environ.get("PRADI_LOCAL_ONLY")
    if local_only_env is not None:
        normalized = local_only_env.strip().lower()
        if normalized in {"1", "true", "yes", "on"}:
            config.privacy.local_only = True
        elif normalized in {"0", "false", "no", "off"}:
            config.privacy.local_only = False
        else:
            raise ConfigError(
                f"Invalid PRADI_LOCAL_ONLY value: '{local_only_env}'.",
                hint="Use true or false.",
            )
    return config


def load_config(path: Path | None = None, *, apply_env: bool = True) -> PradiConfig:
    """Load and validate PRADI configuration from disk, or return defaults if absent."""
    config_path = resolve_config_path(path)
    if not config_path.exists():
        config = PradiConfig()
        return _apply_env_overrides(config) if apply_env else config

    try:
        raw_text = config_path.read_text(encoding="utf-8")
        raw_data = json.loads(raw_text)
    except OSError as exc:
        raise ConfigError(
            f"Failed to read configuration file '{config_path}': {exc}",
            hint="Verify the file exists and is readable by the current user.",
        ) from exc
    except json.JSONDecodeError as exc:
        raise ConfigError(
            f"Configuration file '{config_path}' contains invalid JSON: {exc}",
            hint="Fix the JSON syntax or run 'pradi config init --force' after backing it up.",
        ) from exc

    if not isinstance(raw_data, dict):
        raise ConfigError(
            f"Configuration file '{config_path}' must contain a JSON object at the top level."
        )

    try:
        config = PradiConfig.model_validate(raw_data)
    except ValidationError as exc:
        raise ConfigError(
            f"Configuration validation failed for '{config_path}': {exc}",
            hint="Inspect the reported fields and update them with 'pradi config set'.",
        ) from exc

    return _apply_env_overrides(config) if apply_env else config


def save_config(config: PradiConfig, path: Path | None = None) -> Path:
    """Atomically write validated configuration with restrictive permissions (0600)."""
    config_path = resolve_config_path(path)
    _ensure_private_dir(config_path.parent)

    payload = json.dumps(config.model_dump(mode="json"), indent=2) + "\n"
    temp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=config_path.parent,
            prefix=".config-",
            suffix=".tmp",
            delete=False,
        ) as handle:
            temp_path = Path(handle.name)
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temp_path, 0o600)
        os.replace(temp_path, config_path)
    except OSError as exc:
        if temp_path is not None and temp_path.exists():
            temp_path.unlink(missing_ok=True)
        raise ConfigError(
            f"Failed to save configuration to '{config_path}': {exc}",
            hint="Check free disk space and directory write permissions.",
        ) from exc

    return config_path


def get_config_value(config: PradiConfig, dotted_key: str) -> Any:
    """Retrieve a configuration value using dot notation (e.g., 'privacy.local_only')."""
    parts = [part for part in dotted_key.strip().split(".") if part]
    if not parts:
        raise ConfigError("Configuration key cannot be empty.")

    current: Any = config
    for part in parts:
        if isinstance(current, BaseModel) and hasattr(current, part):
            current = getattr(current, part)
        else:
            raise ConfigError(
                f"Unknown configuration key '{dotted_key}'.",
                hint="Run 'pradi config show' to list valid keys.",
            )
    return current


def _coerce_value(raw_value: str, current_value: Any) -> Any:
    """Convert CLI string input to the expected type of an existing config field."""
    if isinstance(current_value, bool):
        normalized = raw_value.strip().lower()
        if normalized in {"true", "1", "yes", "on"}:
            return True
        if normalized in {"false", "0", "no", "off"}:
            return False
        raise ConfigError(f"Expected a boolean value (true/false), got '{raw_value}'.")

    if isinstance(current_value, int):
        try:
            return int(raw_value.strip())
        except ValueError as exc:
            raise ConfigError(f"Expected an integer value, got '{raw_value}'.") from exc

    if isinstance(current_value, float):
        try:
            return float(raw_value.strip())
        except ValueError as exc:
            raise ConfigError(f"Expected a number value, got '{raw_value}'.") from exc

    if isinstance(current_value, list):
        stripped = raw_value.strip()
        if stripped.startswith("["):
            try:
                parsed = json.loads(stripped)
            except json.JSONDecodeError as exc:
                raise ConfigError(f"Invalid JSON list '{raw_value}': {exc}") from exc
            if not isinstance(parsed, list):
                raise ConfigError(f"Expected a list value, got '{raw_value}'.")
            return [str(item) for item in parsed]
        return [item.strip() for item in stripped.split(",") if item.strip()]

    if current_value is None:
        return None if raw_value.strip().lower() in {"none", "null", ""} else raw_value.strip()

    if isinstance(current_value, RemediationMode):
        return raw_value.strip().lower()

    return raw_value.strip()


def set_config_value(config: PradiConfig, dotted_key: str, raw_value: str) -> PradiConfig:
    """Return a validated copy of config with the specified dotted key updated."""
    parts = [part for part in dotted_key.strip().split(".") if part]
    if len(parts) != 2:
        raise ConfigError(
            f"Invalid configuration key '{dotted_key}'.",
            hint="Use '<section>.<field>', for example 'privacy.local_only'.",
        )

    section_name, field_name = parts
    if section_name == "ai" and "key" in field_name and field_name != "api_key_env_var":
        raise ConfigError(
            "Storing raw API keys in PRADI config is not allowed.",
            hint="Set the environment variable referenced by 'ai.api_key_env_var' instead.",
        )

    current_value = get_config_value(config, dotted_key)
    coerced = _coerce_value(raw_value, current_value)

    if section_name == "ai" and field_name == "provider":
        coerced = str(coerced).lower()
        if coerced not in ALLOWED_AI_PROVIDERS:
            allowed = ", ".join(sorted(ALLOWED_AI_PROVIDERS))
            raise ConfigError(
                f"Unsupported AI provider '{coerced}'.",
                hint=f"Allowed values: {allowed}.",
            )

    data = config.model_dump(mode="json")
    data[section_name][field_name] = coerced

    try:
        updated = PradiConfig.model_validate(data)
    except ValidationError as exc:
        raise ConfigError(f"Invalid value for '{dotted_key}': {exc}") from exc

    # Ensure warning thresholds do not exceed critical thresholds.
    diag = updated.diagnostics
    for label, warn, crit in [
        ("cpu", diag.cpu_warning_percent, diag.cpu_critical_percent),
        ("memory", diag.memory_warning_percent, diag.memory_critical_percent),
        ("disk", diag.disk_warning_percent, diag.disk_critical_percent),
    ]:
        if warn > crit:
            raise ConfigError(
                f"Invalid threshold for {label}: warning ({warn}%) cannot exceed "
                f"critical ({crit}%)."
            )

    return updated
