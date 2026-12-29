"""Privacy boundary enforcement helpers."""

from __future__ import annotations

import os
from pathlib import Path

from pradi.core.config import PradiConfig
from pradi.core.exceptions import PermissionBoundaryError


def enforce_local_only(config: PradiConfig, operation: str) -> None:
    """Block external network operations when local-only mode is enabled."""
    if config.privacy.local_only:
        raise PermissionBoundaryError(
            f"Operation '{operation}' blocked by privacy.local_only=true.",
            hint="Keep local-only mode enabled unless you explicitly consent to external access.",
        )


def describe_privacy_posture(config: PradiConfig) -> dict[str, str]:
    """Return a readable summary of active privacy settings."""
    return {
        "local_only": "Enabled" if config.privacy.local_only else "Disabled",
        "include_hostname": "Yes" if config.privacy.include_hostname else "No",
        "redact_secrets": "Enabled" if config.privacy.redact_secrets else "Disabled",
        "external_ai_consent": (
            "Required" if config.privacy.require_external_consent else "Not required"
        ),
        "remediation_mode": config.security.remediation_mode.value,
        "audit_logging": "Enabled" if config.security.audit_enabled else "Disabled",
    }


def apply_owner_only_permissions(path: Path) -> bool:
    """Apply owner-only POSIX permissions (0600 for files, 0700 for directories)."""
    if not path.exists():
        return False
    mode = 0o700 if path.is_dir() else 0o600
    try:
        os.chmod(path, mode)
        return True
    except OSError:
        return False
