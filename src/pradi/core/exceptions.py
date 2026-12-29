"""Custom exception hierarchy for PRADI with meaningful CLI exit codes."""

from __future__ import annotations


class PradiError(Exception):
    """Base exception for user-facing PRADI errors."""

    exit_code: int = 1

    def __init__(self, message: str, *, hint: str | None = None, exit_code: int | None = None):
        super().__init__(message)
        self.message = message
        self.hint = hint
        if exit_code is not None:
            self.exit_code = exit_code


class ConfigError(PradiError):
    """Raised when configuration cannot be loaded, validated, or saved."""

    exit_code = 2


class StorageError(PradiError):
    """Raised when SQLite storage cannot be initialized or queried."""

    exit_code = 3


class PermissionBoundaryError(PradiError):
    """Raised when an operation crosses a configured privacy or permission boundary."""

    exit_code = 4


class DiagnosticError(PradiError):
    """Raised when a system diagnostic check encounters an unexpected fatal error."""

    exit_code = 5


class ConnectorError(PradiError):
    """Raised when a connector operation fails or violates its declared capabilities."""

    exit_code = 6
