"""Abstract interface and metadata models for PRADI connectors."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class ConnectorMetadata(BaseModel):
    """Declared identity, capabilities, and required permissions for a connector."""

    model_config = ConfigDict(extra="forbid")

    name: str
    display_name: str
    description: str
    capabilities: list[str] = Field(default_factory=list)
    required_permissions: list[str] = Field(default_factory=list)
    implemented: bool = False


class BaseConnector(ABC):
    """Contract that every future DevOps integration connector must implement."""

    metadata: ConnectorMetadata

    @abstractmethod
    def detect(self) -> bool:
        """Return True if the target platform/service appears present."""

    @abstractmethod
    def health_check(self) -> dict[str, Any]:
        """Return structured health information using minimum necessary access."""

    @abstractmethod
    def collect_diagnostics(self) -> dict[str, Any]:
        """Collect read-only diagnostic facts within declared permissions."""

    @abstractmethod
    def collect_logs(self, *, limit: int = 100) -> list[str]:
        """Collect up to ``limit`` authorized log lines."""

    @abstractmethod
    def describe_resources(self) -> list[dict[str, Any]]:
        """Describe accessible resources (containers, services, nodes, etc.)."""
