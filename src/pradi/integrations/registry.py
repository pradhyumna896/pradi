"""Registry for discovering and managing PRADI connectors safely."""

from __future__ import annotations

from pradi.core.exceptions import ConnectorError
from pradi.core.models import ConnectorSummary
from pradi.integrations.interfaces import BaseConnector, ConnectorMetadata


class ConnectorRegistry:
    """In-memory registry decoupling core PRADI logic from specific integrations."""

    def __init__(self) -> None:
        self._connectors: dict[str, BaseConnector] = {}
        self._planned: dict[str, ConnectorMetadata] = {}

    def register(self, connector: BaseConnector) -> None:
        """Register an implemented connector instance."""
        name = connector.metadata.name.strip().lower()
        if not name:
            raise ConnectorError("Connector name cannot be empty.")
        self._connectors[name] = connector
        self._planned.pop(name, None)

    def register_planned(self, metadata: ConnectorMetadata) -> None:
        """Register metadata for a planned future connector without faking execution."""
        name = metadata.name.strip().lower()
        if not name:
            raise ConnectorError("Planned connector name cannot be empty.")
        if name not in self._connectors:
            self._planned[name] = metadata

    def get(self, name: str) -> BaseConnector | None:
        """Return an implemented connector by name, or None."""
        return self._connectors.get(name.strip().lower())

    def list_implemented(self) -> list[BaseConnector]:
        """Return all registered implemented connectors."""
        return list(self._connectors.values())

    def list_summaries(self) -> list[ConnectorSummary]:
        """Summarize both implemented and planned connectors for status display."""
        summaries: list[ConnectorSummary] = []

        for connector in sorted(self._connectors.values(), key=lambda c: c.metadata.name):
            try:
                detected = connector.detect()
                status = "available" if detected else "not_detected"
                details = "Detected in environment." if detected else "Not detected."
            except Exception as exc:
                status = "error"
                details = f"Detection error: {exc}"

            summaries.append(
                ConnectorSummary(
                    name=connector.metadata.name,
                    display_name=connector.metadata.display_name,
                    status=status,
                    capabilities=list(connector.metadata.capabilities),
                    required_permissions=list(connector.metadata.required_permissions),
                    details=details,
                )
            )

        for meta in sorted(self._planned.values(), key=lambda m: m.name):
            summaries.append(
                ConnectorSummary(
                    name=meta.name,
                    display_name=meta.display_name,
                    status="planned",
                    capabilities=list(meta.capabilities),
                    required_permissions=list(meta.required_permissions),
                    details=meta.description,
                )
            )

        return summaries
