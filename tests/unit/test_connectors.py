"""Unit tests for the extensible connector interface and registry."""

from __future__ import annotations

from typing import Any

import pytest

from pradi.core.exceptions import ConnectorError
from pradi.integrations.discovery import build_default_registry
from pradi.integrations.interfaces import BaseConnector, ConnectorMetadata
from pradi.integrations.registry import ConnectorRegistry


class DummyConnector(BaseConnector):
    metadata = ConnectorMetadata(
        name="dummy",
        display_name="Dummy",
        description="Test connector",
        capabilities=["detect", "health_check"],
        required_permissions=["dummy_read"],
        implemented=True,
    )

    def detect(self) -> bool:
        return True

    def health_check(self) -> dict[str, Any]:
        return {"ok": True}

    def collect_diagnostics(self) -> dict[str, Any]:
        return {"status": "healthy"}

    def collect_logs(self, *, limit: int = 100) -> list[str]:
        return ["line1"][:limit]

    def describe_resources(self) -> list[dict[str, Any]]:
        return [{"name": "res1"}]


def test_default_registry_lists_planned_connectors() -> None:
    registry = build_default_registry()
    implemented = {c.metadata.name for c in registry.list_implemented()}
    assert "docker" in implemented
    summaries = registry.list_summaries()
    by_name = {c.name: c for c in summaries}
    assert {"docker", "kubernetes", "nginx", "postgresql", "prometheus"}.issubset(by_name)
    for planned_name in ("kubernetes", "nginx", "postgresql", "prometheus"):
        assert by_name[planned_name].status == "planned"


def test_register_custom_connector_decouples_core() -> None:
    registry = ConnectorRegistry()
    registry.register_planned(
        ConnectorMetadata(name="dummy", display_name="Dummy", description="Planned")
    )
    registry.register(DummyConnector())
    summaries = registry.list_summaries()
    assert len(summaries) == 1
    assert summaries[0].status == "available"
    assert registry.get("dummy") is not None


def test_register_empty_name_rejected() -> None:
    registry = ConnectorRegistry()
    with pytest.raises(ConnectorError, match="cannot be empty"):
        registry.register_planned(
            ConnectorMetadata(name=" ", display_name="Blank", description="Invalid")
        )
