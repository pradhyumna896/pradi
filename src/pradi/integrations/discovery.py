"""Default connector catalog describing future PRADI integrations."""

from __future__ import annotations

from pradi.integrations.docker.connector import DockerConnector
from pradi.integrations.interfaces import ConnectorMetadata
from pradi.integrations.registry import ConnectorRegistry

# Metadata-only catalog of future integrations not yet implemented.
PLANNED_CONNECTORS: tuple[ConnectorMetadata, ...] = (
    ConnectorMetadata(
        name="kubernetes",
        display_name="Kubernetes",
        description="Future integration for pod, event, and deployment diagnostics.",
        capabilities=["detect", "health_check", "collect_diagnostics", "collect_logs"],
        required_permissions=["kubeconfig_read"],
    ),
    ConnectorMetadata(
        name="nginx",
        display_name="Nginx",
        description="Future integration for Nginx config validation and log analysis.",
        capabilities=["detect", "health_check", "collect_logs"],
        required_permissions=["nginx_config_read", "nginx_logs_read"],
    ),
    ConnectorMetadata(
        name="postgresql",
        display_name="PostgreSQL",
        description="Future integration for PostgreSQL health and error diagnostics.",
        capabilities=["detect", "health_check", "collect_diagnostics"],
        required_permissions=["db_readonly_metrics"],
    ),
    ConnectorMetadata(
        name="prometheus",
        display_name="Prometheus",
        description="Future integration for metrics correlation during root-cause analysis.",
        capabilities=["detect", "health_check", "collect_diagnostics"],
        required_permissions=["metrics_endpoint_read"],
    ),
)


def build_default_registry() -> ConnectorRegistry:
    """Create a ConnectorRegistry with implemented connectors and planned metadata."""
    registry = ConnectorRegistry()
    registry.register(DockerConnector())
    for metadata in PLANNED_CONNECTORS:
        registry.register_planned(metadata)
    return registry
