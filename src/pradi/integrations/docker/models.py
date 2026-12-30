"""Typed Pydantic models for Docker and Docker Compose inspection and diagnostics."""

from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field


class DockerAccessState(StrEnum):
    """Availability and permission state of the local Docker environment."""

    AVAILABLE = "available"
    CLI_MISSING = "cli_missing"
    DAEMON_UNAVAILABLE = "daemon_unavailable"
    PERMISSION_DENIED = "permission_denied"
    ERROR = "error"


class DockerEnvironmentStatus(BaseModel):
    """Summary of Docker CLI, Compose plugin, and daemon accessibility."""

    model_config = ConfigDict(extra="forbid")

    cli_installed: bool
    cli_path: str | None = None
    docker_version: str | None = None
    compose_available: bool = False
    compose_version: str | None = None
    daemon_accessible: bool = False
    access_state: DockerAccessState
    message: str
    hint: str | None = None


class PortMapping(BaseModel):
    """Published or exposed container port mapping."""

    model_config = ConfigDict(extra="forbid")

    container_port: str
    host_ip: str = ""
    host_port: str = ""


class ContainerSummary(BaseModel):
    """Structured overview of a Docker container."""

    model_config = ConfigDict(extra="forbid")

    container_id: str
    name: str
    image: str
    status: str
    state: str
    health: str | None = None
    restart_count: int = 0
    exit_code: int | None = None
    oom_killed: bool = False
    ports: list[PortMapping] = Field(default_factory=list)
    compose_project: str | None = None
    compose_service: str | None = None
    created: str = ""


class ContainerDetail(ContainerSummary):
    """Detailed container inspection including runtime resources (no secret values)."""

    command: str = ""
    entrypoint: str = ""
    started_at: str = ""
    finished_at: str = ""
    env_keys: list[str] = Field(default_factory=list)
    mounts: list[str] = Field(default_factory=list)
    networks: list[str] = Field(default_factory=list)
    cpu_percent: str | None = None
    memory_usage: str | None = None
    memory_percent: str | None = None
    pids: str | None = None


class ComposeProjectSummary(BaseModel):
    """Detected Docker Compose project."""

    model_config = ConfigDict(extra="forbid")

    name: str
    status: str
    config_files: list[str] = Field(default_factory=list)


class ComposeServiceStatus(BaseModel):
    """Status of a service within a Docker Compose project."""

    model_config = ConfigDict(extra="forbid")

    project: str
    service: str
    container_name: str
    container_id: str
    image: str
    state: str
    status: str
    health: str | None = None
    exit_code: int | None = None
    restart_count: int = 0
    oom_killed: bool = False
    ports: list[PortMapping] = Field(default_factory=list)
    depends_on: list[str] = Field(default_factory=list)


class DockerDiagnosticFinding(BaseModel):
    """Evidence-backed Docker or Compose diagnostic finding."""

    model_config = ConfigDict(extra="forbid")

    incident_id: str | None = None
    target: str
    target_type: str
    category: str
    title: str
    problem_description: str
    evidence: list[str] = Field(default_factory=list)
    possible_root_cause: str
    confidence: str
    severity: str
    recommended_investigation: list[str] = Field(default_factory=list)
    proposed_correction: str
