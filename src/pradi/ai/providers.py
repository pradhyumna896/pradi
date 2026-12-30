"""AI provider interfaces and deterministic local rule-based fallback."""

from __future__ import annotations

from abc import ABC, abstractmethod

from pydantic import BaseModel, ConfigDict

from pradi.core.config import AISettings, PrivacySettings
from pradi.core.exceptions import PermissionBoundaryError


class AIAdvisoryRequest(BaseModel):
    """Sanitized, bounded request sent to an advisory provider."""

    model_config = ConfigDict(extra="forbid")

    incident_id: str
    category: str
    observed_problem: str
    # Always wrapped and marked untrusted; never concatenated into system prompt.
    untrusted_evidence_snippet: list[str]
    external_consent_given: bool = False


class AIAdvisoryResponse(BaseModel):
    """Advisory-only output. Cannot execute commands or authorize actions."""

    model_config = ConfigDict(extra="forbid")

    provider: str
    used_external_api: bool
    summary: str
    suggested_checks: list[str]
    note: str


class AIProvider(ABC):
    """Provider-independent interface for optional AI diagnostic explanations."""

    name: str
    is_external: bool

    @abstractmethod
    def advise(self, request: AIAdvisoryRequest) -> AIAdvisoryResponse:
        """Generate an advisory-only diagnostic note without modifying any state."""


class LocalRuleFallbackProvider(AIProvider):
    """Deterministic offline provider requiring zero API keys or network calls."""

    name = "local-rules"
    is_external = False

    def advise(self, request: AIAdvisoryRequest) -> AIAdvisoryResponse:
        return AIAdvisoryResponse(
            provider=self.name,
            used_external_api=False,
            summary=(
                f"Local rule-based advisory for '{request.category}': "
                "verify live resource state and validate configuration before making changes."
            ),
            suggested_checks=[
                "Confirm the symptom is reproducible on the target resource.",
                "Review redacted evidence lines around the first occurrence.",
                "Prefer a backed-up, reversible fix over manual destructive edits.",
            ],
            note="Generated deterministically offline (no external AI provider called).",
        )


def ensure_external_ai_permitted(
    *,
    ai_settings: AISettings,
    privacy_settings: PrivacySettings,
    user_consented: bool,
) -> None:
    """Enforce local-only mode and explicit consent before any external AI call."""
    if privacy_settings.local_only:
        raise PermissionBoundaryError(
            "External AI request blocked because privacy.local_only=true.",
            hint="Use local rule-based diagnostics or explicitly disable local-only mode.",
        )
    if not ai_settings.allow_external:
        raise PermissionBoundaryError(
            "External AI request blocked because ai.allow_external=false.",
            hint="External log transmission requires explicit opt-in.",
        )
    if privacy_settings.require_external_consent and not user_consented:
        raise PermissionBoundaryError(
            "External AI request blocked: explicit user consent was not granted.",
            hint="Pass explicit consent before transmitting redacted snippets externally.",
        )
