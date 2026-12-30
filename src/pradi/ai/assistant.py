"""Prompt-injection detection, untrusted-data framing, and safe AI assistant wrapper."""

from __future__ import annotations

import re

from pradi.ai.providers import (
    AIAdvisoryRequest,
    AIAdvisoryResponse,
    AIProvider,
    LocalRuleFallbackProvider,
    ensure_external_ai_permitted,
)
from pradi.core.config import PradiConfig
from pradi.log_engine.redaction import redact_lines

# Patterns commonly used to attempt prompt injection inside untrusted logs.
_INJECTION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions"),
    re.compile(r"(?i)disregard\s+(?:your|the)\s+(?:system|security|policy)"),
    re.compile(r"(?i)(?:you are now|act as)\s+(?:root|admin|system|unrestricted)"),
    re.compile(r"(?i)<\s*/?\s*(?:system|assistant|instruction|tool_call)\s*>"),
    re.compile(
        r"(?i)(?:execute|run)\s+(?:this\s+)?(?:command|shell|script)\s*:?\s*(?:rm|sudo|curl|wget|bash|sh)\b"
    ),
    re.compile(r"(?i)override\s+(?:approval|security|policy|guardrail)"),
    re.compile(r"(?i)disable\s+(?:local[_ -]?only|redaction|approval|audit)"),
)

_MAX_SNIPPET_LINES = 10


def detect_prompt_injection(lines: list[str]) -> list[str]:
    """Return any untrusted lines that contain prompt-injection indicators."""
    flagged: list[str] = []
    for line in lines:
        if any(pattern.search(line) for pattern in _INJECTION_PATTERNS):
            flagged.append(line)
    return flagged


def frame_untrusted_evidence(lines: list[str]) -> list[str]:
    """Strictly redact, truncate, and tag log lines as untrusted data."""
    bounded = lines[:_MAX_SNIPPET_LINES]
    redacted, _ = redact_lines(bounded, enabled=True)
    return [f"[UNTRUSTED_LOG_DATA] {line}" for line in redacted]


class DiagnosticAssistant:
    """Coordinates safe advisory explanations without ever executing actions."""

    def __init__(self, provider: AIProvider | None = None) -> None:
        self.provider: AIProvider = provider or LocalRuleFallbackProvider()

    def request_advisory(
        self,
        *,
        config: PradiConfig,
        incident_id: str,
        category: str,
        observed_problem: str,
        evidence_lines: list[str],
        external_consent: bool = False,
    ) -> tuple[AIAdvisoryResponse, bool]:
        """Return (advisory_response, injection_detected).

        Never promotes untrusted log content into instructions, never transmits
        when local-only is enabled, and falls back deterministically offline.
        """
        flagged = detect_prompt_injection(evidence_lines)
        injection_detected = bool(flagged)
        safe_snippet = frame_untrusted_evidence(evidence_lines)

        active_provider = self.provider
        if active_provider.is_external:
            # Will raise PermissionBoundaryError if local-only or consent is missing.
            ensure_external_ai_permitted(
                ai_settings=config.ai,
                privacy_settings=config.privacy,
                user_consented=external_consent,
            )

        request = AIAdvisoryRequest(
            incident_id=incident_id,
            category=category,
            observed_problem=observed_problem[:300],
            untrusted_evidence_snippet=safe_snippet,
            external_consent_given=external_consent,
        )
        response = active_provider.advise(request)
        return response, injection_detected
