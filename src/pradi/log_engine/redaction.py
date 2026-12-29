"""Best-effort secret detection and redaction for untrusted log data.

Important limitation:
Regex-based redaction reduces accidental secret exposure, but cannot guarantee
that every secret or custom credential format is caught. Users should still
review outputs before sharing externally.
"""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class RedactionRule:
    """Single compiled regex rule replacing sensitive spans with a marker."""

    name: str
    pattern: re.Pattern[str]
    replacement: str


REDACTION_RULES: tuple[RedactionRule, ...] = (
    # PEM private key blocks (inline or single-line representations)
    RedactionRule(
        name="private_key_block",
        pattern=re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
            re.DOTALL,
        ),
        replacement="[REDACTED:PRIVATE_KEY]",
    ),
    RedactionRule(
        name="private_key_header",
        pattern=re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
        replacement="[REDACTED:PRIVATE_KEY_HEADER]",
    ),
    # Authorization headers (Bearer / Basic / Token)
    RedactionRule(
        name="authorization_header",
        pattern=re.compile(
            r"(?i)(authorization\s*[:=]\s*(?:bearer|basic|token|digest)\s+)([^\s\"',;]+)"
        ),
        replacement=r"\1[REDACTED:AUTH_HEADER]",
    ),
    # Bare Bearer tokens
    RedactionRule(
        name="bearer_token",
        pattern=re.compile(r"(?i)(bearer\s+)([A-Za-z0-9\-._~+/]{12,}=*)"),
        replacement=r"\1[REDACTED:TOKEN]",
    ),
    # Connection strings with embedded password (scheme://user:password@host)
    RedactionRule(
        name="connection_string_password",
        pattern=re.compile(
            r"(?i)((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|mssql)"
            r"://[^:/\s@]*:)([^@\s\"']+)@"
        ),
        replacement=r"\1[REDACTED:PASSWORD]@",
    ),
    # Well-known API key prefixes
    RedactionRule(
        name="known_api_key_prefix",
        pattern=re.compile(
            r"\b(?:sk-[A-Za-z0-9_\-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|"
            r"AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z\-_]{20,}|xox[baprs]-[A-Za-z0-9\-]{16,})\b"
        ),
        replacement="[REDACTED:API_KEY]",
    ),
    # Key/value secrets in query strings, JSON, YAML, or plain text logs
    RedactionRule(
        name="json_secret_value",
        pattern=re.compile(
            r'(?i)("(?:password|passwd|pwd|secret|client_secret|api_key|apikey|'
            r'access_token|refresh_token|auth_token|token|private_key|db_password)"'
            r'\s*:\s*")([^"]+)(")'
        ),
        replacement=r"\1[REDACTED:SECRET]\3",
    ),
    RedactionRule(
        name="kv_secret_value",
        pattern=re.compile(
            r"(?i)(\b(?:password|passwd|pwd|secret|client_secret|api_key|apikey|"
            r"access_token|refresh_token|auth_token|db_password|token)\s*[:=]\s*)"
            r"(['\"]?)([^\s'\",;&}]+)\2"
        ),
        replacement=r"\1\2[REDACTED:SECRET]\2",
    ),
)

_ALREADY_REDACTED = "[REDACTED:"


def redact_text(text: str) -> tuple[str, int]:
    """Redact matching secrets from a single string and return (text, count)."""
    if not text:
        return text, 0

    redacted = text
    total_hits = 0
    for rule in REDACTION_RULES:

        def _replace(match: re.Match[str], repl: str = rule.replacement) -> str:
            nonlocal total_hits
            matched = match.group(0)
            # Avoid double-counting text that was already redacted by an earlier rule.
            if _ALREADY_REDACTED in matched:
                return matched
            total_hits += 1
            return match.expand(repl)

        redacted = rule.pattern.sub(_replace, redacted)

    return redacted, total_hits


def redact_lines(lines: list[str], *, enabled: bool = True) -> tuple[list[str], int]:
    """Redact secrets across a list of log lines, preserving line count."""
    if not enabled or not lines:
        return list(lines), 0

    out: list[str] = []
    total = 0
    in_pem_block = False

    for line in lines:
        if in_pem_block:
            if "-----END " in line and "PRIVATE KEY-----" in line:
                in_pem_block = False
                out.append("[REDACTED:PRIVATE_KEY_END]")
            else:
                out.append("[REDACTED:PRIVATE_KEY_BODY]")
            total += 1
            continue

        if "-----BEGIN " in line and "PRIVATE KEY-----" in line:
            if "-----END " in line and "PRIVATE KEY-----" in line:
                cleaned, hits = redact_text(line)
                out.append(cleaned)
                total += hits
            else:
                in_pem_block = True
                out.append("[REDACTED:PRIVATE_KEY_START]")
                total += 1
            continue

        cleaned, hits = redact_text(line)
        out.append(cleaned)
        total += hits

    return out, total
