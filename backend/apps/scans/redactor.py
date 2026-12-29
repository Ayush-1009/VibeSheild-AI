"""Centralized secret redaction utilities — never persist or send raw credentials."""

from __future__ import annotations

import re
from typing import Pattern

# Ordered from most specific (multi-line private keys, prefixed tokens) to generic.
_REDACTION_PATTERNS: list[tuple[Pattern[str], str]] = [
    (
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
            re.MULTILINE,
        ),
        "-----BEGIN PRIVATE KEY-----\n****REDACTED****\n-----END PRIVATE KEY-----",
    ),
    # Stripe secret/restricted keys
    (re.compile(r"\b(sk_live_|sk_test_|rk_live_|rk_test_)[A-Za-z0-9]{12,}\b"), r"\1****"),
    # OpenAI / Anthropic style keys
    (re.compile(r"\b(sk-(?:proj-|ant-)?)[A-Za-z0-9_-]{16,}\b"), r"\1****"),
    # Google / Gemini API keys
    (re.compile(r"\b(AIza)[0-9A-Za-z_-]{20,}\b"), r"\1****"),
    # GitHub tokens
    (re.compile(r"\b(ghp_|gho_|ghu_|ghs_|ghr_|github_pat_)[A-Za-z0-9_]{16,}\b"), r"\1****"),
    # AWS access keys
    (re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"), r"\1****"),
    # Slack tokens
    (re.compile(r"\b(xox[baprs]-)[A-Za-z0-9-]{10,}\b"), r"\1****"),
    # Bearer tokens & JWTs
    (re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9\-._~+/]+=*"), r"\1****"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), "eyJ****.****.****"),
    # Database URLs with embedded passwords (postgres://user:pass@host)
    (
        re.compile(r"(?i)\b((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^:\s/@]+:)([^@\s/]+)(@)"),
        r"\1****\3",
    ),
    # Generic high-signal assignments (quoted: api_key="...", secret_key='...', etc.)
    (
        re.compile(
            r"(?i)\b((?:api[_-]?key|secret[_-]?key|service[_-]?role[_-]?key|client[_-]?secret|access[_-]?token|auth[_-]?token|db[_-]?password|password)"
            r"""\s*[:=]\s*['"])([^'"]{8,})(['"])"""
        ),
        r"\1****\3",
    ),
    # Unquoted .env-style secret assignments (e.g. DATABASE_PASSWORD=mySecret123)
    (
        re.compile(
            r"(?im)^(\s*(?:export\s+)?[A-Z0-9_]*(?:API_KEY|SECRET_KEY|SECRET|PASSWORD|PASSWD|ACCESS_TOKEN|AUTH_TOKEN|PRIVATE_KEY|SERVICE_ROLE_KEY)[A-Z0-9_]*\s*=\s*)(?!\*{4}|['\"])([^\s#]{6,})"
        ),
        r"\1****",
    ),
]


def redact_text(value: str | None) -> str:
    """Mask known secret formats while preserving non-sensitive prefixes (e.g. sk_live_****)."""
    if not value:
        return ""
    masked = str(value)
    for pattern, replacement in _REDACTION_PATTERNS:
        masked = pattern.sub(replacement, masked)
    return masked


def redact_snippet(value: str | None, max_len: int = 800) -> str:
    """Redact secrets and truncate long code snippets safely."""
    redacted = redact_text(value).strip()
    if len(redacted) <= max_len:
        return redacted
    return redacted[: max_len - 16] + "\n... [truncated]"
