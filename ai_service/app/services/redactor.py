"""Centralized secret redaction for AI prompts, RAG inputs, and streamed chat outputs."""

from __future__ import annotations

import re
from typing import Pattern

_REDACTION_PATTERNS: list[tuple[Pattern[str], str]] = [
    (
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
            re.MULTILINE,
        ),
        "-----BEGIN PRIVATE KEY-----\n****REDACTED****\n-----END PRIVATE KEY-----",
    ),
    (re.compile(r"\b(sk_live_|sk_test_|rk_live_|rk_test_)[A-Za-z0-9]{12,}\b"), r"\1****"),
    (re.compile(r"\b(sk-(?:proj-|ant-)?)[A-Za-z0-9_-]{16,}\b"), r"\1****"),
    (re.compile(r"\b(AIza)[0-9A-Za-z_-]{20,}\b"), r"\1****"),
    (re.compile(r"\b(ghp_|gho_|ghu_|ghs_|ghr_|github_pat_)[A-Za-z0-9_]{16,}\b"), r"\1****"),
    (re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"), r"\1****"),
    (re.compile(r"\b(xox[baprs]-)[A-Za-z0-9-]{10,}\b"), r"\1****"),
    (re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9\-._~+/]+=*"), r"\1****"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), "eyJ****.****.****"),
    (
        re.compile(r"(?i)\b((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^:\s/@]+:)([^@\s/]+)(@)"),
        r"\1****\3",
    ),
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
    if not value:
        return ""
    masked = str(value)
    for pattern, replacement in _REDACTION_PATTERNS:
        masked = pattern.sub(replacement, masked)
    return masked
