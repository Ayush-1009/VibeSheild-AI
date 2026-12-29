"""Internal HTTP client calling FastAPI ai_service using X-Internal-Service-Key."""

from __future__ import annotations

import logging

import httpx
from django.conf import settings

logger = logging.getLogger(__name__)


def _headers() -> dict[str, str]:
    return {
        "X-Internal-Service-Key": settings.INTERNAL_SERVICE_KEY,
        "Content-Type": "application/json",
    }


def triage_findings_batch(findings: list[dict], suppress_threshold: float = 0.30) -> list[dict]:
    """Score raw findings via FastAPI ML triage; fails open safely if service unavailable."""
    if not findings or not settings.INTERNAL_SERVICE_KEY:
        return []
    url = f"{settings.AI_SERVICE_URL.rstrip('/')}/api/triage/batch"
    try:
        with httpx.Client(timeout=20.0) as client:
            resp = client.post(
                url,
                headers=_headers(),
                json={"findings": findings, "suppress_threshold": suppress_threshold},
            )
            if resp.status_code == 200:
                return resp.json().get("results", [])
            logger.warning("AI triage returned HTTP %s", resp.status_code)
    except httpx.HTTPError as exc:
        logger.warning("AI triage unavailable: %s", exc)
    return []


def remediate_finding_guidance(finding_payload: dict) -> dict | None:
    """Request RAG-grounded remediation summary, Safe Fix Prompt, and diff."""
    if not settings.INTERNAL_SERVICE_KEY:
        return None
    url = f"{settings.AI_SERVICE_URL.rstrip('/')}/api/remediate/finding"
    try:
        with httpx.Client(timeout=60.0) as client:
            resp = client.post(url, headers=_headers(), json=finding_payload)
            if resp.status_code == 200:
                return resp.json()
            logger.warning("AI remediate returned HTTP %s", resp.status_code)
    except httpx.HTTPError as exc:
        logger.warning("AI remediate unavailable: %s", exc)
    return None
