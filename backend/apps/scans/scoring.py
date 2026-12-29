"""Deterministic 0-100 Launch-Readiness Score calculation."""

from __future__ import annotations

from typing import Iterable, Mapping

SEVERITY_PENALTIES: dict[str, int] = {
    "CRITICAL": 22,
    "HIGH": 12,
    "MEDIUM": 6,
    "LOW": 2,
    "INFO": 0,
}

# Cap total penalty per severity tier so a single noisy rule doesn't dominate unfairly.
SEVERITY_CAPS: dict[str, int] = {
    "CRITICAL": 66,
    "HIGH": 48,
    "MEDIUM": 24,
    "LOW": 10,
    "INFO": 0,
}


def compute_readiness_score(findings: Iterable[Mapping[str, object]]) -> int:
    """Compute a 0-100 score ignoring suppressed false positives and verified fixes."""
    accrued: dict[str, int] = {sev: 0 for sev in SEVERITY_PENALTIES}

    for item in findings:
        status = str(item.get("status", "OPEN")).upper()
        if status in {"VERIFIED_FIXED", "FALSE_POSITIVE"}:
            continue
        if bool(item.get("is_suppressed_fp", False)):
            continue
        sev = str(item.get("severity", "MEDIUM")).upper()
        if sev not in SEVERITY_PENALTIES:
            sev = "MEDIUM"
        accrued[sev] = min(
            SEVERITY_CAPS[sev],
            accrued[sev] + SEVERITY_PENALTIES[sev],
        )

    total_penalty = sum(accrued.values())
    return max(0, min(100, 100 - total_penalty))


def summarize_findings(findings: Iterable[Mapping[str, object]]) -> dict[str, object]:
    """Return severity and source counts for UI charts and summary_json."""
    by_severity = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    by_source = {"URL": 0, "SAST": 0, "SECRET": 0, "DEP": 0, "SLOPSQUAT": 0}
    open_count = 0
    fixed_count = 0
    suppressed_count = 0

    for item in findings:
        status = str(item.get("status", "OPEN")).upper()
        if bool(item.get("is_suppressed_fp", False)):
            suppressed_count += 1
            continue
        if status == "VERIFIED_FIXED":
            fixed_count += 1
            continue
        if status == "FALSE_POSITIVE":
            suppressed_count += 1
            continue
        open_count += 1
        sev = str(item.get("severity", "MEDIUM")).upper()
        src = str(item.get("source", "SAST")).upper()
        if sev in by_severity:
            by_severity[sev] += 1
        if src in by_source:
            by_source[src] += 1

    return {
        "open_count": open_count,
        "fixed_count": fixed_count,
        "suppressed_count": suppressed_count,
        "by_severity": by_severity,
        "by_source": by_source,
    }
