import logging
from functools import partial
from pathlib import Path

from celery import shared_task
from django.conf import settings
from django.utils import timezone

from .ai_client import remediate_finding_guidance, triage_findings_batch
from .code_scanner import scan_github_repo, scan_zip_file
from .models import Finding, Scan
from .redactor import redact_snippet, redact_text
from .scoring import compute_readiness_score, summarize_findings
from .url_scanner import scan_live_url

logger = logging.getLogger(__name__)

_SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
MAX_AUTO_REMEDIATIONS_USER = 15
MAX_AUTO_REMEDIATIONS_GUEST = 1


def _report_stage(scan: Scan, stage: str) -> None:
    scan.progress_stage = stage
    scan.save(update_fields=["progress_stage", "updated_at"])


def _enrich_with_ai(raw_findings: list[dict], *, is_guest: bool, scan: Scan | None = None) -> list[dict]:
    """Run ML false-positive triage and RAG-grounded remediation safely (fails open)."""
    if not raw_findings:
        return raw_findings

    # 1. Batch ML triage
    if scan is not None:
        scan.progress_stage = "Triage"
        scan.summary_json = {**(scan.summary_json or {}), "preliminary_count": len(raw_findings)}
        scan.save(update_fields=["progress_stage", "summary_json", "updated_at"])

    triage_input = [
        {
            "id": idx,
            "source": item.get("source", "SAST"),
            "title": redact_text(str(item.get("title", ""))),
            "severity": item.get("severity", "MEDIUM"),
            "cwe_id": str(item.get("cwe_id", "")),
            "file_path": str(item.get("file_path", "")),
            "line_number": item.get("line_number"),
            "redacted_snippet": redact_snippet(item.get("redacted_snippet", "")),
        }
        for idx, item in enumerate(raw_findings)
    ]
    triage_results = triage_findings_batch(triage_input)
    by_idx = {r.get("id"): r for r in triage_results if isinstance(r, dict)}
    for idx, item in enumerate(raw_findings):
        res = by_idx.get(idx)
        if res:
            item["ml_true_positive_prob"] = res.get("ml_true_positive_prob")
            item["is_suppressed_fp"] = bool(res.get("is_suppressed_fp", False))

    # 2. RAG-grounded remediation guidance (capped: 1 preview for guests, top 15 for logged-in)
    if scan is not None:
        scan.progress_stage = "Generating Fixes"
        scan.save(update_fields=["progress_stage", "updated_at"])

    limit = MAX_AUTO_REMEDIATIONS_GUEST if is_guest else MAX_AUTO_REMEDIATIONS_USER
    eligible = [
        (idx, item)
        for idx, item in enumerate(raw_findings)
        if not item.get("is_suppressed_fp", False)
    ]
    eligible.sort(key=lambda pair: _SEV_ORDER.get(str(pair[1].get("severity", "MEDIUM")).upper(), 5))

    for _idx, item in eligible[:limit]:
        guidance = remediate_finding_guidance(
            {
                "title": redact_text(str(item.get("title", ""))),
                "source": item.get("source", "SAST"),
                "severity": item.get("severity", "MEDIUM"),
                "owasp_category": str(item.get("owasp_category", "")),
                "cwe_id": str(item.get("cwe_id", "")),
                "file_path": str(item.get("file_path", "")),
                "line_number": item.get("line_number"),
                "redacted_snippet": redact_snippet(item.get("redacted_snippet", "")),
                "plain_english_summary": redact_text(str(item.get("plain_english_summary", ""))),
            }
        )
        if guidance:
            item["plain_english_summary"] = redact_text(
                str(guidance.get("plain_english_summary") or item.get("plain_english_summary", ""))
            )
            item["recommended_ai_tool"] = str(guidance.get("recommended_ai_tool", ""))[:120]
            item["target_file_hint"] = str(guidance.get("target_file_hint", ""))[:500]
            item["safe_fix_prompt"] = redact_text(str(guidance.get("safe_fix_prompt", "")))
            item["unified_diff"] = redact_text(str(guidance.get("unified_diff", "")))

    return raw_findings


def _persist_findings_and_score(
    scan: Scan,
    raw_findings: list[dict],
    extra_summary: dict,
    *,
    run_ai_enrichment: bool = False,
) -> Scan:
    """Persist globally redacted findings (optionally AI-enriched) and compute 0-100 score."""
    if run_ai_enrichment and raw_findings:
        raw_findings = _enrich_with_ai(raw_findings, is_guest=scan.is_guest, scan=scan)

    finding_objs = [
        Finding(
            scan=scan,
            source=item.get("source", Finding.Source.SAST),
            rule_id=str(item.get("rule_id", ""))[:160],
            title=redact_text(str(item.get("title", "Security Finding")))[:255],
            severity=item.get("severity", Finding.Severity.MEDIUM),
            owasp_category=str(item.get("owasp_category", ""))[:120],
            cwe_id=str(item.get("cwe_id", ""))[:32],
            file_path=str(item.get("file_path", ""))[:500],
            line_number=item.get("line_number"),
            redacted_snippet=redact_snippet(item.get("redacted_snippet", "")),
            ml_true_positive_prob=item.get("ml_true_positive_prob"),
            is_suppressed_fp=bool(item.get("is_suppressed_fp", False)),
            plain_english_summary=redact_text(item.get("plain_english_summary", "")),
            recommended_ai_tool=str(item.get("recommended_ai_tool", ""))[:120],
            target_file_hint=str(item.get("target_file_hint", ""))[:500],
            safe_fix_prompt=redact_text(item.get("safe_fix_prompt", "")),
            unified_diff=redact_text(item.get("unified_diff", "")),
            status=item.get("status", Finding.Status.OPEN),
        )
        for item in raw_findings
    ]
    if finding_objs:
        Finding.objects.bulk_create(finding_objs)

    score = compute_readiness_score(raw_findings)
    summary = dict(scan.summary_json or {})
    summary.pop("preliminary_count", None)
    summary.update(summarize_findings(raw_findings))
    summary.update(extra_summary)

    scan.readiness_score = score
    scan.summary_json = summary
    scan.status = Scan.Status.COMPLETED
    scan.progress_stage = "Completed"
    scan.save(update_fields=["readiness_score", "summary_json", "status", "progress_stage", "updated_at"])
    return scan


@shared_task(name="apps.scans.tasks.purge_expired_guest_scans")
def purge_expired_guest_scans() -> int:
    """Delete expired unclaimed guest scans (cascading to findings and chat rows)."""
    now = timezone.now()
    qs = Scan.objects.filter(user__isnull=True, expires_at__lte=now)
    deleted_count, _details = qs.delete()
    if deleted_count:
        logger.info("Purged %d expired guest scan records at %s", deleted_count, now.isoformat())
    return deleted_count


@shared_task(name="apps.scans.tasks.run_url_scan_task")
def run_url_scan_task(scan_id: str) -> dict:
    """Execute a Live URL Posture Audit + ML triage + OWASP RAG remediation."""
    try:
        scan = Scan.objects.get(pk=scan_id)
    except Scan.DoesNotExist:
        logger.warning("run_url_scan_task skipped: scan %s not found", scan_id)
        return {"scan_id": str(scan_id), "status": "MISSING"}
    scan.status = Scan.Status.RUNNING
    scan.progress_stage = "Connect"
    scan.save(update_fields=["status", "progress_stage", "updated_at"])

    audit = scan_live_url(scan.target_url, on_stage=partial(_report_stage, scan))
    if audit.error:
        scan.status = Scan.Status.FAILED
        scan.progress_stage = "Failed"
        scan.summary_json = {**(scan.summary_json or {}), "error": audit.error, "checks_run": audit.checks_run}
        scan.save(update_fields=["status", "progress_stage", "summary_json", "updated_at"])
        return {"scan_id": str(scan.id), "status": "FAILED", "error": audit.error}

    _persist_findings_and_score(
        scan,
        audit.findings,
        {"checks_run": audit.checks_run},
        run_ai_enrichment=True,
    )
    return {
        "scan_id": str(scan.id),
        "status": "COMPLETED",
        "readiness_score": scan.readiness_score,
        "findings_count": len(audit.findings),
    }


@shared_task(name="apps.scans.tasks.run_code_scan_task")
def run_code_scan_task(scan_id: str, zip_path: str | None = None) -> dict:
    """Execute an ephemeral --network none code scan + ML triage + OWASP RAG remediation."""
    try:
        scan = Scan.objects.get(pk=scan_id)
    except Scan.DoesNotExist:
        logger.warning("run_code_scan_task skipped: scan %s not found", scan_id)
        if zip_path:
            Path(zip_path).unlink(missing_ok=True)
        return {"scan_id": str(scan_id), "status": "MISSING"}
    scan.status = Scan.Status.RUNNING
    scan.progress_stage = "Prepare"
    scan.readiness_score = None
    scan.save(update_fields=["status", "progress_stage", "readiness_score", "updated_at"])

    max_mb = settings.GUEST_MAX_REPO_MB if scan.is_guest else settings.USER_MAX_REPO_MB
    if zip_path:
        audit = scan_zip_file(Path(zip_path), max_mb=max_mb, delete_zip=True, on_stage=partial(_report_stage, scan))
    else:
        audit = scan_github_repo(scan.target_url, max_mb=max_mb, on_stage=partial(_report_stage, scan))

    if audit.error or audit.sandbox_status != "completed":
        audit.error = audit.error or "Incomplete sandbox scan."
        scan.status = Scan.Status.FAILED
        scan.progress_stage = "Failed"
        scan.summary_json = {
            **(scan.summary_json or {}),
            "error": audit.error,
            "sandbox_status": audit.sandbox_status,
            "temp_cleaned": audit.temp_cleaned,
        }
        scan.save(update_fields=["status", "progress_stage", "summary_json", "updated_at"])
        return {"scan_id": str(scan.id), "status": "FAILED", "error": audit.error}

    _persist_findings_and_score(
        scan,
        audit.findings,
        {
            "sandbox_status": audit.sandbox_status,
            "temp_cleaned": audit.temp_cleaned,
            "dependencies": audit.dependencies,
            "no_package_sources": audit.no_package_sources,
        },
        run_ai_enrichment=True,
    )
    return {
        "scan_id": str(scan.id),
        "status": "COMPLETED",
        "readiness_score": scan.readiness_score,
        "findings_count": len(audit.findings),
    }
