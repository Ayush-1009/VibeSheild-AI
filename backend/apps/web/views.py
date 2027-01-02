import json
import math
import tempfile
from pathlib import Path
from urllib.parse import urlparse

import httpx
from asgiref.sync import sync_to_async
from django.conf import settings
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import ValidationError
from django.core.validators import URLValidator
from django.db import IntegrityError, transaction
from django.http import HttpResponseNotAllowed, JsonResponse, StreamingHttpResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.http import require_GET, require_http_methods
from django_ratelimit.decorators import ratelimit

from apps.accounts.services import (
    collect_guest_session_keys,
    get_or_create_guest_session_key,
)
from apps.projects.models import Project
from apps.projects.verification_service import verify_project_domain
from apps.scans.finding_quality import (
    MISSING_EVIDENCE_FALLBACK_NOTE,
    cluster_findings,
    format_finding_title,
    get_plain_english_impact,
    is_placeholder_evidence,
    recommend_best_tool,
    report_action,
)
from apps.scans.models import Finding, FindingFeedback, RemediationChat, Scan
from apps.scans.redactor import redact_snippet, redact_text
from apps.scans.scoring import SEVERITY_CAPS, SEVERITY_PENALTIES, compute_readiness_score, summarize_findings
from apps.scans.tasks import run_code_scan_task, run_url_scan_task


import re

_GITHUB_SEGMENT_RE = re.compile(r"^[A-Za-z0-9_.-]+$")


def normalize_public_github_url(raw_url: str) -> str | None:
    """Strictly normalize a public GitHub URL to https://github.com/<owner>/<repo>."""
    if not raw_url:
        return None
    parsed = urlparse(raw_url.strip())
    if parsed.scheme.lower() not in {"http", "https"}:
        return None
    if parsed.netloc.lower() not in {"github.com", "www.github.com"}:
        return None
    if parsed.query or parsed.fragment or parsed.username or parsed.password:
        return None
    parts = [p for p in parsed.path.split("/") if p]
    if len(parts) != 2:
        return None
    owner, repo = parts[0], parts[1]
    if repo.endswith(".git"):
        repo = repo[:-4]
    if not owner or not repo or owner in {".", ".."} or repo in {".", ".."}:
        return None
    if not _GITHUB_SEGMENT_RE.match(owner) or not _GITHUB_SEGMENT_RE.match(repo):
        return None
    return f"https://github.com/{owner}/{repo}"


def _parse_json_body(request) -> dict:
    if request.content_type and "application/json" in request.content_type:
        try:
            data = json.loads(request.body.decode("utf-8") or "{}")
            return data if isinstance(data, dict) else {}
        except (ValueError, UnicodeDecodeError):
            return {}
    return dict(request.POST.items())


def _load_real_ml_metrics() -> list[dict]:
    """Load real metrics from ml/reports/model_metrics.json (zero fabrication)."""
    candidates = [
        settings.BASE_DIR.parent / "ml" / "reports" / "model_metrics.json",
        Path("/ml/reports/model_metrics.json"),
    ]
    labels = {
        "cvefixes_triage": ("False-Positive Triage", "CVEfixes"),
        "creddata_secrets": ("Secret Leak Classifier", "Samsung CredData"),
        "slopsquatting": ("Slopsquatting Detector", "0pstech + Trend Micro"),
    }
    for path in candidates:
        if path.exists():
            try:
                raw = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            cards = []
            for key, (title, dataset_label) in labels.items():
                entry = raw.get(key)
                if not isinstance(entry, dict):
                    continue
                tm = entry.get("test_metrics") or {}
                cards.append(
                    {
                        "key": key,
                        "title": title,
                        "dataset": dataset_label,
                        "rows_cleaned": entry.get("rows_cleaned"),
                        "model_name": str(entry.get("winning_model", "")).replace("_", " ").title(),
                        "f1_pct": round(float(tm.get("f1_score", 0.0)) * 100, 1),
                        "roc_auc": tm.get("roc_auc"),
                        "fp_reduction_pct": tm.get("false_positive_reduction_pct"),
                    }
                )
            if cards:
                return cards
    return []


@require_GET
def home_view(request):
    return render(
        request,
        "web/home.html",
        {
            "ml_metrics": _load_real_ml_metrics(),
            "guest_rate_limit": settings.GUEST_RATE_LIMIT,
            "guest_max_mb": settings.GUEST_MAX_REPO_MB,
        },
    )


@login_required
@require_GET
def dashboard_view(request):
    projects_qs = Project.objects.filter(user=request.user).order_by("-updated_at")
    project_cards = []
    for project in projects_qs:
        scans_for_proj = list(
            Scan.objects.filter(project=project, user=request.user).order_by("-created_at")[:8]
        )
        completed = [s for s in scans_for_proj if s.status == Scan.Status.COMPLETED and s.readiness_score is not None]
        latest_scan = scans_for_proj[0] if scans_for_proj else None
        latest_score = completed[0].readiness_score if completed else None
        history = list(reversed(completed[:6]))
        flat = len({scan.readiness_score for scan in history}) == 1
        spark_points = []
        for i, scan in enumerate(history):
            score = scan.readiness_score
            # Keep even 0 and 100 clear of the edges and center constant histories.
            spark_points.append({
                "x": 72 if len(history) == 1 else 12 + round(120 * i / (len(history) - 1)),
                "y": 20 if flat else 31 - round(22 * score / 100),
                "score": score,
                "time": scan.created_at,
                "change": score - history[i - 1].readiness_score if i else None,
            })
        project_cards.append(
            {
                "project": project,
                "latest_scan": latest_scan,
                "latest_score": latest_score,
                "scan_count": len(scans_for_proj),
                "spark_points": spark_points,
            }
        )

    scans = list(Scan.objects.filter(user=request.user).select_related("project")[:15])
    for s in scans:
        s.suggested_project_name = _suggest_project_name(s)  # type: ignore[attr-defined]
    unlinked_scans = [s for s in scans if s.project_id is None]
    transferred_count = request.session.pop("vibeshield_transferred_count", 0)
    return render(
        request,
        "web/dashboard.html",
        {
            "project_cards": project_cards,
            "projects": projects_qs,
            "scans": scans,
            "unlinked_scans": unlinked_scans,
            "transferred_count": transferred_count,
            "user_max_mb": settings.USER_MAX_REPO_MB,
        },
    )


def _suggest_project_name(scan: Scan) -> str:
    """Derive a clean, editable default project name from a scan target."""
    if scan.target_url:
        parsed = urlparse(scan.target_url)
        if scan.scan_type == Scan.ScanType.GITHUB:
            parts = [p for p in parsed.path.split("/") if p]
            if len(parts) >= 2:
                raw = parts[1].removesuffix(".git")
                cleaned = re.sub(r"[-_]+", " ", raw).strip()
                return cleaned.title()[:160]
        if parsed.hostname:
            return parsed.hostname.removeprefix("www.")[:160]
    return "My Uploaded Project"


@login_required
@require_http_methods(["POST"])
def project_delete_view(request, pk: int):
    """Delete a project (and its associated scans) owned strictly by request.user."""
    project = get_object_or_404(Project, pk=pk, user=request.user)
    name = project.name
    project.delete()
    messages.success(request, f"Project '{name}' and its scans were deleted.")
    return redirect("dashboard")


@login_required
@require_http_methods(["POST"])
def scan_delete_view(request, pk):
    """Delete a scan — and its linked Project (all scans/findings/chats) — owned strictly by request.user."""
    scan = get_object_or_404(Scan.objects.select_related("project"), pk=pk, user=request.user)
    if scan.project is not None:
        project_name = scan.project.name
        scan.project.delete()  # Cascades to all scans, findings, feedback, and chats
        messages.success(request, f"Project '{project_name}' and all its scans were deleted.")
    else:
        scan.delete()
        messages.success(request, "Scan deleted.")
    return redirect("dashboard")


@login_required
@require_http_methods(["POST"])
def scan_save_as_project_view(request, pk):
    """Link an existing unlinked/transferred guest scan into a new named Project (no re-scan)."""
    scan = get_object_or_404(Scan, pk=pk, user=request.user)
    next_target = str(request.POST.get("next", "dashboard")).strip().lower()
    redirect_to = redirect("scan_detail", pk=scan.id) if next_target == "scan" else redirect("dashboard")

    if scan.project_id is not None:
        messages.info(request, f"This scan is already linked to project '{scan.project.name}'.")
        return redirect_to

    name = str(request.POST.get("name", "")).strip()
    if not name or len(name) > 160:
        messages.error(request, "Please provide a project name (1–160 characters).")
        return redirect_to

    website_url = str(request.POST.get("website_url", "")).strip().rstrip("/")
    if not website_url and scan.scan_type == Scan.ScanType.URL:
        website_url = (scan.target_url or "").strip().rstrip("/")
    if website_url:
        if len(website_url) > 500:
            messages.error(request, "Website URL must be 500 characters or fewer.")
            return redirect_to
        try:
            URLValidator(schemes=["http", "https"])(website_url)
        except ValidationError:
            messages.error(request, "Please enter a valid http:// or https:// website URL.")
            return redirect_to

    github_repo_url = ""
    repo_source_type = Project.RepoSourceType.NONE
    if scan.scan_type == Scan.ScanType.GITHUB and scan.target_url:
        normalized = normalize_public_github_url(scan.target_url)
        if normalized:
            github_repo_url = normalized
            repo_source_type = Project.RepoSourceType.GITHUB_PUBLIC
    elif scan.scan_type == Scan.ScanType.ZIP:
        repo_source_type = Project.RepoSourceType.ZIP_UPLOAD

    try:
        with transaction.atomic():
            project = Project.objects.create(
                user=request.user,
                name=name,
                website_url=website_url,
                github_repo_url=github_repo_url,
                repo_source_type=repo_source_type,
            )
    except IntegrityError:
        messages.error(request, "You already have a project registered with this website URL.")
        return redirect_to

    scan.project = project
    scan.save(update_fields=["project", "updated_at"])
    messages.success(request, f"Saved as project '{project.name}' — no re-scan needed.")
    return redirect_to


@login_required
@require_http_methods(["POST"])
def dashboard_create_project_view(request):
    """Handle Dashboard 'New Project' modal form (Live URL, GitHub Repo, or ZIP)."""
    mode = str(request.POST.get("mode", "url")).strip().lower()
    name = str(request.POST.get("name", "")).strip()
    if not name or len(name) > 160:
        messages.error(request, "Please provide a project name (1–160 characters).")
        return redirect("dashboard")

    website_url = str(request.POST.get("website_url", "")).strip().rstrip("/") if mode == "url" else ""
    raw_github_url = str(request.POST.get("github_repo_url", "")).strip().rstrip("/") if mode == "github" else ""
    github_repo_url = ""
    repo_source_type = Project.RepoSourceType.NONE

    if mode == "url" and not website_url:
        messages.error(request, "Please enter a live http:// or https:// website URL.")
        return redirect("dashboard")
    if mode == "github" and not raw_github_url:
        messages.error(request, "Please enter a public GitHub repository URL.")
        return redirect("dashboard")

    if website_url:
        if len(website_url) > 500:
            messages.error(request, "Website URL must be 500 characters or fewer.")
            return redirect("dashboard")
        try:
            URLValidator(schemes=["http", "https"])(website_url)
        except ValidationError:
            messages.error(request, "Please enter a valid http:// or https:// website URL.")
            return redirect("dashboard")

    if raw_github_url:
        normalized = normalize_public_github_url(raw_github_url)
        if not normalized:
            messages.error(request, "Please enter a valid public GitHub URL (https://github.com/owner/repo).")
            return redirect("dashboard")
        github_repo_url = normalized
        repo_source_type = Project.RepoSourceType.GITHUB_PUBLIC

    zip_upload = request.FILES.get("archive") if mode == "zip" else None
    if mode == "zip":
        if zip_upload is None:
            messages.error(request, "Please attach a .zip archive file.")
            return redirect("dashboard")
        if zip_upload.size > settings.USER_MAX_REPO_MB * 1024 * 1024:
            messages.error(request, f"ZIP archive exceeds the {settings.USER_MAX_REPO_MB} MB limit.")
            return redirect("dashboard")
        repo_source_type = Project.RepoSourceType.ZIP_UPLOAD

    try:
        with transaction.atomic():
            project = Project.objects.create(
                user=request.user,
                name=name,
                website_url=website_url,
                github_repo_url=github_repo_url,
                repo_source_type=repo_source_type,
            )
    except IntegrityError:
        messages.error(request, "You already have a project registered with this website URL.")
        return redirect("dashboard")

    # Kick off initial scan automatically if target provided
    if mode == "zip" and zip_upload is not None:
        tmp_dir = Path(tempfile.gettempdir()) / "vibeshield_uploads"
        tmp_dir.mkdir(parents=True, exist_ok=True)
        fd, tmp_path_str = tempfile.mkstemp(prefix="vs_upload_", suffix=".zip", dir=str(tmp_dir))
        with open(fd, "wb") as dst:
            for chunk in zip_upload.chunks():
                dst.write(chunk)
        scan = Scan.objects.create(
            project=project,
            user=request.user,
            target_url="",
            scan_type=Scan.ScanType.ZIP,
            status=Scan.Status.PENDING,
            progress_stage="Queued (ZIP Upload)",
        )
        try:
            run_code_scan_task.delay(str(scan.id), zip_path=tmp_path_str)
        except Exception:
            Path(tmp_path_str).unlink(missing_ok=True)
            scan.status = Scan.Status.FAILED
            scan.progress_stage = "Failed"
            scan.summary_json = {"error": "Background scan worker was unavailable to queue this upload."}
            scan.save(update_fields=["status", "progress_stage", "summary_json", "updated_at"])
            messages.warning(request, "Project created, but background worker is unavailable to start the scan right now.")
        return redirect("scan_detail", pk=scan.id)

    if mode == "github" and github_repo_url:
        scan = Scan.objects.create(
            project=project,
            user=request.user,
            target_url=github_repo_url,
            scan_type=Scan.ScanType.GITHUB,
            status=Scan.Status.PENDING,
            progress_stage="Queued",
        )
        try:
            run_code_scan_task.delay(str(scan.id))
        except Exception:
            messages.warning(request, "Project created, but background worker is unavailable to start the scan right now.")
        return redirect("scan_detail", pk=scan.id)

    if website_url:
        messages.success(request, f"Project '{project.name}' created. Verify domain ownership to launch your first live URL audit.")
        return redirect("project_verify", pk=project.id)

    messages.success(request, f"Project '{project.name}' created.")
    return redirect("dashboard")


@login_required
@require_GET
def project_verify_view(request, pk: int):
    """Stage 3 Domain Verification view (HTML Meta / .txt File / DNS TXT)."""
    project = get_object_or_404(Project, pk=pk, user=request.user)
    if not project.website_url:
        return render(
            request,
            "projects/verify.html",
            {
                "project": project,
                "no_website_url": True,
                "bare_token": "",
                "domain": "",
                "verify_file_url": "",
                "meta_snippet": "",
            },
        )
    bare_token = project.verification_token.split("=", 1)[-1]
    parsed = urlparse(project.website_url)
    domain = parsed.hostname or ""
    return render(
        request,
        "projects/verify.html",
        {
            "project": project,
            "no_website_url": False,
            "bare_token": bare_token,
            "domain": domain,
            "verify_file_url": f"{parsed.scheme or 'https'}://{parsed.netloc or domain}/vibeshield-verify.txt",
            "meta_snippet": f'<meta name="vibeshield-verify" content="{project.verification_token}">',
        },
    )


@login_required
@require_http_methods(["POST"])
def project_verify_htmx(request, pk: int):
    """htmx endpoint executing real domain ownership verification."""
    project = get_object_or_404(Project, pk=pk, user=request.user)
    method = str(request.POST.get("method", "auto")).strip().lower()
    if method not in {"meta", "file", "dns", "auto"}:
        method = "auto"
    result = verify_project_domain(project, method=method)  # type: ignore[arg-type]
    return render(
        request,
        "projects/partials/verify_status.html",
        {
            "project": project,
            "result": result,
        },
    )


def _compute_svg_gauge(score: int) -> dict:
    """Compute inline SVG semicircle arc math (zero <canvas> dependency for PDF print)."""
    clamped = max(0, min(100, int(score)))
    radius = 80
    circumference = math.pi * radius  # half circle
    dash_filled = (clamped / 100.0) * circumference
    color = "#10B981" if clamped >= 80 else ("#EAB308" if clamped >= 50 else "#EF4444")
    return {
        "score": clamped,
        "circumference": round(circumference, 2),
        "dash_filled": round(dash_filled, 2),
        "color": color,
    }


def _compute_svg_bars(by_severity: dict[str, int]) -> list[dict]:
    items = [
        ("Critical", int(by_severity.get("CRITICAL", 0)), "#EF4444"),
        ("High", int(by_severity.get("HIGH", 0)), "#F97316"),
        ("Medium", int(by_severity.get("MEDIUM", 0)), "#EAB308"),
        ("Low", int(by_severity.get("LOW", 0)), "#38BDF8"),
        ("Info", int(by_severity.get("INFO", 0)), "#64748B"),
    ]
    max_val = max([v for _, v, _ in items] + [1])
    bars = []
    for idx, (label, count, color) in enumerate(items):
        width_px = int(round((count / max_val) * 260)) if count > 0 else 0
        bars.append(
            {
                "label": label,
                "count": count,
                "color": color,
                "y": 14 + idx * 30,
                "width": width_px,
            }
        )
    return bars


@require_GET
def scan_report_view(request, pk):
    """Render either print layout from the same authorized scan snapshot."""
    scan = _get_accessible_scan_or_404(request, pk)
    executive = request.GET.get("format") == "summary"
    all_findings = list(scan.findings.all())
    stats = summarize_findings(
        [
            {
                "severity": f.severity,
                "source": f.source,
                "status": f.status,
                "is_suppressed_fp": f.is_suppressed_fp,
            }
            for f in all_findings
        ]
    )
    sev_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    findings = sorted(
        [_redact_finding_for_display(f) for f in all_findings
         if not f.is_suppressed_fp and f.status != Finding.Status.FALSE_POSITIVE
         and (not executive or f.status == Finding.Status.OPEN)],
        key=lambda x: (1 if x["status"] == "VERIFIED_FIXED" else 0, sev_rank.get(x["severity"], 5), x["id"]),
    )
    score = int(scan.readiness_score if scan.readiness_score is not None else 0)
    finding_clusters = cluster_findings(findings)
    # Header findings often repeat the same URL and missing-evidence notice.
    shared_target = (
        not executive and scan.scan_type == Scan.ScanType.URL and len(findings) > 1
        and all(f["file_path"] == scan.target_url and not f["line_number"]
                and f["has_missing_evidence"] and f["status"] == Finding.Status.OPEN
                for f in findings)
    )
    deductions = []
    if executive:
        for cluster in finding_clusters:
            cluster["action"] = report_action(cluster["rule_id"], cluster["source"])
        for level, count in stats["by_severity"].items():
            if count:
                raw = count * SEVERITY_PENALTIES[level]
                deductions.append({
                    "label": level.lower(), "count": count,
                    "points": min(raw, SEVERITY_CAPS[level]), "capped": raw > SEVERITY_CAPS[level],
                })
    return render(
        request,
        "scans/report.html",
        {
            "executive": executive,
            "shared_target": shared_target,
            "deductions": deductions,
            "score_matches": score == max(0, 100 - sum(d["points"] for d in deductions)),
            "scan": scan,
            "findings": findings,
            "finding_clusters": finding_clusters,
            "issue_type_count": len(finding_clusters),
            "total_occurrences": len(findings),
            "summary_stats": stats,
            "svg_gauge": _compute_svg_gauge(score),
            "svg_bars": _compute_svg_bars(stats["by_severity"]),
            "partial_warnings": _detect_partial_warnings(scan),
        },
    )


@login_required
@require_GET
def finding_chat_history_api(request, finding_id: int):
    """Return redacted persisted chat turns for a finding owned strictly by request.user."""
    finding = get_object_or_404(Finding.objects.select_related("scan"), pk=finding_id, scan__user=request.user)
    messages_out = [
        {
            "role": m.role,
            "content": redact_text(m.content),
            "owasp_refs": m.owasp_refs_json or [],
            "created_at": m.created_at.isoformat(),
        }
        for m in finding.chat_messages.order_by("created_at")[:30]
    ]
    return JsonResponse({"finding_id": finding.id, "messages": messages_out})


async def scan_chat_stream_api(request, pk):
    """ASGI async SSE proxy for general scan-level Q&A (even when 0 findings)."""
    if request.method != "POST":
        return HttpResponseNotAllowed(["POST"])

    def _load_scan():
        if not request.user.is_authenticated:
            return None
        try:
            return Scan.objects.get(pk=pk, user=request.user)
        except Scan.DoesNotExist:
            return False

    scan = await sync_to_async(_load_scan)()
    if scan is None:
        return JsonResponse({"detail": "Sign in for a free account to use AI Repair Helper chat."}, status=401)
    if scan is False:
        return JsonResponse({"detail": "Scan not found."}, status=404)

    try:
        body = json.loads(request.body.decode("utf-8") or "{}")
    except (ValueError, UnicodeDecodeError):
        return JsonResponse({"detail": "Invalid JSON body."}, status=400)

    user_msg = redact_text(str(body.get("message", "")).strip())[:2000]
    if not user_msg:
        return JsonResponse({"detail": "Message cannot be empty."}, status=400)

    upstream_url = f"{settings.AI_SERVICE_URL.rstrip('/')}/api/chat/stream"
    upstream_payload = {
        "finding_title": f"General Pre-Launch Security Review (Score {scan.readiness_score if scan.readiness_score is not None else 'N/A'}/100)",
        "finding_source": scan.scan_type,
        "severity": "INFO",
        "cwe_id": "",
        "file_path": scan.target_url or "Uploaded archive",
        "redacted_snippet": "",
        "user_message": user_msg,
        "history": [],
    }
    headers = {
        "X-Internal-Service-Key": settings.INTERNAL_SERVICE_KEY,
        "Content-Type": "application/json",
    }

    async def sse_proxy():
        try:
            async with httpx.AsyncClient(timeout=45.0) as client:
                async with client.stream("POST", upstream_url, headers=headers, json=upstream_payload) as resp:
                    if resp.status_code != 200:
                        err_evt = json.dumps({"type": "error", "detail": f"AI service returned HTTP {resp.status_code}."})
                        yield f"data: {err_evt}\n\n".encode("utf-8")
                        yield b"data: [DONE]\n\n"
                        return
                    async for line in resp.aiter_lines():
                        if not line:
                            continue
                        if line.startswith("data: "):
                            raw_data = line[6:].strip()
                            if raw_data != "[DONE]":
                                try:
                                    evt = json.loads(raw_data)
                                    if evt.get("type") == "token" and isinstance(evt.get("text"), str):
                                        safe_chunk = redact_text(evt["text"])
                                        yield f"data: {json.dumps({'type': 'token', 'text': safe_chunk})}\n\n".encode("utf-8")
                                        continue
                                except ValueError:
                                    pass
                        yield (line + "\n\n").encode("utf-8")
        except httpx.HTTPError:
            yield f"data: {json.dumps({'type': 'error', 'detail': 'AI service unreachable right now.'})}\n\n".encode("utf-8")
            yield b"data: [DONE]\n\n"

    return StreamingHttpResponse(
        sse_proxy(),
        content_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
        },
    )


async def finding_chat_stream_api(request, finding_id: int):
    """ASGI async SSE proxy to FastAPI /api/chat/stream (POST + CSRF, NOT EventSource)."""
    if request.method != "POST":
        return HttpResponseNotAllowed(["POST"])

    def _load_context():
        if not request.user.is_authenticated:
            return None, None, None
        try:
            finding = Finding.objects.select_related("scan").get(pk=finding_id, scan__user=request.user)
        except Finding.DoesNotExist:
            return False, None, None
        history = [
            {"role": m.role, "content": redact_text(m.content)}
            for m in finding.chat_messages.order_by("-created_at")[:6]
        ]
        history.reverse()
        return finding, request.user, history

    finding, user, history = await sync_to_async(_load_context)()
    if finding is None:
        return JsonResponse({"detail": "Authentication required to use AI Repair Helper."}, status=401)
    if finding is False:
        return JsonResponse({"detail": "Finding not found."}, status=404)

    try:
        body = json.loads(request.body.decode("utf-8") or "{}")
    except (ValueError, UnicodeDecodeError):
        return JsonResponse({"detail": "Invalid JSON body."}, status=400)

    user_msg = redact_text(str(body.get("message", "")).strip())[:2000]
    if not user_msg:
        return JsonResponse({"detail": "Message cannot be empty."}, status=400)

    # Save redacted user turn immediately
    await sync_to_async(RemediationChat.objects.create)(
        finding=finding,
        user=user,
        role=RemediationChat.Role.USER,
        content=user_msg,
    )

    upstream_url = f"{settings.AI_SERVICE_URL.rstrip('/')}/api/chat/stream"
    upstream_payload = {
        "finding_title": redact_text(finding.title),
        "finding_source": finding.source,
        "severity": finding.severity,
        "cwe_id": finding.cwe_id,
        "file_path": finding.file_path,
        "redacted_snippet": redact_snippet(finding.redacted_snippet, max_len=800),
        "user_message": user_msg,
        "history": history,
    }
    headers = {
        "X-Internal-Service-Key": settings.INTERNAL_SERVICE_KEY,
        "Content-Type": "application/json",
    }

    async def sse_proxy():
        collected_tokens: list[str] = []
        collected_refs: list[dict] = []
        try:
            async with httpx.AsyncClient(timeout=45.0) as client:
                async with client.stream("POST", upstream_url, headers=headers, json=upstream_payload) as resp:
                    if resp.status_code != 200:
                        err_evt = json.dumps(
                            {"type": "error", "detail": f"AI service returned HTTP {resp.status_code}."}
                        )
                        yield f"data: {err_evt}\n\n".encode("utf-8")
                        yield b"data: [DONE]\n\n"
                        return
                    async for line in resp.aiter_lines():
                        if not line:
                            continue
                        if line.startswith("data: "):
                            raw_data = line[6:].strip()
                            if raw_data != "[DONE]":
                                try:
                                    evt = json.loads(raw_data)
                                    if evt.get("type") == "token" and isinstance(evt.get("text"), str):
                                        safe_chunk = redact_text(evt["text"])
                                        collected_tokens.append(safe_chunk)
                                        yield f"data: {json.dumps({'type': 'token', 'text': safe_chunk})}\n\n".encode("utf-8")
                                        continue
                                    if evt.get("type") == "meta" and isinstance(evt.get("owasp_refs"), list):
                                        collected_refs = evt["owasp_refs"]
                                except ValueError:
                                    pass
                        yield (line + "\n\n").encode("utf-8")
        except httpx.HTTPError:
            yield f"data: {json.dumps({'type': 'error', 'detail': 'AI service unreachable right now.'})}\n\n".encode("utf-8")
            yield b"data: [DONE]\n\n"
            return

        if collected_tokens:
            full_reply = redact_text("".join(collected_tokens))
            await sync_to_async(RemediationChat.objects.create)(
                finding=finding,
                user=user,
                role=RemediationChat.Role.ASSISTANT,
                content=full_reply,
                owasp_refs_json=collected_refs,
            )

    return StreamingHttpResponse(
        sse_proxy(),
        content_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
        },
    )


@require_http_methods(["POST"])
@ratelimit(key="ip", rate=settings.GUEST_RATE_LIMIT, method="POST", block=False)
def guest_scan_create_api(request):
    """Create a capped guest scan keyed to the visitor's session (3/day per IP)."""
    if getattr(request, "limited", False):
        return JsonResponse(
            {
                "error": "rate_limit_exceeded",
                "detail": (
                    f"Guest scan limit reached ({settings.GUEST_RATE_LIMIT} per IP). "
                    "Sign up for a free account to continue scanning."
                ),
            },
            status=429,
        )

    payload = _parse_json_body(request)
    raw_repo_url = str(payload.get("github_repo_url", "")).strip()
    repo_url = normalize_public_github_url(raw_repo_url)
    if not repo_url:
        return JsonResponse(
            {
                "error": "invalid_github_url",
                "detail": "Please provide a valid public GitHub repository URL (https://github.com/owner/repo).",
            },
            status=400,
        )

    guest_key = get_or_create_guest_session_key(request)
    scan = Scan.objects.create(
        user=None,
        guest_session_key=guest_key,
        target_url=repo_url,
        scan_type=Scan.ScanType.GITHUB,
        status=Scan.Status.PENDING,
        progress_stage="Queued (Guest Mode)",
        summary_json={
            "guest_mode": True,
            "max_repo_mb": settings.GUEST_MAX_REPO_MB,
            "sample_fix_preview_only": True,
            "chat_locked": True,
        },
    )
    try:
        run_code_scan_task.delay(str(scan.id))
    except Exception:
        scan.status = Scan.Status.FAILED
        scan.progress_stage = "Failed"
        scan.summary_json = {
            **(scan.summary_json or {}),
            "error": "Scan worker is temporarily unavailable. Please retry in a moment.",
        }
        scan.save(update_fields=["status", "progress_stage", "summary_json", "updated_at"])
    return JsonResponse(
        {
            "id": str(scan.id),
            "target_url": scan.target_url,
            "status": scan.status,
            "is_guest": scan.is_guest,
            "expires_at": scan.expires_at.isoformat() if scan.expires_at else None,
        },
        status=201,
    )


@login_required
def projects_collection_api(request):
    """List or create projects scoped strictly to request.user."""
    if request.method == "GET":
        items = [
            {
                "id": p.id,
                "name": p.name,
                "website_url": p.website_url,
                "is_domain_verified": p.is_domain_verified,
                "github_repo_url": p.github_repo_url,
                "repo_source_type": p.repo_source_type,
                "created_at": p.created_at.isoformat(),
            }
            for p in Project.objects.filter(user=request.user)
        ]
        return JsonResponse({"projects": items})

    if request.method == "POST":
        payload = _parse_json_body(request)
        name = str(payload.get("name", "")).strip()
        if not name:
            return JsonResponse({"error": "Project name is required."}, status=400)
        if len(name) > 160:
            return JsonResponse(
                {"error": "invalid_name", "detail": "Project name must be 160 characters or fewer."},
                status=400,
            )

        website_url = str(payload.get("website_url", "")).strip().rstrip("/")
        raw_github_url = str(payload.get("github_repo_url", "")).strip().rstrip("/")

        if len(website_url) > 500 or len(raw_github_url) > 500:
            return JsonResponse(
                {"error": "url_too_long", "detail": "URLs must be 500 characters or fewer."},
                status=400,
            )

        url_validator = URLValidator(schemes=["http", "https"])
        if website_url:
            try:
                url_validator(website_url)
            except ValidationError:
                return JsonResponse(
                    {
                        "error": "invalid_website_url",
                        "detail": "Please provide a valid http:// or https:// website URL.",
                    },
                    status=400,
                )

        github_repo_url = ""
        if raw_github_url:
            normalized = normalize_public_github_url(raw_github_url)
            if not normalized:
                return JsonResponse(
                    {
                        "error": "invalid_github_url",
                        "detail": "Please provide a valid public GitHub repository URL (https://github.com/owner/repo).",
                    },
                    status=400,
                )
            github_repo_url = normalized

        repo_source_type = str(
            payload.get("repo_source_type", Project.RepoSourceType.NONE)
        ).strip()
        if repo_source_type not in Project.RepoSourceType.values:
            repo_source_type = Project.RepoSourceType.NONE

        try:
            project = Project.objects.create(
                user=request.user,
                name=name,
                website_url=website_url,
                github_repo_url=github_repo_url,
                repo_source_type=repo_source_type,
            )
        except IntegrityError:
            return JsonResponse(
                {
                    "error": "duplicate_project_url",
                    "detail": "You already have a project registered with this website URL.",
                },
                status=409,
            )

        return JsonResponse(
            {
                "id": project.id,
                "name": project.name,
                "website_url": project.website_url,
                "is_domain_verified": project.is_domain_verified,
                "verification_token": project.verification_token,
            },
            status=201,
        )

    return HttpResponseNotAllowed(["GET", "POST"])


@login_required
@require_http_methods(["GET", "DELETE"])
def project_detail_api(request, pk: int):
    """Retrieve or delete a project owned strictly by request.user."""
    project = get_object_or_404(Project, pk=pk, user=request.user)
    if request.method == "DELETE":
        project.delete()
        return JsonResponse({"deleted": True})

    return JsonResponse(
        {
            "id": project.id,
            "name": project.name,
            "website_url": project.website_url,
            "verification_token": project.verification_token,
            "is_domain_verified": project.is_domain_verified,
            "github_repo_url": project.github_repo_url,
            "repo_source_type": project.repo_source_type,
        }
    )


@login_required
@require_http_methods(["POST"])
def project_verify_api(request, pk: int):
    """Verify domain ownership for a project strictly owned by request.user."""
    project = get_object_or_404(Project, pk=pk, user=request.user)
    payload = _parse_json_body(request)
    method = str(payload.get("method", "auto")).strip().lower()
    if method not in {"meta", "file", "dns", "auto"}:
        return JsonResponse(
            {"error": "invalid_method", "detail": "Method must be one of: meta, file, dns, auto."},
            status=400,
        )

    result = verify_project_domain(project, method=method)  # type: ignore[arg-type]
    status_code = 200 if result.verified else (400 if result.ssrf_blocked else 422)
    return JsonResponse(
        {
            "project_id": project.id,
            "verified": result.verified,
            "method": result.method,
            "detail": result.detail,
            "ssrf_blocked": result.ssrf_blocked,
            "verified_at": project.verified_at.isoformat() if project.verified_at else None,
        },
        status=status_code,
    )


@login_required
@require_http_methods(["POST"])
def project_scan_create_api(request, pk: int):
    """Queue a URL or public GitHub scan for a project strictly owned by request.user."""
    project = get_object_or_404(Project, pk=pk, user=request.user)
    payload = _parse_json_body(request)
    scan_type = str(payload.get("scan_type", "")).strip().upper()
    if scan_type not in {Scan.ScanType.URL, Scan.ScanType.GITHUB}:
        return JsonResponse(
            {"error": "invalid_scan_type", "detail": "scan_type must be URL or GITHUB."},
            status=400,
        )

    if scan_type == Scan.ScanType.URL:
        if not project.website_url:
            return JsonResponse({"error": "Project has no website_url configured."}, status=400)
        if not project.is_domain_verified:
            return JsonResponse({"detail": "Verify domain ownership before scanning."}, status=403)
        target_url = project.website_url
    else:
        if not project.github_repo_url:
            return JsonResponse({"error": "Project has no github_repo_url configured."}, status=400)
        target_url = project.github_repo_url

    scan = Scan.objects.create(
        project=project,
        user=request.user,
        target_url=target_url,
        scan_type=scan_type,
        status=Scan.Status.PENDING,
        progress_stage="Queued",
    )
    if scan_type == Scan.ScanType.URL:
        run_url_scan_task.delay(str(scan.id))
    else:
        run_code_scan_task.delay(str(scan.id))

    return JsonResponse(
        {
            "id": str(scan.id),
            "project_id": project.id,
            "scan_type": scan.scan_type,
            "status": scan.status,
            "target_url": scan.target_url,
        },
        status=202,
    )


@login_required
@require_http_methods(["POST"])
def project_scan_upload_zip_api(request, pk: int):
    """Accept a ZIP archive upload (<= USER_MAX_REPO_MB) and queue an offline sandbox scan."""
    project = get_object_or_404(Project, pk=pk, user=request.user)
    upload = request.FILES.get("archive")
    if upload is None:
        return JsonResponse({"error": "missing_archive", "detail": "Upload a .zip file in 'archive'."}, status=400)

    max_bytes = settings.USER_MAX_REPO_MB * 1024 * 1024
    if upload.size > max_bytes:
        return JsonResponse(
            {
                "error": "archive_too_large",
                "detail": f"ZIP archive exceeds {settings.USER_MAX_REPO_MB} MB limit.",
            },
            status=400,
        )

    tmp_dir = Path(tempfile.gettempdir()) / "vibeshield_uploads"
    tmp_dir.mkdir(parents=True, exist_ok=True)
    fd, tmp_path_str = tempfile.mkstemp(prefix="vs_upload_", suffix=".zip", dir=str(tmp_dir))
    tmp_path = Path(tmp_path_str)
    with open(fd, "wb") as dst:
        for chunk in upload.chunks():
            dst.write(chunk)

    scan = Scan.objects.create(
        project=project,
        user=request.user,
        target_url="",
        scan_type=Scan.ScanType.ZIP,
        status=Scan.Status.PENDING,
        progress_stage="Queued (ZIP Upload)",
    )
    try:
        run_code_scan_task.delay(str(scan.id), zip_path=str(tmp_path))
    except Exception:
        tmp_path.unlink(missing_ok=True)
        scan.status = Scan.Status.FAILED
        scan.progress_stage = "Failed"
        scan.summary_json = {"error": "Background scan worker was unavailable to queue this upload."}
        scan.save(update_fields=["status", "progress_stage", "summary_json", "updated_at"])
        return JsonResponse(
            {"error": "worker_unavailable", "detail": "Background scan worker is temporarily unavailable."},
            status=503,
        )
    return JsonResponse(
        {
            "id": str(scan.id),
            "project_id": project.id,
            "scan_type": scan.scan_type,
            "status": scan.status,
        },
        status=202,
    )


@require_GET
def scan_findings_api(request, pk):
    """Return redacted findings for a scan owned by request.user or current guest session."""
    if request.user.is_authenticated:
        scan = get_object_or_404(Scan, pk=pk, user=request.user)
    else:
        keys = collect_guest_session_keys(request)
        if not keys:
            return JsonResponse({"detail": "Not found."}, status=404)
        scan = get_object_or_404(
            Scan, pk=pk, user__isnull=True, guest_session_key__in=keys
        )

    items = [
        {
            "id": f.id,
            "source": f.source,
            "rule_id": f.rule_id,
            "title": f.title,
            "severity": f.severity,
            "owasp_category": f.owasp_category,
            "cwe_id": f.cwe_id,
            "file_path": f.file_path,
            "line_number": f.line_number,
            "redacted_snippet": f.redacted_snippet,
            "ml_true_positive_prob": f.ml_true_positive_prob,
            "is_suppressed_fp": f.is_suppressed_fp,
            "plain_english_summary": f.plain_english_summary,
            "status": f.status,
        }
        for f in scan.findings.all()
    ]
    return JsonResponse(
        {
            "scan_id": str(scan.id),
            "status": scan.status,
            "readiness_score": scan.readiness_score,
            "findings": items,
        }
    )


def _get_accessible_scan_or_404(request, pk):
    """Strictly isolate scan access to owner OR matching unclaimed guest session."""
    if request.user.is_authenticated:
        return get_object_or_404(Scan.objects.select_related("project"), pk=pk, user=request.user)
    keys = collect_guest_session_keys(request)
    if not keys:
        from django.http import Http404

        raise Http404("Scan not found.")
    return get_object_or_404(
        Scan.objects.select_related("project"),
        pk=pk,
        user__isnull=True,
        guest_session_key__in=keys,
    )


def _redact_finding_for_display(finding: Finding) -> dict:
    """Defensively redact and normalize every finding field for display (no DB wipe needed)."""
    raw_snippet = finding.redacted_snippet or ""
    missing_evidence = is_placeholder_evidence(raw_snippet)
    clean_snippet = "" if missing_evidence else redact_snippet(raw_snippet, max_len=1200)

    raw_title = redact_text(finding.title)
    if finding.rule_id and raw_title.lower().startswith(("vibeshield ", "url ", "vibeshield-", "url-", "rules.")):
        clean_title = format_finding_title(finding.rule_id)
    else:
        clean_title = format_finding_title(raw_title)

    plain_english, technical_details = get_plain_english_impact(
        rule_id=finding.rule_id,
        source=finding.source,
        title=clean_title,
        raw_summary=finding.plain_english_summary,
    )
    best_tool = recommend_best_tool(finding.source, finding.rule_id, finding.cwe_id, clean_title)

    return {
        "obj": finding,
        "id": finding.id,
        "source": finding.source,
        "source_label": finding.get_source_display(),
        "rule_id": finding.rule_id,
        "title": clean_title,
        "severity": finding.severity,
        "severity_lower": finding.severity.lower(),
        "owasp_category": finding.owasp_category,
        "cwe_id": finding.cwe_id,
        "file_path": finding.file_path,
        "line_number": finding.line_number,
        "redacted_snippet": clean_snippet,
        "has_missing_evidence": missing_evidence,
        "missing_evidence_note": MISSING_EVIDENCE_FALLBACK_NOTE,
        "ml_true_positive_prob": finding.ml_true_positive_prob,
        "ml_prob_pct": int(round(finding.ml_true_positive_prob * 100))
        if finding.ml_true_positive_prob is not None
        else None,
        "is_suppressed_fp": finding.is_suppressed_fp,
        "plain_english_summary": plain_english,
        "technical_details": technical_details,
        "recommended_ai_tool": best_tool,
        "target_file_hint": finding.target_file_hint or finding.file_path or "Target file",
        "safe_fix_prompt": redact_text(finding.safe_fix_prompt),
        "unified_diff": redact_text(finding.unified_diff),
        "status": finding.status,
        "status_label": finding.get_status_display(),
    }


def _detect_partial_warnings(scan: Scan) -> list[str]:
    warnings: list[str] = []
    summary = scan.summary_json or {}
    checks = summary.get("checks_run") or {}
    if isinstance(checks, dict):
        for name, val in checks.items():
            sval = str(val or "")
            if sval.startswith("error") or sval.startswith("ssrf_blocked"):
                warnings.append(f"{name}: {sval}")
    sandbox_status = str(summary.get("sandbox_status") or "")
    if sandbox_status.startswith("error:") or sandbox_status == "rejected":
        warnings.append(f"code_sandbox: {sandbox_status}")
    return warnings


def _build_stage_ticks(scan: Scan) -> list[dict]:
    if scan.scan_type == Scan.ScanType.URL:
        stages = [
            ("Connect", "Fetch the page and follow allowed redirects"),
            ("Response", "Review headers, cookies and CORS"),
            ("Site review", "Check public resources and site reputation"),
        ]
    else:
        stages = [
            ("Prepare", "Extract archive and read package manifests"),
            ("Code checks", "Source, secrets and dependencies"),
            ("Read reports", "Validate and combine scanner results"),
        ]
    stages += [("Triage", "Review potential false positives"), ("Generating Fixes", "Prepare repair guidance")]
    active_idx = next((i for i, (label, _) in enumerate(stages) if label == scan.progress_stage), -1)
    result = []
    for i, (label, desc) in enumerate(stages):
        if scan.status == Scan.Status.COMPLETED or i < active_idx:
            state = "done"
        elif i == active_idx and scan.status in {Scan.Status.PENDING, Scan.Status.RUNNING}:
            state = "active"
        else:
            state = "pending"
        result.append({"label": label, "desc": desc, "state": state})
    return result


def _filter_findings(scan: Scan, query_params) -> tuple[list[dict], dict]:
    qs = scan.findings.all()
    severity = str(query_params.get("severity", "")).strip().upper()
    source = str(query_params.get("source", "")).strip().upper()
    status_filter = str(query_params.get("status", "")).strip().upper()
    show_suppressed = str(query_params.get("show_suppressed", "")).strip() in {"1", "true", "on"}

    if severity in Finding.Severity.values:
        qs = qs.filter(severity=severity)
    if source in Finding.Source.values:
        qs = qs.filter(source=source)
    if status_filter in Finding.Status.values:
        qs = qs.filter(status=status_filter)
    if not show_suppressed:
        qs = qs.filter(is_suppressed_fp=False)

    sev_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    items = sorted(
        [_redact_finding_for_display(f) for f in qs],
        key=lambda x: (
            1 if x["status"] == "VERIFIED_FIXED" else 0,
            sev_rank.get(x["severity"], 5),
            x["id"],
        ),
    )
    filters = {
        "severity": severity,
        "source": source,
        "status": status_filter,
        "show_suppressed": show_suppressed,
    }
    return items, filters


def _result_charts(scan, rows, stats):
    """Build the scan-wide matrix independently of the findings list filters."""
    if scan.status != Scan.Status.COMPLETED:
        return {}
    levels = Finding.Severity.values
    groups = {"DEP": "Packages", "SLOPSQUAT": "Packages", "SAST": "Code",
              "SECRET": "Secrets", "URL": "Web"}
    labels = ["Web"] if scan.scan_type == Scan.ScanType.URL else ["Packages", "Code", "Secrets"]
    counts = {label: [0] * len(levels) for label in labels}
    for row in rows:
        if row["is_suppressed_fp"] or row["status"] != Finding.Status.OPEN:
            continue
        if row["severity"] in levels:
            label = groups.get(row["source"], "Other")
            counts.setdefault(label, [0] * len(levels))[levels.index(row["severity"])] += 1

    recent = [scan] if scan.readiness_score is not None else []
    if scan.project_id:
        recent = list(Scan.objects.filter(
            project_id=scan.project_id, user_id=scan.user_id,
            status=Scan.Status.COMPLETED, readiness_score__isnull=False,
        ).only("created_at", "readiness_score").order_by("-created_at", "-pk")[:10])
        recent.reverse()
    return {
        "matrix_rows": counts.items(),
        "matrix_totals": [stats["by_severity"][level] for level in levels],
        "score_digits": str(scan.readiness_score) if scan.readiness_score is not None else "—",
        "history": recent,
    }


@require_GET
def scan_detail_view(request, pk):
    """Render Stage 1 Scan Detail & Guided Fix Workspace."""
    scan = _get_accessible_scan_or_404(request, pk)
    all_raw = list(scan.findings.values("severity", "source", "status", "is_suppressed_fp"))
    summary_stats = summarize_findings(all_raw)
    findings, filters = _filter_findings(scan, request.GET)
    finding_clusters = cluster_findings(findings)
    partial_warnings = _detect_partial_warnings(scan)

    return render(
        request,
        "scans/detail.html",
        {
            "scan": scan,
            "findings": findings,
            "finding_clusters": finding_clusters,
            "issue_type_count": len(finding_clusters),
            "total_occurrences": len(findings),
            "filters": filters,
            "summary_stats": summary_stats,
            **_result_charts(scan, all_raw, summary_stats),
            "partial_warnings": partial_warnings,
            "stage_ticks": _build_stage_ticks(scan),
            "guest_locked": bool((scan.summary_json or {}).get("chat_locked")) and not request.user.is_authenticated,
            "can_feedback": request.user.is_authenticated and scan.user_id == request.user.id,
            "can_save_project": request.user.is_authenticated and scan.user_id == request.user.id and scan.project_id is None,
            "suggested_project_name": _suggest_project_name(scan),
        },
    )


@require_GET
def scan_status_partial(request, pk):
    """htmx polling partial swapping only status text & stage ticks (radar/shimmer stay untouched)."""
    scan = _get_accessible_scan_or_404(request, pk)
    resp = render(
        request,
        "scans/partials/scan_status_body.html",
        {
            "scan": scan,
            "stage_ticks": _build_stage_ticks(scan),
        },
    )
    if scan.status == Scan.Status.FAILED or (
        scan.status == Scan.Status.COMPLETED and
        (scan.scan_type == Scan.ScanType.URL or not scan.summary_json.get("open_count"))
    ):
        resp["HX-Refresh"] = "true"
    return resp


@require_GET
def scan_findings_partial(request, pk):
    """htmx partial returning filtered clustered findings list."""
    scan = _get_accessible_scan_or_404(request, pk)
    findings, filters = _filter_findings(scan, request.GET)
    finding_clusters = cluster_findings(findings)
    return render(
        request,
        "scans/partials/findings_list.html",
        {
            "scan": scan,
            "findings": findings,
            "finding_clusters": finding_clusters,
            "issue_type_count": len(finding_clusters),
            "total_occurrences": len(findings),
            "filters": filters,
            "can_feedback": request.user.is_authenticated and scan.user_id == request.user.id,
        },
    )


@login_required
@require_http_methods(["POST"])
def finding_feedback_partial(request, pk, finding_id: int):
    """Active Learning button handler: Confirm issue or mark False Positive."""
    scan = get_object_or_404(Scan, pk=pk, user=request.user)
    finding = get_object_or_404(Finding, pk=finding_id, scan=scan)
    label = str(request.POST.get("label", "")).strip().upper()
    if label not in {FindingFeedback.Label.CONFIRMED_TP, FindingFeedback.Label.FALSE_POSITIVE}:
        return JsonResponse({"error": "invalid_label"}, status=400)

    FindingFeedback.objects.update_or_create(
        finding=finding,
        user=request.user,
        defaults={"label": label},
    )
    if label == FindingFeedback.Label.FALSE_POSITIVE:
        finding.status = Finding.Status.FALSE_POSITIVE
        finding.is_suppressed_fp = True
    else:
        if finding.status == Finding.Status.FALSE_POSITIVE:
            finding.status = Finding.Status.OPEN
        finding.is_suppressed_fp = False
    finding.save(update_fields=["status", "is_suppressed_fp", "updated_at"])

    # Recalculate scan Readiness Score cleanly + send htmx OOB summary updates
    all_rows = [
        {
            "severity": f.severity,
            "source": f.source,
            "status": f.status,
            "is_suppressed_fp": f.is_suppressed_fp,
        }
        for f in scan.findings.all()
    ]
    new_score = compute_readiness_score(all_rows)
    new_stats = summarize_findings(all_rows)
    scan.readiness_score = new_score
    scan.summary_json = {**(scan.summary_json or {}), **new_stats}
    scan.save(update_fields=["readiness_score", "summary_json", "updated_at"])

    return render(
        request,
        "scans/partials/location_row.html",
        {
            "scan": scan,
            "finding": _redact_finding_for_display(finding),
            "can_feedback": True,
            "just_updated": label,
            "oob_stats": new_stats,
            **_result_charts(scan, all_rows, new_stats),
            "auto_expand_snippet": True,
        },
    )


@login_required
@require_http_methods(["POST"])
def finding_reverify_partial(request, pk, finding_id: int):
    """One-Click Re-Verify Fix for both live URL and public GitHub code scans."""
    scan = get_object_or_404(Scan, pk=pk, user=request.user)
    finding = get_object_or_404(Finding, pk=finding_id, scan=scan)
    reverify_note = ""
    score_changed = False

    if finding.status == Finding.Status.FALSE_POSITIVE:
        return render(
            request,
            "scans/partials/location_row.html",
            {
                "scan": scan,
                "finding": _redact_finding_for_display(finding),
                "can_feedback": True,
                "reverify_note": "This finding is marked as a False Positive. Click Confirm first if you want to re-verify it.",
                "auto_expand_snippet": True,
            },
        )

    if scan.scan_type == Scan.ScanType.URL and scan.target_url and finding.rule_id:
        from apps.scans.url_scanner import scan_live_url

        audit = scan_live_url(scan.target_url, safe_browsing_api_key="")
        if audit.error:
            reverify_note = f"Re-verify could not reach target: {audit.error}"
        else:
            if finding.rule_id == "url-js-exposed-secret" and finding.file_path:
                still_present = any(
                    f.get("rule_id") == finding.rule_id and f.get("file_path") == finding.file_path
                    for f in audit.findings
                )
            else:
                remaining_rules = {f.get("rule_id") for f in audit.findings}
                still_present = finding.rule_id in remaining_rules
            if not still_present:
                finding.status = Finding.Status.VERIFIED_FIXED
                finding.save(update_fields=["status", "updated_at"])
                score_changed = True
                reverify_note = "Verified fixed! This rule no longer triggers on your live URL."
            else:
                reverify_note = "Still detected on the live URL. Check your deployment and retry."
    elif scan.scan_type == Scan.ScanType.GITHUB and scan.target_url:
        from apps.scans.code_scanner import scan_github_repo

        audit = scan_github_repo(scan.target_url, max_mb=settings.USER_MAX_REPO_MB)
        if audit.error or audit.sandbox_status != "completed":
            audit.error = audit.error or "Incomplete sandbox scan."
            reverify_note = f"Re-verify could not scan repository: {audit.error}"
        elif finding.source == Finding.Source.DEP and audit.no_package_sources:
            reverify_note = "No supported package sources found. Dependency fix remains unverified."
        else:
            still_present = any(
                f.get("rule_id") == finding.rule_id and f.get("file_path") == finding.file_path
                for f in audit.findings
            )
            if not still_present:
                finding.status = Finding.Status.VERIFIED_FIXED
                finding.save(update_fields=["status", "updated_at"])
                score_changed = True
                reverify_note = "Verified fixed! This issue was not found in the updated repository."
            else:
                reverify_note = "Still present in the repository. Push your fix and click Re-Verify again."
    else:
        reverify_note = "Upload a fresh ZIP archive on your Dashboard to re-verify this finding."

    oob_stats = None
    oob_score = None
    if score_changed:
        all_rows = [
            {
                "severity": f.severity,
                "source": f.source,
                "status": f.status,
                "is_suppressed_fp": f.is_suppressed_fp,
            }
            for f in scan.findings.all()
        ]
        oob_score = compute_readiness_score(all_rows)
        oob_stats = summarize_findings(all_rows)
        scan.readiness_score = oob_score
        scan.summary_json = {**(scan.summary_json or {}), **oob_stats}
        scan.save(update_fields=["readiness_score", "summary_json", "updated_at"])

    return render(
        request,
        "scans/partials/location_row.html",
        {
            "scan": scan,
            "finding": _redact_finding_for_display(finding),
            "can_feedback": True,
            "reverify_note": reverify_note,
            "oob_stats": oob_stats,
            **(_result_charts(scan, all_rows, oob_stats) if score_changed else {}),
            "auto_expand_snippet": True,
        },
    )


@require_GET
def scan_detail_api(request, pk):
    """Retrieve a scan only if owned by request.user OR matching current guest session."""
    if request.user.is_authenticated:
        scan = get_object_or_404(Scan, pk=pk, user=request.user)
    else:
        keys = collect_guest_session_keys(request)
        if not keys:
            return JsonResponse({"detail": "Not found."}, status=404)
        scan = get_object_or_404(
            Scan, pk=pk, user__isnull=True, guest_session_key__in=keys
        )

    return JsonResponse(
        {
            "id": str(scan.id),
            "project_id": scan.project_id,
            "target_url": scan.target_url,
            "scan_type": scan.scan_type,
            "status": scan.status,
            "progress_stage": scan.progress_stage,
            "readiness_score": scan.readiness_score,
            "is_guest": scan.is_guest,
            "expires_at": scan.expires_at.isoformat() if scan.expires_at else None,
            "findings_count": scan.findings.count(),
        }
    )
