import re
from pathlib import Path
from unittest.mock import patch

import httpx
import pytest
from django.contrib.auth import get_user_model
from django.urls import reverse

from apps.projects.models import Project
from apps.projects.verification_service import VerificationResult
from apps.scans.models import Finding, RemediationChat, Scan

User = get_user_model()


@pytest.fixture
def owner(db):
    return User.objects.create_user(username="p6o", email="p6o@example.com", password="Pw!123456")


@pytest.fixture
def stranger(db):
    return User.objects.create_user(username="p6s", email="p6s@example.com", password="Pw!123456")


@pytest.mark.django_db
def test_landing_page_real_metrics_and_no_emerald_in_spotlight(client):
    resp = client.get(reverse("home"))
    assert resp.status_code == 200
    html = resp.content.decode("utf-8")
    assert "Code freely." in html
    assert "Deploy securely." in html
    assert "guestScanBar" in html
    # Real ML metrics strip loaded dynamically from model_metrics.json
    assert "CVEfixes" in html
    assert "Samsung CredData" in html
    assert "0pstech + Trend Micro" in html
    # Hero spotlight section (excluding HTML comments) must NOT contain emerald
    hero_no_comments = re.sub(r"<!--[\s\S]*?-->", "", html.split("</section>")[0])
    assert "emerald" not in hero_no_comments.lower()
    assert "10b981" not in hero_no_comments.lower()


@pytest.mark.django_db
def test_dashboard_and_project_creation_modal_routes(client, owner):
    client.force_login(owner)
    project = Project.objects.create(user=owner, name="My App", website_url="https://myapp.example.com")
    scan = Scan.objects.create(
        project=project,
        user=owner,
        target_url=project.website_url,
        scan_type=Scan.ScanType.URL,
        status=Scan.Status.COMPLETED,
        readiness_score=88,
    )
    resp = client.get(reverse("dashboard"))
    assert resp.status_code == 200
    html = resp.content.decode("utf-8")
    assert "My App" in html
    assert "newProjectModal" in html
    assert "vs-chat-drawer-mount" in html
    assert f"/scans/{scan.id}/" in html

    # Creating a Live URL project via modal POST redirects to verify view
    create_resp = client.post(
        reverse("dashboard_create_project"),
        {"mode": "url", "name": "Second App", "website_url": "https://second.example.com"},
        follow=False,
    )
    assert create_resp.status_code == 302
    assert "/verify/" in create_resp["Location"]


@pytest.mark.django_db
def test_domain_verify_page_and_htmx_partial_and_isolation(client, owner, stranger):
    project = Project.objects.create(user=owner, name="VerifyMe", website_url="https://verify.example.com")

    client.force_login(stranger)
    assert client.get(reverse("project_verify", args=[project.id])).status_code == 404
    assert client.post(reverse("project_verify_htmx", args=[project.id]), {"method": "meta"}).status_code == 404

    client.force_login(owner)
    page = client.get(reverse("project_verify", args=[project.id]))
    assert page.status_code == 200
    html = page.content.decode("utf-8")
    assert project.verification_token in html
    assert "Did you deploy live?" in html
    assert "HTML Meta Tag" in html
    assert "DNS TXT Record" in html

    fake_ok = VerificationResult(verified=True, method="meta", detail="Verified via meta tag.")
    with patch("apps.web.views.verify_project_domain", return_value=fake_ok):
        hx = client.post(reverse("project_verify_htmx", args=[project.id]), {"method": "meta"})
    assert hx.status_code == 200
    assert b"Domain Verified!" in hx.content


@pytest.mark.django_db
def test_printable_report_uses_inline_svg_no_canvas_and_redacts_secrets(client, owner, stranger):
    fake_tok = "sk_live_" + "AbCdEfGhIjKlMnOpQrSt9999"
    scan = Scan.objects.create(
        user=owner,
        target_url="https://report.example.com",
        scan_type=Scan.ScanType.URL,
        status=Scan.Status.COMPLETED,
        readiness_score=78,
    )
    Finding.objects.create(
        scan=scan,
        source=Finding.Source.SECRET,
        title=f"Exposed {fake_tok}",
        severity=Finding.Severity.CRITICAL,
        redacted_snippet=f"STRIPE_KEY={fake_tok}",
        safe_fix_prompt=f"Remove {fake_tok} from client bundle.",
    )

    client.force_login(stranger)
    assert client.get(reverse("scan_report", args=[scan.id])).status_code == 404
    assert client.get(reverse("scan_report", args=[scan.id]), {"format": "summary"}).status_code == 404

    client.force_login(owner)
    resp = client.get(reverse("scan_report", args=[scan.id]))
    assert resp.status_code == 200
    html = resp.content.decode("utf-8")
    html_no_comments = re.sub(r"<!--[\s\S]*?-->", "", html)
    assert "<svg" in html_no_comments
    assert "<canvas" not in html_no_comments  # Strictly inline SVGs for PDF printing
    assert fake_tok not in html
    assert "sk_live_****" in html
    assert "Print / Save as PDF" in html
    brief = client.get(reverse("scan_report", args=[scan.id]), {"format": "summary"})
    assert fake_tok not in brief.content.decode()
    assert b"Executive summary" in brief.content


@pytest.mark.django_db
def test_report_formats_share_score_and_keep_evidence_in_details(client, owner):
    client.force_login(owner)
    scan = Scan.objects.create(user=owner, status=Scan.Status.COMPLETED, readiness_score=76)
    for line in range(5):
        Finding.objects.create(
            scan=scan, title="Sample issue", source="SAST", severity="MEDIUM",
            rule_id="rules.vibeshield-python-debug-true", file_path="private.py",
            line_number=line + 1, redacted_snippet="example evidence",
        )
    Finding.objects.create(scan=scan, title="Resolved issue", severity="HIGH", status="VERIFIED_FIXED")
    Finding.objects.create(scan=scan, title="Hidden issue", severity="HIGH", is_suppressed_fp=True)
    page = client.get(reverse("scan_detail", args=[scan.pk])).content.decode()
    url = reverse("scan_report", args=[scan.pk])
    assert 'id="vs-report-choice"' in page
    assert f'{url}?format=summary' in page and f'{url}?format=detailed' in page
    for params in [{}, {"format": "detailed"}, {"format": "unknown"}]:
        detailed = client.get(url, params).content.decode()
        assert "Recommended fix prompt" in detailed and "Resolved issue" in detailed
        assert "private.py:5" in detailed and "example evidence" in detailed
        assert "Hidden issue" not in detailed
        assert "Launch-Readiness Score 76 out of 100" in detailed
    brief = client.get(url, {"format": "summary"}).content.decode()
    assert "1 issue type · 5 total occurrences" in brief
    assert "−24" in brief and "5 medium (capped)" in brief and "76/100" in brief
    assert "Sample issue" in brief and "Score breakdown" in brief
    for text in ("Resolved issue", "Hidden issue", "private.py", "example evidence", "Recommended fix prompt"):
        assert text not in brief


@pytest.mark.django_db
def test_report_shares_only_identical_website_locations_without_evidence(client, owner):
    client.force_login(owner)
    scan = Scan.objects.create(user=owner, status="COMPLETED", scan_type="URL",
                               target_url="https://example.test", readiness_score=88)
    url = reverse("scan_report", args=[scan.pk])
    for rule in ("url-missing-hsts", "url-missing-csp"):
        finding = Finding.objects.create(scan=scan, rule_id=rule, source="URL", title=rule,
                                         severity="MEDIUM", file_path=scan.target_url)
    detailed = client.get(url).content.decode()
    assert detailed.count("All findings apply to the URL above") == 1
    assert detailed.count("Recommended fix prompt") == 2
    brief = client.get(url, {"format": "summary"}).content.decode()
    assert "Define which sources the browser may load" in brief
    assert "−12" in brief and "88/100" in brief
    finding.redacted_snippet = "Captured response"
    finding.save()
    detailed = client.get(url).content.decode()
    assert "All findings apply" not in detailed
    assert "Captured response" in detailed
    assert detailed.count('class="report-location"') == 2


@pytest.mark.django_db
def test_chat_history_isolation_and_drawer_security_rules(client, owner, stranger):
    fake_tok = "ghp_" + "1234567890abcdef1234567890abcdef1234"
    scan = Scan.objects.create(user=owner, target_url="https://app.example.com", scan_type=Scan.ScanType.URL)
    finding = Finding.objects.create(scan=scan, source=Finding.Source.SAST, title="Test IDOR", severity=Finding.Severity.HIGH)
    RemediationChat.objects.create(
        finding=finding,
        user=owner,
        role=RemediationChat.Role.USER,
        content=f"Check token {fake_tok}",
    )

    client.force_login(stranger)
    assert client.get(reverse("finding_chat_history_api", args=[finding.id])).status_code == 404

    client.force_login(owner)
    resp = client.get(reverse("finding_chat_history_api", args=[finding.id]))
    assert resp.status_code == 200
    data = resp.json()
    assert len(data["messages"]) == 1
    assert fake_tok not in data["messages"][0]["content"]
    assert "ghp_****" in data["messages"][0]["content"]

    # Static JS security invariant checks (works both on host and inside Docker /app/static_built)
    base_dir = Path(__file__).resolve().parent.parent
    candidates = [
        base_dir.parent / "frontend" / "static" / "js" / "chat_drawer.js",
        base_dir / "static_built" / "js" / "chat_drawer.js",
    ]
    js_path = next((p for p in candidates if p.exists()), candidates[0])
    js_src = js_path.read_text(encoding="utf-8")
    js_no_comments = re.sub(r"/\*[\s\S]*?\*/|//[^\n]*", "", js_src)
    assert 'FORBID_TAGS = ["img", "form", "style"]' in js_no_comments
    assert "DOMPurify.sanitize" in js_no_comments
    assert "EventSource" not in js_no_comments
    assert "fetch(" in js_no_comments


@pytest.mark.django_db
def test_chat_stream_requires_auth_and_enforces_user_isolation(client, owner, stranger):
    scan = Scan.objects.create(user=owner, target_url="https://app.example.com", scan_type=Scan.ScanType.URL)
    finding = Finding.objects.create(scan=scan, source=Finding.Source.SAST, title="Auth check", severity=Finding.Severity.HIGH)

    # Unauthenticated -> 401
    r_unauth = client.post(
        reverse("finding_chat_stream_api", args=[finding.id]),
        data='{"message": "hi"}',
        content_type="application/json",
    )
    assert r_unauth.status_code == 401

    # Stranger -> 404
    client.force_login(stranger)
    r_stranger = client.post(
        reverse("finding_chat_stream_api", args=[finding.id]),
        data='{"message": "hi"}',
        content_type="application/json",
    )
    assert r_stranger.status_code == 404


@pytest.mark.django_db
def test_zero_findings_scan_shows_ask_ai_helper_and_scan_chat_auth(client, owner, stranger):
    scan = Scan.objects.create(
        user=owner,
        target_url="https://github.com/octocat/Hello-World",
        scan_type=Scan.ScanType.GITHUB,
        status=Scan.Status.COMPLETED,
        readiness_score=100,
    )
    # Guest -> 401
    r_unauth = client.post(
        reverse("scan_chat_stream_api", args=[scan.id]),
        data='{"message": "Launch checklist?"}',
        content_type="application/json",
    )
    assert r_unauth.status_code == 401

    # Stranger -> 404
    client.force_login(stranger)
    assert client.post(
        reverse("scan_chat_stream_api", args=[scan.id]),
        data='{"message": "Launch checklist?"}',
        content_type="application/json",
    ).status_code == 404

    # Owner sees Ask AI Helper button even with 0 findings
    client.force_login(owner)
    page = client.get(reverse("scan_detail", args=[scan.id]))
    assert page.status_code == 200
    html = page.content.decode("utf-8")
    assert "Ask AI Helper" in html
    assert f'data-scan-id="{scan.id}"' in html
    assert "No open vulnerabilities detected" in html
