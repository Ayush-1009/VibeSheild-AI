from unittest.mock import patch

import pytest
from django.contrib.auth import get_user_model
from django.urls import reverse

from apps.projects.models import Project
from apps.scans.code_scanner import CodeAuditResult
from apps.scans.models import Finding, Scan
from apps.scans.tasks import _persist_findings_and_score
from apps.scans.url_scanner import UrlAuditResult

User = get_user_model()


@pytest.fixture
def owner(db):
    return User.objects.create_user(username="p7u", email="p7u@example.com", password="Pw!123456")


@pytest.mark.django_db
def test_auto_triage_and_remediation_enrichment_redacts_and_caps_guest():
    fake_tok = "sk_live_" + "AbCdEfGhIjKlMnOpQrSt1111"
    guest_scan = Scan.objects.create(
        user=None,
        guest_session_key="guest-p7",
        target_url="https://github.com/octocat/Hello-World",
        scan_type=Scan.ScanType.GITHUB,
    )
    raw = [
        {
            "source": "SECRET",
            "rule_id": "r1",
            "title": "Critical key leak",
            "severity": "CRITICAL",
            "redacted_snippet": f"KEY={fake_tok}",
            "status": "OPEN",
        },
        {
            "source": "SAST",
            "rule_id": "r2",
            "title": "Low issue",
            "severity": "LOW",
            "redacted_snippet": "x = 1",
            "status": "OPEN",
        },
    ]

    with patch(
        "apps.scans.tasks.triage_findings_batch",
        return_value=[
            {"id": 0, "ml_true_positive_prob": 0.95, "is_suppressed_fp": False},
            {"id": 1, "ml_true_positive_prob": 0.15, "is_suppressed_fp": True},
        ],
    ), patch(
        "apps.scans.tasks.remediate_finding_guidance",
        return_value={
            "plain_english_summary": f"Never embed {fake_tok}.",
            "recommended_ai_tool": "Lovable / Bolt",
            "target_file_hint": ".env",
            "safe_fix_prompt": f"Remove {fake_tok} and use process.env.",
            "unified_diff": f"--- a/.env\n+++ b/.env\n-KEY={fake_tok}\n+KEY=process.env.KEY\n",
        },
    ) as rem_mock:
        _persist_findings_and_score(guest_scan, raw, {}, run_ai_enrichment=True)

    # Only 1 eligible finding (and guest cap is 1 anyway)
    assert rem_mock.call_count == 1
    guest_scan.refresh_from_db()
    assert guest_scan.status == Scan.Status.COMPLETED
    # Critical (22 penalty) counted, suppressed FP ignored -> score = 78
    assert guest_scan.readiness_score == 78

    f1 = Finding.objects.get(scan=guest_scan, rule_id="r1")
    f2 = Finding.objects.get(scan=guest_scan, rule_id="r2")
    assert f1.ml_true_positive_prob == 0.95
    assert f1.recommended_ai_tool == "Lovable / Bolt"
    assert fake_tok not in f1.safe_fix_prompt
    assert fake_tok not in f1.unified_diff
    assert "sk_live_****" in f1.safe_fix_prompt
    assert f2.is_suppressed_fp is True


@pytest.mark.django_db
def test_reverify_url_and_github_findings_flip_to_verified_fixed_with_oob(client, owner):
    client.force_login(owner)

    # 1. URL scan Re-Verify -> flips OPEN to VERIFIED_FIXED & emits hx-swap-oob score
    url_scan = Scan.objects.create(
        user=owner,
        target_url="https://myapp.example.com",
        scan_type=Scan.ScanType.URL,
        status=Scan.Status.COMPLETED,
        readiness_score=78,
    )
    url_f = Finding.objects.create(
        scan=url_scan,
        source=Finding.Source.URL,
        rule_id="url-missing-hsts",
        title="Missing HSTS",
        severity=Finding.Severity.CRITICAL,
        status=Finding.Status.OPEN,
    )

    with patch(
        "apps.scans.url_scanner.scan_live_url",
        return_value=UrlAuditResult(target_url=url_scan.target_url, findings=[]),
    ):
        resp = client.post(reverse("finding_reverify_partial", args=[url_scan.id, url_f.id]))
    assert resp.status_code == 200
    html = resp.content.decode("utf-8")
    assert "Verified fixed!" in html
    assert "hx-swap-oob" in html
    url_f.refresh_from_db()
    url_scan.refresh_from_db()
    assert url_f.status == Finding.Status.VERIFIED_FIXED
    assert url_scan.readiness_score == 100

    # 2. GitHub code scan Re-Verify -> stays OPEN if still found, flips when fixed
    gh_scan = Scan.objects.create(
        user=owner,
        target_url="https://github.com/octocat/Hello-World",
        scan_type=Scan.ScanType.GITHUB,
        status=Scan.Status.COMPLETED,
        readiness_score=88,
    )
    gh_f = Finding.objects.create(
        scan=gh_scan,
        source=Finding.Source.SAST,
        rule_id="rules.vibeshield-python-debug-true",
        title="Debug True",
        severity=Finding.Severity.HIGH,
        file_path="app.py",
        status=Finding.Status.OPEN,
    )

    with patch(
        "apps.scans.code_scanner.scan_github_repo",
        return_value=CodeAuditResult(sandbox_status="failed"),
    ):
        response = client.post(reverse("finding_reverify_partial", args=[gh_scan.id, gh_f.id]))
    assert b"Verified fixed!" not in response.content
    gh_f.refresh_from_db()
    gh_scan.refresh_from_db()
    assert gh_f.status == Finding.Status.OPEN
    assert gh_scan.readiness_score == 88

    with patch(
        "apps.scans.code_scanner.scan_github_repo",
        return_value=CodeAuditResult(
            findings=[{"rule_id": "rules.vibeshield-python-debug-true", "file_path": "app.py"}],
            sandbox_status="completed",
            temp_cleaned=True,
        ),
    ):
        r_still = client.post(reverse("finding_reverify_partial", args=[gh_scan.id, gh_f.id]))
    assert b"Still present" in r_still.content
    gh_f.refresh_from_db()
    assert gh_f.status == Finding.Status.OPEN

    with patch(
        "apps.scans.code_scanner.scan_github_repo",
        return_value=CodeAuditResult(findings=[], sandbox_status="completed", temp_cleaned=True),
    ):
        r_fixed = client.post(reverse("finding_reverify_partial", args=[gh_scan.id, gh_f.id]))
    assert b"Verified fixed!" in r_fixed.content
    gh_f.refresh_from_db()
    gh_scan.refresh_from_db()
    assert gh_f.status == Finding.Status.VERIFIED_FIXED
    assert gh_scan.readiness_score == 100


@pytest.mark.django_db
def test_code_only_project_verify_page_shows_friendly_empty_state(client, owner):
    client.force_login(owner)
    proj = Project.objects.create(user=owner, name="Code Only", website_url="")
    resp = client.get(reverse("project_verify", args=[proj.id]))
    assert resp.status_code == 200
    html = resp.content.decode("utf-8")
    assert "No live website URL configured" in html
    assert "https://example.com" not in html
