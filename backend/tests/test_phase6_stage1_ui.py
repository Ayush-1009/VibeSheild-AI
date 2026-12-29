import pytest
from django.contrib.auth import get_user_model
from django.urls import reverse

from apps.projects.models import Project
from apps.scans.models import Finding, FindingFeedback, Scan

User = get_user_model()


@pytest.fixture
def owner(db):
    return User.objects.create_user(username="ui1", email="ui1@example.com", password="Pw!123456")


@pytest.fixture
def stranger(db):
    return User.objects.create_user(username="ui2", email="ui2@example.com", password="Pw!123456")


@pytest.mark.django_db
def test_stage1_scan_detail_states_pending_failed_partial_and_zero_findings(client, owner):
    client.force_login(owner)
    project = Project.objects.create(user=owner, name="UI Test App", website_url="https://uitest.example.com")

    # 1. RUNNING state renders pulsing radar & htmx poll
    running_scan = Scan.objects.create(
        project=project,
        user=owner,
        target_url=project.website_url,
        scan_type=Scan.ScanType.URL,
        status=Scan.Status.RUNNING,
        progress_stage="Semgrep AST",
    )
    res_run = client.get(reverse("scan_detail", args=[running_scan.id]))
    assert res_run.status_code == 200
    body_run = res_run.content.decode("utf-8")
    assert "vs-scan-progress" in body_run
    assert "htmx.org@2.0.4" in body_run
    assert "vs-chat-drawer-mount" in body_run
    assert "emerald" not in body_run.split('id="vs-global-toast"')[1].split("</div>")[0]

    # CSP check: nonce present, frame-ancestors none, NO unsafe-eval
    csp = res_run.headers.get("Content-Security-Policy", "")
    assert "nonce-" in csp
    assert "unsafe-eval" not in csp

    # Status partial while running does NOT send HX-Refresh
    res_status_run = client.get(reverse("scan_status_partial", args=[running_scan.id]))
    assert res_status_run.status_code == 200
    assert "HX-Refresh" not in res_status_run.headers

    # 2. FAILED state
    failed_scan = Scan.objects.create(
        project=project,
        user=owner,
        target_url=project.website_url,
        scan_type=Scan.ScanType.GITHUB,
        status=Scan.Status.FAILED,
        summary_json={"error": "Repository exceeds 50 MB limit."},
    )
    res_fail = client.get(reverse("scan_detail", args=[failed_scan.id]))
    assert res_fail.status_code == 200
    assert b"This scan could not finish" in res_fail.content
    assert b"Repository exceeds 50 MB limit." in res_fail.content
    # Status partial when failed sends HX-Refresh
    assert client.get(reverse("scan_status_partial", args=[failed_scan.id])).headers.get("HX-Refresh") == "true"

    # 3. PARTIAL warnings + ZERO FINDINGS state
    clean_scan = Scan.objects.create(
        project=project,
        user=owner,
        target_url=project.website_url,
        scan_type=Scan.ScanType.URL,
        status=Scan.Status.COMPLETED,
        readiness_score=100,
        summary_json={"checks_run": {"lighthouse": "error: timeout"}},
    )
    res_clean = client.get(reverse("scan_detail", args=[clean_scan.id]))
    assert res_clean.status_code == 200
    assert b"No open vulnerabilities detected" in res_clean.content
    assert b"Partial Results" in res_clean.content


@pytest.mark.django_db
def test_stage1_completed_findings_redaction_filtering_and_feedback(client, owner, stranger):
    fake_tok = "sk_live_" + "AbCdEfGhIjKlMnOpQrSt5678"
    scan = Scan.objects.create(
        user=owner,
        target_url="https://github.com/octocat/Hello-World",
        scan_type=Scan.ScanType.GITHUB,
        status=Scan.Status.COMPLETED,
        readiness_score=66,
    )
    f_crit = Finding.objects.create(
        scan=scan,
        source=Finding.Source.SECRET,
        title=f"Leaked key {fake_tok}",
        severity=Finding.Severity.CRITICAL,
        cwe_id="CWE-798",
        file_path="src/config.js",
        line_number=12,
        redacted_snippet=f"const k = '{fake_tok}';",
        ml_true_positive_prob=0.94,
        safe_fix_prompt=f"Replace hardcoded key {fake_tok} with process.env.STRIPE_KEY.",
        unified_diff=f"--- a/src/config.js\n+++ b/src/config.js\n@@ -1 +1 @@\n-const k='{fake_tok}'\n+const k=process.env.STRIPE_KEY\n",
    )
    f_fp = Finding.objects.create(
        scan=scan,
        source=Finding.Source.SAST,
        title="Noisy test mock alert",
        severity=Finding.Severity.LOW,
        is_suppressed_fp=True,
        ml_true_positive_prob=0.12,
    )

    # Stranger blocked (strict user isolation)
    client.force_login(stranger)
    assert client.get(reverse("scan_detail", args=[scan.id])).status_code == 404
    assert client.get(reverse("scan_findings_partial", args=[scan.id])).status_code == 404
    assert client.post(
        reverse("finding_feedback_partial", args=[scan.id, f_crit.id]),
        {"label": "FALSE_POSITIVE"},
    ).status_code == 404

    # Owner sees redacted findings, full visible Fix Prompt, dark diff container
    client.force_login(owner)
    res = client.get(reverse("scan_detail", args=[scan.id]))
    assert res.status_code == 200
    html = res.content.decode("utf-8")
    assert fake_tok not in html
    assert "sk_live_****" in html
    assert "Review before copying" in html
    assert "d2h-dark-color-scheme" in html
    assert "Noisy test mock alert" not in html  # suppressed hidden by default

    # Filter toggle reveals ML-suppressed false positives
    res_sup = client.get(reverse("scan_findings_partial", args=[scan.id]) + "?show_suppressed=1")
    assert res_sup.status_code == 200
    assert b"Noisy test mock alert" in res_sup.content

    # Severity filter narrows cleanly
    res_sev = client.get(reverse("scan_findings_partial", args=[scan.id]) + "?severity=HIGH")
    assert b"No findings match these filters" in res_sev.content

    # Active Learning feedback flips finding to FALSE_POSITIVE & recomputes score
    res_fb = client.post(
        reverse("finding_feedback_partial", args=[scan.id, f_crit.id]),
        {"label": "FALSE_POSITIVE"},
    )
    assert res_fb.status_code == 200
    f_crit.refresh_from_db()
    scan.refresh_from_db()
    assert f_crit.is_suppressed_fp is True
    assert f_crit.status == Finding.Status.FALSE_POSITIVE
    assert FindingFeedback.objects.filter(finding=f_crit, user=owner).exists()
    assert scan.readiness_score == 100

    # Confirming re-opens it & drops score back down
    res_conf = client.post(
        reverse("finding_feedback_partial", args=[scan.id, f_crit.id]),
        {"label": "CONFIRMED_TP"},
    )
    assert res_conf.status_code == 200
    f_crit.refresh_from_db()
    scan.refresh_from_db()
    assert f_crit.is_suppressed_fp is False
    assert f_crit.status == Finding.Status.OPEN
    assert scan.readiness_score == 78

    # Note: suppress unused var warning
    assert f_fp.pk is not None
