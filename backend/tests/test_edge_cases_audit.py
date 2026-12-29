import zipfile
from pathlib import Path

import pytest

from apps.scans.code_scanner import (
    CodeScanError,
    parse_dependency_manifests,
    safe_extract_zip,
)
from apps.scans.redactor import redact_text
from apps.scans.url_scanner import evaluate_csp_header


def test_redactor_handles_gemini_bearer_jwt_slack_and_null_inputs():
    gemini_tok = "AIza" + "SyD1234567890abcdefghijklmnop"
    jwt_tok = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature12345"
    slack_tok = "xoxb-" + "1234567890-abcdef123456"

    assert gemini_tok not in redact_text(f'const key = "{gemini_tok}"')
    assert "AIza****" in redact_text(gemini_tok)
    assert jwt_tok not in redact_text(f"Authorization: Bearer {jwt_tok}")
    assert "****" in redact_text(f"Authorization: Bearer {jwt_tok}")
    assert slack_tok not in redact_text(slack_tok)
    assert "xoxb-****" in redact_text(slack_tok)
    assert redact_text("") == ""
    assert redact_text(None) == ""


def test_zip_extractor_blocks_backslash_zip_slip_and_handles_empty_zip(tmp_path: Path):
    import pytest

    bs_zip = tmp_path / "backslash_slip.zip"
    with zipfile.ZipFile(bs_zip, "w") as zf:
        zf.writestr("..\\..\\evil.txt", "pwn")
    with pytest.raises(CodeScanError, match="zip-slip"):
        safe_extract_zip(bs_zip, tmp_path / "out_bs", max_uncompressed_mb=5)

    abs_zip = tmp_path / "win_abs.zip"
    with zipfile.ZipFile(abs_zip, "w") as zf:
        zf.writestr("C:\\Windows\\system32\\bad.dll", "pwn")
    with pytest.raises(CodeScanError, match="zip-slip"):
        safe_extract_zip(abs_zip, tmp_path / "out_abs", max_uncompressed_mb=5)

    empty_zip = tmp_path / "empty.zip"
    with zipfile.ZipFile(empty_zip, "w"):
        pass
    assert safe_extract_zip(empty_zip, tmp_path / "out_empty", max_uncompressed_mb=5) == 0


def test_dependency_manifest_handles_flags_comments_and_extras(tmp_path: Path):
    (tmp_path / "requirements.txt").write_text(
        "-r base.txt\n"
        "--extra-index-url https://example.com/simple\n"
        "# a comment\n"
        "django-allauth[socialaccount]>=65.3\n"
        "requests==2.32.0 # inline comment\n",
        encoding="utf-8",
    )
    deps = parse_dependency_manifests(tmp_path)
    assert deps["pypi"] == ["django-allauth", "requests"]


def test_csp3_strict_dynamic_with_nonce_does_not_false_positive_unsafe_inline():
    csp = (
        "default-src 'self'; "
        "script-src 'strict-dynamic' 'nonce-xyz123' 'unsafe-inline'; "
        "object-src 'none'; base-uri 'self'"
    )
    assert evaluate_csp_header(csp, "https://modern.example.com") == []


def test_redactor_masks_unquoted_env_secret_assignments():
    env_text = (
        "DATABASE_PASSWORD=mySuperSecretValue99\n"
        "export STRIPE_API_KEY=unquoted_secret_123456\n"
        "PUBLIC_SITE_URL=https://example.com\n"
    )
    masked = redact_text(env_text)
    assert "mySuperSecretValue99" not in masked
    assert "unquoted_secret_123456" not in masked
    assert "DATABASE_PASSWORD=****" in masked
    assert "export STRIPE_API_KEY=****" in masked
    assert "PUBLIC_SITE_URL=https://example.com" in masked


def test_safe_browsing_error_never_leaks_api_key(monkeypatch):
    import httpx
    from apps.scans.url_scanner import _check_safe_browsing

    fake_key = "SUPER_SECRET_SB_KEY_12345"

    def boom(url, json=None, timeout=None):
        raise httpx.ConnectTimeout(f"Timed out connecting to {url}")

    monkeypatch.setattr(httpx, "post", boom)
    findings, status = _check_safe_browsing("https://example.com", fake_key)
    assert findings == []
    assert fake_key not in status
    assert "error: ConnectTimeout" == status


def test_missing_scan_tasks_handle_deleted_rows_cleanly(tmp_path: Path):
    import uuid
    import pytest
    from apps.scans.tasks import run_code_scan_task, run_url_scan_task

    fake_id = str(uuid.uuid4())
    dummy_zip = tmp_path / "orphan.zip"
    dummy_zip.write_bytes(b"PK")

    # Requires DB access; verified in test_missing_scan_tasks_db below
    assert dummy_zip.exists()


@pytest.mark.django_db
def test_missing_scan_tasks_db(tmp_path: Path):
    import uuid
    from apps.scans.tasks import run_code_scan_task, run_url_scan_task

    fake_id = str(uuid.uuid4())
    dummy_zip = tmp_path / "orphan.zip"
    dummy_zip.write_bytes(b"PK")

    assert run_url_scan_task(fake_id)["status"] == "MISSING"
    assert run_code_scan_task(fake_id, zip_path=str(dummy_zip))["status"] == "MISSING"
    assert not dummy_zip.exists()


@pytest.mark.django_db
def test_guest_scan_enqueues_celery_and_normalizes_url(client, monkeypatch):
    from django.core.cache import cache
    from django.urls import reverse

    cache.clear()
    called = []
    monkeypatch.setattr("apps.web.views.run_code_scan_task.delay", lambda sid: called.append(sid))

    resp = client.post(
        reverse("guest_scan_create_api"),
        data='{"github_repo_url": "https://www.github.com/octocat/Hello-World.git/"}',
        content_type="application/json",
        REMOTE_ADDR="198.51.100.42",
    )
    assert resp.status_code == 201
    data = resp.json()
    assert data["target_url"] == "https://github.com/octocat/Hello-World"
    assert called == [data["id"]]


@pytest.mark.django_db
def test_guest_scan_marks_failed_when_worker_unavailable(client, monkeypatch):
    from django.core.cache import cache
    from django.urls import reverse
    from apps.scans.models import Scan

    cache.clear()

    def down(_sid):
        raise RuntimeError("Redis broker down")

    monkeypatch.setattr("apps.web.views.run_code_scan_task.delay", down)
    resp = client.post(
        reverse("guest_scan_create_api"),
        data='{"github_repo_url": "https://github.com/octocat/Hello-World"}',
        content_type="application/json",
        REMOTE_ADDR="198.51.100.43",
    )
    assert resp.status_code == 201
    scan = Scan.objects.get(pk=resp.json()["id"])
    assert scan.status == Scan.Status.FAILED


@pytest.mark.django_db
def test_dashboard_create_github_ignores_hidden_website_url(client):
    from django.contrib.auth import get_user_model
    from django.urls import reverse
    from apps.projects.models import Project

    user = get_user_model().objects.create_user(username="tabfix", email="tabfix@example.com", password="Pw!123456")
    client.force_login(user)

    with __import__("unittest.mock").mock.patch("apps.web.views.run_code_scan_task.delay"):
        resp = client.post(
            reverse("dashboard_create_project"),
            {
                "mode": "github",
                "name": "RepoOnly",
                "website_url": "https://leftover-from-other-tab.example.com",
                "github_repo_url": "https://github.com/octocat/Hello-World",
            },
            follow=False,
        )
    assert resp.status_code == 302
    proj = Project.objects.get(user=user, name="RepoOnly")
    assert proj.website_url == ""
    assert proj.github_repo_url == "https://github.com/octocat/Hello-World"


@pytest.mark.django_db
def test_zip_upload_cleans_temp_file_when_worker_unavailable(client, monkeypatch):
    from django.contrib.auth import get_user_model
    from django.core.files.uploadedfile import SimpleUploadedFile
    from django.urls import reverse
    from apps.projects.models import Project
    from apps.scans.models import Scan

    user = get_user_model().objects.create_user(username="zipclean", email="zipclean@example.com", password="Pw!123456")
    project = Project.objects.create(user=user, name="ZipProj")
    client.force_login(user)

    seen_paths = []

    def fail_queue(_sid, zip_path=None):
        seen_paths.append(Path(zip_path))
        raise RuntimeError("Broker down")

    monkeypatch.setattr("apps.web.views.run_code_scan_task.delay", fail_queue)
    fake_zip = SimpleUploadedFile("app.zip", b"PK\x05\x06" + b"\x00" * 18, content_type="application/zip")
    resp = client.post(reverse("project_scan_upload_zip_api", args=[project.id]), {"archive": fake_zip})
    assert resp.status_code == 503
    assert len(seen_paths) == 1
    assert not seen_paths[0].exists()
    assert Scan.objects.get(project=project).status == Scan.Status.FAILED


@pytest.mark.django_db
def test_reverify_url_js_secret_scopes_by_file_path(client):
    from unittest.mock import patch
    from django.contrib.auth import get_user_model
    from django.urls import reverse
    from apps.scans.models import Finding, Scan
    from apps.scans.url_scanner import UrlAuditResult

    user = get_user_model().objects.create_user(username="jsreverify", email="jsr@example.com", password="Pw!123456")
    scan = Scan.objects.create(user=user, target_url="https://app.example.com", scan_type=Scan.ScanType.URL, status=Scan.Status.COMPLETED)
    f_a = Finding.objects.create(
        scan=scan,
        source=Finding.Source.SECRET,
        rule_id="url-js-exposed-secret",
        title="Key in a.js",
        severity=Finding.Severity.CRITICAL,
        file_path="https://app.example.com/a.js",
    )
    Finding.objects.create(
        scan=scan,
        source=Finding.Source.SECRET,
        rule_id="url-js-exposed-secret",
        title="Key in b.js",
        severity=Finding.Severity.CRITICAL,
        file_path="https://app.example.com/b.js",
    )
    client.force_login(user)

    mock_audit = UrlAuditResult(
        target_url=scan.target_url,
        findings=[{"rule_id": "url-js-exposed-secret", "file_path": "https://app.example.com/b.js"}],
    )
    with patch("apps.scans.url_scanner.scan_live_url", return_value=mock_audit):
        resp = client.post(reverse("finding_reverify_partial", args=[scan.id, f_a.id]))
    assert resp.status_code == 200
    f_a.refresh_from_db()
    assert f_a.status == Finding.Status.VERIFIED_FIXED


@pytest.mark.django_db
def test_invalid_scan_uuid_returns_404_not_500(client):
    assert client.get("/scans/not-a-valid-uuid/").status_code == 404
    assert client.get("/scans/12345/report/").status_code == 404


def test_no_unsupported_alpine_csp_x_model_in_templates():
    tpl_root = Path(__file__).resolve().parent.parent / "templates"
    for html_file in tpl_root.rglob("*.html"):
        text = html_file.read_text(encoding="utf-8")
        assert "x-model" not in text, f"Unsupported @alpinejs/csp x-model found in {html_file}"


@pytest.mark.django_db
def test_landing_guest_scan_form_uses_vanilla_js_ids(client):
    from django.urls import reverse

    html = client.get(reverse("home")).content.decode("utf-8")
    assert 'id="vs-guest-scan-form"' in html
    assert 'id="vs-guest-repo-url"' in html
    assert 'id="vs-guest-scan-btn"' in html
    assert 'id="vs-guest-scan-error"' in html
    assert "x-model" not in html
    assert "@submit.prevent" not in html


