from datetime import timedelta

import pytest
from allauth.account.models import EmailAddress
from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.db import IntegrityError, transaction
from django.urls import reverse
from django.utils import timezone

from apps.projects.models import Project
from apps.scans.models import Finding, FindingFeedback, RemediationChat, Scan
from apps.scans.tasks import purge_expired_guest_scans

User = get_user_model()


@pytest.fixture(autouse=True)
def clear_cache(monkeypatch):
    cache.clear()
    # Prevent guest scan API tests from dispatching test-DB UUIDs to the live Celery worker.
    monkeypatch.setattr("apps.web.views.run_code_scan_task.delay", lambda *args, **kwargs: None)
    yield
    cache.clear()


@pytest.fixture
def user_a(db):
    user = User.objects.create_user(
        username="alice",
        email="alice@example.com",
        password="StrongPassword!123",
    )
    EmailAddress.objects.create(user=user, email=user.email, verified=True, primary=True)
    return user


@pytest.fixture
def user_b(db):
    user = User.objects.create_user(
        username="bob",
        email="bob@example.com",
        password="StrongPassword!456",
    )
    EmailAddress.objects.create(user=user, email=user.email, verified=True, primary=True)
    return user


@pytest.mark.django_db
def test_project_unique_website_url_per_user_constraint(user_a, user_b):
    p1 = Project.objects.create(user=user_a, name="App A1", website_url="https://demo.app/")
    assert p1.website_url == "https://demo.app"
    assert p1.verification_token.startswith("vibeshield-verify=")
    assert len(p1.verification_token.split("=", 1)[1]) == 32  # 128-bit hex

    # Same user + same URL must fail
    with pytest.raises(IntegrityError):
        with transaction.atomic():
            Project.objects.create(user=user_a, name="App A2", website_url="https://demo.app")

    # Different user + same URL must succeed
    p_other = Project.objects.create(user=user_b, name="App B1", website_url="https://demo.app")
    assert p_other.verification_token != p1.verification_token

    # Multiple repo-only / zip-only projects with empty website_url are allowed for same user
    repo1 = Project.objects.create(user=user_a, name="Repo 1", website_url="")
    repo2 = Project.objects.create(user=user_a, name="Repo 2", website_url="")
    assert repo1.pk != repo2.pk


@pytest.mark.django_db
def test_strict_user_isolation_on_projects_and_scans(client, user_a, user_b):
    proj_a = Project.objects.create(user=user_a, name="Alice Private", website_url="https://alice.dev")
    scan_a = Scan.objects.create(
        project=proj_a,
        user=user_a,
        target_url="https://alice.dev",
        scan_type=Scan.ScanType.URL,
        status=Scan.Status.COMPLETED,
        readiness_score=84,
    )

    # Bob cannot see or delete Alice's project or scan
    client.force_login(user_b)

    res_list = client.get(reverse("projects_collection_api"))
    assert res_list.status_code == 200
    assert res_list.json()["projects"] == []

    assert client.get(reverse("project_detail_api", args=[proj_a.pk])).status_code == 404
    assert client.delete(reverse("project_detail_api", args=[proj_a.pk])).status_code == 404
    assert client.get(reverse("scan_detail_api", args=[scan_a.pk])).status_code == 404

    # Alice can see both
    client.force_login(user_a)
    assert client.get(reverse("project_detail_api", args=[proj_a.pk])).status_code == 200
    assert client.get(reverse("scan_detail_api", args=[scan_a.pk])).status_code == 200
    assert Project.objects.filter(pk=proj_a.pk).exists()


@pytest.mark.django_db
def test_duplicate_project_url_api_returns_409(client, user_a):
    client.force_login(user_a)
    url = reverse("projects_collection_api")

    r1 = client.post(
        url,
        data='{"name": "First", "website_url": "https://myapp.io"}',
        content_type="application/json",
    )
    assert r1.status_code == 201

    r2 = client.post(
        url,
        data='{"name": "Duplicate", "website_url": "https://myapp.io/"}',
        content_type="application/json",
    )
    assert r2.status_code == 409
    assert r2.json()["error"] == "duplicate_project_url"


@pytest.mark.django_db
def test_guest_scan_rate_limit_3_per_day_per_ip(client):
    url = reverse("guest_scan_create_api")
    payload = '{"github_repo_url": "https://github.com/octocat/Hello-World"}'

    # First 3 guest scans from IP 203.0.113.10 succeed
    for i in range(3):
        resp = client.post(
            url,
            data=payload,
            content_type="application/json",
            REMOTE_ADDR="203.0.113.10",
        )
        assert resp.status_code == 201, f"Request {i + 1} unexpectedly returned {resp.status_code}"
        data = resp.json()
        assert data["is_guest"] is True
        assert data["expires_at"] is not None

    # 4th guest scan from the same IP is rate limited (HTTP 429)
    blocked = client.post(
        url,
        data=payload,
        content_type="application/json",
        REMOTE_ADDR="203.0.113.10",
    )
    assert blocked.status_code == 429
    assert blocked.json()["error"] == "rate_limit_exceeded"

    # A different IP still gets its own quota
    other_ip = client.post(
        url,
        data=payload,
        content_type="application/json",
        REMOTE_ADDR="203.0.113.20",
    )
    assert other_ip.status_code == 201


@pytest.mark.django_db
def test_guest_scan_rejects_non_github_url(client):
    resp = client.post(
        reverse("guest_scan_create_api"),
        data='{"github_repo_url": "http://127.0.0.1:8080/internal"}',
        content_type="application/json",
        REMOTE_ADDR="198.51.100.5",
    )
    assert resp.status_code == 400
    assert resp.json()["error"] == "invalid_github_url"


@pytest.mark.django_db
def test_guest_to_user_session_handoff_on_login(client, user_a):
    # Step 1: Guest creates a scan
    create_resp = client.post(
        reverse("guest_scan_create_api"),
        data='{"github_repo_url": "https://github.com/octocat/Spoon-Knife"}',
        content_type="application/json",
        REMOTE_ADDR="198.51.100.11",
    )
    assert create_resp.status_code == 201
    scan_id = create_resp.json()["id"]

    scan = Scan.objects.get(pk=scan_id)
    assert scan.user is None
    assert scan.guest_session_key
    assert scan.expires_at is not None

    # Guest can view their own scan before logging in
    assert client.get(reverse("scan_detail_api", args=[scan_id])).status_code == 200

    # Login page shows the pending guest scan transfer banner
    login_page = client.get(reverse("account_login"))
    assert login_page.status_code == 200
    assert b"guest scan" in login_page.content

    # Step 2: Guest logs in via allauth email login (Django cycles session key!)
    login_resp = client.post(
        reverse("account_login"),
        data={"login": "alice@example.com", "password": "StrongPassword!123"},
        follow=False,
    )
    assert login_resp.status_code == 302

    # Step 3: Verify automatic handoff cleared guest key & expiry and assigned user_a
    scan.refresh_from_db()
    assert scan.user == user_a
    assert scan.guest_session_key is None
    assert scan.expires_at is None
    assert scan.is_guest is False

    # User can view the transferred scan and dashboard shows transfer confirmation
    assert client.get(reverse("scan_detail_api", args=[scan_id])).status_code == 200
    dash = client.get(reverse("dashboard"))
    assert dash.status_code == 200
    assert b"transferred into your account" in dash.content


@pytest.mark.django_db
def test_guest_to_user_session_handoff_on_signup(client):
    create_resp = client.post(
        reverse("guest_scan_create_api"),
        data='{"github_repo_url": "https://github.com/octocat/Hello-World"}',
        content_type="application/json",
        REMOTE_ADDR="198.51.100.12",
    )
    assert create_resp.status_code == 201
    scan_id = create_resp.json()["id"]

    signup_resp = client.post(
        reverse("account_signup"),
        data={
            "email": "newfounder@example.com",
            "password1": "UltraSecure#2026!",
            "password2": "UltraSecure#2026!",
        },
        follow=False,
    )
    assert signup_resp.status_code == 302

    new_user = User.objects.get(email="newfounder@example.com")
    scan = Scan.objects.get(pk=scan_id)
    assert scan.user == new_user
    assert scan.guest_session_key is None
    assert scan.expires_at is None


@pytest.mark.django_db
def test_purge_expired_guest_scans_task(user_a):
    now = timezone.now()
    expired_guest = Scan.objects.create(
        user=None,
        guest_session_key="expired-key",
        target_url="https://github.com/a/expired",
        expires_at=now - timedelta(minutes=5),
    )
    Finding.objects.create(
        scan=expired_guest,
        source=Finding.Source.SAST,
        title="Test finding",
        severity=Finding.Severity.HIGH,
    )

    active_guest = Scan.objects.create(
        user=None,
        guest_session_key="active-key",
        target_url="https://github.com/a/active",
        expires_at=now + timedelta(hours=12),
    )

    user_scan = Scan.objects.create(
        user=user_a,
        target_url="https://github.com/a/owned",
        expires_at=now - timedelta(days=5),  # even if set, owned scans must never be purged
    )

    deleted_count = purge_expired_guest_scans()
    assert deleted_count >= 1
    assert not Scan.objects.filter(pk=expired_guest.pk).exists()
    assert not Finding.objects.filter(scan_id=expired_guest.pk).exists()
    assert Scan.objects.filter(pk=active_guest.pk).exists()
    assert Scan.objects.filter(pk=user_scan.pk).exists()


@pytest.mark.django_db
def test_finding_feedback_and_chat_models(user_a):
    scan = Scan.objects.create(user=user_a, target_url="https://app.example.com")
    finding = Finding.objects.create(
        scan=scan,
        source=Finding.Source.SECRET,
        title="Hardcoded API Key",
        severity=Finding.Severity.CRITICAL,
        redacted_snippet="api_key = 'sk_live_****'",
        ml_true_positive_prob=0.94,
    )
    fb = FindingFeedback.objects.create(
        finding=finding,
        user=user_a,
        label=FindingFeedback.Label.CONFIRMED_TP,
    )
    assert fb.pk is not None

    with pytest.raises(IntegrityError):
        with transaction.atomic():
            FindingFeedback.objects.create(
                finding=finding,
                user=user_a,
                label=FindingFeedback.Label.FALSE_POSITIVE,
            )

    msg = RemediationChat.objects.create(
        finding=finding,
        user=user_a,
        role=RemediationChat.Role.USER,
        content="Why is exposing sk_live_**** dangerous?",
    )
    assert msg.finding == finding


@pytest.mark.django_db
def test_auth_pages_and_csp_nonce_header(client):
    for route in ("home", "account_login", "account_signup"):
        resp = client.get(reverse(route))
        assert resp.status_code == 200
        csp = resp.headers.get("Content-Security-Policy", "")
        assert "nonce-" in csp
        assert "frame-ancestors 'none'" in csp
        assert "object-src 'none'" in csp
