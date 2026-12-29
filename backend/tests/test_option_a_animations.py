import re
from pathlib import Path
from unittest.mock import patch

import pytest
from django.contrib.auth import get_user_model
from django.urls import reverse

from apps.projects.models import Project
from apps.projects.verification_service import VerificationResult
from apps.scans.models import Finding, Scan

User = get_user_model()


def _resolve_static(rel_path: str) -> Path:
    base_dir = Path(__file__).resolve().parent.parent
    candidates = [
        base_dir.parent / "frontend" / "static" / rel_path,
        base_dir / "static_built" / rel_path,
    ]
    return next((p for p in candidates if p.exists()), candidates[0])


@pytest.fixture
def user(db):
    return User.objects.create_user(username="opta", email="opta@example.com", password="Pw!123456")


def test_compiled_css_has_option_a_rules_and_gpu_only_keyframes():
    css_path = _resolve_static("css/app.css")
    assert css_path.exists(), f"Missing compiled CSS at {css_path}"
    css = css_path.read_text(encoding="utf-8")

    # Keyframes & utilities present
    for token in (
        "aurora-drift-a",
        "aurora-drift-b",
        "aurora-drift-c",
        "grid-sweep",
        "auth-halo-breathe",
        "progress-shimmer",
        "verify-accent-fade",
        "horizon-sweep",
        "vs-aurora-orb-a",
        "vs-aurora-orb-b",
        "vs-aurora-orb-c",
        "vs-grid-sweep-beam",
        "vs-horizon-beam",
        "vs-dash-wash",
        "vs-auth-halo",
        "vs-verify-indigo-glow",
        "vs-verify-emerald-glow",
        "vs-shimmer-bar",
        "vs-card-lift",
        "vs-ambient-layer",
        "vs-report-page",
        "prefers-reduced-motion",
        "@media print",
    ):
        assert token in css, f"Missing '{token}' in compiled app.css"

    # Ensure source input.css @keyframes animate ONLY transform/translate/scale and opacity
    input_css_path = Path(__file__).resolve().parent.parent.parent / "frontend" / "src" / "input.css"
    if input_css_path.exists():
        src = input_css_path.read_text(encoding="utf-8")
        for match in re.finditer(r"@keyframes\s+([\w-]+)\s*\{([\s\S]*?\n\})", src):
            kf_name, kf_body = match.group(1), match.group(2)
            for forbidden in ("filter:", "blur(", "top:", "left:", "right:", "bottom:", "width:", "height:", "box-shadow:", "background-position"):
                assert forbidden not in kf_body, f"@keyframes {kf_name} must not animate {forbidden}"

        # Dashboard card lift transitions `translate` (not `transform`) for Tailwind v4
        assert "transition: translate 200ms ease, border-color 200ms ease" in src


@pytest.mark.django_db
def test_landing_hero_option_a_layers_no_emerald_no_base_opacity0(client):
    resp = client.get(reverse("home"))
    assert resp.status_code == 200
    html = resp.content.decode("utf-8")
    hero_raw = html.split("</section>")[0]
    hero = re.sub(r"<!--[\s\S]*?-->", "", hero_raw)

    assert "vs-ambient-layer" in hero
    assert 'aria-hidden="true"' in hero
    assert "isolate" in hero
    assert "animate-aurora-a" in hero
    assert "animate-aurora-b" in hero
    assert "animate-aurora-c" in hero
    assert "hidden sm:block" in hero  # max 2 orbs on mobile
    assert "animate-grid-sweep" in hero
    assert "animate-horizon-sweep" in hero
    # Zero inline style= on gradients (blocked by CSP style-src 'nonce-...')
    assert "radial-gradient" not in hero
    assert "linear-gradient" not in hero

    # Strictly NO Emerald and NO floating glass security chips
    assert "emerald" not in hero.lower()
    assert "10b981" not in hero.lower()
    assert "16, 185, 129" not in hero

    # Hero stagger classes present and NO base opacity-0 on content
    for delay_cls in ("vs-delay-0", "vs-delay-100", "vs-delay-200", "vs-delay-300"):
        assert delay_cls in hero
    for line in hero.splitlines():
        if "vs-hero-enter" in line:
            assert "opacity-0" not in line


@pytest.mark.django_db
def test_dashboard_static_backdrop_and_card_lift(client, user):
    client.force_login(user)
    project = Project.objects.create(user=user, name="LiftApp", website_url="https://lift.example.com")
    Scan.objects.create(
        project=project,
        user=user,
        target_url=project.website_url,
        scan_type=Scan.ScanType.URL,
        status=Scan.Status.COMPLETED,
        readiness_score=90,
    )
    resp = client.get(reverse("dashboard"))
    assert resp.status_code == 200
    html = resp.content.decode("utf-8")
    assert "vs-ambient-layer" in html
    assert "vs-dash-wash" in html
    assert "radial-gradient" not in html
    assert "animate-aurora" not in html
    assert "animate-grid-sweep" not in html
    assert "vs-card-lift" in html
    assert "hover:-translate-y-0.5" in html


@pytest.mark.django_db
@pytest.mark.parametrize("url_name", ["account_login", "account_signup"])
def test_auth_pages_breathing_halo(client, url_name):
    resp = client.get(reverse(url_name))
    assert resp.status_code == 200
    html = resp.content.decode("utf-8")
    assert "vs-ambient-layer" in html
    assert "motion-safe:animate-auth-halo" in html
    assert "vs-auth-halo" in html
    assert "radial-gradient" not in html


@pytest.mark.django_db
def test_active_scan_progress_wrapper_separated_from_polled_body(client, user):
    client.force_login(user)
    scan = Scan.objects.create(
        user=user,
        target_url="https://active.example.com",
        scan_type=Scan.ScanType.URL,
        status=Scan.Status.RUNNING,
        progress_stage="Running Semgrep AST",
    )
    page = client.get(reverse("scan_detail", args=[scan.id]))
    assert page.status_code == 200
    html = page.content.decode("utf-8")
    assert 'id="vs-scan-progress"' in html
    assert 'id="vs-scan-status-body"' in html
    assert "motion-safe:animate-radar" in html
    assert "motion-safe:animate-shimmer-x" in html
    assert "vs-shimmer-bar" in html
    assert "linear-gradient" not in html
    # Zero fake percentage inside progress wrapper
    progress_block = html.split('id="vs-scan-progress"')[1].split("</section>")[0]
    assert "%" not in re.sub(r"<!--[\s\S]*?-->", "", progress_block)

    # Polled partial must NOT include radar or shimmer (so they never restart)
    poll = client.get(reverse("scan_status_partial", args=[scan.id]))
    assert poll.status_code == 200
    poll_html = poll.content.decode("utf-8")
    assert 'id="vs-scan-status-body"' in poll_html
    assert 'id="vs-scan-progress"' not in poll_html
    assert "animate-radar" not in poll_html
    assert "animate-shimmer-x" not in poll_html


@pytest.mark.django_db
@pytest.mark.parametrize("status", [Scan.Status.COMPLETED, Scan.Status.FAILED])
def test_completed_and_failed_scans_remove_radar_and_shimmer_and_no_ambient_motion(client, user, status):
    client.force_login(user)
    scan = Scan.objects.create(
        user=user,
        target_url="https://done.example.com",
        scan_type=Scan.ScanType.URL,
        status=status,
        readiness_score=85 if status == Scan.Status.COMPLETED else None,
    )
    if status == Scan.Status.COMPLETED:
        Finding.objects.create(
            scan=scan,
            source=Finding.Source.URL,
            title="Already Fixed Header",
            severity=Finding.Severity.MEDIUM,
            status=Finding.Status.VERIFIED_FIXED,
        )
    resp = client.get(reverse("scan_detail", args=[scan.id]))
    assert resp.status_code == 200
    html = re.sub(r"<!--[\s\S]*?-->", "", resp.content.decode("utf-8"))
    assert 'id="vs-scan-progress"' not in html
    assert "animate-radar" not in html
    assert "animate-shimmer-x" not in html
    assert "vs-ambient-layer" not in html
    # Already-verified finding must NOT pop on normal page load
    assert "vs-verify-pop-once" not in html


@pytest.mark.django_db
def test_verify_page_pop_only_on_verification_action(client, user):
    project = Project.objects.create(
        user=user,
        name="AlreadyVerified",
        website_url="https://already.example.com",
        is_domain_verified=True,
    )
    client.force_login(user)
    get_resp = client.get(reverse("project_verify", args=[project.id]))
    assert get_resp.status_code == 200
    get_html = re.sub(r"<!--[\s\S]*?-->", "", get_resp.content.decode("utf-8"))
    assert "vs-verify-pop-once" not in get_html
    assert "vs-verify-accent-in" not in get_html

    # Action response returning verified=True plays one-shot pop + OOB header glow fade-in
    fake_ok = VerificationResult(verified=True, method="meta", detail="Matched meta tag.")
    with patch("apps.web.views.verify_project_domain", return_value=fake_ok):
        post_resp = client.post(reverse("project_verify_htmx", args=[project.id]), {"method": "meta"})
    assert post_resp.status_code == 200
    post_html = post_resp.content.decode("utf-8")
    assert "vs-verify-pop-once" in post_html
    assert "vs-verify-accent-in" in post_html
    assert 'id="vs-verify-badge-area" hx-swap-oob="outerHTML"' in post_html
    assert 'id="vs-verify-header-glow"' in post_html
    assert 'hx-swap-oob="outerHTML"' in post_html


@pytest.mark.django_db
def test_report_page_has_kill_switch_and_no_ambient_or_animations(client, user):
    client.force_login(user)
    scan = Scan.objects.create(
        user=user,
        target_url="https://report-clean.example.com",
        scan_type=Scan.ScanType.URL,
        status=Scan.Status.COMPLETED,
        readiness_score=92,
    )
    resp = client.get(reverse("scan_report", args=[scan.id]))
    assert resp.status_code == 200
    html = re.sub(r"<!--[\s\S]*?-->", "", resp.content.decode("utf-8"))
    assert "vs-report-page" in html
    assert "vs-ambient-layer" not in html
    assert "animate-aurora" not in html
    assert "animate-radar" not in html
    assert "animate-shimmer-x" not in html
    assert "animate-auth-halo" not in html
    assert "animate-grid-sweep" not in html
