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
    return User.objects.create_user(username="redesign", email="redesign@example.com", password="Pw!123456")


def test_compiled_css_has_warm_editorial_tokens_and_gpu_only_keyframes():
    css_path = _resolve_static("css/app.css")
    assert css_path.exists(), f"Missing compiled CSS at {css_path}"
    css = css_path.read_text(encoding="utf-8")

    # Warm editorial tokens & self-hosted fonts present
    for token in (
        "#0d0e0d",
        "#141513",
        "#1b1c19",
        "#2a2c27",
        "#67695f",
        "#7c7f73",
        "#f2f0ea",
        "#a5a398",
        "#919387",
        "#e5a93c",
        "plus-jakarta-sans-700.woff2",
        "inter-400.woff2",
        "jetbrains-mono-400.woff2",
        "vs-inspect-scanline",
        "vs-inspect-diff-add",
        "vs-scan-beam",
        "vs-draft-grid",
        "vs-warm-wash-a",
        "vs-warm-wash-b",
        "vs-draft-sheen",
        "vs-hairline-beam",
        "vs-dash-ambient",
        "vs-auth-warm-glow",
        "vs-pill-critical",
        "vs-pill-verified",
        "vs-tab-btn",
        "vs-report-page",
        "prefers-reduced-motion",
        "@media print",
    ):
        assert token in css, f"Missing '{token}' in compiled app.css"

    # Old aurora/orb animations removed completely
    for forbidden_old in ("aurora-drift", "vs-aurora-orb", "vs-auth-halo", "vs-dash-wash"):
        assert forbidden_old not in css, f"Deprecated '{forbidden_old}' should be removed from app.css"

    # Source @keyframes animate ONLY transform/translate/scale/rotate and opacity
    input_css_path = Path(__file__).resolve().parent.parent.parent / "frontend" / "src" / "input.css"
    if input_css_path.exists():
        src = input_css_path.read_text(encoding="utf-8")
        for match in re.finditer(r"@keyframes\s+([\w-]+)\s*\{([\s\S]*?\n\})", src):
            kf_name, kf_body = match.group(1), match.group(2)
            for forbidden in ("filter:", "blur(", "top:", "left:", "right:", "bottom:", "width:", "height:", "box-shadow:", "background-position"):
                assert forbidden not in kf_body, f"@keyframes {kf_name} must not animate {forbidden}"


def test_templates_have_zero_inline_styles_and_zero_sparkle_icons():
    tpl_root = Path(__file__).resolve().parent.parent / "templates"
    inline_re = re.compile(r'(?<![-\w])style\s*=\s*["\']')
    for tpl in sorted(tpl_root.rglob("*.html")):
        raw = re.sub(r"<!--[\s\S]*?-->", "", tpl.read_text(encoding="utf-8"))
        assert not inline_re.search(raw), f"Inline style attribute found in {tpl.relative_to(tpl_root)}"
        assert "sparkles" not in raw.lower(), f"Sparkle icon found in {tpl.relative_to(tpl_root)}"
        assert "fonts.googleapis.com" not in raw, f"External Google Fonts link found in {tpl.relative_to(tpl_root)}"


@pytest.mark.django_db
def test_landing_hero_inspection_demo_no_aurora_no_emerald_no_base_opacity0(client):
    resp = client.get(reverse("home"))
    assert resp.status_code == 200
    html = resp.content.decode("utf-8")
    hero = re.sub(r"<!--[\s\S]*?-->", "", html.split("</section>")[0])

    # Custom editorial elements + warm natural atmospheric layers present
    assert 'id="vs-inspect-demo"' in hero
    assert 'id="vs-inspect-replay"' in hero
    assert 'id="vs-inspect-fix-toggle"' in hero
    assert 'id="vs-inspect-scanline"' in hero
    assert "sk_live_" in hero
    assert "STRIPE_SECRET_KEY" in hero
    assert "vs-local-dot-grid" in hero
    assert "vs-draft-grid" in hero
    assert "vs-warm-wash-a" in hero
    assert "vs-warm-wash-b" in hero
    assert "vs-draft-sheen" in hero
    assert "vs-hairline-beam" in hero
    assert "Example finding" in hero
    assert "Four steps from commit to launch." in html
    assert 'id="workflow" class="scroll-mt-16' in html

    # No aurora / orbs / emerald literals / inline gradients
    assert "animate-aurora" not in hero
    assert "vs-aurora-orb" not in hero
    assert "radial-gradient" not in hero
    assert "linear-gradient" not in hero
    assert "emerald" not in hero.lower()
    assert "10b981" not in hero.lower()

    # Hero stagger classes present and NO base opacity-0 on content
    for delay_cls in ("vs-delay-0", "vs-delay-70", "vs-delay-140", "vs-delay-210", "vs-delay-280"):
        assert delay_cls in hero
    for line in hero.splitlines():
        if "vs-hero-enter" in line:
            assert "opacity-0" not in line


@pytest.mark.django_db
def test_dashboard_compact_project_rows(client, user):
    client.force_login(user)
    project = Project.objects.create(user=user, name="RowApp", website_url="https://row.example.com")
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
    assert "vs-project-row" in html
    assert "vs-dash-ambient" in html
    assert "vs-draft-grid" in html
    assert "RowApp" in html
    assert "Readiness" in html
    assert "Last scan" in html
    assert "animate-aurora" not in html
    assert "animate-warm-drift" not in html
    assert "vs-dash-wash" not in html


@pytest.mark.django_db
@pytest.mark.parametrize("url_name", ["account_login", "account_signup"])
def test_auth_pages_quiet_editorial_layout(client, url_name):
    resp = client.get(reverse(url_name))
    assert resp.status_code == 200
    html = resp.content.decode("utf-8")
    assert "vs-input" in html
    assert "vs-auth-warm-glow" in html
    assert "motion-safe:animate-auth-warm" in html
    assert "animate-auth-halo" not in html
    assert "vs-auth-halo" not in html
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
    assert "vs-scan-beam" in html
    assert "motion-safe:animate-inspect-sweep" in html
    assert "linear-gradient" not in html
    # Zero fake percentage inside progress wrapper
    progress_block = html.split('id="vs-scan-progress"')[1].split("</section>")[0]
    assert "%" not in re.sub(r"<!--[\s\S]*?-->", "", progress_block)

    # Polled partial must NOT include inspection sweep beam (never restarts)
    poll = client.get(reverse("scan_status_partial", args=[scan.id]))
    assert poll.status_code == 200
    poll_html = poll.content.decode("utf-8")
    assert 'id="vs-scan-status-body"' in poll_html
    assert 'id="vs-scan-progress"' not in poll_html
    assert "vs-scan-beam" not in poll_html
    assert "animate-inspect-sweep" not in poll_html


@pytest.mark.django_db
@pytest.mark.parametrize("status", [Scan.Status.COMPLETED, Scan.Status.FAILED])
def test_completed_and_failed_scans_remove_beam_and_no_ambient_motion(client, user, status):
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
    assert "vs-scan-beam" not in html
    assert "animate-inspect-sweep" not in html
    assert "vs-ambient-layer" not in html
    assert "vs-verify-pop-once" not in html
    if status == Scan.Status.COMPLETED:
        assert "Launch-Readiness Score" in html
        assert "Open Severity Breakdown" in html
        assert "Readiness Trend" in html
        assert "overflow-x-auto overflow-y-hidden" in html
        assert "Filtered FP" in html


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

    fake_ok = VerificationResult(verified=True, method="meta", detail="Matched meta tag.")
    with patch("apps.web.views.verify_project_domain", return_value=fake_ok):
        post_resp = client.post(reverse("project_verify_htmx", args=[project.id]), {"method": "meta"})
    assert post_resp.status_code == 200
    post_html = post_resp.content.decode("utf-8")
    assert "vs-verify-pop-once" in post_html
    assert 'id="vs-verify-badge-area" hx-swap-oob="outerHTML"' in post_html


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
    assert "animate-inspect-sweep" not in html
    assert "animate-fade-up" not in html
    assert "animate-aurora" not in html
