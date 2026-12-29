import json
import shutil
import tempfile
import zipfile
from pathlib import Path

import httpx
import pytest
from django.contrib.auth import get_user_model
from django.urls import reverse

from apps.projects.models import Project
from apps.scans.code_scanner import (
    CodeScanError,
    check_github_repo_size_mb,
    parse_dependency_manifests,
    parse_gitleaks_json,
    parse_osv_json,
    parse_semgrep_json,
    safe_extract_zip,
    scan_local_directory,
)
from apps.scans.models import Finding, Scan
from apps.scans.redactor import redact_text
from apps.scans.scoring import compute_readiness_score, summarize_findings
from apps.scans.tasks import _persist_findings_and_score
from apps.scans.url_scanner import evaluate_csp_header, scan_live_url
from apps.web.views import normalize_public_github_url

User = get_user_model()


def _public_resolver(_h: str, _p: int) -> list[str]:
    return ["93.184.216.34"]


def _docker_scanner_available() -> bool:
    import os
    if os.getenv("SCANNER_SOCKET"):
        return True
    try:
        import docker

        client = docker.from_env()
        client.images.get("vibeshield-scanner:latest")
        return True
    except Exception:
        return False


def test_secret_redactor_masks_common_tokens():
    # Construct synthetic test tokens at runtime to avoid static credential scanners.
    stripe_tok = "sk_live_" + "AbCdEfGhIjKlMnOpQrSt1234"
    gh_tok = "ghp_" + "1234567890abcdef1234567890abcdef1234"
    aws_tok = "AKIA" + "IOSFODNN7EXAMPLE"
    db_url = "postgresql://admin:SuperSecretPass99@db.internal:5432/prod"
    pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAtest\n-----END RSA PRIVATE KEY-----"

    assert stripe_tok not in redact_text(stripe_tok)
    assert redact_text(stripe_tok) == "sk_live_****"
    assert redact_text(gh_tok) == "ghp_****"
    assert redact_text(aws_tok) == "AKIA****"
    assert "SuperSecretPass99" not in redact_text(db_url)
    assert "****@db.internal" in redact_text(db_url)
    assert "MIIEowIBAAKCAQEAtest" not in redact_text(pem)
    assert "****REDACTED****" in redact_text(pem)


def test_normalize_public_github_url_strict():
    assert normalize_public_github_url("https://github.com/octocat/Hello-World") == "https://github.com/octocat/Hello-World"
    assert normalize_public_github_url("https://github.com/octocat/Hello-World.git") == "https://github.com/octocat/Hello-World"
    assert normalize_public_github_url("https://github.com/octocat/Hello-World/extra/path") is None
    assert normalize_public_github_url("https://github.com/octocat/Hello-World?foo=bar") is None
    assert normalize_public_github_url("https://evil.example.com/octocat/Hello-World") is None


def test_readiness_score_weights_and_ignores_fixed_or_suppressed():
    findings = [
        {"severity": "CRITICAL", "source": "SECRET", "status": "OPEN"},
        {"severity": "HIGH", "source": "SAST", "status": "OPEN"},
        {"severity": "MEDIUM", "source": "URL", "status": "VERIFIED_FIXED"},
        {"severity": "CRITICAL", "source": "SAST", "status": "OPEN", "is_suppressed_fp": True},
        {"severity": "LOW", "source": "URL", "status": "FALSE_POSITIVE"},
    ]
    # 100 - 22 (critical) - 12 (high) = 66
    assert compute_readiness_score(findings) == 66
    summary = summarize_findings(findings)
    assert summary["open_count"] == 2
    assert summary["fixed_count"] == 1
    assert summary["suppressed_count"] == 2


def test_evaluate_csp_header_strong_vs_weak():
    weak = evaluate_csp_header("default-src 'self'; script-src 'unsafe-inline' 'unsafe-eval' *", "https://a.test")
    rule_ids = {f["rule_id"] for f in weak}
    assert "url-csp-unsafe-inline" in rule_ids
    assert "url-csp-unsafe-eval" in rule_ids
    assert "url-csp-wildcard-script" in rule_ids
    assert "url-csp-missing-object-src" in rule_ids
    assert "url-csp-missing-base-uri" in rule_ids

    strong = evaluate_csp_header(
        "default-src 'self'; script-src 'self' 'nonce-abc123'; object-src 'none'; base-uri 'self'",
        "https://a.test",
    )
    assert strong == []


def test_scan_live_url_detects_misconfigs_env_and_redacts_js_secrets():
    fake_stripe = "sk_live_" + "ZyXwVuTsRqPoNmLkJiHg9876"

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/":
            return httpx.Response(
                200,
                headers={
                    "Content-Type": "text/html; charset=utf-8",
                    "Access-Control-Allow-Origin": "*",
                    "Access-Control-Allow-Credentials": "true",
                    "Set-Cookie": "sid=abc123; Path=/",
                },
                text='<html><body><script src="/app.js"></script></body></html>',
            )
        if path == "/.env":
            return httpx.Response(200, text="DATABASE_URL=postgres://u:p@host/db\n")
        if path == "/.git/config":
            return httpx.Response(200, text="<!doctype html><html><body>SPA fallback</body></html>")
        if path == "/app.js":
            return httpx.Response(200, text=f'const k = "{fake_stripe}";')
        return httpx.Response(404)

    audit = scan_live_url(
        "https://vuln.example.com/",
        transport=httpx.MockTransport(handler),
        resolver=_public_resolver,
        safe_browsing_api_key="",
    )
    assert audit.ssrf_blocked is False
    assert audit.checks_run["safe_browsing"].startswith("skipped:")

    rule_ids = {f["rule_id"] for f in audit.findings}
    assert "url-cors-wildcard-credentials" in rule_ids
    assert "url-missing-hsts" in rule_ids
    assert "url-missing-csp" in rule_ids
    assert "url-cookie-flags-sid" in rule_ids
    assert "url-exposed-env" in rule_ids
    # SPA HTML fallback on /.git/config must NOT trigger false positive
    assert "url-exposed-git-config" not in rule_ids
    assert "url-js-exposed-secret" in rule_ids

    # Ensure zero raw secret leakage in findings
    blob = json.dumps(audit.findings)
    assert fake_stripe not in blob
    assert "sk_live_****" in blob


def test_scan_live_url_blocks_ssrf():
    audit = scan_live_url("http://169.254.169.254/latest/meta-data/")
    assert audit.ssrf_blocked is True
    assert audit.error


def test_safe_extract_zip_blocks_zip_slip_and_allows_clean_zip(tmp_path: Path):
    evil_zip = tmp_path / "evil.zip"
    with zipfile.ZipFile(evil_zip, "w") as zf:
        zf.writestr("../escape.txt", "pwned")
    with pytest.raises(CodeScanError, match="zip-slip"):
        safe_extract_zip(evil_zip, tmp_path / "out_evil", max_uncompressed_mb=5)

    clean_zip = tmp_path / "clean.zip"
    with zipfile.ZipFile(clean_zip, "w") as zf:
        zf.writestr("src/app.py", "print('hello')")
        zf.writestr("package.json", '{"dependencies": {"express": "^4.19.0"}}')
    count = safe_extract_zip(clean_zip, tmp_path / "out_clean", max_uncompressed_mb=5)
    assert count == 2
    deps = parse_dependency_manifests(tmp_path / "out_clean")
    assert deps["npm"] == ["express"]


def test_github_size_precheck_enforces_limit_and_private_rejection():
    ok_transport = httpx.MockTransport(
        lambda _r: httpx.Response(200, json={"private": False, "size": 5120})  # 5 MB
    )
    assert check_github_repo_size_mb(
        "https://github.com/octocat/Hello-World", max_mb=20, transport=ok_transport
    ) == pytest.approx(5.0)

    big_transport = httpx.MockTransport(
        lambda _r: httpx.Response(200, json={"private": False, "size": 30720})  # 30 MB
    )
    with pytest.raises(CodeScanError, match="exceeds"):
        check_github_repo_size_mb(
            "https://github.com/octocat/HugeRepo", max_mb=20, transport=big_transport
        )

    priv_transport = httpx.MockTransport(
        lambda _r: httpx.Response(200, json={"private": True, "size": 100})
    )
    with pytest.raises(CodeScanError, match="Private"):
        check_github_repo_size_mb(
            "https://github.com/octocat/Secret", max_mb=20, transport=priv_transport
        )


def test_unified_parsers_redact_secrets():
    fake_tok = "sk_live_" + "1234567890abcdefghij"
    sem = parse_semgrep_json(
        json.dumps(
            {
                "results": [
                    {
                        "check_id": "rules.vibeshield-python-debug-true",
                        "path": "/tmp/target/app.py",
                        "start": {"line": 4},
                        "extra": {
                            "severity": "WARNING",
                            "message": f"bad key {fake_tok}",
                            "lines": f"key = '{fake_tok}'",
                            "metadata": {"cwe": "CWE-489", "owasp": "A05:2021"},
                        },
                    }
                ]
            }
        )
    )
    assert len(sem) == 1
    assert sem[0]["file_path"] == "app.py"
    assert fake_tok not in json.dumps(sem)

    gl = parse_gitleaks_json(
        json.dumps([{"RuleID": "stripe", "File": "/tmp/target/cfg.js", "StartLine": 2, "Match": fake_tok}])
    )
    assert len(gl) == 1
    assert fake_tok not in json.dumps(gl)

    osv = parse_osv_json(
        json.dumps(
            {
                "results": [
                    {
                        "source": {"path": "/tmp/target/package-lock.json"},
                        "packages": [
                            {
                                "package": {"name": "lodash", "version": "4.17.15"},
                                "vulnerabilities": [
                                    {"id": "GHSA-test", "summary": "Proto pollution", "database_specific": {"severity": "HIGH"}}
                                ],
                            }
                        ],
                    }
                ]
            }
        )
    )
    assert len(osv) == 1
    assert osv[0]["source"] == "DEP"


@pytest.mark.django_db
def test_persist_findings_and_score_and_project_length_validation(client):
    user = User.objects.create_user(username="p3", email="p3@example.com", password="Pw!123456")
    client.force_login(user)

    # Hardening check: >160 char project name returns 400 cleanly
    too_long = client.post(
        reverse("projects_collection_api"),
        data=json.dumps({"name": "A" * 200}),
        content_type="application/json",
    )
    assert too_long.status_code == 400
    assert too_long.json()["error"] == "invalid_name"

    project = Project.objects.create(user=user, name="VulnApp", website_url="https://vuln.example.com")
    scan = Scan.objects.create(project=project, user=user, target_url=project.website_url, scan_type=Scan.ScanType.URL)
    fake_tok = "sk_live_" + "9999999999abcdefghij"

    _persist_findings_and_score(
        scan,
        [
            {
                "source": "SECRET",
                "rule_id": "test-secret",
                "title": "Exposed key",
                "severity": "CRITICAL",
                "redacted_snippet": f"STRIPE_KEY={fake_tok}",
                "plain_english_summary": f"Found {fake_tok}",
                "status": "OPEN",
            }
        ],
        {"checks_run": {"homepage": "http_200"}},
    )
    scan.refresh_from_db()
    assert scan.status == Scan.Status.COMPLETED
    assert scan.readiness_score == 78

    f = Finding.objects.get(scan=scan)
    assert fake_tok not in f.redacted_snippet
    assert fake_tok not in f.plain_english_summary
    assert "sk_live_****" in f.redacted_snippet

    findings_resp = client.get(reverse("scan_findings_api", args=[scan.id]))
    assert findings_resp.status_code == 200
    assert len(findings_resp.json()["findings"]) == 1


@pytest.mark.skipif(not _docker_scanner_available(), reason="Docker vibeshield-scanner image not available")
def test_live_ephemeral_docker_sandbox_scan_and_cleanup():
    tmp_dir = Path(tempfile.mkdtemp(prefix="vs_fixture_"))
    (tmp_dir / "app.py").write_text(
        "app.run(debug=True)\nitem = Order.objects.get(id=request.GET['id'])\n",
        encoding="utf-8",
    )
    (tmp_dir / "client.js").write_text(
        'el.innerHTML = userInput;\napp.use(cors({ origin: "*", credentials: true }));\n',
        encoding="utf-8",
    )
    (tmp_dir / "package.json").write_text(
        '{"dependencies": {"express": "^4.19.0"}}\n', encoding="utf-8"
    )
    (tmp_dir / "requirements.txt").write_text("flask==3.0.0\n", encoding="utf-8")

    synthetic = "ghp_" + "1234567890abcdef1234567890abcdef1234"
    (tmp_dir / "settings.py").write_text(f'GITHUB_TOKEN = "{synthetic}"\n', encoding="utf-8")
    result = scan_local_directory(tmp_dir, cleanup_dir=True)
    assert result.sandbox_status == "completed"
    assert result.temp_cleaned is True
    assert not tmp_dir.exists()
    assert result.dependencies == {"npm": ["express"], "pypi": ["flask"]}
    rule_ids = {f["rule_id"] for f in result.findings}
    assert any(f["source"] == "DEP" for f in result.findings)
    assert any(f["source"] == "SECRET" for f in result.findings)
    assert synthetic not in json.dumps(result.findings)
    assert any("vibeshield-python-debug-true" in r for r in rule_ids)
    assert any("vibeshield-django-missing-owner-filter" in r for r in rule_ids)
    assert any("vibeshield-js-innerhtml-assignment" in r for r in rule_ids)
    assert any("vibeshield-cors-wildcard-credentials" in r for r in rule_ids)


def test_cors_literal_wildcard_is_low_and_reflected_origin_is_critical():
    from apps.scans.finding_quality import get_plain_english_impact

    # 1. Literal '*' with credentials -> LOW with contradictory-settings insight
    def literal_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/":
            return httpx.Response(
                200,
                headers={
                    "Content-Type": "text/html",
                    "Access-Control-Allow-Origin": "*",
                    "Access-Control-Allow-Credentials": "true",
                },
                text="<html></html>",
            )
        return httpx.Response(404)

    lit = scan_live_url(
        "https://lit.example.com/",
        transport=httpx.MockTransport(literal_handler),
        resolver=_public_resolver,
        safe_browsing_api_key="",
        probe_sensitive_paths=False,
        inspect_js_bundles=False,
    )
    by_id = {f["rule_id"]: f for f in lit.findings}
    assert by_id["url-cors-wildcard-credentials"]["severity"] == "LOW"
    assert "url-cors-reflected-origin" not in by_id
    lit_plain, _ = get_plain_english_impact(rule_id="url-cors-wildcard-credentials", source="URL")
    assert lit_plain == (
        "Your sharing settings contradict each other. Browsers currently block this, "
        "so it does not expose signed-in data by itself. List only the websites you trust."
    )

    # 2. Reflected arbitrary Origin -> CRITICAL under url-cors-reflected-origin
    seen_origins = []

    def reflect_handler(request: httpx.Request) -> httpx.Response:
        origin = request.headers.get("origin")
        if origin:
            seen_origins.append(origin)
            return httpx.Response(
                200,
                headers={
                    "Content-Type": "text/html",
                    "Access-Control-Allow-Origin": origin,
                    "Access-Control-Allow-Credentials": "true",
                },
                text="<html></html>",
            )
        return httpx.Response(200, headers={"Content-Type": "text/html"}, text="<html></html>")

    ref = scan_live_url(
        "https://ref.example.com/",
        transport=httpx.MockTransport(reflect_handler),
        resolver=_public_resolver,
        safe_browsing_api_key="",
        probe_sensitive_paths=False,
        inspect_js_bundles=False,
    )
    assert "https://vibeshield-probe.invalid" in seen_origins
    assert "null" in seen_origins
    ref_findings = [f for f in ref.findings if f["rule_id"] == "url-cors-reflected-origin"]
    assert len(ref_findings) == 1
    assert ref_findings[0]["severity"] == "CRITICAL"
    assert "https://vibeshield-probe.invalid" in ref_findings[0]["redacted_snippet"]
    assert "null" in ref_findings[0]["redacted_snippet"]
    ref_plain, _ = get_plain_english_impact(rule_id="url-cors-reflected-origin", source="URL")
    assert ref_plain == (
        "Your live site tells browsers that any other website may send logged-in requests to it. "
        "A malicious site open in another tab could try to read or modify private user data. "
        "Allow only your own trusted website addresses."
    )

    # 3. Only null Origin reflected -> still CRITICAL
    def null_handler(request: httpx.Request) -> httpx.Response:
        if request.headers.get("origin") == "null":
            return httpx.Response(
                200,
                headers={
                    "Access-Control-Allow-Origin": "null",
                    "Access-Control-Allow-Credentials": "true",
                },
                text="<html></html>",
            )
        return httpx.Response(200, headers={"Content-Type": "text/html"}, text="<html></html>")

    null_res = scan_live_url(
        "https://null.example.com/",
        transport=httpx.MockTransport(null_handler),
        resolver=_public_resolver,
        safe_browsing_api_key="",
        probe_sensitive_paths=False,
        inspect_js_bundles=False,
    )
    assert any(f["rule_id"] == "url-cors-reflected-origin" and f["severity"] == "CRITICAL" for f in null_res.findings)

    # 4. Cross-host redirect during CORS probe is blocked by SSRF guard
    def redirect_handler(request: httpx.Request) -> httpx.Response:
        if request.headers.get("origin"):
            return httpx.Response(302, headers={"Location": "https://other.evil.example/steal"})
        return httpx.Response(200, headers={"Content-Type": "text/html"}, text="<html></html>")

    redir_res = scan_live_url(
        "https://redir.example.com/",
        transport=httpx.MockTransport(redirect_handler),
        resolver=_public_resolver,
        safe_browsing_api_key="",
        probe_sensitive_paths=False,
        inspect_js_bundles=False,
    )
    assert not any(f["rule_id"] == "url-cors-reflected-origin" for f in redir_res.findings)


def test_csp_sha512_script_elem_attr_and_object_src_default_fallback():
    # SHA-512 suppresses unsafe-inline false alarm
    sha512_csp = (
        "default-src 'none'; "
        "script-src 'self' 'sha512-abcdef123456' 'unsafe-inline'; "
        "base-uri 'self'"
    )
    res_sha512 = evaluate_csp_header(sha512_csp, "https://a.test")
    assert res_sha512 == []  # Also verifies object-src inherits default-src 'none'!

    # script-src-elem safe via nonce, but script-src-attr falls back to unsafe script-src -> caught once
    attr_fallback = (
        "default-src 'none'; "
        "script-src 'unsafe-inline'; "
        "script-src-elem 'nonce-abc'; "
        "base-uri 'self'"
    )
    res_attr_fb = evaluate_csp_header(attr_fallback, "https://a.test")
    inline_hits = [f for f in res_attr_fb if f["rule_id"] == "url-csp-unsafe-inline"]
    assert len(inline_hits) == 1
    assert "script-src-attr" in inline_hits[0]["plain_english_summary"]

    # Explicit script-src-attr 'unsafe-inline' even with script-src nonce -> caught once
    explicit_attr = (
        "default-src 'none'; "
        "script-src 'nonce-abc'; "
        "script-src-attr 'unsafe-inline'; "
        "base-uri 'self'"
    )
    res_exp_attr = evaluate_csp_header(explicit_attr, "https://a.test")
    exp_hits = [f for f in res_exp_attr if f["rule_id"] == "url-csp-unsafe-inline"]
    assert len(exp_hits) == 1

    # Both script-src-elem and script-src-attr unsafe -> still reported ONLY ONCE
    both_unsafe = "default-src 'self'; script-src 'unsafe-inline'; object-src 'none'; base-uri 'self'"
    res_both = evaluate_csp_header(both_unsafe, "https://a.test")
    assert len([f for f in res_both if f["rule_id"] == "url-csp-unsafe-inline"]) == 1

    # default-src 'self' (not 'none') still flags missing object-src
    res_obj = evaluate_csp_header("default-src 'self'; base-uri 'self'", "https://a.test")
    assert any(f["rule_id"] == "url-csp-missing-object-src" for f in res_obj)


def test_framing_directive_parsing_and_xfo_strict_rules():
    def check_headers(hdrs: dict[str, str]) -> bool:
        def h(_req: httpx.Request) -> httpx.Response:
            return httpx.Response(200, headers={"Content-Type": "text/html", **hdrs}, text="<html></html>")

        audit = scan_live_url(
            "https://frame.example.com/",
            transport=httpx.MockTransport(h),
            resolver=_public_resolver,
            safe_browsing_api_key="",
            probe_sensitive_paths=False,
            inspect_js_bundles=False,
        )
        return any(f["rule_id"] == "url-missing-xfo" for f in audit.findings)

    # frame-ancestors present -> judged ALONE (X-Frame-Options ignored!)
    assert check_headers({"Content-Security-Policy": "frame-ancestors 'none'", "X-Frame-Options": "ALLOWALL"}) is False
    assert check_headers({"Content-Security-Policy": "frame-ancestors 'self'"}) is False
    assert check_headers({"Content-Security-Policy": "frame-ancestors *", "X-Frame-Options": "DENY"}) is True
    assert check_headers({"Content-Security-Policy": "frame-ancestors https:", "X-Frame-Options": "DENY"}) is True
    assert check_headers({"Content-Security-Policy": "frame-ancestors http:", "X-Frame-Options": "DENY"}) is True
    assert check_headers({"Content-Security-Policy": "frame-ancestors ;", "X-Frame-Options": "DENY"}) is True

    # frame-ancestors absent -> accept X-Frame-Options ONLY with DENY or SAMEORIGIN
    assert check_headers({"X-Frame-Options": "DENY"}) is False
    assert check_headers({"X-Frame-Options": "sameorigin"}) is False
    assert check_headers({"X-Frame-Options": "ALLOW-FROM https://evil.example"}) is True
    assert check_headers({"X-Frame-Options": "ALLOWALL"}) is True
    assert check_headers({}) is True

