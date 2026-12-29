from types import SimpleNamespace

import dns.resolver
import httpx
import pytest
from django.contrib.auth import get_user_model
from django.urls import reverse

from apps.projects.models import Project
from apps.projects.ssrf_guard import (
    SSRFBlockedError,
    safe_http_get,
    validate_public_url,
)
from apps.projects.verification_service import (
    generate_verification_token,
    verify_dns_txt,
    verify_html_meta,
    verify_project_domain,
    verify_root_file,
)

User = get_user_model()


def _public_resolver(_hostname: str, _port: int) -> list[str]:
    return ["93.184.216.34"]


@pytest.mark.parametrize(
    "bad_url",
    [
        "http://127.0.0.1/",
        "http://127.0.0.1:8000/admin",
        "http://localhost/secret",
        "http://api.localhost/internal",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.1/",
        "http://172.16.5.4/",
        "http://192.168.1.10/",
        "http://100.64.0.1/",
        "http://0.0.0.0/",
        "http://[::1]/",
        "http://[fc00::1]/",
        "http://[fe80::1]/",
        "http://[::ffff:127.0.0.1]/",
        "http://[::ffff:169.254.169.254]/",
        "file:///etc/passwd",
        "ftp://example.com/file",
        "javascript:alert(1)",
        "https://user:pass@example.com/",
        "https://example.com/\r\nInjected: true",
    ],
)
def test_ssrf_blocks_forbidden_urls_and_private_ranges(bad_url):
    with pytest.raises(SSRFBlockedError):
        validate_public_url(bad_url, resolver=_public_resolver)


def test_ssrf_blocks_dns_resolving_to_metadata_or_loopback():
    with pytest.raises(SSRFBlockedError, match="Link-local"):
        validate_public_url(
            "https://evil-rebind.example.com/",
            resolver=lambda _h, _p: ["169.254.169.254"],
        )

    with pytest.raises(SSRFBlockedError, match="Loopback"):
        validate_public_url(
            "https://sneaky.example.com/",
            resolver=lambda _h, _p: ["93.184.216.34", "127.0.0.1"],
        )


def test_ssrf_blocks_blind_cross_host_redirect():
    def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url) == "https://public.example.com/":
            return httpx.Response(
                302, headers={"Location": "http://169.254.169.254/latest/meta-data/"}
            )
        return httpx.Response(200, text="should never be reached")

    transport = httpx.MockTransport(handler)
    with pytest.raises(SSRFBlockedError, match="Redirect"):
        safe_http_get(
            "https://public.example.com/",
            transport=transport,
            resolver=_public_resolver,
            allow_same_host_redirect=False,
        )

    with pytest.raises(SSRFBlockedError, match="Link-local|Cross-host"):
        safe_http_get(
            "https://public.example.com/",
            transport=transport,
            resolver=_public_resolver,
            allow_same_host_redirect=True,
        )


def test_ssrf_enforces_response_size_cap():
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"A" * 2048)

    with pytest.raises(SSRFBlockedError, match="maximum allowed size"):
        safe_http_get(
            "https://public.example.com/",
            max_bytes=512,
            transport=httpx.MockTransport(handler),
            resolver=_public_resolver,
        )


def test_generate_verification_token_entropy_and_format():
    t1 = generate_verification_token()
    t2 = generate_verification_token()
    assert t1.startswith("vibeshield-verify=")
    assert len(t1.split("=", 1)[1]) == 32
    assert t1 != t2


def test_verify_html_meta_valid_and_invalid():
    token = generate_verification_token()
    bare_hex = token.split("=", 1)[1]

    # Full token match
    t_full = httpx.MockTransport(
        lambda _r: httpx.Response(
            200,
            text=f'<html><head><meta name="vibeshield-verify" content="{token}"></head></html>',
        )
    )
    res_full = verify_html_meta(
        "https://myapp.example.com", token, transport=t_full, resolver=_public_resolver
    )
    assert res_full.verified is True
    assert res_full.method == "meta"

    # Bare hex token match (case-insensitive tag name)
    t_bare = httpx.MockTransport(
        lambda _r: httpx.Response(
            200,
            text=f'<html><head><META NAME="VibeShield-Verify" CONTENT="{bare_hex}"></head></html>',
        )
    )
    assert (
        verify_html_meta(
            "https://myapp.example.com", token, transport=t_bare, resolver=_public_resolver
        ).verified
        is True
    )

    # Wrong token rejected
    t_wrong = httpx.MockTransport(
        lambda _r: httpx.Response(
            200,
            text='<html><head><meta name="vibeshield-verify" content="vibeshield-verify=deadbeef"></head></html>',
        )
    )
    res_wrong = verify_html_meta(
        "https://myapp.example.com", token, transport=t_wrong, resolver=_public_resolver
    )
    assert res_wrong.verified is False
    assert res_wrong.ssrf_blocked is False


def test_verify_root_file_valid_and_invalid():
    token = generate_verification_token()

    def ok_handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/vibeshield-verify.txt"
        return httpx.Response(200, text=f"# VibeShield verification\n{token}\n")

    res_ok = verify_root_file(
        "https://myapp.example.com",
        token,
        transport=httpx.MockTransport(ok_handler),
        resolver=_public_resolver,
    )
    assert res_ok.verified is True
    assert res_ok.method == "file"

    res_404 = verify_root_file(
        "https://myapp.example.com",
        token,
        transport=httpx.MockTransport(lambda _r: httpx.Response(404, text="Not found")),
        resolver=_public_resolver,
    )
    assert res_404.verified is False
    assert "404" in res_404.detail


def test_verify_dns_txt_valid_multichunk_and_invalid():
    token = generate_verification_token()
    half = len(token) // 2

    # Multi-chunk RFC 1035 TXT record
    answers = [
        SimpleNamespace(strings=[token[:half].encode(), token[half:].encode()]),
    ]
    res_ok = verify_dns_txt(
        "https://myapp.example.com",
        token,
        dns_resolve=lambda _d: answers,
        ssrf_resolver=_public_resolver,
    )
    assert res_ok.verified is True
    assert res_ok.method == "dns"

    # NXDOMAIN
    def raise_nx(_d):
        raise dns.resolver.NXDOMAIN()

    res_nx = verify_dns_txt(
        "https://myapp.example.com",
        token,
        dns_resolve=raise_nx,
        ssrf_resolver=_public_resolver,
    )
    assert res_nx.verified is False

    # SSRF blocked before DNS TXT query even fires
    res_ssrf = verify_dns_txt(
        "http://169.254.169.254/",
        token,
        dns_resolve=lambda _d: pytest.fail("DNS TXT must not be called for SSRF targets"),
        ssrf_resolver=_public_resolver,
    )
    assert res_ssrf.verified is False
    assert res_ssrf.ssrf_blocked is True


@pytest.mark.django_db
def test_verify_project_domain_persists_status_and_enforces_user_isolation(client):
    alice = User.objects.create_user(username="va", email="va@example.com", password="Pw!123456")
    bob = User.objects.create_user(username="vb", email="vb@example.com", password="Pw!123456")
    project = Project.objects.create(
        user=alice,
        name="Alice Live App",
        website_url="https://myapp.example.com",
    )

    transport = httpx.MockTransport(
        lambda _r: httpx.Response(
            200,
            text=f'<html><meta name="vibeshield-verify" content="{project.verification_token}"></html>',
        )
    )
    res = verify_project_domain(
        project,
        method="auto",
        transport=transport,
        ssrf_resolver=_public_resolver,
    )
    assert res.verified is True
    project.refresh_from_db()
    assert project.is_domain_verified is True
    assert project.verified_at is not None

    # Bob cannot call Alice's verify endpoint
    client.force_login(bob)
    resp = client.post(
        reverse("project_verify_api", args=[project.pk]),
        data='{"method": "meta"}',
        content_type="application/json",
    )
    assert resp.status_code == 404

    # SSRF attempt through API returns 400 with ssrf_blocked=True
    ssrf_project = Project.objects.create(
        user=bob,
        name="Bad Target",
        website_url="http://169.254.169.254/latest/meta-data",
    )
    ssrf_resp = client.post(
        reverse("project_verify_api", args=[ssrf_project.pk]),
        data='{"method": "meta"}',
        content_type="application/json",
    )
    assert ssrf_resp.status_code == 400
    assert ssrf_resp.json()["ssrf_blocked"] is True


def test_safe_http_get_handles_gzip_compressed_responses():
    import gzip

    token = generate_verification_token()
    html = f'<html><head><meta name="vibeshield-verify" content="{token}"></head></html>'
    compressed = gzip.compress(html.encode("utf-8"))

    transport = httpx.MockTransport(
        lambda _r: httpx.Response(
            200,
            headers={
                "Content-Type": "text/html; charset=utf-8",
                "Content-Encoding": "gzip",
                "Content-Length": str(len(compressed)),
            },
            content=compressed,
        )
    )
    res = verify_html_meta(
        "https://gzipped.example.com",
        token,
        transport=transport,
        resolver=_public_resolver,
    )
    assert res.verified is True


@pytest.mark.django_db
def test_project_create_api_rejects_invalid_and_non_http_urls(client):
    alice = User.objects.create_user(username="val", email="val@example.com", password="Pw!123456")
    client.force_login(alice)

    bad_site = client.post(
        reverse("projects_collection_api"),
        data='{"name": "XSS Site", "website_url": "javascript:alert(1)"}',
        content_type="application/json",
    )
    assert bad_site.status_code == 400
    assert bad_site.json()["error"] == "invalid_website_url"

    bad_repo = client.post(
        reverse("projects_collection_api"),
        data='{"name": "Bad Repo", "github_repo_url": "https://evil.example.com/a/b"}',
        content_type="application/json",
    )
    assert bad_repo.status_code == 400
    assert bad_repo.json()["error"] == "invalid_github_url"
