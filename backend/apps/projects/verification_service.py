"""Website ownership verification service (HTML Meta Tag, .txt File, DNS TXT)."""

from __future__ import annotations

import hmac
import secrets
from dataclasses import dataclass
from typing import Literal
from urllib.parse import urlparse

import dns.exception
import dns.resolver
import httpx
from bs4 import BeautifulSoup
from django.utils import timezone

from .ssrf_guard import SSRFBlockedError, safe_http_get, validate_public_url

VerifyMethod = Literal["meta", "file", "dns", "auto"]
META_NAME = "vibeshield-verify"
VERIFY_FILE_PATH = "/vibeshield-verify.txt"
VERIFY_PREFIX = "vibeshield-verify="


def generate_verification_token() -> str:
    """Generate a cryptographically secure 128-bit verification token."""
    return f"{VERIFY_PREFIX}{secrets.token_hex(16)}"


@dataclass(frozen=True)
class VerificationResult:
    verified: bool
    method: str
    detail: str
    ssrf_blocked: bool = False


def _token_matches(candidate: str, expected_full_token: str) -> bool:
    """Constant-time check matching either full `vibeshield-verify=<hex>` or bare `<hex>`."""
    cleaned = (candidate or "").strip().strip('"').strip("'")
    expected = (expected_full_token or "").strip()
    if not cleaned or not expected:
        return False

    if hmac.compare_digest(cleaned, expected):
        return True

    # Also allow bare hex value when placed inside <meta name="vibeshield-verify" content="...">
    if expected.startswith(VERIFY_PREFIX):
        bare_expected = expected[len(VERIFY_PREFIX) :]
        if hmac.compare_digest(cleaned, bare_expected):
            return True

    return False


def _extract_domain(website_url: str) -> str:
    parsed = urlparse(website_url.strip())
    return (parsed.hostname or "").strip().lower().rstrip(".")


def _build_verify_file_url(website_url: str) -> str:
    parsed = urlparse(website_url.strip())
    scheme = (parsed.scheme or "https").lower()
    netloc = parsed.netloc
    return f"{scheme}://{netloc}{VERIFY_FILE_PATH}"


def verify_html_meta(
    website_url: str,
    expected_token: str,
    *,
    transport: httpx.BaseTransport | None = None,
    resolver=None,
) -> VerificationResult:
    """Check <meta name="vibeshield-verify" content="..."> on the homepage."""
    kwargs: dict = {"transport": transport}
    if resolver is not None:
        kwargs["resolver"] = resolver

    try:
        response = safe_http_get(website_url, **kwargs)
    except SSRFBlockedError as exc:
        return VerificationResult(
            verified=False,
            method="meta",
            detail=f"Blocked by SSRF guard: {exc}",
            ssrf_blocked=True,
        )
    except httpx.HTTPError as exc:
        return VerificationResult(
            verified=False,
            method="meta",
            detail=f"Could not fetch site homepage: {exc}",
        )

    if response.status_code != 200:
        return VerificationResult(
            verified=False,
            method="meta",
            detail=f"Homepage returned HTTP {response.status_code} (expected 200).",
        )

    soup = BeautifulSoup(response.text, "html.parser")
    for tag in soup.find_all("meta"):
        name_attr = str(tag.get("name", "")).strip().lower()
        if name_attr == META_NAME:
            content_attr = str(tag.get("content", "")).strip()
            if _token_matches(content_attr, expected_token):
                return VerificationResult(
                    verified=True,
                    method="meta",
                    detail="Verified via HTML <meta name=\"vibeshield-verify\"> tag.",
                )

    return VerificationResult(
        verified=False,
        method="meta",
        detail=f'No matching <meta name="{META_NAME}"> tag found on the homepage.',
    )


def verify_root_file(
    website_url: str,
    expected_token: str,
    *,
    transport: httpx.BaseTransport | None = None,
    resolver=None,
) -> VerificationResult:
    """Check https://<domain>/vibeshield-verify.txt for the exact verification token."""
    verify_url = _build_verify_file_url(website_url)
    kwargs: dict = {"transport": transport, "max_bytes": 16 * 1024}
    if resolver is not None:
        kwargs["resolver"] = resolver

    try:
        response = safe_http_get(verify_url, **kwargs)
    except SSRFBlockedError as exc:
        return VerificationResult(
            verified=False,
            method="file",
            detail=f"Blocked by SSRF guard: {exc}",
            ssrf_blocked=True,
        )
    except httpx.HTTPError as exc:
        return VerificationResult(
            verified=False,
            method="file",
            detail=f"Could not fetch {VERIFY_FILE_PATH}: {exc}",
        )

    if response.status_code != 200:
        return VerificationResult(
            verified=False,
            method="file",
            detail=f"{VERIFY_FILE_PATH} returned HTTP {response.status_code} (expected 200).",
        )

    for line in response.text.splitlines():
        if _token_matches(line, expected_token):
            return VerificationResult(
                verified=True,
                method="file",
                detail=f"Verified via {VERIFY_FILE_PATH}.",
            )

    return VerificationResult(
        verified=False,
        method="file",
        detail=f"{VERIFY_FILE_PATH} was found, but its content did not match the verification token.",
    )


def verify_dns_txt(
    website_url: str,
    expected_token: str,
    *,
    dns_resolve=None,
    ssrf_resolver=None,
) -> VerificationResult:
    """Check public DNS TXT records for the verification token via dnspython."""
    kwargs = {"resolver": ssrf_resolver} if ssrf_resolver is not None else {}
    try:
        target = validate_public_url(website_url, **kwargs)
    except SSRFBlockedError as exc:
        return VerificationResult(
            verified=False,
            method="dns",
            detail=f"Blocked by SSRF guard: {exc}",
            ssrf_blocked=True,
        )

    domain = target.hostname
    resolver_fn = dns_resolve or (lambda d: dns.resolver.resolve(d, "TXT", lifetime=5.0))
    try:
        answers = resolver_fn(domain)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers):
        return VerificationResult(
            verified=False,
            method="dns",
            detail=f"No TXT records found for domain '{domain}'.",
        )
    except dns.exception.DNSException as exc:
        return VerificationResult(
            verified=False,
            method="dns",
            detail=f"DNS lookup failed for '{domain}': {exc}",
        )

    for rdata in answers:
        # Join multi-chunk TXT strings per RFC 1035
        if hasattr(rdata, "strings"):
            joined = "".join(
                chunk.decode("utf-8", errors="ignore") if isinstance(chunk, (bytes, bytearray)) else str(chunk)
                for chunk in rdata.strings
            )
        else:
            joined = str(rdata).strip()

        if _token_matches(joined, expected_token):
            return VerificationResult(
                verified=True,
                method="dns",
                detail=f"Verified via public DNS TXT record on '{domain}'.",
            )

    return VerificationResult(
        verified=False,
        method="dns",
        detail=f"No matching TXT verification record found on '{domain}'.",
    )


def verify_project_domain(
    project,
    method: VerifyMethod = "auto",
    *,
    transport: httpx.BaseTransport | None = None,
    ssrf_resolver=None,
    dns_resolve=None,
    persist: bool = True,
) -> VerificationResult:
    """Verify domain ownership for a `Project` using meta, file, dns, or auto."""
    if not project.website_url:
        return VerificationResult(
            verified=False,
            method=method,
            detail="Project does not have a live website URL to verify.",
        )

    if method == "meta":
        result = verify_html_meta(
            project.website_url,
            project.verification_token,
            transport=transport,
            resolver=ssrf_resolver,
        )
    elif method == "file":
        result = verify_root_file(
            project.website_url,
            project.verification_token,
            transport=transport,
            resolver=ssrf_resolver,
        )
    elif method == "dns":
        result = verify_dns_txt(
            project.website_url,
            project.verification_token,
            dns_resolve=dns_resolve,
            ssrf_resolver=ssrf_resolver,
        )
    else:
        # auto: try meta -> file -> dns, stopping immediately on SSRF block or success
        result = verify_html_meta(
            project.website_url,
            project.verification_token,
            transport=transport,
            resolver=ssrf_resolver,
        )
        if not result.verified and not result.ssrf_blocked:
            file_res = verify_root_file(
                project.website_url,
                project.verification_token,
                transport=transport,
                resolver=ssrf_resolver,
            )
            if file_res.verified or file_res.ssrf_blocked:
                result = file_res
        if not result.verified and not result.ssrf_blocked:
            dns_res = verify_dns_txt(
                project.website_url,
                project.verification_token,
                dns_resolve=dns_resolve,
                ssrf_resolver=ssrf_resolver,
            )
            if dns_res.verified or dns_res.ssrf_blocked:
                result = dns_res
            else:
                result = VerificationResult(
                    verified=False,
                    method="auto",
                    detail=(
                        "Verification failed across HTML meta tag, "
                        f"{VERIFY_FILE_PATH}, and DNS TXT record."
                    ),
                )

    if result.verified and persist:
        project.is_domain_verified = True
        project.verified_at = timezone.now()
        project.save(update_fields=["is_domain_verified", "verified_at", "updated_at"])

    return result
