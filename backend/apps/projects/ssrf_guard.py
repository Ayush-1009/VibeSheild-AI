"""Strict SSRF validation and guarded outbound HTTP fetching for VibeShield AI."""

from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass
from typing import Iterable
from urllib.parse import urljoin, urlparse

import httpx

ALLOWED_SCHEMES = frozenset({"http", "https"})
DEFAULT_TIMEOUT_SECONDS = 8.0
MAX_RESPONSE_BYTES = 512 * 1024  # 512 KB cap for verification fetches
CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")


class SSRFBlockedError(ValueError):
    """Raised when a URL fails SSRF safety checks."""


@dataclass(frozen=True)
class ValidatedTarget:
    url: str
    scheme: str
    hostname: str
    port: int
    resolved_ips: tuple[str, ...]


def _is_forbidden_ip(raw_ip: str) -> tuple[bool, str]:
    """Return (is_blocked, reason) for an IPv4 or IPv6 literal."""
    try:
        addr = ipaddress.ip_address(raw_ip)
    except ValueError:
        return True, f"Unparseable IP address: {raw_ip}"

    # Unwrap IPv4-mapped IPv6 addresses (e.g. ::ffff:127.0.0.1, ::ffff:169.254.169.254)
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped

    if addr.is_loopback:
        return True, f"Loopback address blocked ({addr})"
    if addr.is_link_local:
        return True, f"Link-local / cloud metadata address blocked ({addr})"
    if addr.is_private:
        return True, f"Private network address blocked ({addr})"
    if addr.is_multicast:
        return True, f"Multicast address blocked ({addr})"
    if addr.is_unspecified:
        return True, f"Unspecified address blocked ({addr})"
    if addr.is_reserved:
        return True, f"Reserved address blocked ({addr})"
    if isinstance(addr, ipaddress.IPv4Address) and addr in CGNAT_NETWORK:
        return True, f"Shared CGNAT address blocked ({addr})"

    return False, ""


def _resolve_host_ips(hostname: str, port: int) -> list[str]:
    """Resolve hostname to unique IP strings via OS DNS."""
    try:
        infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise SSRFBlockedError(f"Could not resolve hostname '{hostname}': {exc}") from exc

    ips: list[str] = []
    seen: set[str] = set()
    for _family, _type, _proto, _canon, sockaddr in infos:
        ip_str = sockaddr[0]
        if ip_str not in seen:
            seen.add(ip_str)
            ips.append(ip_str)
    if not ips:
        raise SSRFBlockedError(f"Hostname '{hostname}' resolved to no IP addresses.")
    return ips


def validate_public_url(
    raw_url: str,
    *,
    allowed_schemes: Iterable[str] = ALLOWED_SCHEMES,
    resolver=_resolve_host_ips,
) -> ValidatedTarget:
    """Validate that `raw_url` targets a public, non-internal network destination."""
    if not raw_url or not isinstance(raw_url, str):
        raise SSRFBlockedError("URL must be a non-empty string.")

    cleaned = raw_url.strip()
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        raise SSRFBlockedError("URL contains forbidden control characters.")

    parsed = urlparse(cleaned)
    scheme = (parsed.scheme or "").lower()
    if scheme not in set(allowed_schemes):
        raise SSRFBlockedError(f"URL scheme '{scheme or '<missing>'}' is not allowed.")

    if parsed.username or parsed.password:
        raise SSRFBlockedError("Embedded URL credentials are not allowed.")

    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    if not hostname:
        raise SSRFBlockedError("URL must include a valid hostname.")

    if hostname in {"localhost"} or hostname.endswith(".localhost"):
        raise SSRFBlockedError("Localhost targets are blocked.")

    try:
        port = parsed.port or (443 if scheme == "https" else 80)
    except ValueError as exc:
        raise SSRFBlockedError(f"Invalid URL port: {exc}") from exc

    # Direct IP literal check before calling DNS
    try:
        ipaddress.ip_address(hostname)
        is_literal = True
    except ValueError:
        is_literal = False

    if is_literal:
        blocked, reason = _is_forbidden_ip(hostname)
        if blocked:
            raise SSRFBlockedError(reason)
        resolved = [hostname]
    else:
        resolved = resolver(hostname, port)
        for ip_str in resolved:
            blocked, reason = _is_forbidden_ip(ip_str)
            if blocked:
                raise SSRFBlockedError(f"Target '{hostname}' rejected: {reason}")

    return ValidatedTarget(
        url=cleaned,
        scheme=scheme,
        hostname=hostname,
        port=port,
        resolved_ips=tuple(resolved),
    )


def safe_http_get(
    raw_url: str,
    *,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    max_bytes: int = MAX_RESPONSE_BYTES,
    headers: dict[str, str] | None = None,
    transport: httpx.BaseTransport | None = None,
    resolver=_resolve_host_ips,
    allow_same_host_redirect: bool = False,
    max_redirects: int = 2,
) -> httpx.Response:
    """Perform an SSRF-guarded HTTP GET with blind cross-host redirects disabled."""
    initial = validate_public_url(raw_url, resolver=resolver)
    current_url = initial.url
    request_headers = {
        "User-Agent": "VibeShield-AI-Verifier/1.0 (+https://vibeshield.local)",
        "Accept": "text/html,text/plain;q=0.9,*/*;q=0.1",
    }
    if headers:
        request_headers.update(headers)

    with httpx.Client(
        follow_redirects=False,
        timeout=httpx.Timeout(timeout),
        transport=transport,
    ) as client:
        for _hop in range(max_redirects + 1):
            with client.stream("GET", current_url, headers=request_headers) as resp:
                if resp.is_redirect:
                    location = resp.headers.get("location", "")
                    if not allow_same_host_redirect or not location:
                        raise SSRFBlockedError(
                            f"Redirect from '{initial.hostname}' blocked for SSRF safety."
                        )
                    next_url = urljoin(current_url, location)
                    next_target = validate_public_url(next_url, resolver=resolver)
                    if next_target.hostname != initial.hostname:
                        raise SSRFBlockedError(
                            f"Cross-host redirect '{initial.hostname}' -> '{next_target.hostname}' blocked."
                        )
                    current_url = next_target.url
                    continue

                # Re-verify hostname resolution post-connect (defense-in-depth vs DNS rebinding)
                if transport is None:
                    validate_public_url(current_url, resolver=resolver)

                chunks: list[bytes] = []
                total = 0
                for chunk in resp.iter_bytes():
                    total += len(chunk)
                    if total > max_bytes:
                        raise SSRFBlockedError(
                            f"Response exceeded maximum allowed size ({max_bytes} bytes)."
                        )
                    chunks.append(chunk)

                body = b"".join(chunks)
                # iter_bytes() already decompresses gzip/deflate/br, so strip
                # stale encoding/length headers to prevent DecodingError on .text.
                clean_headers = httpx.Headers(
                    [
                        (k, v)
                        for k, v in resp.headers.multi_items()
                        if k.lower()
                        not in {"content-encoding", "content-length", "transfer-encoding"}
                    ]
                )
                clean_headers["content-length"] = str(len(body))

                return httpx.Response(
                    status_code=resp.status_code,
                    headers=clean_headers,
                    content=body,
                    request=resp.request,
                )

    raise SSRFBlockedError("Exceeded maximum permitted same-host redirects.")
