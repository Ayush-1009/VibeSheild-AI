"""Language-agnostic Live URL Posture Audit with strict SSRF protection."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from collections.abc import Callable
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlparse

import httpx
from bs4 import BeautifulSoup

from apps.projects.ssrf_guard import SSRFBlockedError, safe_http_get, validate_public_url

from .finding_quality import format_finding_title, get_plain_english_impact
from .redactor import redact_snippet, redact_text

SENSITIVE_PROBE_PATHS = (
    ("/.env", "Exposed .env environment file", "CRITICAL", "CWE-200"),
    ("/.git/config", "Exposed Git repository config (.git/config)", "HIGH", "CWE-200"),
)

# High-confidence patterns for client-side JS bundles
_JS_SECRET_PATTERNS: list[tuple[str, str, str]] = [
    ("Stripe live secret key in frontend JS", r"\bsk_live_[A-Za-z0-9]{12,}\b", "CRITICAL"),
    ("Google/Gemini API key in frontend JS", r"\bAIza[0-9A-Za-z_-]{20,}\b", "HIGH"),
    ("GitHub token in frontend JS", r"\b(?:ghp_|github_pat_)[A-Za-z0-9_]{16,}\b", "CRITICAL"),
    ("AWS access key in frontend JS", r"\bAKIA[0-9A-Z]{16}\b", "CRITICAL"),
    ("Supabase service_role key reference in frontend JS", r"(?i)SUPABASE_SERVICE_ROLE_KEY", "CRITICAL"),
]


@dataclass
class UrlAuditResult:
    target_url: str
    findings: list[dict] = field(default_factory=list)
    checks_run: dict[str, str] = field(default_factory=dict)
    ssrf_blocked: bool = False
    error: str = ""


def _make_finding(
    *,
    rule_id: str,
    title: str,
    severity: str,
    owasp_category: str,
    cwe_id: str,
    file_path: str,
    snippet: str = "",
    summary: str = "",
    source: str = "URL",
) -> dict:
    clean_title = format_finding_title(title or rule_id)
    if rule_id and rule_id.startswith("url-"):
        # Prefer concise formatted URL rule title when generic
        clean_title = format_finding_title(rule_id) if title.lower().startswith("url ") else clean_title
    plain_text, tech_text = get_plain_english_impact(
        rule_id=rule_id,
        source=source,
        title=clean_title,
        raw_summary=summary,
    )
    return {
        "source": source,
        "rule_id": rule_id,
        "title": clean_title,
        "severity": severity,
        "owasp_category": owasp_category,
        "cwe_id": cwe_id,
        "file_path": file_path,
        "line_number": None,
        "redacted_snippet": redact_snippet(snippet),
        "plain_english_summary": tech_text or plain_text,
        "status": "OPEN",
    }


def _parse_csp_directives(csp_value: str) -> dict[str, list[str]]:
    """Parse CSP header into lowercase directive -> token lists (first occurrence wins per spec)."""
    directives: dict[str, list[str]] = {}
    if not csp_value or not csp_value.strip():
        return directives
    for raw_part in csp_value.split(";"):
        tokens = raw_part.strip().split()
        if not tokens:
            continue
        name = tokens[0].lower()
        if name not in directives:
            directives[name] = [t.lower() for t in tokens[1:]]
    return directives


def _has_nonce_or_hash(tokens: list[str]) -> bool:
    return any(
        tok.startswith("'nonce-")
        or tok.startswith("'sha256-")
        or tok.startswith("'sha384-")
        or tok.startswith("'sha512-")
        for tok in tokens
    )


def evaluate_csp_header(csp_value: str, target_url: str) -> list[dict]:
    """Evaluate Content-Security-Policy strength (Google CSP Evaluator criteria)."""
    if not csp_value or not csp_value.strip():
        return [
            _make_finding(
                rule_id="url-missing-csp",
                title="Missing Content-Security-Policy (CSP) header",
                severity="MEDIUM",
                owasp_category="A05:2021 - Security Misconfiguration",
                cwe_id="CWE-693",
                file_path=target_url,
                summary="Without a CSP header, browsers allow any inline or third-party script, increasing XSS impact.",
            )
        ]

    directives = _parse_csp_directives(csp_value)
    default_src = directives.get("default-src") or []
    script_src = directives.get("script-src") if "script-src" in directives else default_src
    script_elem_src = (
        directives.get("script-src-elem") if "script-src-elem" in directives else script_src
    )
    script_attr_src = (
        directives.get("script-src-attr") if "script-src-attr" in directives else script_src
    )
    findings: list[dict] = []

    if "'unsafe-eval'" in script_src:
        findings.append(
            _make_finding(
                rule_id="url-csp-unsafe-eval",
                title="CSP allows 'unsafe-eval' in script-src",
                severity="HIGH",
                owasp_category="A05:2021 - Security Misconfiguration",
                cwe_id="CWE-693",
                file_path=target_url,
                snippet=f"Content-Security-Policy: {csp_value}",
                summary="'unsafe-eval' enables eval()-style code execution and weakens XSS protection.",
            )
        )

    # Evaluate script-src-elem and script-src-attr separately with proper fallback; report at most once
    unsafe_inline_dirs: list[str] = []
    if "'unsafe-inline'" in script_elem_src and not _has_nonce_or_hash(script_elem_src):
        unsafe_inline_dirs.append("script-src-elem")
    if "'unsafe-inline'" in script_attr_src and not _has_nonce_or_hash(script_attr_src):
        unsafe_inline_dirs.append("script-src-attr")
    if unsafe_inline_dirs:
        joined_dirs = ", ".join(unsafe_inline_dirs)
        findings.append(
            _make_finding(
                rule_id="url-csp-unsafe-inline",
                title="CSP allows 'unsafe-inline' scripts without a nonce or hash",
                severity="HIGH",
                owasp_category="A05:2021 - Security Misconfiguration",
                cwe_id="CWE-693",
                file_path=target_url,
                snippet=f"Content-Security-Policy: {csp_value}",
                summary=(
                    f"Allowing 'unsafe-inline' without nonces or hashes ({joined_dirs}) "
                    "defeats CSP's primary XSS defense."
                ),
            )
        )

    if "*" in script_src or "data:" in script_src:
        findings.append(
            _make_finding(
                rule_id="url-csp-wildcard-script",
                title="CSP script-src permits wildcard (*) or data: origins",
                severity="HIGH",
                owasp_category="A05:2021 - Security Misconfiguration",
                cwe_id="CWE-693",
                file_path=target_url,
                snippet=f"Content-Security-Policy: {csp_value}",
                summary="Broad script-src allowlists let attackers load arbitrary scripts during an XSS flaw.",
            )
        )

    effective_object_src = (
        directives.get("object-src") if "object-src" in directives else default_src
    )
    if "'none'" not in effective_object_src:
        findings.append(
            _make_finding(
                rule_id="url-csp-missing-object-src",
                title="CSP missing object-src 'none'",
                severity="LOW",
                owasp_category="A05:2021 - Security Misconfiguration",
                cwe_id="CWE-693",
                file_path=target_url,
                snippet=f"Content-Security-Policy: {csp_value}",
                summary="Explicitly setting object-src 'none' blocks legacy plugin-based XSS vectors.",
            )
        )

    if "base-uri" not in directives:
        findings.append(
            _make_finding(
                rule_id="url-csp-missing-base-uri",
                title="CSP missing base-uri restriction",
                severity="LOW",
                owasp_category="A05:2021 - Security Misconfiguration",
                cwe_id="CWE-693",
                file_path=target_url,
                snippet=f"Content-Security-Policy: {csp_value}",
                summary="Without base-uri 'self' or 'none', attackers can hijack relative script URLs via <base> injection.",
            )
        )

    return findings


def _check_headers_and_cookies(response: httpx.Response, target_url: str) -> list[dict]:
    findings: list[dict] = []
    headers = {k.lower(): v for k, v in response.headers.items()}
    parsed = urlparse(target_url)

    # HTTPS & HSTS
    if parsed.scheme != "https":
        findings.append(
            _make_finding(
                rule_id="url-no-https",
                title="Site accessed over unencrypted HTTP",
                severity="HIGH",
                owasp_category="A02:2021 - Cryptographic Failures",
                cwe_id="CWE-319",
                file_path=target_url,
                summary="Serve all production traffic over HTTPS to protect sessions, tokens, and user data in transit.",
            )
        )
    elif "strict-transport-security" not in headers:
        findings.append(
            _make_finding(
                rule_id="url-missing-hsts",
                title="Missing Strict-Transport-Security (HSTS) header",
                severity="MEDIUM",
                owasp_category="A05:2021 - Security Misconfiguration",
                cwe_id="CWE-523",
                file_path=target_url,
                summary="HSTS instructs browsers to always connect via HTTPS, preventing downgrade attacks.",
            )
        )

    # Clickjacking protection: parse CSP directives properly.
    # If frame-ancestors exists, judge it alone and ignore X-Frame-Options;
    # otherwise accept X-Frame-Options only with DENY or SAMEORIGIN.
    csp_val = headers.get("content-security-policy", "")
    csp_directives = _parse_csp_directives(csp_val)
    if "frame-ancestors" in csp_directives:
        fa_tokens = csp_directives["frame-ancestors"]
        fa_weak = (not fa_tokens) or any(tok in {"*", "http:", "https:"} for tok in fa_tokens)
        if fa_weak:
            findings.append(
                _make_finding(
                    rule_id="url-missing-xfo",
                    title="Overly permissive CSP frame-ancestors directive",
                    severity="MEDIUM",
                    owasp_category="A05:2021 - Security Misconfiguration",
                    cwe_id="CWE-1021",
                    file_path=target_url,
                    snippet=f"Content-Security-Policy: frame-ancestors {' '.join(fa_tokens)}",
                    summary="CSP frame-ancestors allows wildcard or bare scheme framing, leaving the page exposed to clickjacking.",
                )
            )
    else:
        xfo_val = headers.get("x-frame-options", "").strip().upper()
        if xfo_val not in {"DENY", "SAMEORIGIN"}:
            findings.append(
                _make_finding(
                    rule_id="url-missing-xfo",
                    title="Missing X-Frame-Options / CSP frame-ancestors header",
                    severity="MEDIUM",
                    owasp_category="A05:2021 - Security Misconfiguration",
                    cwe_id="CWE-1021",
                    file_path=target_url,
                    snippet=f"X-Frame-Options: {headers.get('x-frame-options', '').strip()}" if "x-frame-options" in headers else "",
                    summary="Your app may be embedded in a malicious iframe for clickjacking attacks.",
                )
            )

    if headers.get("x-content-type-options", "").strip().lower() != "nosniff":
        findings.append(
            _make_finding(
                rule_id="url-missing-nosniff",
                title="Missing X-Content-Type-Options: nosniff header",
                severity="LOW",
                owasp_category="A05:2021 - Security Misconfiguration",
                cwe_id="CWE-16",
                file_path=target_url,
                summary="Prevents browsers from MIME-sniffing responses into executable script content.",
            )
        )

    if "referrer-policy" not in headers:
        findings.append(
            _make_finding(
                rule_id="url-missing-referrer-policy",
                title="Missing Referrer-Policy header",
                severity="LOW",
                owasp_category="A05:2021 - Security Misconfiguration",
                cwe_id="CWE-200",
                file_path=target_url,
                summary="Set strict-origin-when-cross-origin to prevent leaking sensitive URL paths/tokens to third parties.",
            )
        )

    # Permissive CORS (literal '*' with credentials is blocked by browsers -> LOW misconfiguration)
    acao = headers.get("access-control-allow-origin", "").strip()
    acac = headers.get("access-control-allow-credentials", "").strip().lower()
    if acao == "*" and acac == "true":
        findings.append(
            _make_finding(
                rule_id="url-cors-wildcard-credentials",
                title="Wildcard CORS With Credentials (Misconfiguration)",
                severity="LOW",
                owasp_category="A05:2021 - Security Misconfiguration",
                cwe_id="CWE-942",
                file_path=target_url,
                snippet=f"Access-Control-Allow-Origin: {acao}\nAccess-Control-Allow-Credentials: {acac}",
                summary="Literal '*' combined with Access-Control-Allow-Credentials: true is rejected by browsers; list explicit trusted origins instead.",
            )
        )
    elif acao == "*":
        findings.append(
            _make_finding(
                rule_id="url-cors-wildcard",
                title="Wildcard Access-Control-Allow-Origin: *",
                severity="LOW",
                owasp_category="A05:2021 - Security Misconfiguration",
                cwe_id="CWE-942",
                file_path=target_url,
                snippet=f"Access-Control-Allow-Origin: {acao}",
                summary="Verify this endpoint only serves intentionally public non-sensitive data.",
            )
        )

    # CSP evaluation
    findings.extend(evaluate_csp_header(csp_val, target_url))

    # Set-Cookie flags
    for cookie_header in response.headers.get_list("set-cookie"):
        lower_cookie = cookie_header.lower()
        cookie_name = cookie_header.split("=", 1)[0].strip()
        missing_flags: list[str] = []
        if "httponly" not in lower_cookie:
            missing_flags.append("HttpOnly")
        if parsed.scheme == "https" and "secure" not in lower_cookie:
            missing_flags.append("Secure")
        if "samesite" not in lower_cookie:
            missing_flags.append("SameSite")
        if missing_flags:
            findings.append(
                _make_finding(
                    rule_id=f"url-cookie-flags-{cookie_name.lower()}",
                    title=f"Cookie '{cookie_name}' missing {', '.join(missing_flags)} flag(s)",
                    severity="MEDIUM",
                    owasp_category="A05:2021 - Security Misconfiguration",
                    cwe_id="CWE-614",
                    file_path=target_url,
                    snippet=f"Set-Cookie: {cookie_name}=****; ...",
                    summary="Cookies without HttpOnly/Secure/SameSite are more exposed to XSS theft, interception, or CSRF.",
                )
            )

    return findings


def _check_safe_browsing(target_url: str, api_key: str) -> tuple[list[dict], str]:
    if not api_key:
        return [], "skipped: GOOGLE_SAFE_BROWSING_API_KEY not configured"
    endpoint = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={api_key}"
    payload = {
        "client": {"clientId": "vibeshield-ai", "clientVersion": "1.0.0"},
        "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": target_url}],
        },
    }
    try:
        resp = httpx.post(endpoint, json=payload, timeout=8.0)
        if resp.status_code != 200:
            return [], f"error: HTTP {resp.status_code}"
        matches = resp.json().get("matches", [])
        findings = [
            _make_finding(
                rule_id="url-safe-browsing-hit",
                title=f"Google Safe Browsing flagged {m.get('threatType', 'threat')}",
                severity="CRITICAL",
                owasp_category="A05:2021 - Security Misconfiguration",
                cwe_id="CWE-829",
                file_path=target_url,
                summary="This URL appears on Google Safe Browsing's threat list (non-commercial attribution).",
            )
            for m in matches
        ]
        return findings, f"completed ({len(matches)} match(es))"
    except httpx.HTTPError as exc:
        # Never echo exc message directly because httpx errors can contain the ?key=... URL
        return [], f"error: {type(exc).__name__}"


def _run_optional_lighthouse(target_url: str) -> tuple[list[dict], str]:
    binary = shutil.which("lighthouse")
    if not binary:
        return [], "unavailable: lighthouse CLI not installed"
    try:
        proc = subprocess.run(
            [
                binary,
                target_url,
                "--only-categories=best-practices",
                "--output=json",
                "--quiet",
                "--chrome-flags=--headless --no-sandbox",
            ],
            capture_output=True,
            text=True,
            timeout=90,
            check=False,
        )
        if proc.returncode != 0 or not proc.stdout.strip():
            return [], "error: lighthouse exited non-zero"
        data = json.loads(proc.stdout)
        audits = data.get("audits", {})
        findings: list[dict] = []
        for audit_id in ("is-on-https", "errors-in-console", "no-vulnerable-libraries"):
            audit = audits.get(audit_id)
            if audit and audit.get("score") == 0:
                findings.append(
                    _make_finding(
                        rule_id=f"lighthouse-{audit_id}",
                        title=f"Lighthouse: {audit.get('title', audit_id)}",
                        severity="MEDIUM",
                        owasp_category="A05:2021 - Security Misconfiguration",
                        cwe_id="CWE-16",
                        file_path=target_url,
                        summary=str(audit.get("description", ""))[:400],
                    )
                )
        return findings, "completed"
    except Exception as exc:
        return [], f"error: {exc}"


def scan_live_url(
    target_url: str,
    *,
    transport: httpx.BaseTransport | None = None,
    resolver=None,
    probe_sensitive_paths: bool = True,
    inspect_js_bundles: bool = True,
    max_js_bundles: int = 5,
    safe_browsing_api_key: str | None = None,
    on_stage: Callable[[str], None] | None = None,
) -> UrlAuditResult:
    """Run an SSRF-guarded Live URL Posture Audit and return redacted findings."""
    result = UrlAuditResult(target_url=target_url)
    fetch_kwargs: dict = {"transport": transport}
    if resolver is not None:
        fetch_kwargs["resolver"] = resolver

    # 1. Validate URL & fetch main page
    try:
        validate_public_url(target_url, **({"resolver": resolver} if resolver else {}))
        response = safe_http_get(target_url, allow_same_host_redirect=True, **fetch_kwargs)
    except SSRFBlockedError as exc:
        result.ssrf_blocked = True
        result.error = f"Blocked by SSRF guard: {exc}"
        result.checks_run["homepage"] = "ssrf_blocked"
        return result
    except httpx.HTTPError as exc:
        result.error = f"Failed to fetch target URL: {exc}"
        result.checks_run["homepage"] = "error"
        return result

    result.checks_run["homepage"] = f"http_{response.status_code}"
    if on_stage:
        on_stage("Response")
    result.findings.extend(_check_headers_and_cookies(response, target_url))
    result.checks_run["headers_csp_cookies"] = "completed"

    # 1b. SSRF-safe CORS origin-reflection probes (arbitrary origin + null origin)
    reflected_evidence: list[str] = []
    for probe_origin in ("https://vibeshield-probe.invalid", "null"):
        try:
            probe_resp = safe_http_get(
                target_url,
                allow_same_host_redirect=True,
                headers={"Origin": probe_origin},
                max_bytes=16 * 1024,
                **fetch_kwargs,
            )
            p_acao = probe_resp.headers.get("access-control-allow-origin", "").strip()
            p_acac = probe_resp.headers.get("access-control-allow-credentials", "").strip().lower()
            if p_acao == probe_origin and p_acac == "true":
                reflected_evidence.append(
                    f"Sent Origin: {probe_origin}\n"
                    f"Access-Control-Allow-Origin: {p_acao}\n"
                    f"Access-Control-Allow-Credentials: {p_acac}"
                )
        except (SSRFBlockedError, httpx.HTTPError):
            continue
    if reflected_evidence:
        result.findings.append(
            _make_finding(
                rule_id="url-cors-reflected-origin",
                title="CORS Reflects Untrusted Origin With Credentials",
                severity="CRITICAL",
                owasp_category="A01:2021 - Broken Access Control",
                cwe_id="CWE-942",
                file_path=target_url,
                snippet="\n---\n".join(reflected_evidence),
                summary="Server echoes back arbitrary or null Origin headers with Access-Control-Allow-Credentials: true.",
            )
        )
    result.checks_run["cors_reflection"] = "completed"

    if on_stage:
        on_stage("Site review")
    parsed = urlparse(target_url)
    origin = f"{parsed.scheme}://{parsed.netloc}"

    # 2. Sensitive exposed paths (/.env, /.git/config)
    if probe_sensitive_paths:
        for path, title, sev, cwe in SENSITIVE_PROBE_PATHS:
            probe_url = f"{origin}{path}"
            try:
                probe_resp = safe_http_get(probe_url, max_bytes=16 * 1024, **fetch_kwargs)
                if probe_resp.status_code == 200:
                    body = probe_resp.text
                    # Avoid false positives on SPA fallback index.html responses
                    is_html = "<html" in body.lower() or "<!doctype html" in body.lower()
                    if not is_html and len(body.strip()) > 0:
                        result.findings.append(
                            _make_finding(
                                rule_id=f"url-exposed-{path.strip('/.').replace('/', '-')}",
                                title=title,
                                severity=sev,
                                owasp_category="A05:2021 - Security Misconfiguration",
                                cwe_id=cwe,
                                file_path=probe_url,
                                snippet=body[:240],
                                summary=f"Sensitive file '{path}' appears publicly accessible. Remove it from web root immediately.",
                            )
                        )
            except (SSRFBlockedError, httpx.HTTPError):
                continue
        result.checks_run["sensitive_paths"] = "completed"

    # 3. Same-origin public JS bundle secret inspection
    if inspect_js_bundles and "html" in response.headers.get("content-type", "").lower():
        soup = BeautifulSoup(response.text, "html.parser")
        script_urls: list[str] = []
        for tag in soup.find_all("script", src=True):
            full = urljoin(target_url, str(tag["src"]).strip())
            if urlparse(full).netloc.lower() == parsed.netloc.lower():
                if full not in script_urls:
                    script_urls.append(full)
            if len(script_urls) >= max_js_bundles:
                break

        for js_url in script_urls:
            try:
                js_resp = safe_http_get(js_url, max_bytes=512 * 1024, **fetch_kwargs)
            except (SSRFBlockedError, httpx.HTTPError):
                continue
            if js_resp.status_code != 200:
                continue
            js_text = js_resp.text
            for title, pattern, sev in _JS_SECRET_PATTERNS:
                match = re.search(pattern, js_text)
                if match:
                    start = max(0, match.start() - 25)
                    end = min(len(js_text), match.end() + 25)
                    result.findings.append(
                        _make_finding(
                            source="SECRET",
                            rule_id="url-js-exposed-secret",
                            title=title,
                            severity=sev,
                            owasp_category="A07:2021 - Identification and Authentication Failures",
                            cwe_id="CWE-798",
                            file_path=js_url,
                            snippet=js_text[start:end],
                            summary="Secrets bundled into public frontend JavaScript can be read by any visitor. Rotate the key and move it server-side.",
                        )
                    )
        result.checks_run["js_bundles"] = f"completed ({len(script_urls)} bundle(s))"

    # 4. Optional Google Safe Browsing API
    sb_key = (
        safe_browsing_api_key
        if safe_browsing_api_key is not None
        else os.getenv("GOOGLE_SAFE_BROWSING_API_KEY", "")
    )
    sb_findings, sb_status = _check_safe_browsing(target_url, sb_key)
    result.findings.extend(sb_findings)
    result.checks_run["safe_browsing"] = sb_status

    # 5. Optional Lighthouse CLI
    if transport is None:
        lh_findings, lh_status = _run_optional_lighthouse(target_url)
        result.findings.extend(lh_findings)
        result.checks_run["lighthouse"] = lh_status

    return result
