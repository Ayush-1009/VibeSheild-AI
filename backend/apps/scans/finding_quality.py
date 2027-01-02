"""Centralized finding quality helpers: titles, jargon-free impacts, clustering & Fix Prompts.

Keeps individual `Finding` rows untouched in PostgreSQL while providing:
  - Clean human-readable titles (strips tool/namespace prefixes, preserves acronyms/identifiers)
  - Truly jargon-free `PLAIN-ENGLISH IMPACT` text + separate `Technical Details`
  - Detection of Semgrep's unauthenticated `"requires login"` placeholder evidence
  - View-layer clustering of same-rule findings (never drops per-location data)
  - 100% coverage deterministic multi-location Safe Fix Prompts (even with zero LLM keys)
"""

from __future__ import annotations

import hashlib
import re
from collections import defaultdict
from typing import Iterable

from .redactor import redact_text

MISSING_EVIDENCE_FALLBACK_NOTE = (
    "Snippet unavailable for this previous scan — re-run scan to capture evidence."
)

MAX_PROMPT_LOCATIONS = 30

_ACRONYM_MAP: dict[str, str] = {
    "js": "JS",
    "ts": "TS",
    "jsx": "JSX",
    "tsx": "TSX",
    "html": "HTML",
    "css": "CSS",
    "dom": "DOM",
    "xss": "XSS",
    "sql": "SQL",
    "sqli": "SQLi",
    "ssrf": "SSRF",
    "csrf": "CSRF",
    "cors": "CORS",
    "jwt": "JWT",
    "api": "API",
    "url": "URL",
    "http": "HTTP",
    "https": "HTTPS",
    "rce": "RCE",
    "idor": "IDOR",
    "csp": "CSP",
    "tls": "TLS",
    "ssl": "SSL",
    "ssh": "SSH",
    "cwe": "CWE",
    "owasp": "OWASP",
    "aws": "AWS",
    "gcp": "GCP",
    "env": "ENV",
    "json": "JSON",
    "xml": "XML",
    "php": "PHP",
    "os": "OS",
    "db": "DB",
    "ip": "IP",
    "s3": "S3",
    "hsts": "HSTS",
    "xfo": "X-Frame-Options",
    "cve": "CVE",
    "txt": "TXT",
    "dns": "DNS",
    "npm": "npm",
    "pypi": "PyPI",
}

_IDENTIFIER_MAP: dict[str, str] = {
    "innerhtml": "innerHTML",
    "outerhtml": "outerHTML",
    "dangerouslysetinnerhtml": "dangerouslySetInnerHTML",
    "document.write": "document.write",
    "documentwrite": "document.write",
    "eval": "eval()",
    "eval()": "eval()",
    "localstorage": "localStorage",
    "sessionstorage": "sessionStorage",
    "postmessage": "postMessage",
    "service_role": "service_role",
    "nosniff": "nosniff",
    "httponly": "HttpOnly",
    "samesite": "SameSite",
}

_SEVERITY_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}

# Centralized rule -> (plain_english_impact, technical_hint, tool_hint, fix_instruction)
_RULE_CATALOG: dict[str, dict[str, str]] = {
    "vibeshield-js-innerhtml-assignment": {
        "action": "Display untrusted content as plain text or sanitize it before rendering.",
        "title": "JS innerHTML Assignment",
        "plain_english": (
            "Text is being placed on the page in a way that can run it as code. If any of it comes "
            "from users, someone could use it to steal other people's logins. Show it as plain text, "
            "or clean it first."
        ),
        "technical": (
            "Direct assignment to innerHTML can introduce DOM XSS if untrusted data reaches this sink. "
            "Use textContent for plain text, or sanitize HTML with DOMPurify before inserting."
        ),
        "tool": "Lovable / Bolt (Targeted fix prompt)",
        "fix": (
            "Replace unsafe `innerHTML` assignments with `textContent` when rendering plain text, "
            "or sanitize untrusted markup with `DOMPurify.sanitize(..., { USE_PROFILES: { html: true } })` "
            "when HTML formatting is genuinely required."
        ),
    },
    "vibeshield-cors-wildcard-credentials": {
        "action": "Allow only trusted websites to make authenticated requests.",
        "title": "Wildcard CORS With Credentials",
        "plain_english": (
            "Your sharing settings contradict each other. Browsers currently block this, "
            "so it does not expose signed-in data by itself. List only the websites you trust."
        ),
        "technical": (
            "Express CORS middleware combines literal origin: '*' with credentials: true (CWE-942). "
            "Modern browsers reject '*' with credentials, so it is a misconfiguration rather than direct origin reflection."
        ),
        "tool": "Cursor / Claude Code (Multi-file refactor)",
        "fix": (
            "Replace wildcard `origin: '*'` with an explicit allowlist loaded from environment config "
            "(e.g. `ALLOWED_ORIGINS`) while keeping `credentials: true` only for trusted origins."
        ),
    },
    "vibeshield-cors-reflected-origin-credentials": {
        "action": "Check each requesting website against a list of trusted origins.",
        "title": "Permissive CORS With Credentials",
        "plain_english": (
            "Your server tells browsers that any other website may send logged-in requests to it. "
            "A shady site a user visits in another tab could quietly read or change their private account data. "
            "Restrict access strictly to your own trusted website addresses."
        ),
        "technical": (
            "Express CORS middleware reflects arbitrary origins (origin: true or permissive callback) "
            "with credentials: true (CWE-942). Replace with an explicit origin allowlist."
        ),
        "tool": "Cursor / Claude Code (Multi-file refactor)",
        "fix": (
            "Replace `origin: true` or always-allowing origin callbacks with an explicit allowlist "
            "loaded from environment config (`ALLOWED_ORIGINS`)."
        ),
    },
    "vibeshield-python-cors-allow-all-credentials": {
        "action": "Limit authenticated requests to explicitly trusted websites.",
        "title": "Permissive CORS With Credentials",
        "plain_english": (
            "Your server tells browsers that any other website may send logged-in requests to it. "
            "A shady site a user visits in another tab could quietly read or change their private account data. "
            "Restrict access strictly to your own trusted website addresses."
        ),
        "technical": (
            "FastAPI/Flask CORS middleware allows all origins ('*') with allow_credentials=True (CWE-942). "
            "Replace allow_origins=['*'] with explicit trusted origins."
        ),
        "tool": "Cursor / Claude Code (Multi-file refactor)",
        "fix": (
            "Replace `allow_origins=['*']` with an explicit list of trusted frontend origins from "
            "environment variables so only your app can send credentialed requests."
        ),
    },
    "vibeshield-supabase-service-role-frontend": {
        "action": "Rotate the exposed key and move privileged operations to the server.",
        "title": "Exposed Supabase service_role Key",
        "plain_english": (
            "Your database's master key is in code that visitors' browsers can download. Anyone who "
            "finds it could read, change or delete all your data. Move it to your private server and "
            "replace it now."
        ),
        "technical": (
            "Potential Supabase service_role key reference in client-side JS/TS (CWE-798). "
            "The service_role key bypasses Row Level Security (RLS) and must remain server-side only."
        ),
        "tool": "Lovable / Bolt (Secrets Settings)",
        "fix": (
            "Remove the Supabase `service_role` key from all frontend code, rotate the key in your "
            "Supabase dashboard, use only the public `anon` key with strict RLS policies in the browser, "
            "and run privileged actions through a server-side endpoint."
        ),
    },
    "vibeshield-django-missing-owner-filter": {
        "action": "Check that each record belongs to the signed-in user before granting access.",
        "title": "Missing IDOR Ownership Check",
        "plain_english": (
            "This code looks up a record by its number, and we couldn't see a check for who owns it. "
            "Someone could change the number and see another person's data. Make sure users can only "
            "open their own records."
        ),
        "technical": (
            "Direct Model.objects.get(id=...) lookup without user/owner scoping may expose an "
            "Insecure Direct Object Reference (IDOR, CWE-639)."
        ),
        "tool": "Cursor / Claude Code (Multi-file refactor)",
        "fix": (
            "Scope every single-object query to the authenticated owner (for example "
            "`get_object_or_404(Model, id=obj_id, user=request.user)` or `owner=request.user`) "
            "and ensure the view requires authentication."
        ),
    },
    "vibeshield-python-debug-true": {
        "action": "Turn off debug mode in production and verify that errors hide internal details.",
        "title": "Debug Mode Enabled",
        "plain_english": (
            "Troubleshooting mode is switched on. On a live website, an error could show visitors your "
            "code and private settings, and in some setups let them control your server. Turn it off "
            "before launch."
        ),
        "technical": (
            "Application runner sets debug=True directly (CWE-489). "
            "Read debug state from an explicit environment variable defaulting to False."
        ),
        "tool": "Lovable / Bolt (Targeted fix prompt)",
        "fix": (
            "Disable hardcoded `debug=True` and read it from an environment variable that defaults to "
            "`False` (e.g. `debug=os.getenv('FLASK_DEBUG', '0') == '1'`)."
        ),
    },
    # URL scanner rules
    "url-missing-csp": {
        "action": "Define which sources the browser may load.",
        "title": "Missing CSP",
        "plain_english": (
            "Your website does not give browsers a list of trusted places to load code from. "
            "If harmful code ever slips onto a page, the browser will happily run it and expose users' accounts. "
            "Add a clear rule restricting what code your site is allowed to run."
        ),
        "technical": "Missing Content-Security-Policy (CSP) HTTP response header (CWE-693).",
        "tool": "Single-file Chat (or Hosting Dashboard)",
        "fix": "Add a strict `Content-Security-Policy` response header in your app or hosting config (`vercel.json` / `netlify.toml` / middleware).",
    },
    "url-csp-unsafe-eval": {
        "title": "CSP Allows eval()",
        "plain_english": (
            "Your site allows ordinary text to be run as code. If someone slips harmful text onto a "
            "page, they could take over a visitor's account. Turn this permission off."
        ),
        "technical": "CSP script-src permits 'unsafe-eval' (CWE-693).",
        "tool": "Single-file Chat (or Hosting Dashboard)",
        "fix": "Remove `'unsafe-eval'` from your `Content-Security-Policy` `script-src` directive and avoid dynamic `eval()` / `new Function()` calls.",
    },
    "url-csp-unsafe-inline": {
        "title": "CSP Allows Inline Scripts",
        "plain_english": (
            "Code written directly inside your pages is allowed to run without any check. This makes it "
            "easier for an attacker's code to run too. Move your code into separate files you control."
        ),
        "technical": "CSP script-src permits 'unsafe-inline' without a nonce or hash (CWE-693).",
        "tool": "Single-file Chat (or Hosting Dashboard)",
        "fix": "Remove `'unsafe-inline'` from `script-src` or add per-request cryptographic nonces/SHA-256 hashes.",
    },
    "url-csp-wildcard-script": {
        "title": "CSP Allows Any Script Source",
        "plain_english": (
            "Your pages can load code from almost any website. An attacker could use this to run their "
            "own code on your site. Allow only the websites your app really needs."
        ),
        "technical": "CSP script-src permits wildcard (*) or data: origins (CWE-693).",
        "tool": "Single-file Chat (or Hosting Dashboard)",
        "fix": "Replace `*` and `data:` in `script-src` with explicit trusted script origins.",
    },
    "url-csp-missing-object-src": {
        "title": "CSP Missing Plugin Block",
        "plain_english": (
            "Old-style add-ons are not clearly blocked on your pages. Attackers can sometimes use them "
            "to run harmful code. Block them unless your app needs them."
        ),
        "technical": "CSP is missing object-src 'none' (CWE-693).",
        "tool": "Single-file Chat (or Hosting Dashboard)",
        "fix": "Add `object-src 'none'` to your `Content-Security-Policy` header.",
    },
    "url-csp-missing-base-uri": {
        "title": "CSP Missing Base-URL Guard",
        "plain_english": (
            "Your pages don't limit where their own links and files can be loaded from. An attacker "
            "could redirect them to a fake server. Allow only your own website."
        ),
        "technical": "CSP is missing base-uri 'self' or 'none' (CWE-693).",
        "tool": "Single-file Chat (or Hosting Dashboard)",
        "fix": "Add `base-uri 'self'` (or `'none'`) to your `Content-Security-Policy` header.",
    },
    "url-no-https": {
        "title": "Site Not Using HTTPS",
        "plain_english": (
            "Your website opens over an unencrypted connection that anyone on the same Wi-Fi or network could spy on or tamper with. "
            "Logins, messages, and passwords sent by users would travel in plain view. "
            "Turn on encrypted connections and redirect all visitors to the secure address."
        ),
        "technical": "Site accessed over unencrypted HTTP instead of HTTPS (CWE-319).",
        "tool": "Single-file Chat (or Hosting Dashboard)",
        "fix": "Enable TLS/HTTPS on your host and permanently redirect all `http://` traffic to `https://`.",
    },
    "url-missing-hsts": {
        "action": "Require HTTPS for future visits once secure access is confirmed.",
        "title": "Missing HSTS",
        "plain_english": (
            "Your site does not tell browsers to always insist on a secure, encrypted connection. "
            "On public Wi-Fi, an attacker could briefly downgrade a visitor's connection to spy on them. "
            "Instruct browsers to always connect securely on future visits."
        ),
        "technical": "Missing Strict-Transport-Security (HSTS) header over HTTPS (CWE-523).",
        "tool": "Single-file Chat (or Hosting Dashboard)",
        "fix": "Add `Strict-Transport-Security: max-age=31536000; includeSubDomains` to HTTPS responses.",
    },
    "url-missing-xfo": {
        "action": "Restrict which websites can embed this page.",
        "title": "Missing Framing Protection",
        "plain_english": (
            "Other websites could place your app invisibly inside their own page to trick users into clicking buttons they never meant to press. "
            "Block unknown sites from embedding your pages inside frames."
        ),
        "technical": "Missing X-Frame-Options or CSP frame-ancestors directive (CWE-1021).",
        "tool": "Single-file Chat (or Hosting Dashboard)",
        "fix": "Add `X-Frame-Options: DENY` and/or CSP `frame-ancestors 'none'` (unless framing is intentionally needed).",
    },
    "url-missing-nosniff": {
        "action": "Tell browsers to respect the declared file type.",
        "title": "Missing nosniff Header",
        "plain_english": (
            "Browsers are allowed to guess what type of file your server sent instead of following the label. "
            "An attacker could upload a disguised file and trick the browser into running it like a program. "
            "Tell browsers to strictly obey the file type your server declares."
        ),
        "technical": "Missing X-Content-Type-Options: nosniff header (CWE-16).",
        "tool": "Single-file Chat (or Hosting Dashboard)",
        "fix": "Set `X-Content-Type-Options: nosniff` on all HTTP responses.",
    },
    "url-missing-referrer-policy": {
        "action": "Limit URL details sent to other websites.",
        "title": "Missing Referrer Policy",
        "plain_english": (
            "When users click a link leaving your app, the browser may share the full page address with the other website. "
            "If an address ever contains a private ID or reset link, that information leaks out. "
            "Limit how much address detail is shared when leaving your site."
        ),
        "technical": "Missing Referrer-Policy response header (CWE-200).",
        "tool": "Single-file Chat (or Hosting Dashboard)",
        "fix": "Add `Referrer-Policy: strict-origin-when-cross-origin` to HTTP responses.",
    },
    "url-cors-reflected-origin": {
        "title": "CORS Reflects Untrusted Origin With Credentials",
        "plain_english": (
            "Your live site tells browsers that any other website may send logged-in requests to it. "
            "A malicious site open in another tab could try to read or modify private user data. "
            "Allow only your own trusted website addresses."
        ),
        "technical": "Server echoed back an arbitrary or null Origin header with Access-Control-Allow-Credentials: true (CWE-942).",
        "tool": "Single-file Chat (or Hosting Dashboard)",
        "fix": "Validate the incoming `Origin` header against a strict allowlist of exact trusted origins instead of reflecting it back.",
    },
    "url-cors-wildcard-credentials": {
        "title": "Wildcard CORS With Credentials",
        "plain_english": (
            "Your sharing settings contradict each other. Browsers currently block this, "
            "so it does not expose signed-in data by itself. List only the websites you trust."
        ),
        "technical": "Response combines literal Access-Control-Allow-Origin: * with Access-Control-Allow-Credentials: true (CWE-942). Browsers reject this combination.",
        "tool": "Single-file Chat (or Hosting Dashboard)",
        "fix": "Return only explicit trusted origins in `Access-Control-Allow-Origin` instead of `*` when credentials are enabled.",
    },
    "url-cors-wildcard": {
        "title": "Wildcard CORS Origin",
        "plain_english": (
            "Any external website is allowed to read responses from this address. "
            "That is fine for truly public information, but risky if this address ever returns private account data. "
            "Double-check that only public data is shared here, or limit access to your own site."
        ),
        "technical": "Response returns Access-Control-Allow-Origin: * (CWE-942).",
        "tool": "Single-file Chat (or Hosting Dashboard)",
        "fix": "Confirm this endpoint serves only public data; otherwise restrict `Access-Control-Allow-Origin` to explicit origins.",
    },
    "url-exposed-env": {
        "title": "Exposed ENV File",
        "plain_english": (
            "Your site's private settings file can be downloaded directly by anyone on the internet. "
            "These files almost always hold database passwords and paid service keys. "
            "Remove it from public view immediately and replace every password or key inside it."
        ),
        "technical": "Publicly accessible /.env file returned non-HTML HTTP 200 content (CWE-200).",
        "tool": "Single-file Chat (or Hosting Dashboard)",
        "fix": "Block access to `/.env` at the server/hosting root, delete it from public static folders, and rotate all exposed credentials.",
    },
    "url-exposed-git-config": {
        "title": "Exposed Git Config",
        "plain_english": (
            "A private file about your project's history can be opened by anyone. Other history files "
            "may be open too, including old code and passwords. Block public access to that folder now."
        ),
        "technical": "Publicly accessible /.git/config returned non-HTML HTTP 200 content (CWE-200).",
        "tool": "Single-file Chat (or Hosting Dashboard)",
        "fix": "Remove `.git` from the deployed web root and deny requests matching `/\\.git` in your web server config.",
    },
    "url-js-exposed-secret": {
        "title": "JS Exposed Secret",
        "plain_english": (
            "A private key or password is built right into the files every visitor's browser downloads. "
            "Anyone can inspect those files and use your account, spend your credits, or access private data. "
            "Cancel the leaked key right away and keep secrets strictly on your private server."
        ),
        "technical": "High-confidence credential pattern detected inside a public same-origin JS bundle (CWE-798).",
        "tool": "Lovable / Bolt (Secrets Settings)",
        "fix": "Revoke/rotate the exposed key immediately, remove it from frontend code, and proxy privileged calls through a server-side endpoint using env vars.",
    },
    "url-safe-browsing-hit": {
        "title": "Unsafe Website Reputation Flag",
        "plain_english": (
            "A major web-safety service has warned that this address may contain harmful software or phishing pages. "
            "Visitors' browsers may block your site with a red warning screen until it is cleaned up. "
            "Inspect recently changed pages and remove any unexpected scripts or links."
        ),
        "technical": "URL matched Google Safe Browsing threatMatches:find list (CWE-829).",
        "tool": "Single-file Chat (or Hosting Dashboard)",
        "fix": "Audit your deployed site for injected redirects/scripts, remove malicious content, and request a safety review.",
    },
}


def is_placeholder_evidence(snippet: str | None) -> bool:
    """Detect empty snippets or Semgrep's unauthenticated 'requires login' placeholder."""
    cleaned = (snippet or "").strip().lower()
    return not cleaned or cleaned == "requires login"


def _normalize_rule_slug(rule_id: str) -> str:
    """Extract concise rule slug for lookup in _RULE_CATALOG."""
    cleaned = (rule_id or "").strip().lower()
    if "." in cleaned:
        cleaned = cleaned.rsplit(".", 1)[-1]
    return cleaned


def _format_token(token: str) -> str:
    low = token.lower()
    if low in _IDENTIFIER_MAP:
        return _IDENTIFIER_MAP[low]
    if low in _ACRONYM_MAP:
        return _ACRONYM_MAP[low]
    # Keep redacted secret tokens intact (e.g. sk_live_****)
    if "****" in token:
        return token
    return token[:1].upper() + token[1:] if token else ""


def format_finding_title(raw_title_or_rule_id: str, metadata_title: str = "") -> str:
    """Return a clean human-readable finding title with prefixes stripped and casing fixed."""
    if metadata_title and metadata_title.strip():
        return redact_text(metadata_title.strip())[:255]

    raw = redact_text((raw_title_or_rule_id or "").strip())
    if not raw:
        return "Security Issue"

    # Check catalog match first for exact rule IDs
    slug_match = _normalize_rule_slug(raw)
    if slug_match in _RULE_CATALOG:
        return _RULE_CATALOG[slug_match]["title"]

    # If the string is already a descriptive sentence (e.g. "Leaked key sk_live_****"
    # or "Cookie 'sid' missing HttpOnly flag(s)") without internal rule prefixes, preserve it.
    lower_raw = raw.lower()
    has_rule_prefix = bool(
        re.match(r"^(?:vibeshield[-_ ]|url[-_ ]|rules\.|gitleaks[-_ ]|[a-z0-9_-]+\.[a-z0-9_.-]+\.)", lower_raw)
    )
    looks_like_slug = ("-" in raw or "_" in raw or "." in raw) and " " not in raw
    if not has_rule_prefix and not looks_like_slug:
        return raw[:255]

    # Strip leading dotted namespaces (e.g. rules., javascript.browser.security., python.lang.security.)
    cleaned = raw
    if "." in cleaned and not re.search(r"\bdocument\.write\b", lower_raw):
        parts = [p for p in cleaned.split(".") if p]
        if parts:
            cleaned = parts[-1]

    # Strip internal/tool namespace prefixes
    cleaned = re.sub(
        r"^(?:vibeshield[-_ ]+|url[-_ ]+|gitleaks[-_ ]+|rules[-_ ]+)+",
        "",
        cleaned,
        flags=re.IGNORECASE,
    ).strip()

    if not cleaned:
        cleaned = raw

    # Check catalog again after stripping prefixes
    if cleaned.lower().replace(" ", "-") in _RULE_CATALOG:
        return _RULE_CATALOG[cleaned.lower().replace(" ", "-")]["title"]

    # Tokenize on hyphens, underscores, and spaces while keeping identifiers like document.write / eval()
    tokens = [t for t in re.split(r"[-_\s]+", cleaned) if t]
    formatted = " ".join(_format_token(tok) for tok in tokens if tok)
    return (formatted or raw)[:255]


def get_plain_english_impact(
    *,
    rule_id: str = "",
    source: str = "SAST",
    title: str = "",
    raw_summary: str = "",
    metadata_plain_english: str = "",
) -> tuple[str, str]:
    """Return (plain_english_impact, technical_details) with zero jargon in the plain text."""
    raw_clean = redact_text((raw_summary or "").strip())
    slug = _normalize_rule_slug(rule_id)

    # 1. Explicit metadata.plain_english from Semgrep rule wins
    if metadata_plain_english and metadata_plain_english.strip():
        return redact_text(metadata_plain_english.strip()), raw_clean

    # 2. Exact rule catalog match
    if slug in _RULE_CATALOG:
        entry = _RULE_CATALOG[slug]
        return entry["plain_english"], (raw_clean or entry["technical"])

    # 3. Dynamic URL rule prefixes (cookies, exposed paths, lighthouse)
    if slug.startswith("url-cookie-flags-"):
        plain = (
            "A small file your site saves in visitors' browsers is missing a safety setting. If it "
            "keeps people signed in, someone could more easily misuse their account. Turn on the "
            "setting named below."
        )
        return plain, raw_clean or "Session cookie is missing HttpOnly, Secure, or SameSite flags (CWE-614)."

    if slug.startswith("url-exposed-"):
        plain = (
            "A private project file appears to be open for anyone on the internet to download. "
            "Files like this can reveal settings, internal details, or passwords that help attackers break in. "
            "Remove it from your public web folder right away."
        )
        return plain, raw_clean or "Sensitive file returned HTTP 200 non-HTML content (CWE-200)."

    if slug.startswith("lighthouse-"):
        plain = (
            "An automated browser check found a setup problem that may affect your site's safety or "
            "reliability. Open the details below to see what failed and how to fix it."
        )
        return plain, raw_clean

    # 4. Source-level jargon-free fallbacks for generic/unmapped rules
    src = (source or "SAST").upper()
    if src == "SECRET":
        return (
            "A private password or access key looks like it is saved right inside your project files. "
            "Anyone who reads the code or downloads your app could use it to impersonate your account or reach private data. "
            "Replace the leaked key and keep it in private server settings instead.",
            raw_clean or "Hardcoded secret pattern detected (CWE-798).",
        )
    if src == "SLOPSQUAT":
        return (
            "Your project lists an add-on package that looks unfamiliar, newly created, or missing from the official store. "
            "Sometimes AI tools invent package names that attackers later register with harmful code. "
            "Double-check the exact name and swap it for a trusted, official package before installing.",
            raw_clean or "Suspicious or unregistered dependency package (CWE-829).",
        )
    if src == "DEP":
        return (
            "Your app uses a third-party software building block that has a known weakness. "
            "Attackers often scan live apps for outdated pieces like this to sneak in or crash the site. "
            "Update this building block to the latest safe version.",
            raw_clean or "Known vulnerability in dependency manifest (CWE-1035).",
        )
    if src == "URL":
        return (
            "A safety setting on your live website is missing or set too loosely. "
            "That leaves visitors and their accounts with less protection against common web attacks. "
            "Tighten the website setting described in the details below.",
            raw_clean or title,
        )

    # Generic unmapped SAST rule: keep raw Semgrep message strictly inside Technical Details
    return (
        "Our code scan spotted a pattern that attackers could potentially abuse to reach data, hijack accounts, or make your app misbehave. "
        "Review the affected lines below and tighten how your app handles this step while keeping features working.",
        raw_clean or f"Rule flagged: {rule_id or title}",
    )


def recommend_best_tool(source: str, rule_id: str = "", cwe_id: str = "", title: str = "") -> str:
    slug = _normalize_rule_slug(rule_id)
    if slug in _RULE_CATALOG:
        return _RULE_CATALOG[slug]["tool"]
    src = (source or "SAST").upper()
    if src == "URL":
        return "Single-file Chat (or Hosting Dashboard)"
    if src == "SECRET":
        return "Lovable / Bolt (Secrets Settings)"
    if src in {"DEP", "SLOPSQUAT"}:
        return "Cursor / Claude Code (Terminal + Lockfile)"
    if any(k in f"{title} {cwe_id} {rule_id}".lower() for k in ("idor", "639", "auth", "cors", "csrf")):
        return "Cursor / Claude Code (Multi-file refactor)"
    return "Lovable / Bolt (Targeted fix prompt)"


def report_action(rule_id: str, source: str) -> str:
    """Use the curated rule guidance without embedding evidence or AI prompts."""
    rule = _RULE_CATALOG.get(_normalize_rule_slug(rule_id))
    if rule:
        return rule.get("action", rule["fix"]).replace("`", "")
    return {
        "DEP": "Review the affected dependency and test a patched version.",
        "SECRET": "Check whether the credential is active and rotate it if exposed.",
        "SLOPSQUAT": "Confirm the package name and publisher before installation.",
        "URL": "Review the affected page and verify the change with another website scan.",
    }.get(source, "Review the affected code in the detailed report and re-verify the fix.")


def build_unified_fix_prompt(
    *,
    cluster_title: str,
    rule_id: str = "",
    cwe_id: str = "",
    source: str = "SAST",
    owasp_category: str = "",
    locations: list[dict],
    existing_prompt: str = "",
) -> str:
    """Build one crisp, unified, multi-location Safe Fix Prompt covering every cluster location."""
    slug = _normalize_rule_slug(rule_id)
    rule_fix = (
        _RULE_CATALOG[slug]["fix"]
        if slug in _RULE_CATALOG
        else (
            "Fix this security issue safely across every listed location using strict server-side "
            "validation, safe rendering, or environment variables as appropriate."
        )
    )

    # Group locations by file_path preserving order
    by_file: dict[str, list[str]] = defaultdict(list)
    ordered_locs: list[str] = []
    for loc in locations:
        fp = (loc.get("file_path") or "target").strip() or "target"
        ln = loc.get("line_number")
        loc_str = f"{fp}:{ln}" if ln else fp
        if loc_str not in ordered_locs:
            ordered_locs.append(loc_str)
            by_file[fp].append(str(ln) if ln else "")

    total_locs = len(ordered_locs)
    listed = ordered_locs[:MAX_PROMPT_LOCATIONS]
    remaining = total_locs - len(listed)

    cwe_part = f" ({cwe_id})" if cwe_id else ""
    owasp_part = f"\n- Standard reference: {owasp_category}" if owasp_category else ""

    lines = [
        f"Fix every occurrence of **{cluster_title}**{cwe_part} across this project ({total_locs} location{'s' if total_locs != 1 else ''} in {len(by_file)} file{'s' if len(by_file) != 1 else ''}).",
        "",
        "Affected locations:",
    ]
    # Emit compact grouped-by-file bullets up to MAX_PROMPT_LOCATIONS entries
    emitted = 0
    for fp, line_nums in by_file.items():
        if emitted >= MAX_PROMPT_LOCATIONS:
            break
        remaining_budget = MAX_PROMPT_LOCATIONS - emitted
        take = line_nums[:remaining_budget]
        clean_nums = [n for n in take if n]
        if clean_nums:
            lines.append(f"- `{fp}`: line{'s' if len(clean_nums) > 1 else ''} {', '.join(clean_nums)}")
        else:
            lines.append(f"- `{fp}`")
        emitted += len(take)

    if remaining > 0:
        other_files = list(by_file.keys())
        file_preview = ", ".join(f"`{f}`" for f in other_files[:8])
        if len(other_files) > 8:
            file_preview += f", +{len(other_files) - 8} more files"
        lines.append(
            f"- ...and {remaining} more occurrence{'s' if remaining != 1 else ''} across {file_preview}."
        )

    lines.extend(
        [
            "",
            "Instructions:",
            f"- {rule_fix}",
            "- Fix **every** occurrence listed above, not just the first one.",
            "- Keep all existing user-facing features and layouts working identically.",
            f"- Do not introduce hardcoded secrets or unsafe workarounds.{owasp_part}",
            "- After applying the fixes, summarize only the changed files and lines so I can run Re-Verify.",
        ]
    )

    # For single-location clusters that already have a richer non-boilerplate AI-generated prompt,
    # keep it if it mentions the file and isn't generic/empty.
    if total_locs == 1 and existing_prompt and existing_prompt.strip():
        ep = redact_text(existing_prompt.strip())
        # Skip old boilerplate that told users to move secrets for an innerHTML XSS issue
        is_mismatched_secret_boilerplate = (
            source.upper() not in {"SECRET"}
            and "move any secrets to server-side environment variables" in ep.lower()
        )
        if not is_mismatched_secret_boilerplate:
            return ep

    return redact_text("\n".join(lines))


def cluster_findings(findings: Iterable[dict]) -> list[dict]:
    """Group individual Finding display dicts by (rule_id, source, severity) without losing any row."""
    groups: dict[tuple[str, str, str], list[dict]] = defaultdict(list)

    for f in findings:
        raw_rule = (f.get("rule_id") or "").strip().lower()
        # Fallback key for legacy findings without rule_id
        if not raw_rule:
            raw_rule = (f.get("title") or "unknown").strip().lower()
        # Normalize cookie flag rules individually or keep distinct by rule_id
        src = (f.get("source") or "SAST").upper()
        sev = (f.get("severity") or "MEDIUM").upper()
        groups[(raw_rule, src, sev)].append(f)

    clusters: list[dict] = []
    for (rule_key, src, sev), locs in groups.items():
        # Order locations predictably by file_path then line_number
        locs_sorted = sorted(
            locs,
            key=lambda x: (
                1 if x.get("status") == "VERIFIED_FIXED" else 0,
                (x.get("file_path") or "").lower(),
                int(x.get("line_number") or 0),
                int(x.get("id") or 0),
            ),
        )

        # Pick representative: prefer OPEN + highest ML TP probability + has diff/prompt
        rep_candidates = sorted(
            locs_sorted,
            key=lambda x: (
                0 if x.get("status") == "OPEN" else 1,
                0 if x.get("unified_diff") else 1,
                0 if x.get("safe_fix_prompt") else 1,
                -(float(x["ml_true_positive_prob"]) if x.get("ml_true_positive_prob") is not None else -1.0),
                int(x.get("id") or 0),
            ),
        )
        rep = rep_candidates[0]

        probs = [x["ml_prob_pct"] for x in locs_sorted if x.get("ml_prob_pct") is not None]
        ml_prob_max_pct = max(probs) if probs else None

        unique_files = sorted({(x.get("file_path") or "").strip() for x in locs_sorted if (x.get("file_path") or "").strip()})
        open_count = sum(1 for x in locs_sorted if x.get("status") == "OPEN" and not x.get("is_suppressed_fp"))
        fixed_count = sum(1 for x in locs_sorted if x.get("status") == "VERIFIED_FIXED")
        suppressed_count = sum(1 for x in locs_sorted if x.get("is_suppressed_fp") or x.get("status") == "FALSE_POSITIVE")

        if fixed_count == len(locs_sorted):
            cluster_status = "VERIFIED_FIXED"
        elif suppressed_count == len(locs_sorted):
            cluster_status = "FALSE_POSITIVE"
        else:
            cluster_status = "OPEN"

        rule_id = rep.get("rule_id") or ""
        title = format_finding_title(rep.get("title") or rule_id)
        if rule_id:
            # Prefer clean rule-derived title when stored title looks like raw slug
            raw_t = (rep.get("title") or "").lower()
            if raw_t.startswith(("vibeshield ", "url ", "vibeshield-", "url-", "rules.")):
                title = format_finding_title(rule_id)

        plain_english, technical_details = get_plain_english_impact(
            rule_id=rule_id,
            source=src,
            title=title,
            raw_summary=rep.get("technical_details") or rep.get("plain_english_summary") or "",
        )
        tool = recommend_best_tool(src, rule_id, rep.get("cwe_id") or "", title)
        unified_prompt = build_unified_fix_prompt(
            cluster_title=title,
            rule_id=rule_id,
            cwe_id=rep.get("cwe_id") or "",
            source=src,
            owasp_category=rep.get("owasp_category") or "",
            locations=locs_sorted,
            existing_prompt=rep.get("safe_fix_prompt") or "",
        )

        # Target file badge summary
        if len(unique_files) == 1:
            target_file_hint = unique_files[0]
        elif len(unique_files) > 1:
            target_file_hint = f"{len(unique_files)} files (e.g. {unique_files[0]})"
        else:
            target_file_hint = rep.get("target_file_hint") or "Target file"

        digest = hashlib.sha1(f"{rule_key}|{src}|{sev}".encode("utf-8")).hexdigest()[:10]
        clusters.append(
            {
                "cluster_id": f"cl-{digest}",
                "rule_key": rule_key,
                "rule_id": rule_id,
                "source": src,
                "severity": sev,
                "severity_lower": sev.lower(),
                "status": cluster_status,
                "title": title,
                "cwe_id": rep.get("cwe_id") or "",
                "owasp_category": rep.get("owasp_category") or "",
                "ml_prob_max_pct": ml_prob_max_pct,
                "occurrence_count": len(locs_sorted),
                "file_count": len(unique_files) or (1 if locs_sorted else 0),
                "unique_files": unique_files,
                "open_count": open_count,
                "fixed_count": fixed_count,
                "suppressed_count": suppressed_count,
                "plain_english_impact": plain_english,
                "technical_details": technical_details,
                "recommended_ai_tool": tool,
                "target_file_hint": target_file_hint,
                "unified_fix_prompt": unified_prompt,
                "unified_diff": rep.get("unified_diff") or "",
                "representative": rep,
                "locations": locs_sorted,
                "is_single": len(locs_sorted) == 1,
                "is_suppressed_fp": suppressed_count == len(locs_sorted),
            }
        )

    # Sort: OPEN before VERIFIED_FIXED/FP, then highest severity, highest ML TP %, occurrence count desc
    clusters.sort(
        key=lambda c: (
            1 if c["status"] == "VERIFIED_FIXED" else (2 if c["status"] == "FALSE_POSITIVE" else 0),
            _SEVERITY_RANK.get(c["severity"], 5),
            -(c["ml_prob_max_pct"] if c["ml_prob_max_pct"] is not None else -1),
            -c["occurrence_count"],
            c["title"].lower(),
        )
    )
    return clusters
