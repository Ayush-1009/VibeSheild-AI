from django.conf import settings

from .services import count_pending_guest_scans


def vibeshield_context(request) -> dict[str, object]:
    """Global template context for auth, guest-scan banner, and CSP nonces."""
    guest_scan_count = 0
    if not getattr(request, "user", None) or not request.user.is_authenticated:
        try:
            guest_scan_count = count_pending_guest_scans(request)
        except Exception:
            guest_scan_count = 0

    return {
        "github_oauth_configured": getattr(settings, "GITHUB_OAUTH_CONFIGURED", False),
        "guest_scan_count": guest_scan_count,
        "csp_nonce": getattr(request, "csp_nonce", ""),
    }
