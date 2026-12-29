import secrets


class CSPNonceMiddleware:
    """Attach a cryptographically random per-request CSP nonce and baseline CSP header."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        nonce = secrets.token_urlsafe(16)
        request.csp_nonce = nonce
        response = self.get_response(request)

        # Keep dev/test ergonomics smooth while blocking untrusted inline scripts and objects.
        if "Content-Security-Policy" not in response:
            csp_directives = [
                "default-src 'self'",
                f"script-src 'self' 'nonce-{nonce}' https://unpkg.com https://cdn.jsdelivr.net https://cdnjs.cloudflare.com",
                f"style-src 'self' 'nonce-{nonce}' 'unsafe-inline' https://fonts.googleapis.com https://cdn.jsdelivr.net https://cdnjs.cloudflare.com",
                "font-src 'self' https://fonts.gstatic.com data:",
                "img-src 'self' data: https:",
                "connect-src 'self'",
                "frame-ancestors 'none'",
                "base-uri 'self'",
                "form-action 'self' https://github.com",
                "object-src 'none'",
            ]
            response["Content-Security-Policy"] = "; ".join(csp_directives)
        return response


class GuestSessionHandoffMiddleware:
    """Preserve the pre-login guest session key before Django cycles the session ID."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        if hasattr(request, "session"):
            request._pre_auth_guest_session_key = request.session.session_key
        else:
            request._pre_auth_guest_session_key = None
        return self.get_response(request)
