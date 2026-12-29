from django.db import transaction

GUEST_SESSION_KEY_FIELD = "vibeshield_guest_key"


def get_or_create_guest_session_key(request) -> str:
    """Ensure a stable guest session key exists and persist it inside the session dict.

    Storing the key in request.session[GUEST_SESSION_KEY_FIELD] guarantees it
    survives Django's session.cycle_key() during login/signup.
    """
    existing = request.session.get(GUEST_SESSION_KEY_FIELD)
    if existing:
        return existing

    if not request.session.session_key:
        request.session.create()

    key = request.session.session_key
    request.session[GUEST_SESSION_KEY_FIELD] = key
    request.session.modified = True
    return key


def collect_guest_session_keys(request) -> set[str]:
    """Collect candidate guest session keys across pre-auth middleware and session state."""
    keys: set[str] = set()
    if request is None or not hasattr(request, "session"):
        return keys

    stashed = request.session.get(GUEST_SESSION_KEY_FIELD)
    if stashed:
        keys.add(str(stashed))

    pre_auth = getattr(request, "_pre_auth_guest_session_key", None)
    if pre_auth:
        keys.add(str(pre_auth))

    current = request.session.session_key
    if current:
        keys.add(str(current))

    return keys


def count_pending_guest_scans(request) -> int:
    """Return number of unclaimed guest scans belonging to the current session."""
    from apps.scans.models import Scan

    keys = collect_guest_session_keys(request)
    if not keys:
        return 0
    return Scan.objects.filter(
        user__isnull=True, guest_session_key__in=keys
    ).count()


def transfer_guest_scans_to_user(request, user) -> int:
    """Atomically transfer any unclaimed guest scans in the session to `user`."""
    from apps.scans.models import Scan

    if request is None or user is None or not getattr(user, "is_authenticated", False):
        return 0

    keys = collect_guest_session_keys(request)
    if not keys:
        return 0

    with transaction.atomic():
        qs = Scan.objects.filter(user__isnull=True, guest_session_key__in=keys)
        transferred = qs.update(
            user=user,
            guest_session_key=None,
            expires_at=None,
        )

    if transferred and hasattr(request, "session"):
        request.session.pop(GUEST_SESSION_KEY_FIELD, None)
        request.session["vibeshield_transferred_count"] = (
            request.session.get("vibeshield_transferred_count", 0) + transferred
        )
        request.session.modified = True

    return transferred
