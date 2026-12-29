import logging

from allauth.account.signals import user_logged_in as allauth_user_logged_in
from allauth.account.signals import user_signed_up as allauth_user_signed_up
from django.contrib import messages
from django.contrib.auth.signals import user_logged_in as django_user_logged_in
from django.dispatch import receiver

from .services import transfer_guest_scans_to_user

logger = logging.getLogger(__name__)


def _handle_handoff(request, user) -> None:
    if request is None or user is None:
        return
    try:
        transferred = transfer_guest_scans_to_user(request, user)
    except Exception:
        logger.exception("Failed to transfer guest scans for user_id=%s", user.pk)
        return

    if transferred:
        plural = "scan" if transferred == 1 else "scans"
        try:
            messages.success(
                request,
                f"Transferred {transferred} guest {plural} into your account — no re-scan needed.",
            )
        except Exception:
            # Test requests without MessageMiddleware should still complete handoff cleanly.
            pass


@receiver(django_user_logged_in)
def on_django_user_logged_in(sender, request, user, **kwargs) -> None:
    _handle_handoff(request, user)


@receiver(allauth_user_logged_in)
def on_allauth_user_logged_in(sender, request, user, **kwargs) -> None:
    _handle_handoff(request, user)


@receiver(allauth_user_signed_up)
def on_allauth_user_signed_up(sender, request, user, **kwargs) -> None:
    _handle_handoff(request, user)
