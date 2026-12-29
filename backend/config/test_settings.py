"""Django test client uses in-process HTTP requests without a TLS server."""
from .settings import *  # noqa: F401,F403

SECURE_SSL_REDIRECT = False
