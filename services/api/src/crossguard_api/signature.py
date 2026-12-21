"""Webhook signatures: ``X-Hub-Signature-256`` is ``sha256=`` plus the hex HMAC-SHA256 of the raw
request body under the webhook secret.

The anchor is the raw bytes as received and a secret that only the service configuration
supplies; the sender of the request cannot change either. The digest comparison is constant
time.
"""

from __future__ import annotations

import hashlib
import hmac
import string

_PREFIX = "sha256="
_HEX = frozenset(string.hexdigits)
_DIGEST_CHARS = hashlib.sha256().digest_size * 2


def sign(secret: bytes, body: bytes) -> str:
    """The header value GitHub would send for ``body`` under ``secret``."""
    return _PREFIX + hmac.new(secret, body, hashlib.sha256).hexdigest()


def verify_signature(secret: bytes, body: bytes, header: str | None) -> bool:
    """Whether ``header`` is the signature of ``body`` under ``secret``.

    An empty secret, a missing header, a wrong prefix and non-hex text are all ``False``.
    """
    if not secret or header is None or not header.startswith(_PREFIX):
        return False
    given = header[len(_PREFIX) :]
    if len(given) != _DIGEST_CHARS or not _HEX.issuperset(given):
        return False
    expected = hmac.new(secret, body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected.encode("ascii"), given.lower().encode("ascii"))
