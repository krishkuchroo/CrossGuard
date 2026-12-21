"""What the HTTP libraries may write to the log."""

from __future__ import annotations

import logging


def quiet_http_loggers() -> None:
    """Keep request addresses out of the log, whatever level the process logs at.

    httpx logs each request's full URL at INFO, query string included, and httpcore logs reply
    headers at DEBUG. GitHub answers a tree download with a link whose query can hold a token,
    and it would be in both. A level set on these loggers holds even when the root is at DEBUG.
    """
    for name in ("httpx", "httpcore"):
        logging.getLogger(name).setLevel(logging.WARNING)
