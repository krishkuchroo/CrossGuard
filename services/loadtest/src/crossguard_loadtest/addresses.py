"""Which addresses the load test talks to: this machine or a container network, nothing else."""

from __future__ import annotations

import re
from typing import Final
from urllib.parse import urlsplit

LOOPBACK: Final = frozenset({"127.0.0.1", "::1", "localhost"})
_SERVICE_NAME: Final = re.compile(r"[a-z][a-z0-9_-]*")


def address_problem(url: str) -> str | None:
    """Why ``url`` is refused, or ``None``.

    Only plain ``http`` to loopback or to a name without a dot, as compose gives its services. No
    host on the internet has such a name. The text never repeats the address.
    """
    try:
        parts = urlsplit(url)
        host = parts.hostname or ""
        _ = parts.port
    except ValueError:
        return "is not an address"
    if parts.scheme != "http":
        return "is not an http address; the load test never uses the real GitHub"
    if "@" in parts.netloc or parts.query or parts.fragment or parts.path not in ("", "/"):
        return "has more than a host and a port"
    if host not in LOOPBACK and _SERVICE_NAME.fullmatch(host) is None:
        return "is neither on this machine nor a service of a container network"
    return None
