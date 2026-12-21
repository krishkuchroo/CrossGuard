"""The GitHub seam of the proxy's tools (D-04, D-13, D-14)."""

from __future__ import annotations

import re

REPOSITORY = re.compile(r"^[A-Za-z0-9-]{1,39}/(?!\.{1,2}$)[A-Za-z0-9._-]{1,100}$")
"""``owner/name``: the owner is 1-39 letters, digits or ``-``; the name is not ``.`` or ``..``."""
