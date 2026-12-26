"""Where the pack of e6 is, and its digest.

The digest covers the rules and the code that labels a call for them. Every run records it, so a
result says which pack decided.
"""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Final

PACK_DIR: Final = Path(__file__).parent / "pack"
_LABELS: Final = Path(__file__).parent / "labels.py"


def pack_files() -> list[Path]:
    """The files that decide, in a fixed order."""
    return [*sorted(PACK_DIR.glob("*.rego")), _LABELS]


def pack_digest() -> str:
    """SHA-256 over the name and the bytes of each file."""
    digest = hashlib.sha256()
    for path in pack_files():
        content = path.read_bytes()
        digest.update(f"{path.name}\0{len(content)}\0".encode())
        digest.update(content)
    return digest.hexdigest()
