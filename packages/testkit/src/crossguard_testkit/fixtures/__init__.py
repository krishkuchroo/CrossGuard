"""Fixture files. Everything here is a placeholder until replaced by a recording."""

from __future__ import annotations

import json
from pathlib import Path

FIXTURE_DIR = Path(__file__).parent

SCANNERS: tuple[str, ...] = ("gitleaks", "semgrep", "bandit", "osv-scanner")

PULL_REQUEST_OPENED = FIXTURE_DIR / "webhooks" / "pull_request_opened.json"
EXAMPLE_MANIFEST = FIXTURE_DIR / "manifests" / "security-arch.example.yaml"


def sarif_path(scanner: str) -> Path:
    if scanner not in SCANNERS:
        raise KeyError(scanner)
    return FIXTURE_DIR / "sarif" / f"{scanner}.sarif.json"


def load_sarif(scanner: str) -> dict[str, object]:
    loaded: dict[str, object] = json.loads(sarif_path(scanner).read_text(encoding="utf-8"))
    return loaded


def load_webhook(path: Path = PULL_REQUEST_OPENED) -> dict[str, object]:
    loaded: dict[str, object] = json.loads(path.read_text(encoding="utf-8"))
    return loaded
