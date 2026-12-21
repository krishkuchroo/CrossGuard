"""Keep a developer's audit variables out of the CLI tests."""

from __future__ import annotations

import pytest


@pytest.fixture(autouse=True)
def _no_audit_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("CROSSGUARD_AUDIT_DSN_FILE", "CROSSGUARD_AUDIT_DSN", "CROSSGUARD_AUDIT_DB"):
        monkeypatch.delenv(name, raising=False)
