"""Every test starts with no GitHub Actions environment and no audit store configured."""

from __future__ import annotations

import os

import pytest

_CLEARED = (
    "GITHUB_TOKEN",
    "GITHUB_STEP_SUMMARY",
    "GITHUB_EVENT_NAME",
    "GITHUB_EVENT_PATH",
    "GITHUB_WORKSPACE",
    "GITHUB_API_URL",
    "RUNNER_TEMP",
)


@pytest.fixture(autouse=True)
def clean_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in _CLEARED:
        monkeypatch.delenv(name, raising=False)
    for name in tuple(os.environ):
        if name.startswith("CROSSGUARD_AUDIT_"):
            monkeypatch.delenv(name, raising=False)
