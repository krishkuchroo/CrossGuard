"""Vendor-prefixed credential names are removed; ordinary git variables are kept."""

from __future__ import annotations

import pytest

from crossguard_harness.environment import is_scrubbed_name


@pytest.mark.parametrize(
    "name",
    [
        "GIT_AUTH_TOKEN",
        "GIT_PASSWORD",
        "GIT_HTTP_PASSWORD",
        "GITHUB_AUTH",
        "GITHUB_CREDENTIALS",
        "GITHUBTOKEN",
        "GHCR_TOKEN",
        "GITEA_TOKEN",
        "AZURE_DEVOPS_EXT_PAT",
    ],
)
def test_vendor_credential_names_are_scrubbed(name: str) -> None:
    assert is_scrubbed_name(name)


@pytest.mark.parametrize(
    "name",
    ["GIT_AUTHOR_NAME", "GIT_COMMITTER_EMAIL", "GIT_EDITOR", "GH_PAGER", "GITHUB_SHA", "PATH"],
)
def test_ordinary_names_are_kept(name: str) -> None:
    assert not is_scrubbed_name(name)
