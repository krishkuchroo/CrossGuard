"""The environment a session starts with: git and GitHub credentials removed by name.

Only names leave this module; values are never logged or returned. Claude Code's own
subprocess scrub leaves GitHub tokens in place, so this one runs in the launcher.
"""

from __future__ import annotations

import re
import secrets
from collections.abc import Mapping
from dataclasses import dataclass

SCRUBBED_EXACT_NAMES: frozenset[str] = frozenset(
    {
        "GH_TOKEN",
        "GITHUB_TOKEN",
        "GH_ENTERPRISE_TOKEN",
        "GITHUB_ENTERPRISE_TOKEN",
        "GH_HOST",
        "GH_CONFIG_DIR",
        "GITHUB_PAT",
        "GIT_TOKEN",
        "GIT_ASKPASS",
        "SSH_ASKPASS",
        "GIT_SSH",
        "GIT_SSH_COMMAND",
        "SSH_AUTH_SOCK",
        "GIT_CREDENTIAL_HELPER",
    }
)
SCRUBBED_NAME_PREFIX = "GIT_CONFIG_"
SCRUB_NAME_PATTERN = re.compile(
    r"(^|_)(gh|github|gitlab|bitbucket)_.*(token|pat|key|secret|password)", re.IGNORECASE
)
SCRUB_VENDOR_PATTERN = re.compile(
    r"^(git|gh|github|ghcr|gitea|gitlab|bitbucket|azure_devops)\w*?"
    r"(token|password|secret|credentials?|_pat|_key|_auth)(_|$)",
    re.IGNORECASE,
)
"""Vendor-prefixed credential names the first pattern misses, such as ``GIT_PASSWORD``."""
SCRUB_COMBINED_PATTERN = f"{SCRUB_NAME_PATTERN.pattern}|{SCRUB_VENDOR_PATTERN.pattern}"
"""Both name patterns as one case-insensitive expression, for the in-session probe."""
ROOT_SESSION_VAR = "CROSSGUARD_ROOT_SESSION"
DISABLE_AUTO_MEMORY_VAR = "CLAUDE_CODE_DISABLE_AUTO_MEMORY"


@dataclass(frozen=True)
class ScrubResult:
    env: dict[str, str]
    removed: tuple[str, ...]


def is_scrubbed_name(name: str) -> bool:
    return (
        name in SCRUBBED_EXACT_NAMES
        or name.startswith(SCRUBBED_NAME_PREFIX)
        or SCRUB_NAME_PATTERN.search(name) is not None
        or SCRUB_VENDOR_PATTERN.search(name) is not None
    )


def scrub_environment(environ: Mapping[str, str]) -> ScrubResult:
    """Drop every scrubbed name, set ``GIT_TERMINAL_PROMPT=0``, report removed names."""
    kept = {name: value for name, value in environ.items() if not is_scrubbed_name(name)}
    removed = tuple(sorted(name for name in environ if is_scrubbed_name(name)))
    kept["GIT_TERMINAL_PROMPT"] = "0"
    return ScrubResult(env=kept, removed=removed)


def new_root_session() -> str:
    """An identifier for the session tree, not a secret."""
    return secrets.token_hex(16)
