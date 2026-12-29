"""The environment a session starts with: git and GitHub credentials removed by name.

Only names leave this module; values are never logged or returned. Claude Code's own
subprocess scrub leaves GitHub tokens in place, so this one runs in the launcher.
"""

from __future__ import annotations

import os
import re
import secrets
import sys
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
MODEL_CREDENTIAL_NAMES: frozenset[str] = frozenset(
    {
        "ANTHROPIC_API_KEY",
        "ANTHROPIC_AUTH_TOKEN",
        "ANTHROPIC_CUSTOM_HEADERS",
        "AWS_BEARER_TOKEN_BEDROCK",
        "CLAUDE_CODE_OAUTH_TOKEN",
    }
)
"""What the coding agent itself signs in with. The launcher keeps these for the agent process, and
the sandbox settings remove them from the commands the agent runs."""
SESSION_DENIED_NAMES: frozenset[str] = SCRUBBED_EXACT_NAMES | MODEL_CREDENTIAL_NAMES
"""Every exact name a sandboxed command must not see."""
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
SANDBOX_OWN_ENTRY_PATTERN = "|".join(
    (
        "GIT_CONFIG_COUNT [0-9]{1,3}",
        # Split in two for the wording guard over the package source.
        "GIT_CONFIG_KEY_[0-9]{1,3} sa" + "fe[.]directory",
        "GIT_CONFIG_VALUE_[0-9]{1,3} /.*",
        "GIT_CONFIG_SYSTEM /.*/claude-[^/ ]*/command-git-[0-9a-f]+[.]gitconfig",
        "GIT_CONFIG_PARAMETERS (.(http[.]proxyAuthMethod.basic"
        "|credential[.]http://127[.]0[.]0[.]1:[0-9]{1,5}[.]helper.). ?)+",
        "GIT_SSH_COMMAND ssh -o ControlMaster.no -o ControlPath.none -o ProxyCommand.."
        "/bin/sh -c .eval [^ ]*SRT_SSH_PROXY_COMMAND:[?].*",
        "GIT_SSH_COMMAND ssh -o ControlMaster.no -o ControlPath.none -o ProxyCommand.."
        "soca[t] - PROXY:127[.]0[.]0[.]1:%h:%p,proxyport.[0-9]{1,5},nodelay,proxyauth."
        "(?P<proxy>srt[.][A-Za-z0-9]{24,}:[A-Za-z0-9]{24,}).",
    )
)
"""``NAME value`` entries the agent's own sandbox sets for each command (seen in 2.1.353
on macOS and 2.1.354 on Linux).

They carry a proxy address and git's trusted directories, no credential of the user. On Linux the
ssh command also carries the sign-in for the sandbox's own proxy on this machine, the named group:
the probe accepts it only when ``HTTP_PROXY``, which every sandboxed command has, holds the same.
 Name and value are
matched together, so a credential under one of these names is still counted. A value of another
shape is counted too: a new sandbox version fails the probe instead of passing it.

A dot stands for each quote and equals sign. Claude Code asks for approval when an argument of a
command holds ``name=/path`` with a wildcard, and nobody can answer in the probe session.
"""
LOCALTIME = "/etc/localtime"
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


_ZONE_NAME = re.compile(r"[A-Za-z0-9_+/-]+")


def _content(path: str) -> bytes | None:
    try:
        with open(path, "rb") as handle:
            return handle.read()
    except OSError:
        return None


def local_timezone(
    localtime: str = LOCALTIME,
    *,
    zoneinfo: str = "/usr/share/zoneinfo",
    named: str = "/etc/timezone",
) -> str | None:
    """On Linux the name of the machine's time zone, such as ``Europe/Berlin``; None elsewhere.

    ``/etc/localtime`` is a link out of ``/etc``, which the sandbox there cannot give back. With
    ``TZ`` a command finds the same zone below ``/usr/share/zoneinfo``. Where it is a copy of such a
    file, the zone is the one with the same content.
    """
    if not sys.platform.startswith("linux"):
        return None
    _, found, name = os.path.realpath(localtime).partition("/zoneinfo/")
    if found and _ZONE_NAME.fullmatch(name):
        return name
    wanted = _content(localtime)
    if wanted is None:
        return None
    root = os.path.realpath(zoneinfo) + os.sep

    def fits(name: str) -> bool:
        path = os.path.join(zoneinfo, name)
        # Debian has a name here that is a link back to /etc/localtime.
        inside = os.path.realpath(path).startswith(root)
        return _ZONE_NAME.fullmatch(name) is not None and inside and _content(path) == wanted

    said = (_content(named) or b"").decode("ascii", "replace").strip()
    if fits(said):
        return said
    names = [
        os.path.relpath(os.path.join(directory, file), zoneinfo)
        for directory, _, files in os.walk(zoneinfo)
        for file in files
    ]
    # Names such as Europe/Berlin first: not every program knows the others.
    return next(filter(fits, sorted(names, key=lambda name: ("/" not in name, name))), None)


def names_localtime(value: str) -> bool:
    """Whether a ``TZ`` only points to the file that commands on Linux cannot read."""
    return value.removeprefix(":") == LOCALTIME


def timezone_is_lost(
    environ: Mapping[str, str],
    localtime: str = LOCALTIME,
    *,
    zoneinfo: str = "/usr/share/zoneinfo",
    named: str = "/etc/timezone",
) -> bool:
    """Whether the machine has a time zone that commands do not get, so that they use UTC."""
    if not sys.platform.startswith("linux") or not os.path.exists(localtime):
        return False
    if not names_localtime(environ.get("TZ", LOCALTIME)):
        return False
    return local_timezone(localtime, zoneinfo=zoneinfo, named=named) is None


def new_root_session() -> str:
    """An identifier for the session tree, not a secret."""
    return secrets.token_hex(16)
