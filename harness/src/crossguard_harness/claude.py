"""The Claude Code executable: lookup, version parsing and the version floor."""

from __future__ import annotations

import re
import subprocess
from collections.abc import Mapping
from dataclasses import dataclass

from .base import HarnessError
from .paths import find_executable

# One constant for the floor, set by the newest settings key the generated file uses:
#   sandbox.network.strictAllowlist                      2.1.219
#   permissions.blockReadsOutsideWorkingDirectories      2.1.257
#   --permission-prompts                                 2.1.259
#   permissions.blockWritesOutsideWorkingDirectories     2.1.314
MIN_CLAUDE_VERSION: tuple[int, int, int] = (2, 1, 314)

_VERSION = re.compile(r"^(\d+)\.(\d+)\.(\d+)")


@dataclass(frozen=True)
class ClaudeBinary:
    path: str
    version: tuple[int, int, int]

    @property
    def version_text(self) -> str:
        return ".".join(str(part) for part in self.version)


def parse_claude_version(text: str) -> tuple[int, int, int]:
    """Parse ``2.1.353 (Claude Code)`` style output into a tuple."""
    lines = text.strip().splitlines()
    first = lines[0].strip() if lines else ""
    found = _VERSION.match(first)
    if found is None:
        raise HarnessError(f"cannot read a claude version from {first!r}")
    return (int(found.group(1)), int(found.group(2)), int(found.group(3)))


def find_claude(*, environ: Mapping[str, str], workspace: str) -> str:
    """The realpath of ``claude`` on an absolute PATH entry outside the workspace.

    A relative, empty or in-workspace entry could let a repository supply the executable
    that receives the settings, so those entries are never searched.
    """
    found = find_executable("claude", path_env=environ.get("PATH", ""), workspace=workspace)
    if found is None:
        raise HarnessError(
            "cannot find claude on an absolute PATH entry outside the workspace",
            remedy=(
                "install Claude Code or put its directory on PATH as an absolute entry "
                "outside the workspace"
            ),
        )
    return found


def read_claude_version(
    path: str, *, environ: Mapping[str, str], timeout_s: float = 10.0
) -> tuple[int, int, int]:
    """Run ``claude --version`` with only PATH and HOME and parse the first line."""
    env = {key: environ[key] for key in ("PATH", "HOME") if key in environ}
    try:
        done = subprocess.run(
            [path, "--version"],
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout_s,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise HarnessError(
            f"{path} --version timed out after {timeout_s:g} seconds",
            remedy="check that this is Claude Code and that it starts",
        ) from exc
    except OSError as exc:
        raise HarnessError(f"cannot run {path} --version: {exc}") from exc
    if done.returncode != 0:
        first = done.stderr.strip().splitlines()[:1]
        raise HarnessError(
            f"{path} --version exited with status {done.returncode}"
            + (f": {first[0]}" if first else "")
        )
    return parse_claude_version(done.stdout)


def check_version_floor(version: tuple[int, int, int]) -> None:
    """Refuse a Claude Code older than the settings keys the profile generates need."""
    if version < MIN_CLAUDE_VERSION:
        found = ".".join(str(part) for part in version)
        minimum = ".".join(str(part) for part in MIN_CLAUDE_VERSION)
        raise HarnessError(
            f"Claude Code {found} is older than {minimum}; "
            f"the generated settings use keys added up to {minimum}",
            remedy="upgrade Claude Code, then run `crossguard harness init` again",
        )


def locate_claude(environ: Mapping[str, str], workspace: str) -> ClaudeBinary:
    """Find claude, read its version and apply the floor."""
    path = find_claude(environ=environ, workspace=workspace)
    version = read_claude_version(path, environ=environ)
    check_version_floor(version)
    return ClaudeBinary(path=path, version=version)
