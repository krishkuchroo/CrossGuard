"""Plain data the scan stage passes between its parts.

A ``ScannerRun`` is one scanner's work on one pull request: a ``ToolRun`` for
the head side and one for the merge-base side. It holds only contracts,
primitives and references to stored artifacts, so a driver can compute it in
one process (or one Temporal activity) and assemble the ``ScanResult`` in
another. Every ``reason`` string in these types is written by this package and
never carries tool output.
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from types import MappingProxyType
from typing import Final, cast

from crossguard_contracts import FindingClass, ScaAdvisory

from .runner import SubprocessRunner, ToolRunner


class Scanner(StrEnum):
    GITLEAKS = "gitleaks"
    SEMGREP = "semgrep"
    BANDIT = "bandit"
    OSV = "osv-scanner"


TOOL_PINS: Final[Mapping[str, str]] = MappingProxyType(
    {
        "gitleaks": "8.30.1",
        "semgrep": "1.190.0",
        "bandit": "1.9.4",
        "osv-scanner": "2.4.0",
    }
)
"""The one place tool versions are pinned. A run reporting another version is a tool_error."""

# Mirrors the path allowlist of the default config embedded in gitleaks 8.30.1
# (the binary's ``[allowlist] paths``). Gitleaks reports nothing for a file
# matching one of these, whatever it holds. Revisit whenever the gitleaks pin
# changes; a wider pattern here is acceptable, a narrower one is not.
_GITLEAKS_ALLOWLIST_SOURCES: Final = (
    r"gitleaks\.toml",
    r"\.(?:bmp|gif|jpe?g|png|svg|tiff?)$",
    r"\.(?:eot|[ot]tf|woff2?)$",
    r"\.(?:docx?|xlsx?|pdf|bin|socket|vsidx|v2|suo|wsuo|.dll|pdb|exe|gltf)$",
    r"go\.(?:mod|sum|work(?:\.sum)?)$",
    r"(?:^|/)vendor/modules\.txt$",
    r"(?:^|/)vendor/(?:github\.com|golang\.org/x|google\.golang\.org|gopkg\.in|istio\.io"
    r"|k8s\.io|sigs\.k8s\.io)(?:/.*)?$",
    r"(?:^|/)gradlew(?:\.bat)?$",
    r"(?:^|/)gradle\.lockfile$",
    r"(?:^|/)mvnw(?:\.cmd)?$",
    r"(?:^|/)\.mvn/wrapper/MavenWrapperDownloader\.java$",
    r"(?:^|/)node_modules(?:/.*)?$",
    r"(?:^|/)(?:deno\.lock|npm-shrinkwrap\.json|package-lock\.json|pnpm-lock\.yaml|yarn\.lock)$",
    r"(?:^|/)bower_components(?:/.*)?$",
    r"(?:^|/)(?:angular|bootstrap|jquery(?:-?ui)?|plotly|swagger-?ui)[a-zA-Z0-9.-]*"
    r"(?:\.min)?\.js(?:\.map)?$",
    r"(?:^|/)javascript\.json$",
    r"(?:^|/)(?:Pipfile|poetry)\.lock$",
    r"(?:^|/)(?:v?env|virtualenv)/lib(?:64)?(?:/.*)?$",
    r"(?:^|/)(?:lib(?:64)?/python[23](?:\.\d{1,2})+|python/[23](?:\.\d{1,2})+/lib(?:64)?)(?:/.*)?$",
    r"(?:^|/)[a-z0-9_.]+-[0-9.]+\.dist-info(?:/.+)?$",
    r"(?:^|/)vendor/(?:bundle|ruby)(?:/.*?)?$",
    r"\.gem$",
    r"verification-metadata\.xml",
    r"Database.refactorlog",
    r"(?:^|/)\.git(?:/.*)?$",
)
GITLEAKS_ALLOWLISTED_PATHS: Final[tuple[re.Pattern[str], ...]] = tuple(
    re.compile(source, re.IGNORECASE) for source in _GITLEAKS_ALLOWLIST_SOURCES
)
"""Paths Gitleaks' default config never reports on (a stated gap, not coverage)."""


def gitleaks_allowlisted(path: str) -> bool:
    return any(pattern.search(path) for pattern in GITLEAKS_ALLOWLISTED_PATHS)


_ARCHIVE_NAME: Final = re.compile(
    r"\.(?:(?:7z|br|bz2|gz|lz4|mz|rar|s2|sz|tar|xz|zip|zst|zz)[^/]*|lz)$", re.IGNORECASE
)


def gitleaks_takes_for_archive(path: str) -> bool:
    """Whether Gitleaks passes over the file because its name says archive. It
    goes by the name alone, and one of these suffixes anywhere in it is
    enough: ``conf.zip.py`` is not read. Tried with the pinned version."""
    return _ARCHIVE_NAME.search(path) is not None


DEFAULT_TIMEOUT_S: Final = 120.0
"""Per tool invocation (spec 5.2 "Default limits")."""

SEMGREP_RULES_ENV: Final = "CROSSGUARD_SEMGREP_RULES"


def semgrep_rule_dirs_from_env() -> tuple[Path, ...]:
    """Extra Semgrep rule directories the image provides, ``os.pathsep``-separated."""
    raw = os.environ.get(SEMGREP_RULES_ENV, "")
    return tuple(Path(part) for part in raw.split(os.pathsep) if part)


OSV_PROXY_NAMES: Final[frozenset[str]] = frozenset({"HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY"})
"""The only variables a driver can add to a scanner's environment, and only to OSV-Scanner's."""


def _no_proxy() -> Mapping[str, str]:
    return MappingProxyType({})


@dataclass(frozen=True)
class ScanConfig:
    runner: ToolRunner = field(default_factory=SubprocessRunner)
    timeout_s: float = DEFAULT_TIMEOUT_S
    enforce_pins: bool = True
    max_workers: int = 4
    max_targets_per_call: int = 500
    semgrep_rule_dirs: tuple[Path, ...] = field(default_factory=semgrep_rule_dirs_from_env)
    osv_proxy: Mapping[str, str] = field(default_factory=_no_proxy, repr=False, hash=False)
    """Proxy variables for OSV-Scanner, the one scanner that uses the network.

    Handed in by the driver and never read from this process's environment.
    Only ``OSV_PROXY_NAMES`` are taken, any other name is a ``ValueError``, and
    an empty value counts as not set. Left out of ``repr``, because a proxy
    address can hold a password.
    """

    def __post_init__(self) -> None:
        if not OSV_PROXY_NAMES.issuperset(self.osv_proxy):
            raise ValueError("osv_proxy takes HTTPS_PROXY, HTTP_PROXY and NO_PROXY only")
        given = {name: value for name, value in self.osv_proxy.items() if value}
        object.__setattr__(self, "osv_proxy", MappingProxyType(given))


class Side(StrEnum):
    HEAD = "head"
    BASE = "base"


class RunStatus(StrEnum):
    OK = "ok"
    TOOL_ERROR = "tool_error"
    TOOL_TIMEOUT = "tool_timeout"


@dataclass(frozen=True)
class Target:
    """A file handed to a scanner.

    ``path`` is the head-relative path the ledger and findings use; ``source``
    is the path read from the source tree. They differ only for a renamed file
    on the merge-base side, which is copied under its new path.
    """

    path: str
    source: str


@dataclass(frozen=True)
class RawResult:
    """One scanner result, reduced to facts. No snippet or message text."""

    scanner: Scanner
    rule_id: str
    finding_class: FindingClass
    file: str
    lines: tuple[int, int] | None
    column: int
    cwes: tuple[str, ...]
    tool_rating: str
    fingerprint: str
    sarif_ref: str | None
    enclosing_function: str | None = None
    sca: ScaAdvisory | None = None


@dataclass(frozen=True)
class FileEvidence:
    """Whether a tool analysed one target.

    ``reason`` is a code written by this package (for example
    ``semgrep-skipped``, ``bandit-parse-error``, ``over-size-cap``). ``detail``
    is a tool-reported reason word kept only when it matches
    ``^[a-z_]{1,64}$``, else "".
    """

    path: str
    analysed: bool
    reason: str = ""
    detail: str = ""


@dataclass(frozen=True)
class ToolRun:
    """One scanner on one side.

    ``reason`` is "" when ``status`` is OK, else one of ``binary-not-found``,
    ``timeout``, ``exit-code``, ``no-output``, ``unparsable-output``,
    ``no-rules-loaded``, ``result-outside-targets``, ``scan-error``,
    ``internal-error``.
    ``version`` is what the tool reported for itself, None when it reported nothing usable.
    """

    scanner: Scanner
    side: Side
    status: RunStatus
    reason: str
    version: str | None
    targets: tuple[str, ...]
    results: tuple[RawResult, ...] = ()
    evidence: tuple[FileEvidence, ...] = ()
    sarif_refs: tuple[str, ...] = ()
    artifact_refs: tuple[str, ...] = ()


@dataclass(frozen=True)
class ScannerRun:
    """One scanner's head and merge-base runs for a pull request.

    ``head`` is None when the scanner had no applicable file. ``base_unavailable``
    is a code-written reason when the merge-base side could not be scanned.
    ``deleted`` is the run of Gitleaks over the files the pull request deletes,
    also on the merge-base side. It makes no finding, and when it fails nothing
    but the text of those files is affected.
    """

    scanner: Scanner
    head: ToolRun | None
    base: ToolRun | None
    base_unavailable: str = ""
    cap_skipped: tuple[str, ...] = ()
    deleted: ToolRun | None = None


class AdapterError(ValueError):
    """Tool output did not have the expected shape. The message never quotes the output."""


def load_json(text: str) -> object:
    try:
        return cast("object", json.loads(text))
    except (json.JSONDecodeError, RecursionError) as exc:
        raise AdapterError("output is not JSON") from exc


def as_mapping(value: object) -> dict[str, object]:
    if not isinstance(value, dict):
        raise AdapterError("expected an object")
    return cast("dict[str, object]", value)


def as_list(value: object) -> list[object]:
    if not isinstance(value, list):
        raise AdapterError("expected a list")
    return cast("list[object]", value)


def as_str(value: object) -> str:
    if not isinstance(value, str):
        raise AdapterError("expected a string")
    return value


def opt_str(value: object) -> str | None:
    return None if value is None else as_str(value)


def as_int(value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise AdapterError("expected an integer")
    return value
