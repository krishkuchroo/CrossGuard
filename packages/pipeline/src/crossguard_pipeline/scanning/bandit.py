"""Bandit 1.9.4 adapter: argv, trusted test-id skips and SARIF parsing.

Bandit is given one ``tree/<path>`` argument per changed Python file, never
``-r`` and never ``-c``. ``--ini`` points at a file this stage writes, so no
``.bandit`` among the targets or in the working directory is read; ``-x``
names a path that never matches, which replaces Bandit's default excludes
(``__pycache__``, ``.tox``, ``.eggs`` ...) that would otherwise drop an
explicit target without a word. ``--ignore-nosec`` makes inline ``# nosec``
comments ineffective.

The only setting taken from the default branch is the list of test ids to
skip: ``skips`` in its ``.bandit`` (INI) and ``[tool.bandit] skips`` in its
``pyproject.toml``. ``exclude_dirs`` and ``exclude`` are never read (D-19).
YAML Bandit configurations (``bandit.yaml``, ``bandit.yml``) are not read:
that would mean declaring PyYAML for this package, which this phase avoids
(D-01). Their skips are therefore not applied, so Bandit reports more, never
less.

The parser reads rule ids, locations, ``issue_severity``, the rules' CWE tags,
per-file metrics and the configuration notifications. It never reads
``snippet``, ``contextRegion`` or ``message``: Bandit puts the source line, and
so any credential on it, in all three.
"""

from __future__ import annotations

import configparser
import re
import tomllib
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import cast

from .fs import PathKind, RunDirs, classify_path, read_regular
from .model import (
    AdapterError,
    FileEvidence,
    Side,
    as_int,
    as_list,
    as_mapping,
    as_str,
    load_json,
)
from .runner import ToolCall, tool_env

SUCCESS_EXIT_CODES = frozenset({0, 1})
"""0: no issue; 1: issues reported. Parse errors also exit 0, so evidence is
read from the SARIF, never from the exit code."""

RESULTS_EXIT_CODE = 1
"""The exit code that says results exist; with no parsed result it is a tool error."""

NEVER_MATCHING_EXCLUDE = "/nonexistent-crossguard-exclude"
INI_NAME = "bandit.ini"
PARSE_ERROR = "bandit-parse-error"
NO_METRICS = "bandit-no-metrics"
MAX_CONFIG_BYTES = 1_000_000

_TEST_ID_RE = re.compile(r"^B\d{3}$")
_CWE_TAG_RE = re.compile(r"^external/cwe/cwe-(\d+)$", re.IGNORECASE)
_METRICS_PREFIX = "./"
_TOTALS = "_totals"


def bandit_calls(
    dirs: RunDirs,
    targets: Sequence[str],
    *,
    side: Side,
    skips: Sequence[str],
    timeout_s: float,
    chunk: int,
) -> ToolCall:
    """One Bandit invocation over ``targets`` (paths as passed, ``tree/<rel>``)."""
    ini = dirs.trusted / INI_NAME
    ini.write_text("[bandit]\n", encoding="utf-8")
    out = dirs.out / f"{side}-bandit-{chunk}.sarif.json"
    argv: list[str] = [
        "bandit",
        "-q",
        "-f",
        "sarif",
        "--ignore-nosec",
        "-x",
        NEVER_MATCHING_EXCLUDE,
        "--ini",
        str(ini),
    ]
    if skips:
        argv += ["-s", ",".join(skips)]
    argv += ["-o", str(out), *targets]
    return ToolCall(
        argv=tuple(argv),
        cwd=dirs.ws,
        env=tool_env(dirs.home, dirs.tmp),
        timeout_s=timeout_s,
        outputs={"sarif": out},
    )


def _read_config(root: Path, name: str) -> str | None:
    try:
        if classify_path(root, name) is not PathKind.REGULAR:
            return None
        return read_regular(root, name, max_bytes=MAX_CONFIG_BYTES).decode("utf-8")
    except (OSError, UnicodeDecodeError):
        return None


def _ini_skips(text: str) -> list[str]:
    parser = configparser.ConfigParser(interpolation=None)
    try:
        parser.read_string(text)
    except configparser.Error:
        return []
    if not parser.has_section("bandit"):
        return []
    raw = parser.get("bandit", "skips", fallback="")
    return [part.strip() for part in raw.split(",")]


def _pyproject_skips(text: str) -> list[str]:
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return []
    tool = data.get("tool")
    if not isinstance(tool, dict):
        return []
    bandit = cast("dict[str, object]", tool).get("bandit")
    if not isinstance(bandit, dict):
        return []
    skips = cast("dict[str, object]", bandit).get("skips")
    if not isinstance(skips, list):
        return []
    return [item for item in cast("list[object]", skips) if isinstance(item, str)]


def bandit_skips(default_branch_dir: Path | None) -> tuple[str, ...]:
    """Test ids to skip, from the default branch only, sorted.

    Anything that is not a ``B`` followed by three digits is dropped.
    """
    if default_branch_dir is None:
        return ()
    found: list[str] = []
    ini = _read_config(default_branch_dir, ".bandit")
    if ini is not None:
        found += _ini_skips(ini)
    pyproject = _read_config(default_branch_dir, "pyproject.toml")
    if pyproject is not None:
        found += _pyproject_skips(pyproject)
    return tuple(sorted({item for item in found if _TEST_ID_RE.match(item)}))


@dataclass(frozen=True)
class BanditResult:
    """One Bandit result. ``uri`` is as Bandit reported it (``tree/<rel>``)."""

    index: int
    rule_id: str
    uri: str
    start_line: int
    end_line: int
    column: int
    cwes: tuple[str, ...]
    rating: str


@dataclass(frozen=True)
class ParsedBandit:
    """``evidence`` has one entry per target given to the parser, in that order."""

    version: str | None
    results: tuple[BanditResult, ...]
    evidence: tuple[FileEvidence, ...]
    scan_error: bool


def _rule_cwes(driver: dict[str, object]) -> dict[str, tuple[str, ...]]:
    cwes: dict[str, tuple[str, ...]] = {}
    for item in as_list(driver.get("rules") or []):
        rule = as_mapping(item)
        properties = as_mapping(rule.get("properties") or {})
        found: list[str] = []
        for tag in as_list(properties.get("tags") or []):
            match = _CWE_TAG_RE.match(as_str(tag))
            if match and f"CWE-{match.group(1)}" not in found:
                found.append(f"CWE-{match.group(1)}")
        cwes[as_str(rule["id"])] = tuple(found)
    return cwes


def _notified(invocation: dict[str, object]) -> set[str]:
    uris: set[str] = set()
    for item in as_list(invocation.get("toolConfigurationNotifications") or []):
        notification = as_mapping(item)
        for loc in as_list(notification.get("locations") or []):
            physical = as_mapping(as_mapping(loc).get("physicalLocation") or {})
            artifact = as_mapping(physical.get("artifactLocation") or {})
            uri = artifact.get("uri")
            if uri is not None:
                uris.add(as_str(uri).removeprefix("./"))
    return uris


def parse_bandit(sarif_text: str, *, targets: Sequence[str] = ()) -> ParsedBandit:
    """Results and per-target evidence from one Bandit run. Raises ``AdapterError``.

    A target is analysed only when ``./<target>`` is a key of
    ``runs[0].properties.metrics`` and no configuration notification names it.
    """
    try:
        root = as_mapping(load_json(sarif_text))
        run = as_mapping(as_list(root["runs"])[0])
        driver = as_mapping(as_mapping(run["tool"])["driver"])
        version_value = driver.get("version")
        version = as_str(version_value) if version_value is not None else None
        rule_cwes = _rule_cwes(driver)
        properties = as_mapping(run.get("properties") or {})
        metrics = {
            key.removeprefix(_METRICS_PREFIX)
            for key in as_mapping(properties.get("metrics") or {})
            if key != _TOTALS
        }
        invocations = as_list(run.get("invocations") or [])
        invocation = as_mapping(invocations[0]) if invocations else {}
        notified = _notified(invocation)
        scan_error = invocation.get("executionSuccessful") is False
        results: list[BanditResult] = []
        for index, item in enumerate(as_list(run.get("results") or [])):
            result = as_mapping(item)
            rule_id = as_str(result["ruleId"])
            location = as_mapping(as_list(result["locations"])[0])
            physical = as_mapping(location["physicalLocation"])
            uri = as_str(as_mapping(physical["artifactLocation"])["uri"])
            region = as_mapping(physical["region"])
            start_line = as_int(region["startLine"])
            props = as_mapping(result.get("properties") or {})
            severity = props.get("issue_severity")
            results.append(
                BanditResult(
                    index=index,
                    rule_id=rule_id,
                    uri=uri.removeprefix("./"),
                    start_line=start_line,
                    end_line=max(as_int(region.get("endLine", start_line)), start_line),
                    column=as_int(region.get("startColumn", 1)),
                    cwes=rule_cwes.get(rule_id, ()),
                    rating=as_str(severity).lower() if severity is not None else "warning",
                )
            )
    except (KeyError, IndexError) as exc:
        raise AdapterError("bandit SARIF is missing a required field") from exc
    evidence: list[FileEvidence] = []
    for target in targets:
        if target in notified:
            evidence.append(FileEvidence(target, False, PARSE_ERROR))
        elif target in metrics:
            evidence.append(FileEvidence(target, True))
        else:
            evidence.append(FileEvidence(target, False, NO_METRICS))
    return ParsedBandit(
        version=version,
        results=tuple(results),
        evidence=tuple(evidence),
        scan_error=scan_error,
    )
