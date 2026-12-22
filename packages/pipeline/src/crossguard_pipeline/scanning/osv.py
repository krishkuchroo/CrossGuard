"""OSV-Scanner 2.4.0 adapter: applicability, argv, trusted config and parsing.

OSV-Scanner walks ``tree`` (``-r``) and picks dependency files by name; it is
never given a single file with ``-L``, because ``-L`` reads a colon anywhere
in the path as a parser selector. ``--no-resolve`` keeps it to the packages
the file declares (no transitive resolution, no second network service), so
``package@version`` is what the file says.

Its configuration is one ``--config`` file: the default branch's root
``osv-scanner.toml`` byte for byte, or an empty file. One ``--config``
overrides every per-directory ``osv-scanner.toml`` OSV-Scanner would
otherwise discover, and the workspace holds only dependency files, so a
pull request's ``osv-scanner.toml`` is never read or passed.

Each run sends package names and versions to ``api.osv.dev``; without the
network the tool exits 127 and the run is a tool_error, never a clean result.
It is the only scanner given the proxy variables of ``ScanConfig.osv_proxy``.

Two runs per side: SARIF for the stored raw output and the result pointers,
JSON (``--all-packages``) for the per-file evidence, the advisory groups and
fix availability. The parser reads ids, aliases, package names, versions,
scores and range events; it never reads advisory text, and from a SARIF
message it reads only the ``Package '<name>@<version>'`` part.
"""

from __future__ import annotations

import os
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Final
from urllib.parse import unquote, urlparse

from .fs import PathKind, RunDirs, classify_path, read_regular
from .model import (
    AdapterError,
    FileEvidence,
    Side,
    as_list,
    as_mapping,
    as_str,
    load_json,
)
from .runner import ToolCall, tool_env

SUCCESS_EXIT_CODES = frozenset({0, 1})
"""0: no advisory; 1: advisories found. 127 (any error, no network) and 128
(no package source) are tool errors."""

RESULTS_EXIT_CODE = 1
"""The exit code that says advisories exist; with no parsed result it is a tool error."""

CONFIG_NAME: Final = "osv-scanner.toml"

OSV_RECOGNISED: Final[frozenset[str]] = frozenset(
    {"Pipfile.lock", "poetry.lock", "uv.lock", "pdm.lock", "pylock.toml"}
)
"""Exact basenames OSV-Scanner 2.4.0 picks up in a directory walk, besides
``*requirements*.txt`` and ``pylock.<name>.toml`` (RESEARCH R5)."""

_PYLOCK_RE = re.compile(r"^pylock\.[^/]+\.toml$")
_DEPENDENCY_LIKE_NAMES: Final = frozenset(
    {"Pipfile", "pyproject.toml", "setup.py", "setup.cfg", "environment.yml"}
)
_CONSTRAINTS_RE = re.compile(r"^constraints.*\.txt$")
_REQUIREMENTS_IN_RE = re.compile(r"^requirements.*\.in$")
_PACKAGE_RE = re.compile(r"^Package '([^'@]+)@([^']*)'")
UNKNOWN_RATING: Final = "unknown"
"""Rating used when a group has no score: the severity table does not know it,
so the severity is ``high`` (D-26)."""


def _basename(path: str) -> str:
    return path.rsplit("/", 1)[-1]


def is_osv_dependency_file(path: str) -> bool:
    """Whether OSV-Scanner 2.4.0 recognises ``path`` by its basename in a ``-r`` walk.

    A ``.txt`` whose basename contains ``requirements``, one of
    ``OSV_RECOGNISED``, or ``pylock.<name>.toml``. Matching is case-sensitive.
    """
    name = _basename(path)
    if name.endswith(".txt") and "requirements" in name:
        return True
    return name in OSV_RECOGNISED or _PYLOCK_RE.match(name) is not None


def looks_like_dependency_file(path: str) -> bool:
    """A dependency-looking file OSV-Scanner does not pick up.

    ``constraints*.txt``, ``requirements*.in``, any ``.txt`` under a
    ``requirements/`` directory, ``Pipfile``, ``pyproject.toml``,
    ``setup.py``, ``setup.cfg``, ``environment.yml``. False for every file
    ``is_osv_dependency_file`` accepts.
    """
    if is_osv_dependency_file(path):
        return False
    name = _basename(path)
    if name in _DEPENDENCY_LIKE_NAMES:
        return True
    if _CONSTRAINTS_RE.match(name) or _REQUIREMENTS_IN_RE.match(name):
        return True
    parents = path.split("/")[:-1]
    return name.endswith(".txt") and "requirements" in parents


def prepare_osv_config(dirs: RunDirs, default_branch_dir: Path | None) -> Path:
    """Write the one config file OSV-Scanner is given into ``dirs.trusted``.

    The default branch's root ``osv-scanner.toml`` when it is a regular file
    there (its ignored-vulnerability entries apply, D-19), else an empty file
    (ignore nothing). Nothing is read from the head.
    """
    data = b""
    if default_branch_dir is not None:
        try:
            if classify_path(default_branch_dir, CONFIG_NAME) is PathKind.REGULAR:
                data = read_regular(default_branch_dir, CONFIG_NAME)
        except OSError:
            data = b""
    config = dirs.trusted / CONFIG_NAME
    config.write_bytes(data)
    return config


def osv_calls(
    dirs: RunDirs,
    *,
    side: Side,
    config_path: Path,
    timeout_s: float,
    proxy: Mapping[str, str] | None = None,
) -> tuple[ToolCall, ToolCall]:
    """The SARIF run and the ``--all-packages`` JSON run over ``tree``.

    ``proxy`` is ``ScanConfig.osv_proxy``: the closed list of proxy variables.
    """
    common = (
        "osv-scanner",
        "scan",
        "source",
        "-r",
        "--no-resolve",
        "--no-ignore",
        "--verbosity",
        "error",
        "--config",
        str(config_path),
    )
    out_sarif = dirs.out / f"{side}-osv.sarif.json"
    out_json = dirs.out / f"{side}-osv.json"
    env = tool_env(dirs.home, dirs.tmp, proxy)
    sarif = ToolCall(
        argv=(*common, "--format", "sarif", "--output-file", str(out_sarif), "tree"),
        cwd=dirs.ws,
        env=env,
        timeout_s=timeout_s,
        outputs={"sarif": out_sarif},
    )
    json_call = ToolCall(
        argv=(
            *common,
            "--all-packages",
            "--format",
            "json",
            "--output-file",
            str(out_json),
            "tree",
        ),
        cwd=dirs.ws,
        env=env,
        timeout_s=timeout_s,
        outputs={"json": out_json},
    )
    return sarif, json_call


@dataclass(frozen=True)
class OsvResult:
    """One advisory group for one package of one dependency file."""

    path: str
    package: str
    version: str
    advisory_id: str
    rating: str
    fix_available: bool
    sarif_index: int | None


@dataclass(frozen=True)
class ParsedOsv:
    """``outside`` is True when the output names a file outside ``tree``."""

    version: str | None
    results: tuple[OsvResult, ...]
    evidence: tuple[FileEvidence, ...]
    outside: bool = False


class _Tree:
    def __init__(self, tree_root: Path) -> None:
        roots = {str(tree_root), os.path.realpath(tree_root)}
        self._prefixes = tuple(sorted(r.rstrip("/") + "/" for r in roots))

    def rel(self, absolute: str) -> str | None:
        for prefix in self._prefixes:
            if absolute.startswith(prefix):
                rest = absolute[len(prefix) :]
                return rest or None
        return None


def _uri_path(uri: str) -> str:
    parsed = urlparse(uri)
    return unquote(parsed.path) if parsed.scheme == "file" else unquote(uri)


def _str_list(value: object) -> list[str]:
    return [as_str(v) for v in as_list(value or [])]


def _sarif_index(
    sarif: Mapping[str, object], tree: _Tree
) -> list[tuple[int, str, str | None, str, str]]:
    """``(index, ruleId, path, package, version)`` per SARIF result with a package message."""
    runs = as_list(sarif.get("runs") or [])
    if not runs:
        return []
    out: list[tuple[int, str, str | None, str, str]] = []
    for index, item in enumerate(as_list(as_mapping(runs[0]).get("results") or [])):
        result = as_mapping(item)
        rule = result.get("ruleId")
        message = as_mapping(result.get("message") or {}).get("text")
        locations = as_list(result.get("locations") or [])
        if not isinstance(rule, str) or not isinstance(message, str) or not locations:
            continue
        match = _PACKAGE_RE.match(message)
        if match is None:
            continue
        physical = as_mapping(as_mapping(locations[0]).get("physicalLocation") or {})
        uri = as_mapping(physical.get("artifactLocation") or {}).get("uri")
        path = tree.rel(_uri_path(uri)) if isinstance(uri, str) else None
        out.append((index, rule, path, match.group(1).lower(), match.group(2)))
    return out


def _fix_available(name: str, records: list[Mapping[str, object]]) -> bool:
    """Any ``fixed`` event in an ``affected[]`` entry for this package; True when
    no record has an ``affected[]`` entry for it (the output does not say, D-29)."""
    matched = False
    for record in records:
        for item in as_list(record.get("affected") or []):
            affected = as_mapping(item)
            package = as_mapping(affected.get("package") or {})
            affected_name = package.get("name")
            if not isinstance(affected_name, str) or affected_name.lower() != name.lower():
                continue
            matched = True
            for rng in as_list(affected.get("ranges") or []):
                for event in as_list(as_mapping(rng).get("events") or []):
                    if "fixed" in as_mapping(event):
                        return True
    return not matched


def _version(sarif: Mapping[str, object]) -> str | None:
    runs = as_list(sarif.get("runs") or [])
    if not runs:
        return None
    driver = as_mapping(as_mapping(as_mapping(runs[0]).get("tool") or {}).get("driver") or {})
    value = driver.get("version")
    return value if isinstance(value, str) else None


def parse_osv(sarif_text: str, json_text: str, *, tree_root: Path) -> ParsedOsv:
    """Version, one result per advisory group and per-file evidence. Raises ``AdapterError``."""
    tree = _Tree(tree_root)
    try:
        sarif = as_mapping(load_json(sarif_text))
        report = as_mapping(load_json(json_text))
        sarif_rows = _sarif_index(sarif, tree)
        results: list[OsvResult] = []
        analysed: list[str] = []
        outside = False
        for item in as_list(report.get("results") or []):
            entry = as_mapping(item)
            source = as_str(as_mapping(entry["source"])["path"])
            path = tree.rel(source)
            if path is None:
                outside = True
                continue
            if path not in analysed:
                analysed.append(path)
            for pkg_item in as_list(entry.get("packages") or []):
                pkg = as_mapping(pkg_item)
                package = as_mapping(pkg["package"])
                name = as_str(package["name"])
                version = as_str(package["version"])
                records: dict[str, Mapping[str, object]] = {}
                for vuln in as_list(pkg.get("vulnerabilities") or []):
                    record = as_mapping(vuln)
                    vid = record.get("id")
                    if isinstance(vid, str):
                        records.setdefault(vid, record)
                for group_item in as_list(pkg.get("groups") or []):
                    group = as_mapping(group_item)
                    ids = _str_list(group.get("ids"))
                    aliases = _str_list(group.get("aliases"))
                    if not ids:
                        raise AdapterError("osv group without ids")
                    advisory = next((a for a in aliases if a.startswith("CVE-")), ids[0])
                    score = group.get("max_severity")
                    rating = score.strip() if isinstance(score, str) and score.strip() else ""
                    known = set(ids) | set(aliases)
                    index = next(
                        (
                            i
                            for i, rule, spath, sname, sversion in sarif_rows
                            if rule in known
                            and spath == path
                            and sname == name.lower()
                            and sversion == version
                        ),
                        None,
                    )
                    results.append(
                        OsvResult(
                            path=path,
                            package=name,
                            version=version,
                            advisory_id=advisory,
                            rating=rating or UNKNOWN_RATING,
                            fix_available=_fix_available(
                                name, [records[v] for v in ids if v in records]
                            ),
                            sarif_index=index,
                        )
                    )
    except (KeyError, IndexError) as exc:
        raise AdapterError("osv-scanner output is missing a required field") from exc
    return ParsedOsv(
        version=_version(sarif),
        results=tuple(results),
        evidence=tuple(FileEvidence(path=p, analysed=True) for p in analysed),
        outside=outside,
    )
