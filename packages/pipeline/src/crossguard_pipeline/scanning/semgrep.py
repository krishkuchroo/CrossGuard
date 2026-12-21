"""Semgrep 1.190.0 adapter: rule directories, argv and JSON/SARIF parsing.

Semgrep is given one ``tree/<path>`` argument per changed Python file, never a
directory, so no ignore file (``.semgrepignore``, ``.gitignore``) and no
built-in ignore list can drop a target. Rules come only from directories this
stage fills: the package's own rule set, the default branch's ``.semgrep/``
and ``.semgrep.yml``, and directories the image names
(``CROSSGUARD_SEMGREP_RULES``). A default-branch ``.semgrepignore`` is not
used: path exclusion of Python code is the manifest's job (D-19).

``--disable-nosem`` makes inline ``nosemgrep`` comments ineffective, and
``--scan-unknown-extensions`` makes ``.pyw`` and extensionless targets be
analysed. Metrics, the version check and the Pro engine are off, and the run
gets a scratch ``HOME``, settings file and log file.

The parser reads rule ids, locations, levels, CWE metadata and the per-file
``paths`` and ``errors`` lists. It never reads ``extra.lines``,
``extra.message``, ``snippet`` or ``message``: those can hold source text.
"""

from __future__ import annotations

import os
import re
import shutil
from collections.abc import Sequence
from dataclasses import dataclass
from importlib import resources
from importlib.resources.abc import Traversable
from pathlib import Path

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

SUCCESS_EXIT_CODES = frozenset({0})
"""0 whether or not results exist; per-file problems are in ``errors[]``."""

NOT_SCANNED = "semgrep-not-scanned"
SKIPPED = "semgrep-skipped"
ERROR = "semgrep-error"

RULE_SUFFIXES = (".yml", ".yaml")
MAX_RULE_FILE_BYTES = 4_000_000

_CWE_RE = re.compile(r"CWE-\d+")
_DETAIL_RE = re.compile(r"^[a-z_]{1,64}$")
_PACKAGE_RULES = ("data", "semgrep")


def semgrep_calls(
    dirs: RunDirs,
    targets: Sequence[str],
    *,
    side: Side,
    rule_dirs: Sequence[Path],
    max_file_bytes: int,
    timeout_s: float,
    chunk: int,
) -> ToolCall:
    """One Semgrep invocation over ``targets`` (paths as passed, ``tree/<rel>``)."""
    out_json = dirs.out / f"{side}-semgrep-{chunk}.json"
    out_sarif = dirs.out / f"{side}-semgrep-{chunk}.sarif.json"
    argv: list[str] = ["semgrep", "scan"]
    for rule_dir in rule_dirs:
        argv += ["--config", str(rule_dir)]
    argv += [
        "--no-rewrite-rule-ids",
        "--metrics",
        "off",
        "--disable-version-check",
        "--oss-only",
        "--disable-nosem",
        "--scan-unknown-extensions",
        "--max-target-bytes",
        str(max_file_bytes),
        "--verbose",
        "--json-output",
        str(out_json),
        "--sarif-output",
        str(out_sarif),
        *targets,
    ]
    env = tool_env(
        dirs.home,
        dirs.tmp,
        {
            "SEMGREP_SEND_METRICS": "off",
            "SEMGREP_ENABLE_VERSION_CHECK": "0",
            "SEMGREP_SETTINGS_FILE": str(dirs.home / "semgrep-settings.yml"),
            "SEMGREP_LOG_FILE": str(dirs.home / "semgrep.log"),
        },
    )
    return ToolCall(
        argv=tuple(argv),
        cwd=dirs.ws,
        env=env,
        timeout_s=timeout_s,
        outputs={"json": out_json, "sarif": out_sarif},
    )


def _copy_package_rules(dest: Path) -> None:
    source: Traversable = resources.files("crossguard_pipeline.scanning")
    for part in _PACKAGE_RULES:
        source = source / part
    dest.mkdir(parents=True, exist_ok=True)
    for item in source.iterdir():
        if item.is_file() and item.name.endswith(RULE_SUFFIXES):
            (dest / item.name).write_bytes(item.read_bytes())


def _read_trusted(root: Path, rel: str) -> bytes | None:
    try:
        if classify_path(root, rel) is not PathKind.REGULAR:
            return None
        return read_regular(root, rel, max_bytes=MAX_RULE_FILE_BYTES)
    except OSError:
        return None


def _default_branch_rule_dir(default_branch_dir: Path, dest: Path) -> bool:
    """Copy the regular rule files under ``.semgrep/``; True when one was copied."""
    base = default_branch_dir / ".semgrep"
    if classify_path(default_branch_dir, ".semgrep") is not PathKind.DIRECTORY:
        return False
    copied = False
    for current, dirnames, filenames in os.walk(base, followlinks=False):
        dirnames.sort()
        for name in sorted(filenames):
            if not name.endswith(RULE_SUFFIXES):
                continue
            rel_in = Path(current, name).relative_to(base).as_posix()
            data = _read_trusted(default_branch_dir, f".semgrep/{rel_in}")
            if data is None:
                continue
            target = dest.joinpath(*rel_in.split("/"))
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
            copied = True
    return copied


def prepare_semgrep_rules(
    dirs: RunDirs, default_branch_dir: Path | None, extra_dirs: Sequence[Path]
) -> tuple[Path, ...]:
    """Fill ``dirs.trusted/semgrep/`` and return the rule directories to pass.

    Always the package's rule set; the default branch's ``.semgrep/`` rule
    files and its ``.semgrep.yml`` (or ``.semgrep.yaml``) when present as
    regular files, each in a directory of its own that is passed only when it
    holds a rule file (Semgrep exits 7 on an empty rule directory); then
    ``extra_dirs`` as given. Nothing is read from the head checkout, and a
    ``.semgrepignore`` is never copied.
    """
    root = dirs.trusted / "semgrep"
    if root.exists():
        shutil.rmtree(root)
    package_dir = root / "crossguard"
    _copy_package_rules(package_dir)
    rule_dirs: list[Path] = [package_dir]
    if default_branch_dir is not None:
        tree_dir = root / "default-branch"
        if _default_branch_rule_dir(default_branch_dir, tree_dir):
            rule_dirs.append(tree_dir)
        for name in (".semgrep.yml", ".semgrep.yaml"):
            data = _read_trusted(default_branch_dir, name)
            if data is None:
                continue
            file_dir = root / "default-branch-file"
            file_dir.mkdir(parents=True, exist_ok=True)
            (file_dir / name).write_bytes(data)
            rule_dirs.append(file_dir)
            break
    rule_dirs.extend(extra_dirs)
    return tuple(rule_dirs)


@dataclass(frozen=True)
class SemgrepResult:
    """One Semgrep result. ``path`` is as Semgrep reported it (``tree/<rel>``)."""

    rule_id: str
    path: str
    start_line: int
    end_line: int
    column: int
    cwes: tuple[str, ...]
    rating: str
    sarif_index: int | None


@dataclass(frozen=True)
class ParsedSemgrep:
    """``evidence`` has one entry per target given to the parser, in that order."""

    version: str | None
    results: tuple[SemgrepResult, ...]
    evidence: tuple[FileEvidence, ...]
    scan_error: bool


def _cwes(value: object) -> list[str]:
    if value is None:
        return []
    items = [value] if isinstance(value, str) else as_list(value)
    found: list[str] = []
    for item in items:
        for match in _CWE_RE.findall(as_str(item)):
            if match not in found:
                found.append(match)
    return found


def _sarif_index(
    sarif_text: str,
) -> tuple[dict[tuple[str, str, int, int], list[int]], dict[str, list[str]]]:
    """SARIF result indices by (rule id, uri, start line, start column), and
    each rule's CWE tags (the fallback when the JSON has none)."""
    root = as_mapping(load_json(sarif_text))
    run = as_mapping(as_list(root["runs"])[0])
    driver = as_mapping(as_mapping(run["tool"])["driver"])
    rule_cwes: dict[str, list[str]] = {}
    for item in as_list(driver.get("rules") or []):
        rule = as_mapping(item)
        properties = as_mapping(rule.get("properties") or {})
        tags = as_list(properties.get("tags") or [])
        rule_cwes[as_str(rule["id"])] = _cwes([as_str(t) for t in tags])
    by_key: dict[tuple[str, str, int, int], list[int]] = {}
    for index, item in enumerate(as_list(run.get("results") or [])):
        result = as_mapping(item)
        location = as_mapping(as_list(result["locations"])[0])
        physical = as_mapping(location["physicalLocation"])
        uri = as_str(as_mapping(physical["artifactLocation"])["uri"])
        region = as_mapping(physical["region"])
        key = (
            as_str(result["ruleId"]),
            uri.removeprefix("./"),
            as_int(region["startLine"]),
            as_int(region.get("startColumn", 1)),
        )
        by_key.setdefault(key, []).append(index)
    return by_key, rule_cwes


def _error_paths(errors: list[object]) -> tuple[set[str], bool]:
    paths: set[str] = set()
    scan_error = False
    for item in errors:
        error = as_mapping(item)
        kind = error.get("type")
        if not isinstance(kind, (str, list)):
            raise AdapterError("semgrep error entry has no type")
        path = error.get("path")
        if path is None:
            if error.get("level") == "error":
                scan_error = True
            continue
        paths.add(as_str(path).removeprefix("./"))
    return paths, scan_error


def _evidence(
    targets: Sequence[str],
    scanned: set[str],
    skipped: dict[str, str],
    errored: set[str],
) -> tuple[FileEvidence, ...]:
    evidence: list[FileEvidence] = []
    for target in targets:
        if target not in scanned:
            evidence.append(FileEvidence(target, False, NOT_SCANNED))
        elif target in skipped:
            reason = skipped[target]
            detail = reason if _DETAIL_RE.match(reason) else ""
            evidence.append(FileEvidence(target, False, SKIPPED, detail))
        elif target in errored:
            evidence.append(FileEvidence(target, False, ERROR))
        else:
            evidence.append(FileEvidence(target, True))
    return tuple(evidence)


def parse_semgrep(json_text: str, sarif_text: str, *, targets: Sequence[str] = ()) -> ParsedSemgrep:
    """Results and per-target evidence from one Semgrep run. Raises ``AdapterError``.

    A target is analysed only when it is in ``paths.scanned``, not in
    ``paths.skipped`` and named by no ``errors[]`` entry. An ``errors[]`` entry
    with ``level == "error"`` and no ``path`` is a failure of the whole scan.
    """
    try:
        report = as_mapping(load_json(json_text))
        version_value = report.get("version")
        version = as_str(version_value) if version_value is not None else None
        paths = as_mapping(report["paths"])
        scanned = {as_str(p).removeprefix("./") for p in as_list(paths.get("scanned") or [])}
        skipped: dict[str, str] = {}
        for item in as_list(paths.get("skipped") or []):
            entry = as_mapping(item)
            reason = entry.get("reason")
            skipped[as_str(entry["path"]).removeprefix("./")] = (
                reason if isinstance(reason, str) else ""
            )
        errored, scan_error = _error_paths(as_list(report.get("errors") or []))
        sarif_keys, rule_cwes = _sarif_index(sarif_text)
        used: set[int] = set()
        results: list[SemgrepResult] = []
        for item in as_list(report.get("results") or []):
            result = as_mapping(item)
            rule_id = as_str(result["check_id"])
            path = as_str(result["path"]).removeprefix("./")
            start = as_mapping(result["start"])
            end = as_mapping(result["end"])
            start_line = as_int(start["line"])
            column = as_int(start.get("col", 1))
            extra = as_mapping(result.get("extra") or {})
            metadata = as_mapping(extra.get("metadata") or {})
            cwes = _cwes(metadata.get("cwe")) or rule_cwes.get(rule_id, [])
            severity = extra.get("severity")
            rating = as_str(severity).lower() if severity is not None else "warning"
            candidates = sarif_keys.get((rule_id, path, start_line, column), [])
            index = next((i for i in candidates if i not in used), None)
            if index is not None:
                used.add(index)
            results.append(
                SemgrepResult(
                    rule_id=rule_id,
                    path=path,
                    start_line=start_line,
                    end_line=max(as_int(end.get("line", start_line)), start_line),
                    column=column,
                    cwes=tuple(cwes),
                    rating=rating,
                    sarif_index=index,
                )
            )
    except (KeyError, IndexError) as exc:
        raise AdapterError("semgrep output is missing a required field") from exc
    return ParsedSemgrep(
        version=version,
        results=tuple(results),
        evidence=_evidence(targets, scanned, skipped, errored),
        scan_error=scan_error,
    )
