"""Gitleaks 8.30.1 adapter: argv, version, trusted inputs and SARIF parsing.

Gitleaks scans ``.`` from the workspace root with the copied files one level
below it in ``tree/``, so a ``.gitleaks.toml`` or ``.gitleaksignore`` among the
pull request's files is content, not configuration. The configuration and the
ignore file come from ``dirs.trusted``, filled from package data or the
default branch only. ``--redact`` keeps secret values out of the SARIF, and
``--ignore-gitleaks-allow`` stops inline ``gitleaks:allow`` comments hiding a
result. The parser reads rule ids and regions only, never snippet or message.
"""

from __future__ import annotations

import json
import re
import shutil
import threading
from collections.abc import Mapping
from dataclasses import dataclass
from importlib import resources
from pathlib import Path

from .fs import PathKind, RunDirs, classify_path, read_regular
from .handover import Copy
from .model import (
    AdapterError,
    Side,
    as_int,
    as_list,
    as_mapping,
    as_str,
    load_json,
)
from .runner import ToolCall, ToolRunner, tool_env

_IGNORE_TREE_PREFIX = b"tree/"
SUCCESS_EXIT_CODES = frozenset({0, 2})
"""0: nothing found; 2: findings (``--exit-code 2``); 1 is any error."""

RESULTS_EXIT_CODE = 2
"""The exit code that says results exist; with no parsed result it is a tool error."""

_VERSION_RE = re.compile(r"^v?[0-9][0-9A-Za-z.+-]{0,31}$")
_version_lock = threading.Lock()
_version_cache: dict[int, tuple[ToolRunner, str | None]] = {}


def gitleaks_calls(
    dirs: RunDirs,
    *,
    side: Side,
    config_path: Path,
    ignore_dir: Path,
    timeout_s: float,
) -> tuple[ToolCall, ...]:
    out = dirs.out / f"{side}-gitleaks.sarif.json"
    argv = (
        "gitleaks",
        "dir",
        "--no-banner",
        "--no-color",
        "--log-level",
        "error",
        "--redact",
        "--ignore-gitleaks-allow",
        "--exit-code",
        "2",
        "--config",
        str(config_path),
        "--gitleaks-ignore-path",
        str(ignore_dir),
        "--report-format",
        "sarif",
        "--report-path",
        str(out),
        ".",
    )
    return (
        ToolCall(
            argv=argv,
            cwd=dirs.ws,
            env=tool_env(dirs.home, dirs.tmp),
            timeout_s=timeout_s,
            outputs={"sarif": out},
        ),
    )


def gitleaks_version(runner: ToolRunner, dirs: RunDirs, timeout_s: float) -> str | None:
    """``gitleaks version``, once per runner object per process.

    The SARIF reports a constant version, so it is not used. Output that is not
    a short version string is treated as no version.
    """
    key = id(runner)
    with _version_lock:
        cached = _version_cache.get(key)
        if cached is not None and cached[0] is runner:
            return cached[1]
        result = runner(
            ToolCall(
                argv=("gitleaks", "version"),
                cwd=dirs.ws,
                env=tool_env(dirs.home, dirs.tmp),
                timeout_s=timeout_s,
            )
        )
        version: str | None = None
        if result.exit_code == 0:
            text = result.stdout.decode("utf-8", errors="replace").strip()
            if _VERSION_RE.match(text):
                version = text
        _version_cache[key] = (runner, version)
        return version


@dataclass(frozen=True)
class GitleaksResult:
    index: int
    rule_id: str
    uri: str
    start_line: int
    start_column: int
    end_line: int
    end_column: int


@dataclass(frozen=True)
class ParsedGitleaks:
    rule_count: int
    results: tuple[GitleaksResult, ...]


def parse_gitleaks(sarif_text: str) -> ParsedGitleaks:
    """Rule count and result locations from Gitleaks SARIF. Raises ``AdapterError``."""
    try:
        root = as_mapping(load_json(sarif_text))
        run = as_mapping(as_list(root["runs"])[0])
        driver = as_mapping(as_mapping(run["tool"])["driver"])
        rule_count = len(as_list(driver.get("rules", [])))
        results: list[GitleaksResult] = []
        for index, item in enumerate(as_list(run.get("results") or [])):
            result = as_mapping(item)
            location = as_mapping(as_list(result["locations"])[0])
            physical = as_mapping(location["physicalLocation"])
            uri = as_str(as_mapping(physical["artifactLocation"])["uri"])
            region = as_mapping(physical["region"])
            start_line = as_int(region["startLine"])
            results.append(
                GitleaksResult(
                    index=index,
                    rule_id=as_str(result["ruleId"]),
                    uri=uri,
                    start_line=start_line,
                    start_column=as_int(region.get("startColumn", 1)),
                    end_line=as_int(region.get("endLine", start_line)),
                    end_column=as_int(region.get("endColumn", 1)),
                )
            )
    except (KeyError, IndexError) as exc:
        raise AdapterError("gitleaks SARIF is missing a required field") from exc
    return ParsedGitleaks(rule_count=rule_count, results=tuple(results))


def gitleaks_region(lines: list[bytes], sl: int, sc: int, el: int, ec: int) -> bytes | None:
    """The matched bytes of a result, or None to hash the whole start line instead.

    ``lines`` is the file's bytes split on ``b"\\n"``. Columns are 1-based UTF-8
    byte offsets, and Gitleaks counts line 1 one byte differently from later lines.
    """
    if not (1 <= sl <= el <= len(lines)):
        return None
    s0 = sc - 1 if sl == 1 else sc - 2
    e0 = ec if el == 1 else ec - 1
    if sl == el:
        line = lines[sl - 1]
        if 0 <= s0 < e0 <= len(line):
            return line[s0:e0]
        return None
    first, last = lines[sl - 1], lines[el - 1]
    if not (0 <= s0 <= len(first) and 0 <= e0 <= len(last)):
        return None
    return b"\n".join([first[s0:], *lines[sl : el - 1], last[:e0]])


def trim_gitleaks_rules(sarif: bytes) -> bytes:
    """The SARIF with ``rules`` cut down to the rules its results name (for recordings).

    The full rule table (222 entries) is the same for every run. With no result
    the first rule is kept, so the table is never empty. Raises ``AdapterError``.
    """
    root = as_mapping(load_json(sarif.decode("utf-8")))
    for item in as_list(root.get("runs") or []):
        run = as_mapping(item)
        driver = as_mapping(as_mapping(run["tool"])["driver"])
        rules = as_list(driver.get("rules") or [])
        used = {as_str(as_mapping(r)["ruleId"]) for r in as_list(run.get("results") or [])}
        kept = [r for r in rules if as_mapping(r).get("id") in used] or rules[:1]
        driver["rules"] = kept
    return (json.dumps(root, indent=1, ensure_ascii=False) + "\n").encode("utf-8")


def _package_config() -> bytes:
    return (resources.files("crossguard_pipeline.scanning") / "data" / "gitleaks.toml").read_bytes()


def _default_branch_file(default_branch_dir: Path | None, name: str) -> bytes | None:
    if default_branch_dir is None:
        return None
    try:
        if classify_path(default_branch_dir, name) is not PathKind.REGULAR:
            return None
        return read_regular(default_branch_dir, name)
    except OSError:
        return None


def rewrite_gitleaksignore(data: bytes, copies: Mapping[str, Copy] | None = None) -> bytes:
    """Prefix every entry with ``tree/``: Gitleaks matches entries against the
    paths it reports, and it scans from the workspace root above ``tree/``. An
    entry about a file of ``copies`` gets the name and the line of the copy, and
    one that names a copy is dropped: it was made for another file."""
    renamed = {
        copy.path.encode("utf-8", "surrogateescape"): (
            path.encode("utf-8", "surrogateescape"),
            copy.shift,
        )
        for path, copy in (copies or {}).items()
    }
    names = {name for name, _ in renamed.values()}
    out: list[bytes] = []
    for line in data.splitlines():
        entry = line.strip()
        if not entry or entry.startswith(b"#"):
            out.append(line)
            continue
        parts = entry.split(b":")
        heads = [b":".join(parts[:end]) for end in range(1, len(parts))]
        path = next((head for head in heads if head in renamed), None)
        if path is not None and re.fullmatch(rb"[1-9][0-9]{0,8}", parts[-1]):
            name, shift = renamed[path]
            line_number = str(int(parts[-1]) + shift).encode("ascii")
            entry = name + entry[len(path) : -len(parts[-1])] + line_number
        elif any(head in names for head in heads):
            continue
        out.append(_IGNORE_TREE_PREFIX + entry)
    return b"\n".join(out) + b"\n"


def prepare_gitleaks_trusted(
    dirs: RunDirs, default_branch_dir: Path | None, copies: Mapping[str, Copy] | None = None
) -> tuple[Path, Path]:
    """Write the Gitleaks config and ignore directory into ``dirs.trusted``.

    The config is the default branch's ``.gitleaks.toml`` when it is a regular
    file there, else the package's own (default rules). The ignore directory
    holds the default branch's ``.gitleaksignore`` with its entries rewritten
    for the workspace layout, or nothing. Nothing is read from the head.
    Returns ``(config file, ignore directory)``.
    """
    config = dirs.trusted / "gitleaks.toml"
    trusted_config = _default_branch_file(default_branch_dir, ".gitleaks.toml")
    config.write_bytes(_package_config() if trusted_config is None else trusted_config)
    ignore_dir = dirs.trusted / "gitleaks-ignore"
    if ignore_dir.exists():
        shutil.rmtree(ignore_dir)
    ignore_dir.mkdir()
    ignore = _default_branch_file(default_branch_dir, ".gitleaksignore")
    if ignore is not None:
        (ignore_dir / ".gitleaksignore").write_bytes(rewrite_gitleaksignore(ignore, copies))
    return config, ignore_dir
