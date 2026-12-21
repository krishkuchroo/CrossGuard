"""Suppressions the pull request adds are blocking findings (D-22).

No scanner honours an inline suppression or a pull request's ignore file, so
adding one hides nothing; it is still reported, because it says the author
meant to hide something. Two checks, both on line text of the head and
merge-base versions of each changed file, never on parsed structure:

(a) per inline marker, the number of lines that match it; a count higher at
    the head than at the merge base is one finding for that marker;
(b) for a scanner ignore or config file, the multiset of entry lines
    (stripped, non-blank, not starting with ``#``); any head entry beyond the
    merge base's count is one ``ignore-entry-added`` finding.

The matching is conservative: ``nosec`` anywhere in a line counts, even in a
string. Whether a change to such a file tightens or loosens it is decided
later (phase 2), not here.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Mapping, Sequence
from pathlib import Path
from types import MappingProxyType
from typing import Final

from crossguard_contracts import FindingKind

from ..analysis.linediff import line_changes
from ..analysis.pysource import split_lines
from .findings import PendingFinding, policy_pending
from .fs import PathKind, UnsafePathError, read_regular
from .targets import ChangedEntry

STAGE_TOOL: Final = "crossguard"
IGNORE_ENTRY_ADDED: Final = "ignore-entry-added"
DEFAULT_READ_LIMIT: Final = 64 * 1024 * 1024

INLINE_MARKERS: Final[Mapping[str, re.Pattern[bytes]]] = MappingProxyType(
    {
        "inline-nosec": re.compile(rb"(?i)nosec"),
        "inline-nosemgrep": re.compile(rb"(?i)nosem"),
        "inline-gitleaks-allow": re.compile(rb"(?i)gitleaks:allow"),
    }
)
"""Rule id to the line pattern of an inline suppression marker."""

SCANNER_CONFIG_NAMES: Final[frozenset[str]] = frozenset(
    {
        ".semgrepignore",
        ".gitleaksignore",
        ".gitleaks.toml",
        ".bandit",
        "bandit.yaml",
        "bandit.yml",
        "osv-scanner.toml",
        ".semgrep.yml",
        ".semgrep.yaml",
    }
)
"""Basenames of scanner ignore and config files; any file under a ``.semgrep``
directory counts as well."""

SEMGREP_DIR: Final = ".semgrep"


def is_scanner_config(path: str) -> bool:
    parts = path.split("/")
    return parts[-1] in SCANNER_CONFIG_NAMES or SEMGREP_DIR in parts


def _read(root: Path | None, rel: str | None, limit: int) -> bytes | None:
    """The file's bytes; None when it is absent, not a regular file or over ``limit``."""
    if root is None or rel is None:
        return None
    try:
        return read_regular(root, rel, max_bytes=limit)
    except (UnsafePathError, OSError):
        return None


def _base_path(entry: ChangedEntry) -> str | None:
    change = entry.change
    if change.status == "modified":
        return change.path
    if change.status == "renamed":
        return change.previous_path or change.path
    return None


def _entry(line: bytes) -> bytes | None:
    stripped = line.strip()
    if not stripped or stripped.startswith(b"#"):
        return None
    return stripped


def _marker_findings(
    path: str,
    head_lines: list[bytes],
    base_lines: list[bytes],
    changed: frozenset[int],
    whole_file: bool,
) -> list[PendingFinding]:
    pending: list[PendingFinding] = []
    for rule_id, pattern in INLINE_MARKERS.items():
        head_hits = [n for n, line in enumerate(head_lines, 1) if pattern.search(line)]
        base_count = sum(1 for line in base_lines if pattern.search(line))
        if len(head_hits) <= base_count:
            continue
        first = next((n for n in head_hits if whole_file or n in changed), None)
        pending.append(
            policy_pending(
                FindingKind.SUPPRESSION_ADDED,
                tool=STAGE_TOOL,
                rule_id=rule_id,
                file=path,
                lines=None if first is None else (first, first),
            )
        )
    return pending


def _config_finding(
    path: str, head_lines: list[bytes], base_lines: list[bytes]
) -> PendingFinding | None:
    remaining = Counter(e for e in map(_entry, base_lines) if e is not None)
    for number, line in enumerate(head_lines, 1):
        entry = _entry(line)
        if entry is None:
            continue
        if remaining[entry] > 0:
            remaining[entry] -= 1
            continue
        return policy_pending(
            FindingKind.SUPPRESSION_ADDED,
            tool=STAGE_TOOL,
            rule_id=IGNORE_ENTRY_ADDED,
            file=path,
            lines=(number, number),
        )
    return None


def suppression_pending(
    entries: Sequence[ChangedEntry],
    *,
    head_dir: Path,
    merge_base_dir: Path | None,
    read_limit: int = DEFAULT_READ_LIMIT,
) -> list[PendingFinding]:
    """``suppression_added`` findings for the changed files, in ``entries`` order.

    Only valid, non-removed entries that are regular files at the head are
    read. The merge-base version is read from ``previous_path`` for a rename;
    an added file, a missing or unreadable merge-base file, and no merge-base
    checkout all count as an empty merge-base version. A head file over
    ``read_limit`` is left out of this check only.
    """
    pending: list[PendingFinding] = []
    for entry in entries:
        change = entry.change
        if not entry.valid or change.status == "removed" or entry.head_kind is not PathKind.REGULAR:
            continue
        head = _read(head_dir, change.path, read_limit)
        if head is None:
            continue
        base = _read(merge_base_dir, _base_path(entry), read_limit)
        python = entry.is_python
        head_lines = split_lines(head, python=python)
        base_lines = [] if base is None else split_lines(base, python=python)
        changes = line_changes(base, head, python=python)
        pending.extend(
            _marker_findings(
                change.path, head_lines, base_lines, changes.changed, changes.whole_file
            )
        )
        if is_scanner_config(change.path):
            finding = _config_finding(change.path, head_lines, base_lines)
            if finding is not None:
                pending.append(finding)
    return pending
