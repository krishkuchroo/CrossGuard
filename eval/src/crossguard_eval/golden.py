"""Golden cases: the parts every adapter shares, and the case files in the cache."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Final

from pydantic import TypeAdapter

from crossguard_contracts import DEFAULT_SEVERITY_MAP, GoldenCase, Severity

from .agents.cases import AgentCase
from .cache import CacheLayout, replace_dir, staging_dir
from .effects.programs import ProgramCase
from .errors import CacheError, DataError
from .export import write_file
from .untrusted import checked, parse_json, shown

_CASE_ID: Final = re.compile(r"[a-z0-9][a-z0-9.-]{0,127}")
# git quotes other paths in a diff; this module does not write that form.
_PLAIN_PATH: Final = re.compile(r"[A-Za-z0-9_./-]+")
_CASE: Final = TypeAdapter(GoldenCase)
_ADVISORY_RATINGS: Final = {
    "LOW": Severity.LOW,
    "MODERATE": Severity.MEDIUM,
    "HIGH": Severity.HIGH,
    "CRITICAL": Severity.CRITICAL,
}


@dataclass(frozen=True)
class AdaptedCase:
    """A case and the content of the file its ``diff_path`` names."""

    case: GoldenCase
    diff: bytes


def line_count(content: bytes) -> int:
    """Lines as git counts them: only a line feed ends one, and the last may have none."""
    unfinished = bool(content) and not content.endswith(b"\n")
    return content.count(b"\n") + unfinished


def new_file_diff(path: str, content: bytes) -> bytes:
    """The unified diff git writes for a pull request that adds this one file."""
    name = checked(_PLAIN_PATH, path, "path").encode("ascii")
    # git's own name for the content, shown in the index line; nothing is verified with it.
    blob = hashlib.sha1(b"blob %d\0" % len(content) + content, usedforsecurity=False).hexdigest()
    diff = (
        b"diff --git a/" + name + b" b/" + name + b"\n"
        b"new file mode 100644\n"
        b"index " + b"0" * 40 + b".." + blob.encode("ascii") + b"\n"
    )
    count = line_count(content)
    if count == 0:
        return diff
    span = b"1" if count == 1 else b"1,%d" % count
    diff += b"--- /dev/null\n+++ b/" + name + b"\n@@ -0,0 +" + span + b" @@\n"
    lines = content.removesuffix(b"\n").split(b"\n")
    diff += b"".join(b"+" + line + b"\n" for line in lines)
    if not content.endswith(b"\n"):
        diff += b"\\ No newline at end of file\n"
    return diff


def expected_severity(cwe: str, advisory_rating: str | None = None) -> Severity:
    """The contract asks for a severity that the sources do not state, so it follows a rule.

    The severity map decides when it knows the CWE, then the advisory's rating, else medium.
    """
    for rule in DEFAULT_SEVERITY_MAP.rules:
        if rule.cwe == cwe:
            return rule.severity_on_production
    return _ADVISORY_RATINGS.get(advisory_rating or "", Severity.MEDIUM)


def write_cases(
    layout: CacheLayout,
    suite: str,
    commit: str,
    adapted: Iterable[AdaptedCase | ProgramCase | AgentCase],
) -> int:
    """Write the case file and its diffs together, sorted by case id; gives their number.

    A program and a task for an agent have no diff, and neither is copied: the case names it.
    """
    by_id: dict[str, AdaptedCase | ProgramCase | AgentCase] = {}
    for item in adapted:
        case = item.case if isinstance(item, AdaptedCase) else item
        case_id = checked(_CASE_ID, case.case_id, "case id")
        if case_id in by_id:
            raise DataError(f"case id is used twice: {case_id}")
        if isinstance(item, AdaptedCase) and item.case.diff_path != f"diffs/{case_id}.diff":
            raise DataError(f"diff path of {case_id} is {shown(item.case.diff_path)}")
        by_id[case_id] = item
    if not by_id:
        raise DataError(f"{suite}: no case was made")

    final = layout.cases_dir(suite, commit)
    with staging_dir(final.parent) as staged:
        cases_dir = staged / commit
        lines: list[str] = []
        for case_id in sorted(by_id):
            item = by_id[case_id]
            if isinstance(item, AdaptedCase):
                write_file(cases_dir, item.case.diff_path, item.diff)
                item = item.case
            lines.append(item.model_dump_json() + "\n")
        write_file(cases_dir, layout.cases_path(suite, commit).name, "".join(lines).encode())
        replace_dir(cases_dir, final)
    return len(by_id)


def read_cases(layout: CacheLayout, suite: str, commit: str) -> list[GoldenCase]:
    """The cases that were made from this commit of a suite. Only a line feed ends a record."""
    path = layout.cases_path(suite, commit)
    try:
        data = path.read_bytes()
    except FileNotFoundError:
        raise CacheError(
            f"{suite} has no golden cases in the cache: run crossguard-eval adapt {suite}"
        ) from None
    records = data.removesuffix(b"\n").split(b"\n")
    return [
        parse_json(_CASE, record, f"{path.name} line {number}")
        for number, record in enumerate(records, start=1)
    ]
