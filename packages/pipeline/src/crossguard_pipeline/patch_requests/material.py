"""The input of one proof or patch call: one finding, bounded head lines, a
slice of the default branch's manifest (spec 5.1, 5.2 step 5).

Code chooses the input. A call is about exactly one finding, which code
picked; the lines are read from the head checkout with ``read_regular`` (no
symlink is followed, the size is capped); the limits, the patterns and the
slice come from the default branch's manifest, which the pull request cannot
write. The pull request's body and its commit messages are never part of
these inputs.

No line is read from a file that holds a secret finding, new or pre-existing,
nor from a file whose path, or whose old name when it was renamed, matches the
manifest's ``secret_paths``. A secret finding is never asked about. These are
the verify stage's own rules (``verifier.material``), which keeps them private
to its input builder, so they are written again here.

``NotAsked`` is the closed list of words for a finding that got no answer; it
is defined here because this module is the first to give one, and
``patch_requests.run`` hands it on under its own name.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from enum import StrEnum
from pathlib import Path
from typing import Final

from crossguard_contracts import (
    Finding,
    FindingClass,
    FindingKind,
    Manifest,
    SurfaceClass,
    match_any,
)

from ..analysis.pysource import is_python_file, split_lines
from ..change_window import change_window
from ..conformance import MANIFEST_PATH
from ..scanning.fs import read_regular
from ..types import ChangedFile, ReviewContext
from ..verifier.material import manifest_slice, usable_path
from ..verifier.prompt import FileLines, FindingEntry, FixedParts, InputParts, json_line
from .edits import HeadFile

_SNIFF_BYTES: Final = 256

REQUIRES_KEY: Final = "finding_requires"
"""The key of the patch call's slice under which a route finding's rule names
the dependency the route has to declare."""

CHANGE_KEY: Final = "lines_to_change"
"""The key of the patch call's slice under which stand, as ``first_line`` and
``last_line``, the lines of the file a patch may change."""


class NotAsked(StrEnum):
    """Why a finding that was to be asked about has no answer.

    Code writes every value; none holds text of a finding, a file or a model.
    """

    SECRET_FILE = "secret-file"
    """The finding is a secret finding, or its file holds one, new or pre-existing."""
    SECRET_PATH = "secret-path"
    """Its file, or the old name of the file when it was renamed, matches the
    manifest's ``secret_paths``; or the file was renamed and the old name
    cannot be matched."""
    UNREADABLE_FILE = "unreadable-file"
    """No text could be read: an invalid path, a symlink, a missing file, a
    file over the size limit or one that is not UTF-8 text, or a first line
    the file does not have. For a patch also a file with a carriage return
    inside a line, whose lines ``git`` counts otherwise."""
    LINES_TOO_LONG = "lines-too-long"
    """The lines around the finding are so long that no diff that changes a line
    of the finding is under the size cap. Only for a patch."""
    NO_LOCATION = "no-location"
    """The finding names no file or no lines."""
    NO_TEST_SURFACE = "no-test-surface"
    """There is no manifest, or it has no ``test`` surface, so no proof could be used."""
    OVER_SIZE = "over-size"
    """The input is over the byte limit of one request."""
    DELIMITER_COLLISION = "delimiter-collision"
    """Every delimiter drawn for the request also occurred in its data."""
    NO_ANSWER = "no-answer"
    """A request was made and no provider answered inside the waiting allowed."""
    NO_VALID_ANSWER = "no-valid-answer"
    """Every answer that was taken was refused by the reader of answers."""
    NOT_ATTEMPTED = "not-attempted"
    """The stage had stopped, or its deadline had passed, before the request."""
    CAP = "cap"
    """The stage had already made as many calls as one run may."""


def _renamed_from(changed_files: Sequence[ChangedFile], path: str) -> list[str | None]:
    """The names ``path`` had at the merge base; ``None`` for a rename that does not say."""
    return [
        entry.previous_path
        for entry in changed_files
        if entry.path == path and (entry.status == "renamed" or entry.previous_path is not None)
    ]


def _on_secret_path(manifest: Manifest, changed_files: Sequence[ChangedFile], path: str) -> bool:
    """Whether ``path``, or a name it had before a rename, matches ``secret_paths``.

    A rename whose old name is missing or is not a path a record can hold
    counts as matching: it cannot be shown that the file was not a secret one.
    """
    names = [path]
    for old in _renamed_from(changed_files, path):
        if old is None or not usable_path(old):
            return True
        names.append(old)
    return any(match_any(manifest.secret_paths, name) for name in names)


def _file_bytes(root: Path | None, path: str, max_bytes: int) -> bytes | None:
    """A file of a checkout, or ``None`` for no checkout, anything but a regular file
    reached without a symlink, a file over ``max_bytes``, a NUL byte and bytes
    that are not UTF-8."""
    if root is None:
        return None
    try:
        data = read_regular(root, path, max_bytes=max_bytes)
    except OSError:
        return None
    if b"\x00" in data:
        return None
    try:
        data.decode("utf-8")
    except UnicodeDecodeError:
        return None
    return data


def _lines_of(path: str, data: bytes) -> tuple[str, ...]:
    """The lines of a head file as the verify stage counts them."""
    python = is_python_file(path, data[:_SNIFF_BYTES])
    return tuple(line.decode("utf-8") for line in split_lines(data, python=python))


def finding_input(
    ctx: ReviewContext,
    findings: Sequence[Finding],
    finding: Finding,
    *,
    slice_line: str,
    context_lines: int,
    tell_window: bool = False,
) -> InputParts | NotAsked:
    """The input for a call about ``finding``, or why there is none.

    The parts hold one finding entry, written by code from the finding (its
    id, rule id, severity, CWE, file and lines), one file with the head lines
    from ``context_lines`` before the finding's first line to ``context_lines``
    after its last, and ``slice_line`` as the manifest slice. No author text.
    With ``tell_window`` the slice also holds ``CHANGE_KEY``: the lines of
    ``change_window``, which the check of the place uses, inside the file.

    Refused, in this order: a secret finding (``secret-file``); a finding
    without a file or lines (``no-location``); a path a record cannot hold
    (``unreadable-file``); a file that holds a secret finding of ``findings``
    (``secret-file``); a path, or an old name of a renamed file, on a secret
    path (``secret-path``); a head file that cannot be read as text or does
    not have the finding's first line (``unreadable-file``).

    Anchors: which files hold a secret finding comes from the scan the run
    holds (``findings`` is every finding of the run); ``secret_paths`` and the
    size limit come from the default branch's manifest (the contract's
    defaults without one); the lines are the head checkout's, read by code.
    A pull request can move a file, which is why an old name counts like the
    new one. The pull request writes the bytes that are shown and chooses
    none of the rest.
    """
    if finding.finding_class is FindingClass.SECRET:
        return NotAsked.SECRET_FILE
    file, lines = finding.file, finding.lines
    if file is None or lines is None:
        return NotAsked.NO_LOCATION
    if not usable_path(file):
        return NotAsked.UNREADABLE_FILE
    if any(other.finding_class is FindingClass.SECRET and other.file == file for other in findings):
        return NotAsked.SECRET_FILE
    manifest = ctx.manifest or Manifest()
    if _on_secret_path(manifest, ctx.changed_files, file):
        return NotAsked.SECRET_PATH
    data = _file_bytes(ctx.head_dir, file, manifest.gate.limits.max_file_bytes)
    text = () if data is None else _lines_of(file, data)
    if lines.start > len(text):
        return NotAsked.UNREADABLE_FILE
    around = max(0, context_lines)
    first, last = max(1, lines.start - around), min(len(text), lines.end + around)
    if tell_window:
        low, high = change_window(lines, ctx.manifest)
        told = {"first_line": max(1, low), "last_line": min(len(text), high)}
        slice_line = json_line({**json.loads(slice_line), CHANGE_KEY: told})
    return InputParts(
        fixed=FixedParts(manifest_slice=slice_line),
        findings=(
            FindingEntry(
                finding_id=finding.finding_id,
                rule_id=finding.rule_id,
                severity=finding.severity.value,
                cwe=finding.cwe,
                file=file,
                start=lines.start,
                end=lines.end,
            ),
        ),
        files=(FileLines(path=file, ranges=((first, last),), texts=text[first - 1 : last]),),
    )


def head_file(ctx: ReviewContext, parts: InputParts) -> HeadFile | None:
    """The whole head file of a patch call, for the diff that is built from the
    answer, with the lines ``parts`` shows of it.

    ``None`` when the file cannot be read, when the lines at those numbers are
    not the ones ``parts`` holds, and for a file ``HeadFile.of`` refuses. With
    it goes the same file at the merge base, under its old name after a rename,
    for the names a new line may use.

    Anchors: the path and the numbers are the ones code put into ``parts``;
    the bytes are the head checkout's, read as ``finding_input`` reads them.
    The merge base is a commit the pull request cannot write.
    """
    (shown,) = parts.files
    ((first, last),) = shown.ranges
    limit = (ctx.manifest or Manifest()).gate.limits.max_file_bytes
    data = _file_bytes(ctx.head_dir, shown.path, limit)
    if data is None or _lines_of(shown.path, data)[first - 1 : last] != shown.texts:
        return None
    old = next(iter(_renamed_from(ctx.changed_files, shown.path)), shown.path)
    base = None if old is None else _file_bytes(ctx.merge_base_dir, old, limit)
    return HeadFile.of(shown.path, data, (first, last), base)


def proof_paths(manifest: Manifest | None) -> tuple[str, ...]:
    """The patterns of the manifest's ``test`` surfaces, in manifest order."""
    if manifest is None:
        return ()
    return tuple(rule.pattern for rule in manifest.surfaces if rule.surface is SurfaceClass.TEST)


def proof_slice(manifest: Manifest | None) -> str:
    """What the proof call is shown of the manifest, as one line of JSON.

    The fixture names of ``gate.proof.fixtures`` (spec 5.1: the only fixtures
    a proof may use) and, a choice of this package, the patterns of the
    ``test`` surfaces, so that a path on a test surface can be chosen. Anchor:
    both come from the default branch's manifest. The slice is empty without
    a manifest, and also when the manifest's own file matches its
    ``secret_paths``, as ``verifier.material.manifest_slice`` has it.
    """
    if manifest is None or match_any(manifest.secret_paths, MANIFEST_PATH):
        return json_line({})
    return json_line(
        {
            "fixtures": list(manifest.gate.proof.fixtures),
            "test_paths": list(proof_paths(manifest)),
        }
    )


def patch_slice(manifest: Manifest | None, finding: Finding) -> str:
    """What the patch call is shown of the manifest, as one line of JSON.

    The verify stage's slice as it is (``verifier.material.manifest_slice``).
    For a route-auth finding whose ``manifest_rule`` is the id of a rule of
    ``manifest.routes.rules``, the same object with one more key,
    ``REQUIRES_KEY``, holding that rule's ``requires``. No other finding gets
    the key, and an empty slice stays empty.

    Anchor: the name is read from the default branch's manifest by the rule's
    id. The id on a route finding was written by the manifest checks from
    that same manifest; no text of the finding is put into the slice.
    """
    shown = manifest_slice(manifest)
    if manifest is None or finding.kind is not FindingKind.ROUTE_AUTH_VIOLATION:
        return shown
    held: dict[str, object] = json.loads(shown)
    if not held:
        return shown
    for rule in manifest.routes.rules:
        if rule.id == finding.manifest_rule:
            return json_line({**held, REQUIRES_KEY: rule.requires})
    return shown
