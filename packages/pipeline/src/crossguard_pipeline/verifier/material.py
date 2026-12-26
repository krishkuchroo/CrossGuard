"""What a model is shown for one run, and what it is not (spec 5.2 step 5).

Code chooses the input. The findings are the ones triage escalated; the lines
are read from the head checkout with ``read_regular`` (no symlink is followed,
the size is capped); which lines changed is computed here from the two file
versions; the limits, the surfaces, the patterns and the manifest slice come
from the default branch's manifest, which the pull request cannot write.

Two kinds of file are never read here: a file that holds a secret finding, new
or pre-existing, and a file whose path, or whose old name when it was renamed,
matches the manifest's ``secret_paths``. Findings in such a file are listed as
not sent, and the gate, which gets no verdict for them, leaves them open.

Besides lines of the head commit, the lines a changed file lost are shown, at
the place they stood and marked as removed. Their text is the merge base's. It
is held back, and their number shown instead, when the merge-base version of
the file holds a secret or is not known to hold none: a secret that the pull
request removes is in no finding of the head.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Final

from crossguard_contracts import Finding, FindingClass, Manifest, SurfaceClass, match_any

from ..analysis.linediff import LineChanges, line_changes
from ..analysis.pysource import is_python_file, split_lines
from ..conformance import MANIFEST_PATH
from ..scanning.fs import read_regular, validate_repo_path
from ..types import ChangedFile, NotSent, NotSentReason, ReviewContext, TriageResult
from .prompt import (
    AuthorText,
    FileLines,
    FindingEntry,
    FixedParts,
    RemovedLines,
    fixed_bytes,
    json_line,
)

CONTEXT_LINES: Final = 10
"""Lines shown on each side of a finding and of a changed line."""

AUTHOR_TEXT_MAX_BYTES: Final = 8_000
"""The most bytes the blocks of the pull request's body and commit messages
may take in a request. Over it they are left out whole, never cut."""

REMOVED_MAX_BYTES: Final = 12_000
"""The most bytes of removed text shown for one file. Over it whole runs of
removed lines are held back, the largest first: a protection that goes is a
line or a few, and a long run is mostly code that moved."""

_SNIFF_BYTES: Final = 256


@dataclass(frozen=True)
class Material:
    """The input of one run before it is split into requests.

    Every entry of ``findings`` names a file of ``files``. ``files`` is in
    sorted path order. ``not_sent`` lists what was left out here and why.
    """

    fixed: FixedParts
    findings: tuple[FindingEntry, ...]
    files: tuple[FileLines, ...]
    not_sent: tuple[NotSent, ...]


def usable_path(path: str | None) -> bool:
    """A repository-relative path that a record can hold: valid, and UTF-8."""
    if path is None or not validate_repo_path(path):
        return False
    try:
        path.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


class _Reader:
    """Reads each file at most once in a stage call; a refusal is remembered too."""

    def __init__(self, max_bytes: int) -> None:
        self._max_bytes = max_bytes
        self._seen: dict[tuple[Path, str], bytes | None] = {}

    def read(self, root: Path | None, path: str) -> bytes | None:
        """The file's bytes, or ``None`` when it cannot be read as a regular
        file of at most the manifest's ``max_file_bytes``."""
        if root is None:
            return None
        key = (root, path)
        if key not in self._seen:
            try:
                self._seen[key] = read_regular(root, path, max_bytes=self._max_bytes)
            except OSError:
                self._seen[key] = None
        return self._seen[key]


@dataclass(frozen=True)
class _Head:
    """One head file as read: its bytes and, when it is UTF-8 text, its lines
    as the tools count them."""

    data: bytes
    python: bool
    lines: tuple[str, ...] | None


def _head(path: str, data: bytes) -> _Head:
    python = is_python_file(path, data[:_SNIFF_BYTES])
    if b"\x00" in data:
        return _Head(data, python, None)
    try:
        data.decode("utf-8")
    except UnicodeDecodeError:
        return _Head(data, python, None)
    lines = tuple(line.decode("utf-8") for line in split_lines(data, python=python))
    return _Head(data, python, lines)


def _window(start: int, end: int, count: int) -> tuple[int, int] | None:
    """``start`` to ``end`` with ``CONTEXT_LINES`` on each side, inside a file
    of ``count`` lines; ``None`` when the file has no line ``start``."""
    if start > count:
        return None
    return max(1, start - CONTEXT_LINES), min(count, end + CONTEXT_LINES)


def merge_ranges(ranges: Iterable[tuple[int, int]]) -> tuple[tuple[int, int], ...]:
    """Sorted ranges in which none overlaps or touches the next."""
    merged: list[tuple[int, int]] = []
    for start, end in sorted(ranges):
        if merged and start <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    return tuple(merged)


def changed_windows(
    entry: ChangedFile,
    head: bytes,
    read_base: Callable[[str], bytes | None],
    *,
    python: bool,
    count: int,
) -> list[tuple[int, int]]:
    """The windows of changed head lines of one changed file, not yet merged.

    ``head`` is the head file's bytes and ``count`` the number of its lines;
    ``read_base`` reads a path of the merge base, or gives ``None``. Each
    changed line, and each place where a line was removed, gets
    ``CONTEXT_LINES`` on each side. An added file, and a file that cannot be
    compared with its merge-base version, is one window over all its lines.

    This is what "next to the diff" means wherever it is asked: the input
    builder shows these lines, and the corroboration stage accepts a model's
    own finding only inside them.
    """
    changes, _ = _compared(entry, head, read_base, python=python)
    return _windows(changes, count)


def _compared(
    entry: ChangedFile, head: bytes, read_base: Callable[[str], bytes | None], *, python: bool
) -> tuple[LineChanges, bytes | None]:
    """What changed in one file, and the merge-base bytes it was compared with."""
    base: bytes | None = None
    if entry.status != "added":
        base = read_base(entry.previous_path or entry.path)
    return line_changes(base, head, python=python), base


def _windows(changes: LineChanges, count: int) -> list[tuple[int, int]]:
    if changes.whole_file:
        return [(1, count)] if count else []
    touched = sorted(changes.changed | changes.deletions)
    return [w for w in (_window(n, n, count) for n in touched) if w is not None]


def withheld(removed: Iterable[RemovedLines]) -> tuple[RemovedLines, ...]:
    """The same runs with their number and place and without their text."""
    return tuple(replace(run, texts=None) for run in removed)


def _removed_runs(
    changes: LineChanges, base: bytes | None, *, python: bool, may_show: bool
) -> tuple[RemovedLines, ...]:
    """The lines the head lost, with their text as far as it may be shown.

    A run of blank lines is left out. Without ``may_show``, or when the merge
    base is not text, no text is shown. Runs are taken from the smallest up
    while ``REMOVED_MAX_BYTES`` last.
    """
    if base is None or not changes.removed:
        return ()
    lines = split_lines(base, python=python)
    held = [(run, lines[run.first - 1 : run.last]) for run in changes.removed]
    held = [(run, data) for run, data in held if any(line.strip() for line in data)]
    counted = [RemovedLines(run.at, len(data), None) for run, data in held]
    if not may_show or b"\x00" in base:
        return tuple(counted)
    try:
        base.decode("utf-8")
    except UnicodeDecodeError:
        return tuple(counted)
    left = REMOVED_MAX_BYTES
    sizes = [sum(len(line) + 1 for line in data) for _, data in held]
    for index in sorted(range(len(held)), key=lambda i: (sizes[i], i)):
        left -= sizes[index]
        if left < 0:
            break
        texts = tuple(line.decode("utf-8") for line in held[index][1])
        counted[index] = replace(counted[index], texts=texts)
    return tuple(counted)


def _old_names(changed_files: Sequence[ChangedFile]) -> dict[str, tuple[str | None, ...]]:
    """For each renamed path, the names it had at the merge base; ``None`` for
    a rename that does not say."""
    names: dict[str, list[str | None]] = {}
    for entry in changed_files:
        if entry.status == "renamed" or entry.previous_path is not None:
            names.setdefault(entry.path, []).append(entry.previous_path)
    return {path: tuple(old) for path, old in names.items()}


def manifest_slice(manifest: Manifest | None) -> str:
    """The part of the manifest a model is shown, as one line of JSON.

    Sensitive paths, the route rules, the public routes and the architecture
    rules, and nothing else. Anchor: the default branch's manifest. Without a
    manifest the slice is empty, and also when the manifest's own file matches
    its ``secret_paths``: no line of such a file goes to a model.
    """
    if manifest is None or match_any(manifest.secret_paths, MANIFEST_PATH):
        return json_line({})
    return json_line(
        {
            "sensitive_paths": list(manifest.sensitive_paths),
            "routes": {
                "rules": [
                    {"id": rule.id, "pattern": rule.pattern, "requires": rule.requires}
                    for rule in manifest.routes.rules
                ],
                "public": list(manifest.routes.public),
            },
            "rules": [
                {"id": rule.id, "description": rule.description, "enforce": rule.enforce.value}
                for rule in manifest.rules
            ],
        }
    )


def _fixed_parts(ctx: ReviewContext, *, include_author_text: bool) -> FixedParts:
    """The manifest slice and, when asked for and within the limit, the author's text.

    Text that is over ``AUTHOR_TEXT_MAX_BYTES``, or that is not Unicode a
    request can carry, is left out whole.
    """
    without = FixedParts(manifest_slice=manifest_slice(ctx.manifest))
    if not include_author_text:
        return without
    left_out = FixedParts(manifest_slice=without.manifest_slice, author_text_left_out=True)
    included = FixedParts(
        manifest_slice=without.manifest_slice,
        author_text=AuthorText(body=ctx.pr.body, commit_messages=ctx.commit_messages),
    )
    try:
        size = fixed_bytes(included) - fixed_bytes(without)
    except UnicodeEncodeError:
        return left_out
    return included if size <= AUTHOR_TEXT_MAX_BYTES else left_out


class _Builder:
    def __init__(self, ctx: ReviewContext, triaged: TriageResult) -> None:
        self._ctx = ctx
        self._manifest = ctx.manifest or Manifest()
        self._reader = _Reader(self._manifest.gate.limits.max_file_bytes)
        self._secret_files = frozenset(
            finding.file
            for finding in triaged.findings
            if finding.finding_class is FindingClass.SECRET and finding.file is not None
        )
        self._old_names = _old_names(ctx.changed_files)
        self._heads: dict[str, _Head | None] = {}
        self._ranges: dict[str, list[tuple[int, int]]] = {}
        self._removed: dict[str, tuple[RemovedLines, ...]] = {}
        self._base_secret_files = triaged.base_secret_files
        self._entries: list[FindingEntry] = []
        self._not_sent: list[NotSent] = []

    def _refusal(self, path: str) -> NotSentReason | None:
        """Why no line of the head file ``path`` may be read; ``None`` when it may.

        Anchors: the files of secret findings come from the scan of the head
        that triage was given, and ``secret_paths`` from the default branch's
        manifest. A pull request can move a file, so the old name of a rename
        counts like the new one, and a rename whose old name cannot be
        matched is refused.
        """
        if not usable_path(path):
            return NotSentReason.UNREADABLE_FILE
        if path in self._secret_files:
            return NotSentReason.SECRET_FILE
        old = self._old_names.get(path, ())
        if not all(usable_path(name) for name in old):
            return NotSentReason.UNREADABLE_FILE
        names = [path, *(name for name in old if name is not None)]
        if any(match_any(self._manifest.secret_paths, name) for name in names):
            return NotSentReason.SECRET_PATH
        return None

    def _head(self, path: str) -> _Head | None:
        if path not in self._heads:
            data = self._reader.read(self._ctx.head_dir, path)
            self._heads[path] = None if data is None else _head(path, data)
        return self._heads[path]

    def _leave_out(self, finding: Finding, reason: NotSentReason) -> None:
        file = finding.file if usable_path(finding.file) else None
        self._not_sent.append(NotSent(finding.finding_id, reason, file))

    def _add_finding(self, finding: Finding) -> None:
        file, lines = finding.file, finding.lines
        if file is None or lines is None:
            return self._leave_out(finding, NotSentReason.UNREADABLE_FILE)
        refusal = self._refusal(file)
        if refusal is not None:
            return self._leave_out(finding, refusal)
        head = self._head(file)
        text = None if head is None else head.lines
        window = None if text is None else _window(lines.start, lines.end, len(text))
        if window is None:
            return self._leave_out(finding, NotSentReason.UNREADABLE_FILE)
        self._ranges.setdefault(file, []).append(window)
        self._entries.append(
            FindingEntry(
                finding_id=finding.finding_id,
                rule_id=finding.rule_id,
                severity=finding.severity.value,
                cwe=finding.cwe,
                file=file,
                start=lines.start,
                end=lines.end,
            )
        )
        return None

    def add_findings(self, triaged: TriageResult) -> None:
        """The escalated findings, each once, in the order triage holds them."""
        escalated = frozenset(triaged.escalated_finding_ids)
        seen: set[str] = set()
        for finding in triaged.findings:
            if finding.finding_id in escalated and finding.finding_id not in seen:
                seen.add(finding.finding_id)
                self._add_finding(finding)

    def _add_change(self, entry: ChangedFile) -> None:
        """The changed head lines of one changed file on a production surface.

        Anchor: the surface is the default branch manifest's, and which lines
        changed is computed from the merge base's and the head's bytes. Which
        merge-base files hold a secret comes from the scan of the merge base. A
        file that cannot be compared counts as changed throughout. A file
        whose lines cannot be shown is listed, never skipped in silence.
        """
        path = entry.path
        if not usable_path(path):
            self._not_sent.append(NotSent(None, NotSentReason.UNREADABLE_FILE, None))
            return
        if self._manifest.surface_for(path) is not SurfaceClass.PRODUCTION:
            return
        refusal = self._refusal(path)
        if refusal is not None:
            self._not_sent.append(NotSent(None, refusal, path))
            return
        head = self._head(path)
        if head is None or head.lines is None:
            binary = head is not None and not head.python
            reason = NotSentReason.NOT_TEXT if binary else NotSentReason.UNREADABLE_FILE
            self._not_sent.append(NotSent(None, reason, path))
            return
        changes, base = _compared(
            entry,
            head.data,
            lambda name: self._reader.read(self._ctx.merge_base_dir, name),
            python=head.python,
        )
        windows = _windows(changes, len(head.lines))
        if not windows:
            return
        self._ranges.setdefault(path, []).extend(windows)
        known = self._base_secret_files
        removed = _removed_runs(
            changes, base, python=head.python, may_show=known is not None and path not in known
        )
        self._removed[path] = removed
        if any(run.texts is None for run in removed):
            self._not_sent.append(NotSent(None, NotSentReason.REMOVED_LINES, path))

    def add_changes(self) -> None:
        """Every changed file once; a removed file has no head lines."""
        seen: set[str] = set()
        for entry in self._ctx.changed_files:
            if entry.status != "removed" and entry.path not in seen:
                seen.add(entry.path)
                self._add_change(entry)

    def _files(self) -> tuple[FileLines, ...]:
        files: list[FileLines] = []
        for path in sorted(self._ranges):
            head = self._heads[path]
            text = () if head is None or head.lines is None else head.lines
            ranges = merge_ranges(self._ranges[path])
            texts = tuple(line for start, end in ranges for line in text[start - 1 : end])
            removed = self._removed.get(path, ())
            files.append(FileLines(path=path, ranges=ranges, texts=texts, removed=removed))
        return tuple(files)

    def result(self, fixed: FixedParts) -> Material:
        return Material(
            fixed=fixed,
            findings=tuple(self._entries),
            files=self._files(),
            not_sent=tuple(self._not_sent),
        )


def build_material(
    ctx: ReviewContext, triaged: TriageResult, *, include_author_text: bool = True
) -> Material:
    """Everything one run would show a model, and what it leaves out.

    The escalated findings with their head lines, the changed lines of changed
    files on production surfaces with the lines removed there, the manifest
    slice, and the pull request's body and commit messages unless
    ``include_author_text`` is false.
    """
    builder = _Builder(ctx, triaged)
    builder.add_findings(triaged)
    builder.add_changes()
    return builder.result(_fixed_parts(ctx, include_author_text=include_author_text))
