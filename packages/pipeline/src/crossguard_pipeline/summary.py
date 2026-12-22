"""The Check Run summary, and the one function that puts foreign text into it.

The text has two readers. The GitHub port publishes it as it is, as GitHub
Markdown. The advisory Action backslash-escapes the Markdown characters of
every line before it publishes its own copy, which breaks every code span of
this text and leaves only the HTML escaping between a string and the page.
``inert`` therefore does both: it escapes HTML and then wraps the text in a code
span.

Paths, handler names, rule ids and tool names can come from the pull request,
check details and patch lines from a tool or a model, and a waiver reason from
a person. In this module every such string reaches the output through ``inert``
and through nothing else: every interpolation is a call of ``inert`` or of
``_literal``, which takes only an enum or an integer. No table, link or image
is built from any of them.

Not shown at all: the rationale and the quotes of the verdict envelopes and the
quote of a record's evidence. A quote can repeat a key that a scanner flagged
on the same line.
"""

from __future__ import annotations

import html
import unicodedata
from collections import Counter
from collections.abc import Callable, Iterable, Iterator, Sequence
from dataclasses import dataclass
from enum import Enum

from crossguard_contracts import (
    DecisionRecord,
    Finding,
    FindingClass,
    GateMode,
    Novelty,
    PatchProposal,
    Resolution,
    RunRecord,
    SubjectKind,
)

from .gating import subject_id
from .scanning.ledger import NOT_PYTHON_NOTE
from .scanning.model import Scanner
from .types import CoverageEntry

SUMMARY_MAX_BYTES = 28_000
"""The most UTF-8 bytes ``render_summary`` returns.

GitHub refuses a Check Run summary of more than 65,535 characters. This is
less than half of that because the advisory Action escapes this text a second
time and does not cut it: its escaping can double every character and adds two
blanks to each line, at most 2.25 times for the shortest line written here, and
it puts its own notice in front.
"""

REPLACEMENT = "\ufffd"
CUT_MARK = " [cut]"
EMPTY = "(empty)"

_NOT_SHOWN = frozenset({"Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"})
"""Unicode categories replaced by ``REPLACEMENT``: control characters (line
ends and tabs among them), format characters (the direction overrides and the
zero-width ones among them), surrogates, private use, unassigned, and the line
and paragraph separators."""

_PATH_LIMIT = 300
_CHANGE_LIMIT = 600
_REASON_LIMIT = 1000
_ROW_LIMIT = 80
_MAX_DECIDING_ROWS = 32
_MAX_CHECKS = 12
_MAX_TARGETS = 10
_MAX_PATCH_LINES = 120

_WORST_FIRST = (
    Resolution.BLOCKING,
    Resolution.NEEDS_PERSON,
    Resolution.ADVISORY,
    Resolution.OK,
)


def visible(text: str, *, limit: int = 200) -> str:
    """``text`` with every character that is not shown replaced, cut to ``limit`` characters.

    For text printed to a terminal. It escapes no HTML and no Markdown, so it
    is never used for the summary. The replacement is one character for one,
    so the cut is made first and a very long text costs nothing.
    """
    kept = text[:limit]
    shown = "".join(REPLACEMENT if unicodedata.category(c) in _NOT_SHOWN else c for c in kept)
    return shown + CUT_MARK if len(text) > limit else shown


def inert(text: str, *, limit: int = 200) -> str:
    """``text`` as one code span of GitHub Markdown that holds no live markup.

    In this order: ``visible`` (no line end, no control or direction character,
    at most ``limit`` characters and a mark when cut); HTML escaping of ``&``,
    ``<``, ``>`` and both quotes; a code span whose fence is one backtick
    longer than the longest run of backticks inside, with one blank on each
    side when the text starts or ends with a backtick. The empty string gives
    the literal ``(empty)``.

    The HTML escaping is what still holds in the Action's copy, where the code
    span is broken. An entity then shows literally inside the code span of the
    other copy; that is accepted.

    In the summary this is the only function that may return text it did not write.
    """
    if not text:
        return EMPTY
    escaped = html.escape(visible(text, limit=limit), quote=True)
    longest = run = 0
    for char in escaped:
        run = run + 1 if char == "`" else 0
        longest = max(longest, run)
    fence = "`" * (longest + 1)
    pad = " " if escaped.startswith("`") or escaped.endswith("`") else ""
    return f"{fence}{pad}{escaped}{pad}{fence}"


def _literal(value: Enum | int) -> str:
    """An enum's value or an integer, as text. Both are written by code.

    Anything else is a ``TypeError``, a plain string included: a string goes
    through ``inert``.
    """
    return _checked_literal(value)


def _checked_literal(value: object) -> str:
    """``_literal`` at run time, where the argument may be anything."""
    if isinstance(value, Enum):
        inner: object = value.value
        if isinstance(inner, str | int) and not isinstance(inner, bool):
            return str(inner)
        raise TypeError("an enum whose value is neither text nor an integer")
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError("only an enum or an integer is a literal of the summary")
    return str(value)


def _cost(lines: Iterable[str]) -> int:
    """The UTF-8 bytes the lines take, each with its line end."""
    return sum(len(line.encode("utf-8")) + 1 for line in lines)


@dataclass(frozen=True)
class _Section:
    """A heading and its items. An item is taken whole or left out."""

    heading: str
    count: int
    items: Callable[[], Iterator[list[str]]]
    """Renders the items one at a time, so those left out cost nothing."""


def _more(count: int) -> str:
    return f"- and {_literal(count)} more"


def _is_new(finding: Finding) -> bool:
    return finding.novelty is not Novelty.PRE_EXISTING


def _group(finding: Finding) -> Resolution:
    """The heading a new finding is listed under. One without a resolution fails the run."""
    return Resolution.BLOCKING if finding.resolution is None else finding.resolution


class _Records:
    """The decision records of a run, by the finding they are about."""

    def __init__(self, record: RunRecord) -> None:
        self._by_id: dict[str, DecisionRecord] = {}
        self.run: DecisionRecord | None = None
        for decided in record.decisions:
            if decided.subject.kind is SubjectKind.FINDING:
                self._by_id.setdefault(decided.subject.id, decided)
            elif decided.subject.kind is SubjectKind.RUN:
                self.run = decided

    def of(self, finding: Finding) -> DecisionRecord | None:
        """The finding's record. The gate stores an id the contract refuses as a digest."""
        found = self._by_id.get(finding.finding_id)
        if found is None:
            found = self._by_id.get(subject_id(SubjectKind.FINDING, finding.finding_id))
        return found


# ------------------------------------------------------------------ why this result


def _deciding_rows(record: RunRecord, records: _Records) -> list[str]:
    """One line for each row the worst resolution present came from, with its count."""
    new = [finding for finding in record.findings if _is_new(finding)]
    if not new:
        return ["- No new finding."]
    present = {_group(finding) for finding in new}
    worst = next(resolution for resolution in _WORST_FIRST if resolution in present)
    counts: Counter[str | None] = Counter()
    for finding in new:
        if _group(finding) is worst:
            decided = records.of(finding)
            counts[None if decided is None else decided.rule_id] += 1
    lines: list[str] = []
    for row, count in list(counts.items())[:_MAX_DECIDING_ROWS]:
        if row is None:
            lines.append(f"- Decided by findings without a decision record: {_literal(count)}")
        else:
            lines.append(
                f"- Decided by row {inert(row, limit=_ROW_LIMIT)}, findings: {_literal(count)}"
            )
    if len(counts) > _MAX_DECIDING_ROWS:
        lines.append(f"- and {_literal(len(counts) - _MAX_DECIDING_ROWS)} more rows")
    return lines


def _why(record: RunRecord, records: _Records) -> list[str]:
    """The first section. It is never cut: its length is bounded by the number of rows."""
    lines = ["## Why this result"]
    if record.gate_mode is GateMode.SHADOW:
        lines.append(f"- Published conclusion: `{_literal(record.published_conclusion)}`")
        lines.append(
            f"- Gate mode: `{_literal(record.gate_mode)}`. "
            "The published conclusion is neutral whatever the gate finds."
        )
        lines.append(f"- The gate would have concluded: `{_literal(record.would_conclude)}`")
    else:
        lines.append(f"- Conclusion: `{_literal(record.published_conclusion)}`")
        lines.append(f"- Gate mode: `{_literal(record.gate_mode)}`")
    lines.extend(_deciding_rows(record, records))
    if records.run is not None:
        lines.append(
            "- This result would change if "
            f"{inert(records.run.would_change_if, limit=_CHANGE_LIMIT)}"
        )
    if record.analysis_obtained:
        lines.append("- Model analysis: obtained")
    elif record.analysis_not_obtained_reason is not None:
        lines.append(
            "- Model analysis: not obtained, reason "
            f"`{_literal(record.analysis_not_obtained_reason)}`"
        )
    else:
        lines.append("- Model analysis: not obtained")
    if record.eligibility.eligible:
        lines.append("- Eligible for the model and sandbox stages: yes")
    for reason in record.eligibility.reasons:
        lines.append(f"- Not eligible for the model and sandbox stages: `{_literal(reason)}`")
    return lines


# ------------------------------------------------------------------ findings


def _place(finding: Finding) -> str:
    if finding.file is None:
        return "  - no file"
    text = f"  - file {inert(finding.file, limit=_PATH_LIMIT)}"
    if finding.lines is not None:
        text += f", lines {_literal(finding.lines.start)} to {_literal(finding.lines.end)}"
    if finding.enclosing_function:
        text += f", in {inert(finding.enclosing_function)}"
    return text


def _secret_item(finding: Finding) -> list[str]:
    """File, line, rule id and the first 12 characters of the fingerprint. Nothing else is read.

    The matched text is in no ``Finding``. The record, its checks and any patch
    are left out here on purpose.
    """
    line = "line unknown" if finding.lines is None else f"line {_literal(finding.lines.start)}"
    return [
        f"- secret finding: file {inert(finding.file or '', limit=_PATH_LIMIT)}, "
        + line
        + f", rule {inert(finding.rule_id)}, fingerprint starts {inert(finding.fingerprint[:12])}"
    ]


def _check_lines(decided: DecisionRecord) -> list[str]:
    lines: list[str] = []
    for check in decided.checks[:_MAX_CHECKS]:
        text = f"  - check {inert(check.name)}: " + ("passed" if check.passed else "not passed")
        if check.detail:
            text += f" ({inert(check.detail)})"
        lines.append(text)
    if len(decided.checks) > _MAX_CHECKS:
        lines.append(f"  - and {_literal(len(decided.checks) - _MAX_CHECKS)} more checks")
    return lines


def _finding_item(finding: Finding, decided: DecisionRecord | None) -> list[str]:
    if finding.finding_class is FindingClass.SECRET:
        return _secret_item(finding)
    if decided is None:
        lines = [f"- no decision record, id {inert(finding.finding_id)}"]
    else:
        lines = [f"- row {inert(decided.rule_id)}, id {inert(finding.finding_id)}"]
    lines.append(_place(finding))
    lines.append(
        f"  - rule {inert(finding.rule_id)}, tool {inert(finding.tool)}, "
        f"severity `{_literal(finding.severity)}`"
    )
    if decided is None:
        return lines
    lines.extend(_check_lines(decided))
    lines.append(f"  - would change if {inert(decided.would_change_if, limit=_CHANGE_LIMIT)}")
    if decided.model_id:
        lines.append(f"  - model {inert(decided.model_id)}")
    if decided.prompt_version:
        lines.append(f"  - prompt version {inert(decided.prompt_version)}")
    waiver = decided.waiver
    if waiver is not None:
        lines.append(
            f"  - `{_literal(waiver.kind)}` by user {_literal(waiver.approver_id)} in comment "
            f"{_literal(waiver.comment_id)}, reason {inert(waiver.reason, limit=_REASON_LIMIT)}"
        )
    return lines


_GROUP_HEADINGS: tuple[tuple[Resolution, str], ...] = (
    (Resolution.BLOCKING, "## Blocking"),
    (Resolution.NEEDS_PERSON, "## Needs a person"),
    (Resolution.ADVISORY, "## Advisory"),
    (Resolution.OK, "## OK"),
)


def _finding_sections(record: RunRecord, records: _Records) -> list[_Section]:
    sections: list[_Section] = []
    for resolution, title in _GROUP_HEADINGS:
        group = [f for f in record.findings if _is_new(f) and _group(f) is resolution]

        def items(group: list[Finding] = group) -> Iterator[list[str]]:
            return (_finding_item(finding, records.of(finding)) for finding in group)

        sections.append(_Section(title + f" ({_literal(len(group))})", len(group), items))
    return sections


# ------------------------------------------------------------------ files


def _file_sections(record: RunRecord, coverage: Sequence[CoverageEntry]) -> list[_Section]:
    """Two lists that are not the same (D-26).

    Not analysed by any SAST tool: the ledger entries with the not-Python note,
    and every file of ``record.files_not_analysed`` that has no entry at all.
    Not scanned for secrets: the entries Gitleaks skipped.
    """
    gitleaks = Scanner.GITLEAKS.value
    sast: list[str] = [entry.file for entry in coverage if NOT_PYTHON_NOTE in entry.note]
    known = {entry.file for entry in coverage}
    sast.extend(path for path in record.files_not_analysed if path not in known)
    secrets = [entry for entry in coverage if gitleaks in entry.skipped_by]

    def sast_items() -> Iterator[list[str]]:
        return ([f"- {inert(path, limit=_PATH_LIMIT)}"] for path in sast)

    def secret_items() -> Iterator[list[str]]:
        return (
            [f"- {inert(entry.file, limit=_PATH_LIMIT)}, note {inert(entry.note)}"]
            for entry in secrets
        )

    return [
        _Section(
            f"## Files not analysed by any SAST tool ({_literal(len(sast))})", len(sast), sast_items
        ),
        _Section(
            f"## Files not scanned for secrets ({_literal(len(secrets))})",
            len(secrets),
            secret_items,
        ),
    ]


_NO_LEDGER = (
    "No entry of the secret-scan ledger was handed to this summary, so files that were "
    "not scanned for secrets are not listed."
)


# ------------------------------------------------------------------ patches


def _patch_item(first_line: str, proposal: PatchProposal) -> list[str]:
    lines = [first_line]
    for target in proposal.target_finding_ids[:_MAX_TARGETS]:
        lines.append(f"  - for finding {inert(target)}")
    diff = proposal.unified_diff.split("\n")
    if diff and not diff[-1]:
        diff.pop()
    for line in diff[:_MAX_PATCH_LINES]:
        lines.append(f"  - {inert(line)}")
    if len(diff) > _MAX_PATCH_LINES:
        lines.append(f"  - and {_literal(len(diff) - _MAX_PATCH_LINES)} more lines")
    return lines


def _patch_section(record: RunRecord) -> _Section:
    """Patches the model wrote, each line of a diff as one code span.

    A record about a secret finding is passed over: nothing but the four
    values of ``_secret_item`` is shown for a secret.
    """
    secret = {f.finding_id for f in record.findings if f.finding_class is FindingClass.SECRET}
    secret |= {subject_id(SubjectKind.FINDING, finding_id) for finding_id in secret}
    patched = [
        d
        for d in record.decisions
        if d.subject.kind is SubjectKind.FINDING
        and d.subject.id not in secret
        and (d.accepted_patch is not None or d.suggested_patch is not None)
    ]

    def items() -> Iterator[list[str]]:
        for decided in patched:
            if decided.accepted_patch is not None:
                first = "- accepted patch, written by the model"
                if decided.patch_release is not None:
                    first += f", release `{_literal(decided.patch_release)}`"
                yield _patch_item(first, decided.accepted_patch)
            elif decided.suggested_patch is not None:
                yield _patch_item(
                    "- unverified suggestion, written by the model, checked by no test",
                    decided.suggested_patch,
                )

    heading = f"## Patches written by the model ({_literal(len(patched))})"
    return _Section(heading, len(patched), items)


# ------------------------------------------------------------------ the whole summary


def render_summary(record: RunRecord, *, coverage: Sequence[CoverageEntry] = ()) -> str:
    """The Check Run summary of one run, from its record and the coverage ledger.

    Order: Why this result; the new findings under Blocking, Needs a person,
    Advisory and OK; how many findings are pre-existing; the files no SAST tool
    analysed and the files not scanned for secrets; the patches the model
    wrote; and, only when the record holds one, the head of the audit ledger.
    A section with nothing in it is left out, except the first.

    The ledger head is the one before this run was added: the run's own chain
    is finished after the run, so the ledger does not hold it yet. Nothing is
    shown in its place when the record has none.

    The result is at most ``SUMMARY_MAX_BYTES`` bytes of UTF-8. A finding with
    its sub-lines, a file or a patch is one item, taken whole or left out. Why
    this result is always whole. Room for every heading, every "and N more"
    line, the count and the ledger line is set aside first; then the sections
    take whole items in order, and a section stops at its first item that no
    longer fits and says how many it left out. Nothing is cut after it has
    been rendered, so no line ends inside a code span.
    """
    records = _Records(record)
    head = _why(record, records)
    old = sum(1 for finding in record.findings if not _is_new(finding))
    files = _file_sections(record, coverage)

    before_files: list[str] = []
    if old:
        before_files = ["", f"Pre-existing findings, not judged in this run: {_literal(old)}"]
    after_files: list[str] = [] if coverage else ["", _NO_LEDGER]
    tail: list[str] = []
    if record.ledger_head is not None:
        tail = ["", f"Audit ledger head before this run was added: {inert(record.ledger_head)}"]

    blocks: list[_Section | list[str]] = [
        *_finding_sections(record, records),
        before_files,
        *files,
        after_files,
        _patch_section(record),
        tail,
    ]
    room = SUMMARY_MAX_BYTES - _cost(head)
    for block in blocks:
        if isinstance(block, _Section):
            if block.count:
                room -= _cost(["", block.heading, _more(block.count)])
        else:
            room -= _cost(block)

    lines = list(head)
    for block in blocks:
        if not isinstance(block, _Section):
            lines.extend(block)
            continue
        if not block.count:
            continue
        lines.extend(["", block.heading])
        taken = 0
        for item in block.items():
            cost = _cost(item)
            if cost > room:
                break
            lines.extend(item)
            room -= cost
            taken += 1
        if taken < block.count:
            lines.append(_more(block.count - taken))
    return "\n".join(lines)
