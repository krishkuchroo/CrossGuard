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
is built from any of them. The path and the source of a proof test are text a
model wrote and reach the output through ``inert`` like a patch line.

Not shown at all: the rationale and the quotes of the verdict envelopes and the
quote of a record's evidence. A quote can repeat a key that a scanner flagged
on the same line.
"""

from __future__ import annotations

import html
from collections import Counter
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
from types import MappingProxyType

from crossguard_contracts import (
    CorroborationCheck,
    DecisionRecord,
    Finding,
    FindingClass,
    FindingSource,
    GateMode,
    Novelty,
    PatchProposal,
    ProofTest,
    Resolution,
    ReviewCommandKind,
    RunRecord,
    Severity,
    SubjectKind,
)

from .gating import subject_id
from .gating.commands import IgnoredReason
from .gating.records import IGNORED_COMMAND
from .gating.table import OPINION_FALSE_POSITIVE, Row
from .patch_acceptance.outcome import PatchDetail
from .scanning.ledger import NOT_PYTHON_NOTE
from .scanning.model import Scanner
from .types import CoverageEntry, NotSent, NotSentReason, PatchVerification
from .unseen import code_point, is_unseen

SUMMARY_MAX_BYTES = 28_000
"""The most UTF-8 bytes ``render_summary`` returns.

GitHub refuses a Check Run summary of more than 65,535 characters. This is
less than half of that because the advisory Action escapes this text a second
time and does not cut it: its escaping can double every character and adds two
blanks to each line, at most 2.25 times for the shortest line written here, and
it puts its own notice in front.
"""

CUT_MARK = " [cut]"
EMPTY = "(empty)"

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
    """``text`` cut to ``limit`` characters, with the number of every character
    nobody sees (``unseen.is_unseen``) in its place, such as ``{U+202E}``. Line
    ends and tabs are among them.

    For text printed to a terminal. It escapes no HTML and no Markdown, so it
    is never used for the summary. The cut is made first, so a very long text
    costs nothing.
    """
    kept = text[:limit]
    shown = "".join(code_point(c) if is_unseen(c) else c for c in kept)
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
    severities: tuple[Severity, ...] = ()
    """Of findings: the severity of each item, in the order of the items."""
    scanned: tuple[bool, ...] = ()
    """Of findings: whether a scanner reported the item, in the same order."""


def _more(section: _Section, taken: int) -> str:
    """How many items were left out, and for findings the highest severity
    among them and how many a scanner reported, so that a cut never hides that
    something grave is there, nor a flood of the model's own what a tool found."""
    text = f"- and {_literal(section.count - taken)} more"
    left = section.severities[taken:]
    if left:
        text += f", the highest severity among them `{_literal(min(left, key=_rank))}`"
        text += f", reported by a scanner: {_literal(sum(section.scanned[taken:]))}"
    return text


_SEVERITY_ORDER = (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW)


def _rank(severity: Severity) -> int:
    return _SEVERITY_ORDER.index(severity)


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
        lines.extend(_run_command_lines(records.run))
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


def _command_lines(record: DecisionRecord, instead: str) -> list[str]:
    """A line for each kind of command that did not count and each reason, with
    how many there were and what to write instead. ``instead`` says that for a
    command of the wrong kind, and is one of the constants below.

    The gate wrote the lines this reads (``gating.records.ignored_command_checks``).
    A line whose name is not one of its words is not shown. No text of a comment
    is on a record, so none is here.
    """
    lines: list[str] = []
    for check in record.checks:
        name, _, rest = check.name.partition(".")
        kind, _, reason = rest.partition(".")
        if name != IGNORED_COMMAND or kind not in _COMMANDS or not check.detail.isdigit():
            continue
        words = instead if reason == _WRONG else _COMMAND_REASONS.get(reason)
        if words is None:
            continue
        lines.append(
            f"  - commands that did not count, `{_literal(_COMMANDS[kind])}`: "
            f"{_literal(int(check.detail))}, because " + words
        )
    return lines


_COMMANDS: Mapping[str, ReviewCommandKind] = {kind.value: kind for kind in ReviewCommandKind}
_WRONG = IgnoredReason.WRONG_RESOLUTION.value
_WRITE_WAIVE = (
    "this finding blocks. An approver can write `/crossguard waive` with its id and a reason"
)
_WRITE_APPROVE = (
    "this finding needs a person. An approver can write `/crossguard approve` with its id and a "
    "reason"
)
_NOTHING_TO_WRITE = "this finding waits for no command, so there is nothing to write"
_SECRET_STAYS = (
    "a secret is never approved or waived. Take the value out of the pull request and replace it"
)
_NOT_JUDGED = "the finding is not new, or two findings have the id. No command counts then"
_COMMAND_REASONS: Mapping[str, str] = {
    IgnoredReason.NOT_AN_APPROVER.value: (
        "not written by an approver. An approver writes `/crossguard waive` where a finding "
        "blocks, `/crossguard approve` where it needs a person, and nothing for a secret"
    ),
    IgnoredReason.SUPERSEDED.value: "an earlier command for this finding counts",
    IgnoredReason.SECRET_NOT_WAIVABLE.value: _SECRET_STAYS,
    IgnoredReason.UNKNOWN_FINDING.value: (
        "it names no finding of this run. Copy the id of the finding from this summary"
    ),
}
"""What the summary says about each reason a command did not count. Constants."""


def _run_command_lines(run: DecisionRecord) -> list[str]:
    """The commands the gate noted for the run and not for one finding."""
    lines = _command_lines(run, _NOT_JUDGED)
    return ["- Commands that belong to no one finding:", *lines] if lines else []


_RUN_COMMANDS_BYTES = 1_050
"""Set aside for ``_run_command_lines`` in every summary, whether there are any or
not. Anyone can write such a comment, so none of them may cost a finding its place."""


def _instead(finding: Finding) -> str:
    """What to write in place of a command of the wrong kind."""
    if finding.finding_class is FindingClass.SECRET:
        return _SECRET_STAYS
    match _group(finding):
        case Resolution.BLOCKING:
            return _WRITE_WAIVE
        case Resolution.NEEDS_PERSON:
            return _WRITE_APPROVE
        case _:
            return _NOTHING_TO_WRITE


def _secret_item(finding: Finding) -> list[str]:
    """File, line, rule id and the first 12 characters of the fingerprint. Nothing else is read.

    The matched text is in no ``Finding``. The record, its checks and any patch
    are left out here on purpose, but for the commands that did not count.
    """
    line = "line unknown" if finding.lines is None else f"line {_literal(finding.lines.start)}"
    return [
        f"- secret finding: file {inert(finding.file or '', limit=_PATH_LIMIT)}, "
        + line
        + f", rule {inert(finding.rule_id)}, fingerprint starts {inert(finding.fingerprint[:12])}"
    ]


def _check_lines(decided: DecisionRecord) -> list[str]:
    lines: list[str] = []
    checks = [c for c in decided.checks if not c.name.startswith(IGNORED_COMMAND)]
    for check in checks[:_MAX_CHECKS]:
        text = f"  - check {inert(check.name)}: " + ("passed" if check.passed else "not passed")
        if check.detail:
            text += f" ({inert(check.detail)})"
        lines.append(text)
    if len(checks) > _MAX_CHECKS:
        lines.append(f"  - and {_literal(len(checks) - _MAX_CHECKS)} more checks")
    return lines


def _is_called_false(decided: DecisionRecord) -> bool:
    """Whether the table left the finding to a person for what a model answered,
    also after a command resolved it: the gate then keeps the row as a check."""
    row = Row.SAST_HIGH_CALLED_FALSE.value
    return decided.rule_id == row or any(check.name == row for check in decided.checks)


def _called_false_lines(finding: Finding, decided: DecisionRecord) -> list[str]:
    """The first lines of a finding a model called false and code could not
    confirm: the scanner's severity before anything else, and the model's reason
    as a claim. The reason is an enum value the gate wrote on the record; no text
    of a model is shown."""
    claims = [c.detail for c in decided.checks if c.name == OPINION_FALSE_POSITIVE]
    reason = claims[0] if claims else ""
    return [
        f"- severity `{_literal(finding.severity)}` by the scanner {inert(finding.tool)}, "
        f"row {inert(decided.rule_id)}, id {inert(finding.finding_id)}",
        f"  - not confirmed by code: a model claims that this is a false positive, "
        f"reason {inert(reason)}",
        "  - three answers of one model said the same, which is no proof that the code is safe",
    ]


def _finding_item(finding: Finding, decided: DecisionRecord | None) -> list[str]:
    commands = [] if decided is None else _command_lines(decided, _instead(finding))
    if finding.finding_class is FindingClass.SECRET:
        return [*_secret_item(finding), *commands]
    if decided is None:
        lines = [f"- no decision record, id {inert(finding.finding_id)}"]
    elif _is_called_false(decided):
        lines = _called_false_lines(finding, decided)
    else:
        lines = [f"- row {inert(decided.rule_id)}, id {inert(finding.finding_id)}"]
    lines.append(_place(finding))
    lines.append(
        f"  - rule {inert(finding.rule_id)}, tool {inert(finding.tool)}, "
        f"severity `{_literal(finding.severity)}`"
    )
    if decided is None:
        return lines
    lines.extend(commands)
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
        group.sort(key=lambda finding: _rank(finding.severity))

        def items(group: list[Finding] = group) -> Iterator[list[str]]:
            return (_finding_item(finding, records.of(finding)) for finding in group)

        heading = title + f" ({_literal(len(group))})"
        severities = tuple(finding.severity for finding in group)
        scanned = tuple(finding.source is FindingSource.SCANNER for finding in group)
        sections.append(_Section(heading, len(group), items, severities, scanned))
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


def _not_sent_section(not_sent: Sequence[NotSent], reason: NotSentReason, heading: str) -> _Section:
    """The files ``not_sent`` lists for ``reason``, each once. ``heading`` is
    one of the constants below."""
    files = list(dict.fromkeys(entry.file or "" for entry in not_sent if entry.reason is reason))

    def items() -> Iterator[list[str]]:
        return ([f"- {inert(path, limit=_PATH_LIMIT)}"] for path in files)

    return _Section(heading + f" ({_literal(len(files))})", len(files), items)


_NOT_SENT_HEADINGS = (
    (
        NotSentReason.REMOVED_LINES,
        "## Removed lines a model was not shown in full, by file",
    ),
    (
        NotSentReason.CLAIM_WITHOUT_LINES,
        "## Files with no lines left that a dropped finding of the model is about",
    ),
)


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


WHY_SUGGESTED: Mapping[str, str] = MappingProxyType(
    {
        PatchDetail.CHANGES_A_GUARD.value: "  - why: it changes something that decides who gets "
        "where, such as a check, a decorator or a return. Read the removed lines first",
        PatchDetail.CHANGES_THE_QUERY.value: "  - why: code cannot tell that the query stays the "
        "same but for its bound values",
        PatchDetail.ADDS_UNLISTED_CALL.value: "  - why: it adds a call that is not on the list "
        "of harmless ones",
        PatchDetail.CHANGES_OTHER_CODE.value: "  - why: it changes more than the reported line "
        "needs",
        PatchDetail.CHANGES_A_COMMENT.value: "  - why: it removes a comment, or changes one that a "
        "tool reads",
        PatchDetail.TOO_MUCH_TO_COMPARE.value: "  - why: the file is too large for code to compare "
        "what the patch changed. Read all of it",
        PatchDetail.REPORTED_IN_SAFE_FORM.value: "  - why: a scanner reports the repaired call "
        "as well, under a rule for calls without a shell, so the next review names it again",
        PatchDetail.NO_CHECK_AVAILABLE.value: "  - why: code has no check for this kind of finding",
        PatchDetail.EXCLUDED_FORM.value: "  - why: the reported call never runs any more, or is "
        "given fixed text",
        PatchDetail.ROUTE_GONE.value: "  - why: the route is not registered as before",
    }
)
"""Why a patch is only a suggestion, by the detail of the check that said so."""


def _why_suggested(proposal: PatchProposal, patches: Sequence[PatchVerification]) -> list[str]:
    """One line for each check that kept ``proposal`` from being accepted, a
    changed guard first. The words are the table's; nothing of a check is
    repeated."""
    found = [
        check.detail
        for patch in patches
        if patch.unverified_suggestion and patch.proposal == proposal
        for check in patch.checks
        if check.passed is not True
    ]
    return [line for word, line in WHY_SUGGESTED.items() if word in found]


def _patch_section(record: RunRecord, patches: Sequence[PatchVerification]) -> _Section:
    """Patches the model wrote, each line of a diff as one code span. With a
    suggestion stands why it is one, read from ``patches``, the results of the
    patch stage.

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
                first, *rest = _patch_item(
                    "- unverified suggestion, written by the model, checked by no test",
                    decided.suggested_patch,
                )
                yield [first, *_why_suggested(decided.suggested_patch, patches), *rest]

    heading = f"## Patches written by the model ({_literal(len(patched))})"
    return _Section(heading, len(patched), items)


# ------------------------------------------------------------------ proofs

_PROOF_LABEL = (
    "- test written by the model: the patch sandbox saw it fail on the head and pass on the "
    "patched tree. That shows that what the test states changed between the two, "
    "not that it is the right thing to state"
)
_C4 = CorroborationCheck.C4_SANDBOX_PROOF.value


def _proof_item(proof: ProofTest) -> list[str]:
    lines = [
        _PROOF_LABEL,
        f"  - for finding {inert(proof.target_finding_id)}",
        f"  - test file {inert(proof.test_file, limit=_PATH_LIMIT)}",
    ]
    source = proof.test_source.split("\n")
    if source and not source[-1]:
        source.pop()
    for line in source[:_MAX_PATCH_LINES]:
        lines.append(f"  - {inert(line)}")
    if len(source) > _MAX_PATCH_LINES:
        lines.append(f"  - and {_literal(len(source) - _MAX_PATCH_LINES)} more lines")
    return lines


def _proof_section(
    record: RunRecord, records: _Records, proofs: Sequence[PatchVerification]
) -> _Section:
    """The proof tests the gate counted, each line of a source as one code span.

    Shown is the proof of a verification whose ``proof_holds`` is true, for a
    new finding of the record that is not a secret finding and whose decision
    record carries a passed ``c4``: that is the proof the gate counted. One
    item for each finding, the first such verification in input order. A
    proof that does not hold, and one for a finding the record does not hold
    as new, is not shown.

    Anchor: which proof is shown is decided by ``proof_holds``, which the
    patch stage wrote, by the findings of the record and by the ``c4`` check
    the gate wrote; nothing in a proof's text selects it.
    """
    new = {f.finding_id: f for f in record.findings if _is_new(f)}
    shown: dict[str, ProofTest] = {}
    for patch in proofs:
        proof = patch.proof
        if proof is None or patch.proof_holds is not True:
            continue
        finding = new.get(proof.target_finding_id)
        if finding is None or finding.finding_class is FindingClass.SECRET:
            continue
        decided = records.of(finding)
        if decided is None or not any(c.name == _C4 and c.passed is True for c in decided.checks):
            continue
        shown.setdefault(proof.target_finding_id, proof)

    def items() -> Iterator[list[str]]:
        return (_proof_item(proof) for proof in shown.values())

    heading = f"## Tests written by the model ({_literal(len(shown))})"
    return _Section(heading, len(shown), items)


# ------------------------------------------------------------------ the whole summary


def render_summary(
    record: RunRecord,
    *,
    coverage: Sequence[CoverageEntry] = (),
    proofs: Sequence[PatchVerification] = (),
    not_sent: Sequence[NotSent] = (),
) -> str:
    """The Check Run summary of one run, from its record, the coverage ledger
    and the run's patch verifications.

    Order: Why this result; the new findings under Blocking, Needs a person,
    Advisory and OK; how many findings are pre-existing; the files no SAST tool
    analysed and the files not scanned for secrets; the patches the model
    wrote; the proof tests the model wrote that the gate counted; and, only
    when the record holds one, the head of the audit ledger. A section with
    nothing in it is left out, except the first.

    ``proofs`` are the results of the patch stage. The record has no field
    for a proof test, so a driver hands them over beside it, as it does the
    coverage ledger; ``_proof_section`` says which of them are shown. They also
    say why a suggested patch is only that. Without them the summary is the
    one of the record alone.

    ``not_sent`` is what the verify stage did not show a model. The record has
    no field for it either. Of it the summary names the files of which not
    every removed line was shown, and those a dropped finding of the model's
    own is about because they have no lines any more.

    The ledger head is the one before this run was added: the run's own chain
    is finished after the run, so the ledger does not hold it yet. Nothing is
    shown in its place when the record has none.

    The result is at most ``SUMMARY_MAX_BYTES`` bytes of UTF-8. A finding with
    its sub-lines, a file, a patch or a proof test is one item, taken whole or
    left out. Why this result is always whole. Room for every heading, every
    "and N more" line, the count and the ledger line is set aside first; then
    the sections take whole items in order, and a section stops at its first
    item that no longer fits and says how many it left out. Findings go by
    severity, the highest first, and the line about those left out names the
    highest among them and how many of them a scanner reported. Nothing is cut
    after it has been rendered, so no line ends inside a code span.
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
        *(_not_sent_section(not_sent, *names) for names in _NOT_SENT_HEADINGS),
        _patch_section(record, proofs),
        _proof_section(record, records, proofs),
        tail,
    ]
    written = [] if records.run is None else _run_command_lines(records.run)
    room = SUMMARY_MAX_BYTES - _cost(head) + _cost(written) - _RUN_COMMANDS_BYTES
    for block in blocks:
        if isinstance(block, _Section):
            if block.count:
                # The word for a severity may be longer once some items are taken.
                room -= _cost(["", block.heading, _more(block, 0)]) + len(Severity.CRITICAL.value)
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
            lines.append(_more(block, taken))
    return "\n".join(lines)
