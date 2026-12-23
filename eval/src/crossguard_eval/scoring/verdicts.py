"""What the verifier said about each finding when it was first asked."""

from __future__ import annotations

from collections.abc import Iterator

from crossguard_contracts import (
    Disposition,
    FindingVerdict,
    ReasonCode,
    RunRecord,
    VerdictEnvelope,
)


def first_verdicts(record: RunRecord) -> dict[str, Disposition]:
    """The answer per finding id. A finding without an answer is not in it.

    The first call that was asked about a finding decides, as at the disposition level. A later one
    checks whether the answer is stable, and a verdict on a finding that the call was not given is
    no answer.
    """
    return {
        # The contract reads a call that lacked context as "a person has to look" for every finding.
        finding_id: Disposition.NEEDS_HUMAN if verdict is None else verdict.disposition
        for finding_id, verdict in _first_answers(record)
    }


def reasons_to_dismiss(record: RunRecord) -> dict[str, ReasonCode]:
    """The reason per finding that was first called a false positive."""
    return {
        finding_id: verdict.reason_code
        for finding_id, verdict in _first_answers(record)
        if verdict is not None
        and verdict.disposition is Disposition.FALSE_POSITIVE
        # The contract asks for one with this disposition.
        and verdict.reason_code is not None
    }


def first_calls(record: RunRecord) -> Iterator[VerdictEnvelope]:
    """The calls without those that ask again, to see whether an answer is stable.

    Such a call is about the findings and the files of an earlier one. Its input can be another
    text, so the digest does not tell. A call about no finding has no answer to ask for again.
    """
    seen: set[tuple[frozenset[str], frozenset[str]]] = set()
    for envelope in record.verdict_envelopes:
        about = (
            frozenset(envelope.given_finding_ids),
            frozenset(material.file for material in envelope.given_material),
        )
        if about not in seen or not envelope.given_finding_ids:
            seen.add(about)
            yield envelope


def _first_answers(record: RunRecord) -> Iterator[tuple[str, FindingVerdict | None]]:
    """The verdict per finding, or None when the call said that it lacked context."""
    asked: set[str] = set()
    for envelope in record.verdict_envelopes:
        first_asked = set(envelope.given_finding_ids) - asked
        asked |= first_asked
        if envelope.verdict.insufficient_context:
            yield from ((finding_id, None) for finding_id in sorted(first_asked))
            continue
        for verdict in envelope.verdict.verdicts:
            if verdict.finding_id in first_asked:
                yield verdict.finding_id, verdict
