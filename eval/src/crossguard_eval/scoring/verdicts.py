"""What the verifier said about each finding when it was first asked."""

from __future__ import annotations

from crossguard_contracts import Disposition, RunRecord


def first_verdicts(record: RunRecord) -> dict[str, Disposition]:
    """The answer per finding id. A finding without an answer is not in it.

    The first call that was asked about a finding decides, as at the disposition level. A later one
    checks whether the answer is stable, and a verdict on a finding that the call was not given is
    no answer.
    """
    asked: set[str] = set()
    answers: dict[str, Disposition] = {}
    for envelope in record.verdict_envelopes:
        first_asked = set(envelope.given_finding_ids) - asked
        asked |= first_asked
        if envelope.verdict.insufficient_context:
            # The contract reads this as "a person has to look" for every finding of the call.
            answers |= dict.fromkeys(first_asked, Disposition.NEEDS_HUMAN)
            continue
        answers |= {
            verdict.finding_id: verdict.disposition
            for verdict in envelope.verdict.verdicts
            if verdict.finding_id in first_asked
        }
    return answers
