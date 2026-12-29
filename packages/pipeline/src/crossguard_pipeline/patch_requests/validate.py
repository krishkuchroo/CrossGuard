"""Reading the answer of a proof or a patch call: a strict object within this
package's caps, or nothing (spec 5.1).

An answer is untrusted text written by a model that read untrusted text. The
two functions here are the only place it is read. Each keeps an answer only
when it is exactly one object of its schema that names the one finding the
call asked about, and returns a new contract object in which code wrote the
finding id. Nothing of an answer is repaired, cut or completed.

A proof is a ``ProofTest``, whose other fields are the answer's, unchanged. A
patch is a ``PatchAnswer``: line numbers and new lines, from which
``edits.build_diff`` makes the diff of the ``PatchProposal``.

No text of an answer goes into an error, a log or a count. Why a patch answer
was refused is told as one word of a closed list (``AnswerRefusal``). What a
kept proof or diff says is judged elsewhere (``proof_rules`` for a proof; the
acceptance checks for a diff).
"""

from __future__ import annotations

from typing import Final

from crossguard_contracts import PatchProposal, ProofTest

from .edits import AnswerRefusal, HeadFile, PatchAnswer, build_diff

MAX_ANSWER_BYTES: Final = 200_000
"""A raw answer of more UTF-8 bytes is not read at all. Room for either text
cap below with every character escaped in JSON."""

MAX_PROOF_SOURCE_BYTES: Final = 20_000
"""The most UTF-8 bytes of a proof's ``test_source``."""

MAX_DIFF_BYTES: Final = 20_000
"""The most UTF-8 bytes of the diff built for a proposal."""


def _too_long(raw: str) -> bool:
    return len(raw) > MAX_ANSWER_BYTES or len(raw.encode("utf-8")) > MAX_ANSWER_BYTES


def parse_proof(raw: str, finding_id: str) -> ProofTest | None:
    """The answer as a ``ProofTest`` for ``finding_id``, or ``None``.

    ``None`` when the text is over ``MAX_ANSWER_BYTES``, is not one strict
    ``ProofTest`` (no coercion, no unknown field, nothing after the document),
    cannot be written back as JSON, has a ``test_source`` over
    ``MAX_PROOF_SOURCE_BYTES``, or names a finding other than ``finding_id``.
    The path's length and shape are the contract's.

    Anchor: ``finding_id`` is the id of the one finding code put into the
    request. The returned object carries that id as code holds it.
    """
    try:
        if _too_long(raw):
            return None
        answer = ProofTest.model_validate_json(raw, strict=True)
        answer.model_dump_json()
        if len(answer.test_source.encode("utf-8")) > MAX_PROOF_SOURCE_BYTES:
            return None
        if answer.target_finding_id != finding_id:
            return None
        return ProofTest(
            target_finding_id=finding_id,
            test_file=answer.test_file,
            test_source=answer.test_source,
        )
    except (ValueError, RecursionError):
        return None


def parse_patch(raw: str, finding_id: str, head: HeadFile) -> PatchProposal | AnswerRefusal:
    """A ``PatchProposal`` for ``finding_id`` alone, whose diff code built from
    the answer, or the word that says why there is none.

    Refused: a text over ``MAX_ANSWER_BYTES``; one that is not one strict
    ``PatchAnswer`` (no coercion, no unknown field, nothing after the
    document); another finding than ``finding_id``; what ``build_diff``
    refuses; and a built diff over ``MAX_DIFF_BYTES``. What the diff changes
    is judged by the acceptance checks and not here.

    Anchors: ``finding_id`` is the id of the one finding code put into the
    request, and ``head`` the file code read and showed. The returned object
    carries both as code holds them.
    """
    try:
        if _too_long(raw):
            return AnswerRefusal.TOO_LARGE
        answer = PatchAnswer.model_validate_json(raw, strict=True)
        if answer.finding_id != finding_id:
            return AnswerRefusal.OTHER_FINDING
        diff = build_diff(head, answer.edits)
        if isinstance(diff, AnswerRefusal):
            return diff
        if len(diff.encode("utf-8")) > MAX_DIFF_BYTES:
            return AnswerRefusal.TOO_LARGE
        return PatchProposal(target_finding_ids=[finding_id], unified_diff=diff)
    except (ValueError, RecursionError):
        return AnswerRefusal.NOT_THE_SCHEMA
