"""Reading the answer of a proof or a patch call: a strict contract object
within this package's caps, or nothing (spec 5.1).

An answer is untrusted text written by a model that read untrusted text. The
two functions here are the only place it is read. Each keeps an answer only
when it is exactly one ``ProofTest`` or ``PatchProposal`` that names the one
finding the call asked about, and returns a new contract object in which code
wrote the finding id and the other fields are the answer's, unchanged. Nothing
of an answer is repaired, cut or completed.

Why an answer was refused is not reported: no text of an answer goes into an
error, a log or a count. What a kept proof or diff says is judged elsewhere
(``proof_rules`` for a proof; the acceptance checks for a diff).
"""

from __future__ import annotations

from typing import Final

from crossguard_contracts import PatchProposal, ProofTest

MAX_ANSWER_BYTES: Final = 200_000
"""A raw answer of more UTF-8 bytes is not read at all. Room for either text
cap below with every character escaped in JSON."""

MAX_PROOF_SOURCE_BYTES: Final = 20_000
"""The most UTF-8 bytes of a proof's ``test_source``."""

MAX_DIFF_BYTES: Final = 20_000
"""The most UTF-8 bytes of a proposal's ``unified_diff``."""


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


def parse_patch(raw: str, finding_id: str) -> PatchProposal | None:
    """The answer as a ``PatchProposal`` for ``finding_id`` alone, or ``None``.

    ``None`` when the text is over ``MAX_ANSWER_BYTES``, is not one strict
    ``PatchProposal``, cannot be written back as JSON, has a ``unified_diff``
    over ``MAX_DIFF_BYTES``, or its ``target_finding_ids`` is anything but the
    one-element list of ``finding_id``. Whether the diff is a diff, and what
    it changes, is not looked at here.

    Anchor: ``finding_id`` is the id of the one finding code put into the
    request. The returned object carries that id as code holds it.
    """
    try:
        if _too_long(raw):
            return None
        answer = PatchProposal.model_validate_json(raw, strict=True)
        answer.model_dump_json()
        if len(answer.unified_diff.encode("utf-8")) > MAX_DIFF_BYTES:
            return None
        if answer.target_finding_ids != [finding_id]:
            return None
        return PatchProposal(target_finding_ids=[finding_id], unified_diff=answer.unified_diff)
    except (ValueError, RecursionError):
        return None
