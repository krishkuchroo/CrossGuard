"""Reading a model's answer: a strict ``Verdict`` or nothing, then checks that
can only discard (spec 5.1, 5.2 step 5).

A model's output is untrusted text written by a model that read untrusted
text. ``parse_verdict`` is the only place it is read. What the functions here
go by afterwards: the ids of the findings and the paths of the files that
code put into the request, a finding id, the file a net-new finding cites,
and one flag. The free text of an answer (``rationale``, ``evidence_quote``
and the other citation fields) decides nothing here. The one thing done with
such a text is to measure its length in ``within_caps``.

Nothing here can add a finding id, turn a verdict into a dismissal or mark
anything as resolved. A check either keeps what the model said, removes it, or
replaces it with ``needs_human``.
"""

from __future__ import annotations

from collections.abc import Collection, Iterable
from dataclasses import dataclass
from typing import Final

from crossguard_contracts import Disposition, FindingVerdict, NetNewFinding, Verdict

MAX_OUTPUT_BYTES: Final = 1_000_000
"""An output of more UTF-8 bytes is not read at all."""

MAX_VERDICTS: Final = 1_000
MAX_NET_NEW_FINDINGS: Final = 50
MAX_EVIDENCE_QUOTE_CHARS: Final = 2_000
MAX_CITED_SYMBOL_CHARS: Final = 512
MAX_CITED_FILE_CHARS: Final = 1_024
MAX_MANIFEST_RULE_CHARS: Final = 256
"""Caps of this package on one answer, beyond what the contract checks. An
answer over one of the first three is not a valid answer, however well it is
formed. The quote of a finding of the model's own is cut at its cap
(``cut_quotes``). A verdict or finding with any other text over a cap is asked
for again, and dropped by itself and counted when it comes back so
(``Settled.over_cap``): one long name does not cost the other entries, and no
entry disappears without a trace. A request that asks about more than
``MAX_VERDICTS`` findings can therefore get no valid answer, and all of its
findings end as ``needs_human``."""


def _length(text: str | None) -> int:
    return 0 if text is None else len(text)


def within_caps(claim: FindingVerdict | NetNewFinding) -> bool:
    """Whether the text lengths of one verdict or finding are within the caps.

    The only function that touches the free text of an answer, and only to
    hand it to ``_length``. No text is compared, searched or returned.
    """
    return (
        _length(claim.evidence_quote) <= MAX_EVIDENCE_QUOTE_CHARS
        and _length(claim.cited_symbol) <= MAX_CITED_SYMBOL_CHARS
        and _length(claim.cited_file) <= MAX_CITED_FILE_CHARS
        and _length(claim.manifest_rule) <= MAX_MANIFEST_RULE_CHARS
    )


def cut_quotes(verdict: Verdict) -> Verdict:
    """``verdict`` with the quote of every finding of the model's own cut at
    ``MAX_EVIDENCE_QUOTE_CHARS``.

    The start of a true quote is a true quote, and grounding compares it like
    any other. Only for such a finding, which can only add one: a verdict that
    dismisses must be true in the whole of what it quotes.
    """
    findings = [
        finding.model_copy(
            update={"evidence_quote": finding.evidence_quote[:MAX_EVIDENCE_QUOTE_CHARS]}
        )
        for finding in verdict.net_new_findings
    ]
    return verdict.model_copy(update={"net_new_findings": findings})


def over_caps(verdict: Verdict) -> int:
    """How many entries of an answer hold a text over a cap."""
    return sum(not within_caps(v) for v in (*verdict.verdicts, *verdict.net_new_findings))


def parse_verdict(raw: str) -> Verdict | None:
    """The answer as a ``Verdict``, or ``None`` when it is not exactly one.

    The text is validated as JSON in strict mode: no coercion, no unknown
    field, nothing but white space after the document. It is also ``None``
    when it is over ``MAX_OUTPUT_BYTES``, holds more than ``MAX_VERDICTS``
    verdicts or ``MAX_NET_NEW_FINDINGS`` findings, or cannot be written back
    as JSON. The reason is not reported: nothing of the output goes into an
    error or a log. The quotes of what comes back are cut (``cut_quotes``).
    """
    if len(raw) > MAX_OUTPUT_BYTES:
        return None
    try:
        if len(raw.encode("utf-8")) > MAX_OUTPUT_BYTES:
            return None
        verdict = Verdict.model_validate_json(raw, strict=True)
        verdict.model_dump_json()
    except (ValueError, RecursionError):
        return None
    if len(verdict.verdicts) > MAX_VERDICTS:
        return None
    if len(verdict.net_new_findings) > MAX_NET_NEW_FINDINGS:
        return None
    return cut_quotes(verdict)


@dataclass(frozen=True)
class Settled:
    """The verdict to store for one request, and what was dropped from the answer."""

    verdict: Verdict
    dropped_verdicts: int
    dropped_net_new: int
    over_cap: int = 0
    """Of the dropped entries of both kinds, those with a text over a cap."""
    without_lines: tuple[str, ...] = ()
    """The files without a line to cite that a dropped net-new finding is about, sorted."""


def _needs_human(finding_id: str) -> FindingVerdict:
    return FindingVerdict(finding_id=finding_id, disposition=Disposition.NEEDS_HUMAN)


def settle(
    verdict: Verdict,
    given_ids: Iterable[str],
    given_files: Collection[str],
    *,
    without_lines: Collection[str] = (),
) -> Settled:
    """Reduce a validated answer to what its request can stand for.

    Anchor: ``given_ids`` and ``given_files`` are the finding ids and the file
    paths that code put into the request; neither the pull request nor the
    model can add to them. A verdict for an id that was not given is dropped
    and counted. A net-new finding that cites a file the request did not hold
    is dropped and counted; when it is one of ``without_lines``, the files the
    request named and gave no line of the head of, the file is told as well,
    in the string code put into the request. So is either dropped when a text of it is over a cap
    (``within_caps``). A given finding without a verdict gets
    ``needs_human``, and so does every given finding when the answer says
    ``insufficient_context``.

    The stored verdict lists the given findings in given order, each once. It
    is built from new contract objects and from the model's own verdicts,
    unchanged; it never raises on a validated ``Verdict``.
    """
    given = list(dict.fromkeys(given_ids))
    ids = set(given)
    answered = {v.finding_id: v for v in verdict.verdicts if v.finding_id in ids and within_caps(v)}
    kept: list[FindingVerdict] = []
    for finding_id in given:
        own = None if verdict.insufficient_context else answered.get(finding_id)
        kept.append(own if own is not None else _needs_human(finding_id))
    net_new = [
        n for n in verdict.net_new_findings if n.cited_file in given_files and within_caps(n)
    ]
    cited = {n.cited_file for n in verdict.net_new_findings}
    return Settled(
        verdict=Verdict(
            verdicts=kept,
            net_new_findings=net_new,
            insufficient_context=verdict.insufficient_context,
        ),
        dropped_verdicts=len(verdict.verdicts) - len(answered),
        dropped_net_new=len(verdict.net_new_findings) - len(net_new),
        over_cap=over_caps(verdict),
        without_lines=tuple(sorted(path for path in without_lines if path in cited)),
    )


def needs_human_for(given_ids: Iterable[str]) -> Verdict:
    """The verdict code writes for a request that never got a valid answer:
    ``needs_human`` for every given finding, and no finding of the model's own."""
    return Verdict(verdicts=[_needs_human(i) for i in dict.fromkeys(given_ids)])
