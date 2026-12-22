"""corroborate: how far code can back a verdict (spec 5.2 step 6).

What the stage does now is C1, grounding: every verdict that makes a claim
gets one ``c1`` check, which says whether its citation was found in material
that code holds, and a finding of the model's own becomes a ``Finding`` only
when its citation was found next to the diff. The reason check (C2) and the
stability runs (C3) are two steps of ``corroboration.run`` that do nothing
yet; the next change fills them in, and until then the stage calls no model.

What the stage reads of a model's output: a verdict's ``finding_id``,
``disposition`` and ``reason_code``, and a citation, the latter only to
compare it with the envelope's record of what the call was given, with the
finding the run holds and with the lines of the head commit. A comparison can
only fail a check. Of a finding of the model's own, the CWE's number, the
cited lines as numbers and a rule id that equals one of the default branch
manifest's are taken over; its id, severity and every other field are written
by code. A model's prose is read by nothing here, and no text of a model goes
into a check's detail, an id, a log or an exception.
"""

from __future__ import annotations

from crossguard_contracts import Eligibility

from ..corroboration import CorroborationOptions, Steps, run_corroboration
from ..ports import LLMProvider
from ..types import CorroborationResult, ReviewContext, TriageResult, VerifyResult


def corroborate(
    ctx: ReviewContext,
    triaged: TriageResult,
    verified: VerifyResult,
    llm: LLMProvider,
    *,
    eligibility: Eligibility | None = None,
    options: CorroborationOptions | None = None,
) -> CorroborationResult:
    """Write the checks that back each verdict of ``verified``, or do not.

    Every verdict for a finding its call was given comes back as one
    ``CorroboratedVerdict`` with the verdict unchanged. A verdict whose ``c1``
    failed is kept with that check and counted in ``dropped_ungrounded``; the
    gate then leaves its finding open. ``needs_human`` gets no check. A
    grounded finding of the model's own comes back as one
    ``CorroboratedNetNew``; one that is not grounded is counted and dropped.

    ``eligibility`` and ``options`` are for the stability runs: with an
    eligibility that is not eligible none is started. With neither given, the
    call is the one every earlier driver makes.

    Anchors: the findings are the ones triage holds, written by the scan; what
    a call was given is what code recorded on its envelope when it built the
    request; the head lines are read by code from the checkout, without
    following a symlink and within the default branch manifest's size cap;
    which lines changed is computed by code from the merge base and the head.
    The pull request and the model choose what a verdict claims and none of
    what it is compared with.
    """
    return run_corroboration(
        ctx, triaged, verified, llm, eligibility=eligibility, options=options, steps=Steps()
    )
