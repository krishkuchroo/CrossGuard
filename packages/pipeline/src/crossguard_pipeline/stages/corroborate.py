"""corroborate: how far code can back a verdict (spec 5.2 step 6).

Three checks, each written by code as one line of a verdict's checks.

C1, grounding: every verdict that makes a claim gets one ``c1`` check, which
says whether its citation was found in material that code holds, and a
finding of the model's own becomes a ``Finding`` only when its citation was
found next to the diff.

C2, the reason check: every dismissal with a checkable reason code gets one
``c2`` check from the checker of that code, run at the scanner finding's own
sink in the head file. It runs at every severity, grounded or not, eligible
or not, because it needs no model. The reason ``other`` has no checker and
gets no ``c2``.

C3, stability: a verdict that would change the gate once ``c3`` passed is
asked about twice more, once with the same input and another seed and once
without the author's prose and with a third seed, and gets one ``c3`` check
that says whether both further answers agreed with the first. This is the
only place the stage calls a model. It does so only in a run that is not
known to be ineligible, only for such a verdict, through the verify stage's
own request path (``verifier.call``), and for no more calls than
``corroboration.MAX_STABILITY_CALLS`` in one run. Two options of
``CorroborationOptions``, which only an evaluation driver sets, widen "such
a verdict": ``stability_when_c2_failed`` to a dismissal whose reason check
failed, and ``stability_for_every_dismissal`` to every grounded dismissal.
Both stay inside the cap, come after the verdicts the gate needs ``c3`` for,
and change no gate result. Every further call that
gave a valid verdict is an envelope of the result, in the order of the calls.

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

from ..corroboration import (
    CorroborationOptions,
    Steps,
    reason_step,
    run_corroboration,
    stability_step,
)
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

    A dismissal with a checkable reason code also carries a ``c2`` check, and
    a verdict the stability runs were completed for a ``c3`` check. A check
    that was not run is not written: the gate reads a missing check as not
    run and leaves the finding as it was.

    ``eligibility`` and ``options`` are for the stability runs: with an
    eligibility that is not eligible none is started, and ``options`` holds
    the verify stage's options they use (seed, model id, clock, sleep,
    deadline, the author-text setting of the first call), the cap on calls
    and the evaluation's two switches: ``stability_when_c2_failed``, which
    also asks about a dismissal whose reason check failed, and
    ``stability_for_every_dismissal``, which also asks about every grounded
    dismissal at every severity. Neither changes a gate result, and the
    verdicts the gate needs ``c3`` for are asked about first. With neither
    eligibility nor options given the runs are made with the defaults of
    both, through ``llm``.

    Anchors. C1: the findings are the ones triage holds, written by the scan;
    what a call was given is what code recorded on its envelope when it built
    the request; the head lines are read by code from the checkout, without
    following a symlink and within the default branch manifest's size cap;
    which lines changed is computed by code from the merge base and the head.
    C2: the scanner finding's tool, rule id, CWE and lines, the sink table of
    this package, and for the sanitizer the default branch's manifest and
    tree. C3: checks code wrote, the finding's severity and the default
    branch's manifest decide which verdicts are asked about again; the input
    of a further run is rebuilt by code and matched to the digest recorded for
    the first call. The pull request and the model choose what a verdict
    claims and none of what it is compared with.
    """
    steps = Steps(reason=reason_step, stability=stability_step)
    return run_corroboration(
        ctx, triaged, verified, llm, eligibility=eligibility, options=options, steps=steps
    )
