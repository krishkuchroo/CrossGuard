"""The stages of spec 5.4, each a plain function over contracts.

``REAL_STAGES`` names the implemented stages, which is every stage of
``STAGE_ORDER``: ``create_check_run`` and ``check_eligibility`` (spec 5.2
step 1), ``scan`` (step 2: scanners, coverage ledger, differential),
``manifest_checks`` (step 3: manifest status, protected files, the manifest
comparison, trust anchors, FastAPI route auth), ``triage`` (step 4: path
suppression and the escalation triggers), ``verify`` (step 5: the model call
through the provider the caller passes, with delimited input and a strict
``Verdict`` back), ``corroborate`` (step 6: the grounding check ``c1`` on
every verdict that makes a claim, the reason check ``c2`` on every dismissal
with a checkable reason code, and the stability check ``c3``, two further
model calls, where a verdict would change the gate or, for an evaluation run,
where an option of ``CorroborationOptions`` asks for it), ``request_proof``
(a model call for a proof test for each grounded finding of the model's own),
``propose_patch`` (a model call for a patch for each finding code confirmed),
``verify_patch`` (step 7: the acceptance checks of each proposal by code, and
then the patch sandbox through the port the caller passes), ``gate`` (step 8:
the resolution table, approvals and waivers, and the decision records) and
``conclude_check_run`` (the summary that leads with "Why this result").
``STUB_STAGES`` is empty: no stage is a stub.

``request_proof`` runs before ``propose_patch``: a proof test is asked for
before, and without sight of, any patch (spec 5.1). The three patch stages
call a model or the sandbox only in an eligible run.
"""

from .check_run import conclude_check_run, create_check_run
from .corroborate import corroborate
from .eligibility import check_eligibility
from .gate import gate
from .manifest_checks import manifest_checks
from .patch import propose_patch, request_proof, verify_patch
from .scan import assemble_scan, scan, scan_one
from .triage import triage
from .verify import verify

STAGE_ORDER: tuple[str, ...] = (
    "create_check_run",
    "check_eligibility",
    "scan",
    "manifest_checks",
    "triage",
    "verify",
    "corroborate",
    "request_proof",
    "propose_patch",
    "verify_patch",
    "gate",
    "conclude_check_run",
)

REAL_STAGES: tuple[str, ...] = (
    "create_check_run",
    "check_eligibility",
    "scan",
    "manifest_checks",
    "triage",
    "verify",
    "corroborate",
    "request_proof",
    "propose_patch",
    "verify_patch",
    "gate",
    "conclude_check_run",
)
"""The stages in ``STAGE_ORDER`` that are implemented: all of them."""

STUB_STAGES: tuple[str, ...] = tuple(name for name in STAGE_ORDER if name not in REAL_STAGES)
"""The stages in ``STAGE_ORDER`` that are still stubs, in order. None is."""

__all__ = [
    "REAL_STAGES",
    "STAGE_ORDER",
    "STUB_STAGES",
    "assemble_scan",
    "check_eligibility",
    "conclude_check_run",
    "corroborate",
    "create_check_run",
    "gate",
    "manifest_checks",
    "propose_patch",
    "request_proof",
    "scan",
    "scan_one",
    "triage",
    "verify",
    "verify_patch",
]
