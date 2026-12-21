"""The stages of spec 5.4, each a plain function over contracts.

``REAL_STAGES`` names the implemented stages: ``scan`` (spec 5.2 step 2:
scanners, coverage ledger, differential), ``manifest_checks`` (step 3:
manifest status, protected files, the manifest comparison, trust anchors,
FastAPI route auth) and ``triage`` (step 4: path suppression and the
escalation triggers). Every other stage is still a stub behind its final
interface. A stub returns an empty result of the right type,
with two exceptions that keep the skeleton honest: the Check Run stages call
the GitHub port, and the gate treats any finding it has not resolved as
blocking, so a stub can never turn a finding green.

``request_proof`` runs before ``propose_patch``: a proof test is asked for
before, and without sight of, any patch (spec 5.1).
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

REAL_STAGES: tuple[str, ...] = ("scan", "manifest_checks", "triage")
"""The stages in ``STAGE_ORDER`` that are implemented; the rest are stubs."""

STUB_STAGES: tuple[str, ...] = tuple(name for name in STAGE_ORDER if name not in REAL_STAGES)
"""The stages in ``STAGE_ORDER`` that are still stubs, in order."""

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
