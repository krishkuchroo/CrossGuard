"""The stages of spec 5.4, each a plain function over contracts.

Every stage here is a stub behind its final interface. A stub returns an empty
result of the right type, with two exceptions that keep the skeleton honest:
the Check Run stages call the GitHub port, and the gate treats any finding it
has not resolved as blocking, so a stub can never turn a finding green.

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

__all__ = [
    "STAGE_ORDER",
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
