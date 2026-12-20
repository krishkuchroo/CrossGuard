"""check_eligibility: may the model and patch-sandbox stages run for this pull request?"""

from __future__ import annotations

from crossguard_contracts import Eligibility, IneligibleReason

from ..ports import GitHubPort
from ..types import ReviewContext


def check_eligibility(ctx: ReviewContext, github: GitHubPort) -> Eligibility:
    """Stub: reads the facts and answers "not eligible", the fail-closed default.

    Final behaviour (spec 5.2 step 1): eligible only when installation,
    repository and author ids are allowlisted, head repo equals base repo, and
    no other collaborator has write access.
    """
    github.eligibility_facts(ctx.pr)
    return Eligibility(eligible=False, reasons=[IneligibleReason.NOT_EVALUATED])
