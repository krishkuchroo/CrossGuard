"""check_eligibility: may the model and patch-sandbox stages run for this pull request?"""

from __future__ import annotations

from collections.abc import Set
from typing import cast

from crossguard_contracts import Eligibility, IneligibleReason

from ..ports import EligibilityFacts, GitHubPort
from ..types import ReviewContext, ServiceAllowlist


def _id(value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError("expected a numeric id")
    return value


def _ids(value: object) -> frozenset[int]:
    if not isinstance(value, set | frozenset):
        raise TypeError("expected a set of numeric ids")
    return frozenset(_id(item) for item in cast("Set[object]", value))


def _failed_conditions(
    facts: EligibilityFacts, allowlist: ServiceAllowlist
) -> list[IneligibleReason]:
    """The reasons of the conditions that do not hold, in enum order.

    Raises when a fact is missing or has the wrong type. Every fact is read and
    checked before any condition is judged.
    """
    installation = None if facts.installation_id is None else _id(facts.installation_id)
    repository, author = _id(facts.repository_id), _id(facts.author_id)
    head, base = _id(facts.head_repo_id), _id(facts.base_repo_id)
    collaborators = _ids(facts.write_collaborator_ids)

    reasons: list[IneligibleReason] = []
    if installation is None or installation not in allowlist.installation_ids:
        reasons.append(IneligibleReason.INSTALLATION_NOT_ALLOWLISTED)
    if repository not in allowlist.repository_ids:
        reasons.append(IneligibleReason.REPOSITORY_NOT_ALLOWLISTED)
    if author not in allowlist.user_ids:
        reasons.append(IneligibleReason.AUTHOR_NOT_ALLOWLISTED)
    if head != base:
        reasons.append(IneligibleReason.HEAD_REPO_DIFFERS)
    if collaborators - {author}:
        reasons.append(IneligibleReason.OTHER_WRITE_COLLABORATOR)
    return reasons


def check_eligibility(ctx: ReviewContext, github: GitHubPort) -> Eligibility:
    """Eligible only when all five conditions of spec 5.2 step 1 hold.

    The installation, the repository and the author are on the service's
    allowlist, the head repository is the base repository, and nobody but the
    author has write access.

    Anchors: the facts come from the GitHub API through the port and are read
    inside this run, and ``ctx.allowlist`` is the service's own configuration.
    The pull request can change neither. Its ``security-review`` label is not
    read: it can add an analysis, never a permission.

    An exception of the port is not an answer, so it is not turned into one: it
    goes to the driver, which owns retries and ends a run it gives up on as a
    failure. Facts that arrive but cannot be used, because one is missing or
    has the wrong type, are ``not_evaluated``.
    """
    facts = github.eligibility_facts(ctx.pr)
    try:
        reasons = _failed_conditions(facts, ctx.allowlist)
    except Exception:
        reasons = [IneligibleReason.NOT_EVALUATED]
    return Eligibility(eligible=not reasons, reasons=reasons)
