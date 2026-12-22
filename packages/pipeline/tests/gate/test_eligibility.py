"""Who may use the model and patch-sandbox stages (spec 5.2 step 1)."""

from __future__ import annotations

from dataclasses import replace
from types import SimpleNamespace
from typing import cast

import pytest

from crossguard_contracts import Eligibility, IneligibleReason
from crossguard_pipeline import EligibilityFacts, PullRequestRef, ReviewContext, ServiceAllowlist
from crossguard_pipeline.stages import check_eligibility
from crossguard_testkit import FakeGitHub
from crossguard_testkit.fixtures import load_webhook

INSTALLATION, REPOSITORY, AUTHOR, STRANGER = 9001, 5001, 1001, 666
ALLOWLIST = ServiceAllowlist(
    installation_ids=frozenset({INSTALLATION}),
    repository_ids=frozenset({REPOSITORY}),
    user_ids=frozenset({AUTHOR}),
)
FACTS = EligibilityFacts(
    installation_id=INSTALLATION,
    repository_id=REPOSITORY,
    author_id=AUTHOR,
    head_repo_id=REPOSITORY,
    base_repo_id=REPOSITORY,
    write_collaborator_ids=frozenset({AUTHOR}),
)


class _GitHub(FakeGitHub):
    """Answers the eligibility question with what it was given, or raises it."""

    def __init__(self, answer: object) -> None:
        super().__init__()
        self._answer = answer

    def eligibility_facts(self, pr: PullRequestRef) -> EligibilityFacts:
        if isinstance(self._answer, BaseException):
            raise self._answer
        return cast("EligibilityFacts", self._answer)


def _ctx(allowlist: ServiceAllowlist = ALLOWLIST, labels: tuple[str, ...] = ()) -> ReviewContext:
    pr = replace(PullRequestRef.from_pull_request_event(load_webhook()), labels=labels)
    return ReviewContext(pr=pr, manifest=None, allowlist=allowlist)


def _check(answer: object, ctx: ReviewContext | None = None) -> Eligibility:
    return check_eligibility(ctx or _ctx(), _GitHub(answer))


def test_a_pull_request_that_meets_all_five_conditions_is_eligible() -> None:
    assert _check(FACTS) == Eligibility(eligible=True, reasons=[])


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        ({"installation_id": None}, IneligibleReason.INSTALLATION_NOT_ALLOWLISTED),
        ({"installation_id": 1}, IneligibleReason.INSTALLATION_NOT_ALLOWLISTED),
        (
            {"repository_id": 1, "head_repo_id": 1, "base_repo_id": 1},
            IneligibleReason.REPOSITORY_NOT_ALLOWLISTED,
        ),
        (
            {"author_id": STRANGER, "write_collaborator_ids": frozenset({STRANGER})},
            IneligibleReason.AUTHOR_NOT_ALLOWLISTED,
        ),
        ({"head_repo_id": 1}, IneligibleReason.HEAD_REPO_DIFFERS),
        (
            {"write_collaborator_ids": frozenset({AUTHOR, STRANGER})},
            IneligibleReason.OTHER_WRITE_COLLABORATOR,
        ),
        (
            {"write_collaborator_ids": frozenset({STRANGER})},
            IneligibleReason.OTHER_WRITE_COLLABORATOR,
        ),
    ],
)
def test_one_failed_condition_gives_its_own_reason(
    change: dict[str, object], reason: IneligibleReason
) -> None:
    facts = replace(FACTS, **change)  # pyright: ignore[reportArgumentType]
    assert _check(facts) == Eligibility(eligible=False, reasons=[reason])


@pytest.mark.parametrize("collaborators", [frozenset[int](), frozenset({AUTHOR}), {AUTHOR}])
def test_no_collaborator_but_the_author_passes(collaborators: frozenset[int]) -> None:
    assert _check(replace(FACTS, write_collaborator_ids=collaborators)).eligible


def test_every_failed_condition_is_listed_in_enum_order() -> None:
    facts = EligibilityFacts(
        installation_id=None,
        repository_id=1,
        author_id=STRANGER,
        head_repo_id=2,
        base_repo_id=1,
        write_collaborator_ids=frozenset({AUTHOR}),
    )
    everything_but = [r for r in IneligibleReason if r is not IneligibleReason.NOT_EVALUATED]
    assert _check(facts).reasons == everything_but


def test_an_empty_allowlist_is_never_eligible() -> None:
    assert _check(FACTS, _ctx(ServiceAllowlist())).reasons == [
        IneligibleReason.INSTALLATION_NOT_ALLOWLISTED,
        IneligibleReason.REPOSITORY_NOT_ALLOWLISTED,
        IneligibleReason.AUTHOR_NOT_ALLOWLISTED,
    ]


@pytest.mark.parametrize("error", [RuntimeError("no answer"), KeyboardInterrupt()])
def test_an_exception_of_the_port_goes_to_the_driver(error: BaseException) -> None:
    with pytest.raises(type(error)) as caught:
        _check(error)
    assert caught.value is error


@pytest.mark.parametrize(
    "answer",
    [
        replace(FACTS, repository_id=str(REPOSITORY)),  # pyright: ignore[reportArgumentType]
        replace(FACTS, installation_id=str(INSTALLATION)),  # pyright: ignore[reportArgumentType]
        replace(FACTS, author_id=True),
        replace(FACTS, write_collaborator_ids=[AUTHOR, "1002"]),  # pyright: ignore[reportArgumentType]
        replace(FACTS, write_collaborator_ids=frozenset({AUTHOR, "1002"})),  # pyright: ignore[reportArgumentType]
        replace(FACTS, write_collaborator_ids=None),  # pyright: ignore[reportArgumentType]
        SimpleNamespace(installation_id=INSTALLATION, repository_id=REPOSITORY),
        None,
    ],
    ids=[
        "string-id",
        "string-installation",
        "bool-id",
        "list-with-a-string",
        "set-with-a-string",
        "no-collaborators",
        "missing-attribute",
        "nothing",
    ],
)
def test_facts_that_cannot_be_used_are_not_evaluated(answer: object) -> None:
    allow_true = replace(ALLOWLIST, user_ids=frozenset({AUTHOR, 1}))
    assert _check(answer, _ctx(allow_true)) == Eligibility(
        eligible=False, reasons=[IneligibleReason.NOT_EVALUATED]
    )


@pytest.mark.parametrize("facts", [FACTS, replace(FACTS, author_id=STRANGER)])
def test_the_security_review_label_changes_nothing(facts: EligibilityFacts) -> None:
    assert _check(facts, _ctx(labels=("security-review",))) == _check(facts)
