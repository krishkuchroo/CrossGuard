"""Look at the fix commit of a candidate.

A candidate is rejected for a property of its change, or for one of three messages of git that say
something about the project. Every other failure stops the selection, so that the state of the
network never decides which cases are chosen.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from ..cache import staging_dir
from ..errors import EvalError
from ..fetching import EvalContext
from ..git import GitError, ListingTooLong
from .advisories import Candidate
from .changes import (
    ChangeNotStored,
    change_digest,
    check_paths,
    fetch_change,
    is_modification,
    python_sources,
)
from .lock import RejectionReason, SelectionCriteria

# Whole lines as git 2.50.1 wrote them under LC_ALL=C. The first two pass on an answer of the
# server; the third is git's own check of the objects it was sent. A message is only added here
# after it was seen and understood.
_REFUSALS: Final = (
    (
        re.compile(
            r"fatal: could not read Username for 'https://github\.com': terminal prompts disabled"
        ),
        RejectionReason.REPOSITORY_UNAVAILABLE,
    ),
    (
        re.compile(r"fatal: remote error: upload-pack: not our ref [0-9a-f]{40}"),
        RejectionReason.COMMIT_UNAVAILABLE,
    ),
    (re.compile(r"fatal: fsck error in packed object"), RejectionReason.OBJECTS_REFUSED),
)

# Known to exist and to be public: when it does not answer either, GitHub is not answering.
_CONTROL_REPO: Final = "github/advisory-database"


class SelectionStopped(EvalError):
    """Something failed that says nothing about the candidate, so there is no selection."""


@dataclass(frozen=True)
class Accepted:
    parent_sha: str
    change_sha256: str


def classify_refusal(stderr: str) -> RejectionReason | None:
    """The reason in git's standard error, or None for anything that is not exactly one refusal."""
    reasons = {
        reason
        for line in stderr.split("\n")
        for pattern, reason in _REFUSALS
        if pattern.fullmatch(line) is not None
    }
    return reasons.pop() if len(reasons) == 1 else None


def ask_server[T](request: Callable[[], T], control: Callable[[], None]) -> T | RejectionReason:
    """Run a request at most twice; the second answer decides.

    A refusal counts only when a first refusal, if there was one, was the same, and when the
    control request is answered.
    """
    try:
        return request()
    except GitError as error:
        first = classify_refusal(error.stderr)
    try:
        return request()
    except GitError as error:
        second = classify_refusal(error.stderr)
        if second is None or first not in (None, second):
            raise SelectionStopped(str(error)) from error
    try:
        control()
    except GitError as error:
        raise SelectionStopped(f"the control request failed: {error}") from error
    return second


class CandidateProbe:
    """Fetches the fix commit of a candidate and applies the rules about the change."""

    def __init__(self, ctx: EvalContext, criteria: SelectionCriteria) -> None:
        self._ctx = ctx
        self._criteria = criteria

    def __call__(self, candidate: Candidate) -> Accepted | RejectionReason:
        # A new repository each time: nothing that was fetched before can decide the outcome.
        try:
            with staging_dir(self._ctx.layout.root / "cve") as staged:
                return self._probe(candidate, staged)
        except EvalError as error:
            raise SelectionStopped(f"{candidate.ghsa_id}: {error}") from error

    def _probe(self, candidate: Candidate, staged: Path) -> Accepted | RejectionReason:
        criteria, fix = self._criteria, candidate.fix_sha
        repository = self._ctx.git.new_repository(staged / "repo.git", candidate.repo)

        def control() -> None:
            self._ctx.git.new_repository(staged / "control.git", _CONTROL_REPO).ask_remote()

        refused = ask_server(lambda: repository.fetch_commit(fix, depth=2), control)
        if refused is not None:
            return refused
        parents = repository.parents(fix)
        if len(parents) != 1:
            return RejectionReason.NOT_SINGLE_PARENT
        [parent] = parents
        try:
            changed = repository.changed_paths(parent, fix)
        except ListingTooLong:
            return RejectionReason.CHANGE_NOT_STORED
        if len(changed) > criteria.max_changed_files:
            return RejectionReason.TOO_MANY_FILES
        try:
            changes = check_paths(changed)
        except ChangeNotStored:
            return RejectionReason.CHANGE_NOT_STORED
        sources = python_sources(changes, criteria)
        if not criteria.min_python_files <= len(sources) <= criteria.max_python_files:
            return RejectionReason.PYTHON_FILE_COUNT
        if not any(is_modification(change) for change in sources):
            return RejectionReason.NO_PYTHON_MODIFICATION
        try:
            refused = ask_server(lambda: fetch_change(repository, changes, criteria), control)
        except ChangeNotStored:
            return RejectionReason.CHANGE_NOT_STORED
        if refused is not None:
            return refused
        total = 0
        for change in sources:
            lines = repository.changed_lines(parent, fix, change.path)
            # A file that git calls binary has no lines to count.
            if lines is None:
                return RejectionReason.TOO_MANY_PYTHON_LINES
            total += lines
        if total > criteria.max_python_changed_lines:
            return RejectionReason.TOO_MANY_PYTHON_LINES
        return Accepted(parent_sha=parent, change_sha256=change_digest(repository, changes))
