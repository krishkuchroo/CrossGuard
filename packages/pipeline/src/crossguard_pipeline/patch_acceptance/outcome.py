"""What an acceptance check of a patch proposal answers (D-20): passed or not,
with one word.

A detail is a word of ``PatchDetail`` or, for a passed re-check of a scanner
finding, the value of the contract's ``ReasonCode`` whose checker confirmed.
Both are written by code. Nothing of a diff, a file or a tool's output is
ever a detail.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import Final

from crossguard_contracts import Check


class PatchCheck(StrEnum):
    """The names of the checks on a ``PatchVerification``, in the order they
    can run. ``patch.target`` and ``patch.sandbox`` are written by the stage
    that calls this package."""

    TARGET = "patch.target"
    SHAPE = "patch.shape"
    APPLIES = "patch.applies"
    PLACE = "patch.place"
    ADDED_LINES = "patch.added-lines"
    MANIFEST = "patch.manifest"
    RESCAN = "patch.rescan"
    ORIGINAL_FINDING = "patch.original-finding"
    PROTECTION = "patch.protection"
    SANDBOX = "patch.sandbox"


class PatchDetail(StrEnum):
    """Why a check did not pass. The whole closed list."""

    # shape
    PATHS_NOT_READABLE = "paths-not-readable"
    NOT_PLAIN_DIFF = "not-plain-diff"
    OTHER_FILE = "other-file"
    NO_LOCATION = "no-location"
    PROTECTED_PATH = "protected-path"
    NOT_PRODUCTION_SURFACE = "not-production-surface"
    SECRET_PATH = "secret-path"
    DEPENDENCY_FILE = "dependency-file"
    STARTUP_FILE = "startup-file"
    TOO_LARGE = "too-large"
    TOO_MANY_LINES = "too-many-lines"
    # applies
    NO_HEAD_CHECKOUT = "no-head-checkout"
    FILE_NOT_COPIED = "file-not-copied"
    GIT_NOT_AVAILABLE = "git-not-available"
    APPLY_TIMEOUT = "apply-timeout"
    DOES_NOT_APPLY = "does-not-apply"
    # place
    CHANGED_OTHER_FILE = "changed-other-file"
    NOTHING_CHANGED = "nothing-changed"
    NOT_COMPARABLE = "not-comparable"
    OUTSIDE_WINDOW = "outside-window"
    # added lines
    NOT_PYTHON = "not-python"
    HEAD_NOT_PARSED = "head-not-parsed"
    PATCHED_NOT_PARSED = "patched-not-parsed"
    ADDS_IMPORT = "adds-import"
    ADDS_DYNAMIC_ACCESS = "adds-dynamic-access"
    ADDS_CODE_EXECUTION = "adds-code-execution"
    ADDS_IO_CALL = "adds-io-call"
    ADDS_EXIT_OR_TEST_HOOK = "adds-exit-or-test-hook"
    ADDS_DECORATOR = "adds-decorator"
    ADDS_SCOPE_STATEMENT = "adds-scope-statement"
    ADDS_DEFINITION = "adds-definition"
    # manifest
    ADDS_SUPPRESSION = "adds-suppression"
    CHANGES_TRUST_ANCHOR = "changes-trust-anchor"
    # re-scan
    FILE_NOT_SCANNED_AT_HEAD = "file-not-scanned-at-head"
    TOOL_ERROR = "tool-error"
    TOOL_TIMEOUT = "tool-timeout"
    VERSION_MISMATCH = "version-mismatch"
    NOT_ANALYSED = "not-analysed"
    NEW_FINDING = "new-finding"
    REPORTED_IN_SAFE_FORM = "reported-in-safe-form"
    """The scanners report the repaired call under another rule of a fixed list
    (``rescan.SAFE_FORMS``), and nothing else that is new."""
    # original finding
    NO_CHECK_AVAILABLE = "no-check-available"
    """No checker exists: the sink table has no row for a scanner finding's
    rule, or a route finding is about a construct the route check could not
    read as a route, so code cannot tell which route it is."""
    EXCLUDED_FORM = "excluded-form"
    """The call is still there, and what holds for it is a form that never
    confirms a patch: it sits under a branch that never runs, or its argument
    is built from literals alone and no confirming form holds."""
    SINK_NOT_FOUND_AT_HEAD = "sink-not-found-at-head"
    SINK_GONE = "sink-gone"
    CALLEE_CHANGED = "callee-changed"
    CANNOT_CONFIRM = "cannot-confirm"
    ROUTE_GONE = "route-gone"
    """The route of the finding is no longer registered in the patched tree
    as the head tree had it: its path, method or handler is not there, or the
    statements that enclose its registration are not the same. A patch that
    removes what it was meant to fix, or may have, never confirms."""
    ROUTE_STILL_VIOLATES = "route-still-violates"
    NEW_ROUTE_VIOLATION = "new-route-violation"
    ROUTE_CHECK_ERROR = "route-check-error"
    ADDS_RISKY_CALL = "adds-risky-call"
    """For a finding with no reported call: another call that starts with
    ``execute`` or is given a string put together from values."""
    # protection
    CHANGES_A_GUARD = "changes-a-guard"
    """The patch takes away, changes, moves or adds something that decides who
    gets where: a decorator, the head of a definition, a test, a ``return`` or
    another end, or a value a test reads."""
    CHANGES_THE_QUERY = "changes-the-query"
    """The query is not the same one with its values bound, or that cannot be
    told."""
    ADDS_UNLISTED_CALL = "adds-unlisted-call"
    CHANGES_OTHER_CODE = "changes-other-code"
    CHANGES_A_COMMENT = "changes-a-comment"
    """A comment is gone, or one that a tool reads is new, gone or moved."""
    TOO_MUCH_TO_COMPARE = "too-much-to-compare"
    """The comparison would cost more than its cap allows, so it was not made."""
    # target (written by the stage)
    NOT_ONE_TARGET = "not-one-target"
    UNKNOWN_FINDING = "unknown-finding"
    NOT_NEW = "not-new"
    NOT_PATCHABLE = "not-patchable"
    SECRET_FILE = "secret-file"
    # sandbox (written by the stage)
    LEFT_OUT_BY_CAP = "left-out-by-cap"
    NOT_APPLIED = "not-applied"
    TESTS_NOT_PASSED = "tests-not-passed"
    PROOF_DID_NOT_FAIL_BEFORE = "proof-did-not-fail-before"
    PROOF_DID_NOT_PASS_AFTER = "proof-did-not-pass-after"
    SANDBOX_ERROR = "sandbox-error"
    """The call of the sandbox port raised, or what it returned could not be
    read as a result. The proposal is refused; nothing of the exception is
    kept."""
    # any check (written by the stage)
    CHECK_ERROR = "check-error"
    """Code of this lane raised while the check of that name was being made.
    The check counts as not passed and the proposal is refused."""


NO_CONFIRMING_CHECK: Final = frozenset(
    {
        PatchDetail.NO_CHECK_AVAILABLE.value,
        PatchDetail.EXCLUDED_FORM.value,
        PatchDetail.ROUTE_GONE.value,
        PatchDetail.REPORTED_IN_SAFE_FORM.value,
        PatchDetail.CHANGES_A_GUARD.value,
        PatchDetail.CHANGES_THE_QUERY.value,
        PatchDetail.ADDS_UNLISTED_CALL.value,
        PatchDetail.CHANGES_OTHER_CODE.value,
        PatchDetail.CHANGES_A_COMMENT.value,
        PatchDetail.TOO_MUCH_TO_COMPARE.value,
    }
)
"""The details that are no refusal of the patch itself: no check of this
package could confirm it. The first three are of ``patch.original-finding``:
``excluded-form`` is a scanner finding's, ``route-gone`` a route finding's, and
``no-check-available`` either's. ``reported-in-safe-form`` is of
``patch.rescan``. The other six are all those of ``patch.protection``. Every
other detail of every check is a refusal."""


@dataclass(frozen=True)
class Outcome:
    """The answer of one acceptance check. ``detail`` is empty, a
    ``PatchDetail`` value or, for a passed re-check of a scanner finding, the
    value of the ``ReasonCode`` whose checker confirmed."""

    passed: bool
    detail: str = ""

    def check(self, name: PatchCheck) -> Check:
        """This outcome as a line of ``PatchVerification.checks``."""
        return Check(name=name.value, passed=self.passed, detail=str(self.detail))

    @property
    def suggestion_only(self) -> bool:
        """Whether the check did not pass because no check could confirm the
        patch (``NO_CONFIRMING_CHECK``), as opposed to refusing it.

        A caller reads three cases from an outcome of a re-check, of a
        scanner finding and of a route finding alike: ``passed``;
        ``suggestion_only`` (not accepted and not sent to the sandbox; when
        every earlier check passed the proposal is at most an unverified
        suggestion for people, D-16); and anything else, which is a refusal
        (neither accepted nor a suggestion). It is false for every outcome of
        every check but the two re-checks, ``check_protection`` and one detail
        of ``rescan``."""
        return not self.passed and str(self.detail) in NO_CONFIRMING_CHECK
