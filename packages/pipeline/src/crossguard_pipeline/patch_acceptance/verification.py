"""``verify_proposals``: every acceptance check of a proposal in one order,
and the patch sandbox last (spec 5.2 step 7, D-18).

This module is where "accepted" gets its one definition. The checks
themselves are the other modules of this package; here they are put in order,
the sandbox port is asked once at the end, and one ``PatchVerification`` is
built from the checks that were made.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Final

from crossguard_contracts import (
    Check,
    Eligibility,
    Finding,
    FindingClass,
    FindingKind,
    Manifest,
    Novelty,
    PatchProposal,
    ProofTest,
)

from ..analysis.pysource import parse_module
from ..conformance.pytree import PythonTree

# The module, not the function: ``proof_rules`` reads its start-up names from
# this package's tables, so one of the two packages is still being imported
# when the other is first read. ``proof_refusal`` is looked up when it is called.
from ..patch_requests import proof_rules
from ..patch_requests.options import MAX_SANDBOX_RUNS, PatchOptions
from ..ports import PatchSandboxPort, PatchSandboxRequest
from ..scanning.fs import read_regular
from ..types import DroppedCount, PatchVerification, ReviewContext
from .added import check_added_lines
from .keeps import LISTED_MODULES, check_protection
from .manifest import check_manifest
from .outcome import Outcome, PatchCheck, PatchDetail
from .place import check_place, map_lines
from .recheck import (
    adds_a_risky_call,
    recheck_route_finding,
    recheck_scanner_finding,
    reported_calls,
)
from .rescan import rescan
from .shape import check_shape
from .tree import PatchedTree, apply_patch

CHECK_ORDER: Final = tuple(check.value for check in PatchCheck)
"""The names of the ten checks. A proposal is accepted only with all of them."""

NO_FAILED_CHECK: Final = "no-failed-check"
"""The key ``patch_counts`` files a refused result under when none of its
checks says not passed (a result this module did not make)."""

NO_KNOWN_CHECK: Final = "no-known-check"
NO_KNOWN_DETAIL: Final = "no-known-detail"
"""What ``patch_counts`` writes in the place of a check's name or detail that
is no word of ``PatchCheck`` or ``PatchDetail``."""

_KNOWN_CHECKS: Final = frozenset({*CHECK_ORDER, NO_FAILED_CHECK})
_KNOWN_DETAILS: Final = frozenset(detail.value for detail in PatchDetail)

_MAY_SUGGEST: Final = (
    PatchCheck.RESCAN,
    PatchCheck.ORIGINAL_FINDING,
    PatchCheck.PROTECTION,
)
"""The checks whose answer can make a patch a suggestion for a person."""

_PASSED = Outcome(True)


def _refused(detail: PatchDetail) -> Outcome:
    return Outcome(False, detail.value)


@dataclass
class _Runs:
    """The sandbox runs of one stage call: how many may be made, and how many were."""

    cap: int
    made: int = 0


@dataclass
class _Trail:
    """What one proposal has gone through so far."""

    checks: list[Check] = field(default_factory=list[Check])
    step: PatchCheck = PatchCheck.TARGET
    """The check that is being made, for the guard of ``_verified``."""
    no_confirming_check: bool = False
    proof: ProofTest | None = None
    """The proof that was sent to the sandbox, if one was."""

    def passed(self, name: PatchCheck, outcome: Outcome) -> bool:
        """Write ``outcome`` down as the check ``name``; whether it passed."""
        self.checks.append(outcome.check(name))
        if name in _MAY_SUGGEST and outcome.suggestion_only:
            self.no_confirming_check = True
        return outcome.passed is True

    def failed_in_this_lane(self) -> None:
        """Code of this lane raised during ``step``: that check is not passed."""
        self.checks = [check for check in self.checks if check.name != self.step.value]
        self.checks.append(_refused(PatchDetail.CHECK_ERROR).check(self.step))
        self.no_confirming_check = False


@dataclass(frozen=True)
class _Seen:
    """What the sandbox said it saw, each as a plain boolean."""

    applied: bool
    tests_passed: bool
    proof_failed_before: bool
    proof_passed_after: bool


def _target(proposal: PatchProposal, findings: Sequence[Finding]) -> tuple[Outcome, Finding | None]:
    """The one finding a proposal is for, when it may be patched at all.

    Exactly one target id (``not-one-target``); a finding of the run with that
    id, and only one such finding (``unknown-finding``); new (``not-new``); a
    scanner finding of class ``sast``, a route-auth violation or a finding of
    the model's own, and no secret finding (``not-patchable``); with a file
    and lines (``no-location``); not in a file that holds a secret finding,
    new or pre-existing (``secret-file``).

    Whether a scanner finding was confirmed by a verdict cannot be checked
    here: the stage is not given the corroboration result. ``propose_patch``
    decides that (D-11).
    """
    ids = proposal.target_finding_ids
    if len(ids) != 1:
        return _refused(PatchDetail.NOT_ONE_TARGET), None
    named = [finding for finding in findings if finding.finding_id == ids[0]]
    if not named or any(finding != named[0] for finding in named):
        return _refused(PatchDetail.UNKNOWN_FINDING), None
    finding = named[0]
    if finding.novelty is not Novelty.NEW:
        return _refused(PatchDetail.NOT_NEW), None
    patchable = (
        finding.kind is FindingKind.SCANNER_FINDING and finding.finding_class is FindingClass.SAST
    ) or finding.kind in (FindingKind.ROUTE_AUTH_VIOLATION, FindingKind.LLM_NET_NEW)
    if not patchable or finding.finding_class is FindingClass.SECRET:
        return _refused(PatchDetail.NOT_PATCHABLE), None
    if finding.file is None or finding.lines is None:
        return _refused(PatchDetail.NO_LOCATION), None
    if any(f.finding_class is FindingClass.SECRET and f.file == finding.file for f in findings):
        return _refused(PatchDetail.SECRET_FILE), None
    return _PASSED, finding


def _finding_checks(ctx: ReviewContext, finding: Finding, tree: PatchedTree, trail: _Trail) -> bool:
    """The re-check of a scanner or a route finding, and what else the patch
    changed. A finding of the model's own has its re-check in the sandbox."""
    path, lines, head_dir = finding.file, finding.lines, ctx.head_dir
    if path is None or lines is None or head_dir is None:
        return False
    head, patched = read_regular(head_dir, path), read_regular(tree.root, path)
    scanner = finding.kind is FindingKind.SCANNER_FINDING
    trail.step = PatchCheck.ORIGINAL_FINDING
    answer = _PASSED
    if scanner:
        answer = recheck_scanner_finding(ctx, finding, tree)
    elif _risky(head, patched, finding):
        answer = _refused(PatchDetail.ADDS_RISKY_CALL)
    elif finding.kind is FindingKind.ROUTE_AUTH_VIOLATION:
        answer = recheck_route_finding(ctx, finding, tree)
    if answer.passed and finding.kind is FindingKind.LLM_NET_NEW:
        confirmed = True
    else:
        confirmed = trail.passed(PatchCheck.ORIGINAL_FINDING, answer)
        if not confirmed and not answer.suggestion_only:
            return False
    modules = parse_module(head), parse_module(patched)
    trail.step = PatchCheck.PROTECTION
    if modules[0] is None or modules[1] is None:
        raise ValueError("a file that the check of the added lines parsed")
    both = modules[0], modules[1]
    calls = None
    if scanner and confirmed:
        mapped = map_lines(head, patched, (lines.start, lines.end))
        calls = None if mapped is None else reported_calls(path, both, finding, mapped)
        if calls is None:
            raise ValueError("the re-check found the reported call in both files")
    kept = check_protection(
        path,
        *both,
        sources=(head, patched),
        lines=(lines.start, lines.end),
        sinks=calls,
        dependencies=_dependencies(ctx),
        own_modules=_own_modules(ctx, tree),
        extras=not scanner,
    )
    # Written also for a patch that is a suggestion already, so that the person is
    # told what else it changes.
    return trail.passed(PatchCheck.PROTECTION, kept) and confirmed


def _risky(head: bytes, patched: bytes, finding: Finding) -> bool:
    modules = parse_module(head), parse_module(patched)
    if modules[0] is None or modules[1] is None or finding.lines is None:
        return True
    own = None
    if finding.kind is FindingKind.LLM_NET_NEW:
        own = map_lines(head, patched, (finding.lines.start, finding.lines.end))
    return adds_a_risky_call(modules[0], None, modules[1], None, own)


def _own_modules(ctx: ReviewContext, tree: PatchedTree) -> frozenset[str]:
    """The modules of ``LISTED_MODULES`` that the project has itself."""
    manifest = ctx.manifest if ctx.manifest is not None else Manifest()
    files = PythonTree.load(tree.root, max_bytes=manifest.gate.limits.max_file_bytes)
    return frozenset(name for name in LISTED_MODULES if files.modules_for((name,)))


def _dependencies(ctx: ReviewContext) -> frozenset[str]:
    """The last names of the dependencies the manifest names."""
    manifest = ctx.manifest if ctx.manifest is not None else Manifest()
    named = manifest.effective_trust_anchors().auth_dependencies
    return frozenset(name.rpartition(".")[2] for name in named)


def _tree_checks(
    ctx: ReviewContext,
    findings: Sequence[Finding],
    finding: Finding,
    proposal: PatchProposal,
    options: PatchOptions,
    trail: _Trail,
) -> bool:
    """The checks from ``patch.shape`` to ``patch.protection``; whether all of
    them passed.

    The private workspace exists only inside this function: it is removed in
    a ``finally`` on every path, an exception included, so it is gone before
    the sandbox is asked.
    """
    diff = proposal.unified_diff
    path = finding.file
    trail.step = PatchCheck.SHAPE
    shape = check_shape(diff, finding, manifest=ctx.manifest, head_dir=ctx.head_dir)
    if not trail.passed(PatchCheck.SHAPE, shape) or path is None:
        return False
    trail.step = PatchCheck.APPLIES
    tree: PatchedTree | None = None
    try:
        applied, tree = apply_patch(ctx, diff, finding)
        head_dir = ctx.head_dir
        if applied.passed and (tree is None or head_dir is None):
            applied = _refused(PatchDetail.NO_HEAD_CHECKOUT)
        if not trail.passed(PatchCheck.APPLIES, applied) or tree is None or head_dir is None:
            return False
        trail.step = PatchCheck.PLACE
        if not trail.passed(PatchCheck.PLACE, check_place(ctx, tree, finding)):
            return False
        trail.step = PatchCheck.ADDED_LINES
        added = check_added_lines(path, read_regular(head_dir, path), read_regular(tree.root, path))
        if not trail.passed(PatchCheck.ADDED_LINES, added):
            return False
        trail.step = PatchCheck.MANIFEST
        if not trail.passed(PatchCheck.MANIFEST, check_manifest(ctx, path, tree)):
            return False
        trail.step = PatchCheck.RESCAN
        scanned = rescan(ctx, findings, tree, finding, config=options.scan)
        if not trail.passed(PatchCheck.RESCAN, scanned) and not scanned.suggestion_only:
            return False
        # The later checks are made for a patch that is at most a suggestion too:
        # they can still refuse it, and the person is told what they say.
        return _finding_checks(ctx, finding, tree, trail) and scanned.passed
    finally:
        if tree is not None:
            tree.close()


def _ask_sandbox(sandbox: PatchSandboxPort, request: PatchSandboxRequest) -> _Seen | None:
    """One run of the sandbox port, read; ``None`` when no result could be read.

    An ``Exception`` of the port is caught here (never a ``BaseException``),
    and so is a return value whose fields cannot be read. Nothing of the
    exception is kept: not its text, not its type. A field counts as true
    only when it is ``True`` itself.
    """
    try:
        result = sandbox.run(request)
        return _Seen(
            applied=result.patch_applied is True,
            tests_passed=result.default_branch_tests_passed is True,
            proof_failed_before=result.proof_failed_before is True,
            proof_passed_after=result.proof_passed_after is True,
        )
    except Exception:
        return None


def _usable_proof(
    finding: Finding, proofs: Sequence[ProofTest], ctx: ReviewContext
) -> ProofTest | None:
    """The proof that is sent for a finding of the model's own: the first of
    ``proofs``, in input order, that names the finding and that
    ``proof_refusal`` does not refuse now. An earlier stage's answer is not
    relied on: a stored proof is held to the rules again."""
    for proof in proofs:
        if proof.target_finding_id != finding.finding_id:
            continue
        if proof_rules.proof_refusal(proof, ctx) is None:
            return proof
    return None


def _verify_one(
    ctx: ReviewContext,
    findings: Sequence[Finding],
    proposal: PatchProposal,
    proofs: Sequence[ProofTest],
    sandbox: PatchSandboxPort,
    options: PatchOptions,
    runs: _Runs,
    trail: _Trail,
) -> None:
    """Make the checks of one proposal in order and stop at the first that is
    not passed. Everything is written on ``trail``."""
    trail.step = PatchCheck.TARGET
    outcome, finding = _target(proposal, findings)
    if not trail.passed(PatchCheck.TARGET, outcome) or finding is None:
        return
    if not _tree_checks(ctx, findings, finding, proposal, options, trail):
        return
    proof: ProofTest | None = None
    if finding.kind is FindingKind.LLM_NET_NEW:
        trail.step = PatchCheck.ORIGINAL_FINDING
        proof = _usable_proof(finding, proofs, ctx)
        if proof is None:
            trail.passed(PatchCheck.ORIGINAL_FINDING, _refused(PatchDetail.NO_CHECK_AVAILABLE))
            return
    trail.step = PatchCheck.SANDBOX
    if runs.made >= runs.cap:
        trail.passed(PatchCheck.SANDBOX, _refused(PatchDetail.LEFT_OUT_BY_CAP))
        return
    request = PatchSandboxRequest(
        head_dir=ctx.head_dir,
        default_branch_dir=ctx.default_branch_dir,
        proposal=proposal,
        targets=(finding,),
        proof=proof,
    )
    # From here on the port is called: the run counts, whatever the call does.
    runs.made += 1
    trail.proof = proof
    seen = _ask_sandbox(sandbox, request)
    if seen is None:
        answer = _refused(PatchDetail.SANDBOX_ERROR)
    elif not seen.applied:
        answer = _refused(PatchDetail.NOT_APPLIED)
    elif not seen.tests_passed:
        answer = _refused(PatchDetail.TESTS_NOT_PASSED)
    else:
        answer = _PASSED
    if not trail.passed(PatchCheck.SANDBOX, answer) or seen is None or proof is None:
        return
    trail.step = PatchCheck.ORIGINAL_FINDING
    if not seen.proof_failed_before:
        shown = _refused(PatchDetail.PROOF_DID_NOT_FAIL_BEFORE)
    elif not seen.proof_passed_after:
        shown = _refused(PatchDetail.PROOF_DID_NOT_PASS_AFTER)
    else:
        shown = _PASSED
    trail.passed(PatchCheck.ORIGINAL_FINDING, shown)


def _built(proposal: PatchProposal, trail: _Trail) -> PatchVerification:
    """The one place a ``PatchVerification`` of this stage is made.

    ``accepted``: each of the ten checks is on the list once and passed.
    ``unverified_suggestion``: not accepted, and every check that did not pass
    is ``patch.rescan``, ``patch.original-finding`` or ``patch.protection`` with
    a detail that is no refusal, and the sandbox was not asked. ``proof_holds``: ``None``
    when no proof was sent, else whether the proposal is accepted.
    """
    checks = tuple(trail.checks)
    names = [check.name for check in checks]
    accepted = sorted(names) == sorted(CHECK_ORDER) and all(c.passed is True for c in checks)
    failed = [check for check in checks if check.passed is not True]
    suggestion = (
        not accepted
        and trail.no_confirming_check
        and bool(failed)
        and all(
            check.name in _MAY_SUGGEST and Outcome(False, check.detail).suggestion_only
            for check in failed
        )
        and PatchCheck.SANDBOX.value not in names
    )
    return PatchVerification(
        proposal=proposal,
        accepted=accepted,
        checks=checks,
        proof=trail.proof,
        proof_holds=None if trail.proof is None else accepted,
        unverified_suggestion=suggestion,
    )


def _verified(
    ctx: ReviewContext,
    findings: Sequence[Finding],
    proposal: PatchProposal,
    proofs: Sequence[ProofTest],
    sandbox: PatchSandboxPort,
    options: PatchOptions,
    runs: _Runs,
) -> PatchVerification:
    """One proposal's verification. An exception of this lane's own code
    while a check is made turns that check into ``check-error``: the proposal
    is refused, and the stage goes on with the next one. The guard can only
    refuse."""
    trail = _Trail()
    try:
        _verify_one(ctx, findings, proposal, proofs, sandbox, options, runs, trail)
    except Exception:
        trail.failed_in_this_lane()
    return _built(proposal, trail)


def verify_proposals(
    ctx: ReviewContext,
    findings: Sequence[Finding],
    proposals: Sequence[PatchProposal],
    proofs: Sequence[ProofTest],
    eligibility: Eligibility,
    sandbox: PatchSandboxPort,
    *,
    options: PatchOptions | None = None,
) -> tuple[PatchVerification, ...]:
    """Decide for each proposal whether it is accepted, by code first and the
    sandbox last. One ``PatchVerification`` for each proposal, in input order.

    For a run that is not eligible, and without a proposal, the result is the
    empty tuple and nothing is touched: no workspace, no scanner, no sandbox
    call (D-02).

    The order, for each proposal, stopping at the first check that is not
    passed (D-18):

    1. ``patch.target``: the proposal names exactly one finding of the run
       that may be patched (``_target``).
    2. ``patch.shape``: the text of the diff (``check_shape``). Nothing is
       applied before it passed.
    3. ``patch.applies``: ``git apply`` in a private workspace
       (``apply_patch``). It stands here, before the next two checks, because
       both compare the patched file, and they measure what was really
       applied and not what a hunk header says.
    4. ``patch.place``: what changed, and where (``check_place``).
    5. ``patch.added-lines``: what the file now holds that it did not
       (``check_added_lines``).
    6. ``patch.manifest``: the rules the manifest checks hold a pull request to
       (``check_manifest``), for a finding of every kind.
    7. ``patch.rescan``: Gitleaks, Semgrep and Bandit on the patched tree
       (``rescan``), with ``options.scan``. When they report nothing new but the
       repaired call under another rule (``reported-in-safe-form``), the patch
       is at most a suggestion, and the next two checks are still made.
    8. ``patch.original-finding``: the re-check of the original finding,
       chosen by the finding's kind: ``recheck_scanner_finding`` or
       ``recheck_route_finding``. For a finding without a reported call it is
       ``adds-risky-call`` when the patch adds a call that runs a statement or
       is given a string put together from values.
    9. ``patch.protection``: whether everything else the patch changed is on a
       short list (``check_protection``). It refuses nothing: a patch that does
       not pass it is an unverified suggestion.
    10. ``patch.sandbox``: one run of the sandbox port with the proposal and
       its target finding. ``not-applied`` and ``tests-not-passed`` are read
       from the two booleans of the result; ``exit_code`` and ``log_ref`` are
       read by nothing.

    A finding of the model's own has no re-check by code: its check is its
    proof in the sandbox. So for such a finding ``patch.original-finding`` comes
    last. After ``patch.protection`` the proof is picked: the first of
    ``proofs``, in input order, that names the finding and that
    ``proof_refusal`` does not refuse now. Without one the proposal ends
    with ``patch.original-finding`` not passed, ``no-check-available``, and
    no sandbox run. With one, the sandbox is given the proof too;
    ``patch.sandbox`` is passed when the patch was applied and the tests
    passed, and then ``patch.original-finding`` is passed when the sandbox
    saw the proof fail on the head and pass on the patched tree
    (``proof-did-not-fail-before``, ``proof-did-not-pass-after``). A proof is
    never sent for a finding of another kind.

    ``proof`` on a result is the proof that was sent, and ``proof_holds`` is
    ``None`` when none was sent, ``True`` only when the proposal is accepted,
    which for such a finding includes that the proof failed before and
    passed after, and ``False`` otherwise (D-19). So the gate's passed ``c4``
    means an accepted patch and a proof that holds.

    A re-check's outcome is read in three ways. Passed: on to the sandbox.
    Not passed because no check could confirm the patch
    (``Outcome.suggestion_only``: ``no-check-available``, ``excluded-form``,
    ``route-gone``, and every detail of ``patch.protection``): never accepted,
    no sandbox run, and handed on with ``unverified_suggestion=True``, which the
    gate shows to people only; every earlier check has passed when this point
    is reached. When the re-check could not confirm a patch that also changes a
    guard, both checks are on the list, so that the person is told. Anything else
    is a refusal: neither accepted nor a suggestion.

    ``accepted`` is true exactly when each of the ten checks is on the list
    and passed. A check that was not made is not on the list, so every path
    that leaves one out (a missing tool, an error inside a check, the cap, an
    ineligible run) ends not accepted.

    The sandbox's answer is necessary and never sufficient: a patch can make
    imported production code end the test run with status 0, so "the tests
    passed" alone shows nothing. A proposal that failed a code check is never
    sent. A proposal counts only when this stage's ``git apply`` and the
    sandbox both applied it (D-21).

    The sandbox port. At most ``MAX_SANDBOX_RUNS`` runs are made in one call,
    fewer when ``options.max_sandbox_runs`` says so; the proposals are walked
    in sorted order of their target id, and one that reaches the sandbox step
    after the last run was made is ``left-out-by-cap`` and not accepted. The
    private workspace is removed before the port is called. A call of the port
    that raises an ``Exception`` is ``sandbox-error``: that proposal is
    refused, never accepted and never a suggestion, nothing of the exception
    is kept, the call counts as one of the runs, and the stage goes on with
    the next proposal. A failure of the sandbox that might pass on a second
    try is therefore a refusal and not a retry of the stage.

    An exception of this lane's own code while a check is made is
    ``check-error`` on that check: a refusal, never a traceback and never an
    acceptance.

    Nothing a model wrote selects or skips a check: the diff is the thing
    judged, and the id in a proposal only names a finding the run already
    holds.

    Anchors: the finding, its kind, its file and its lines come from the
    run's findings, which the scan stage, the manifest checks and the
    corroboration stage wrote. Each check is this package's and says its own
    anchors: the default branch's manifest, the head checkout, a workspace
    only this process writes, the image's scanner configuration, and the
    reference tree for a route rule. The two booleans come from the patch
    sandbox, which this stage trusts for what it observed and for nothing
    else. The pull request and the model choose what the diff says and none
    of what it is held to.
    """
    if eligibility.eligible is not True or not proposals:
        return ()
    opts = options if options is not None else PatchOptions()
    runs = _Runs(cap=min(MAX_SANDBOX_RUNS, max(0, opts.max_sandbox_runs)))
    order = sorted(
        range(len(proposals)),
        key=lambda index: (min(proposals[index].target_finding_ids, default=""), index),
    )
    done: dict[int, PatchVerification] = {}
    for index in order:
        done[index] = _verified(ctx, findings, proposals[index], proofs, sandbox, opts, runs)
    return tuple(done[index] for index in range(len(proposals)))


@dataclass(frozen=True)
class PatchCounts:
    """What one call of ``verify_proposals`` did, in numbers.

    Every result is in exactly one of ``accepted``, ``suggestions`` and
    ``refused``. Every field has a default and holds JSON values.
    """

    proposals: int = 0
    accepted: int = 0
    suggestions: int = 0
    """Results handed on with ``unverified_suggestion``: for people only."""
    refused: tuple[DroppedCount, ...] = ()
    """The results that are neither, by the name of their first check that
    is not passed, sorted by that name."""
    refused_details: tuple[DroppedCount, ...] = ()
    """The same results by that check and its detail, as ``name:detail``
    (``patch.shape:too-many-lines``), sorted."""
    unconfirmed_details: tuple[DroppedCount, ...] = ()
    """The suggestions by the detail that says why no check could confirm
    them (``no-check-available``), sorted."""
    sandbox_runs: int = 0
    """Calls of the sandbox port, the ones that raised included: the results
    with a ``patch.sandbox`` check that is neither ``left-out-by-cap`` nor
    ``check-error`` (which is written before the port is called)."""
    sandbox_errors: int = 0
    """Calls of the sandbox port that gave no result (``sandbox-error``).
    Each is also one of ``sandbox_runs`` and one refusal under ``patch.sandbox``."""
    left_out_by_cap: int = 0
    """Proposals that passed every code check and got no sandbox run."""
    proofs_sent: int = 0
    proofs_held: int = 0


def _sandbox_detail(patch: PatchVerification) -> str | None:
    """The detail of a result's ``patch.sandbox`` check; ``None`` without one."""
    for check in patch.checks:
        if check.name == PatchCheck.SANDBOX.value:
            return check.detail
    return None


def _first_failed(patch: PatchVerification) -> tuple[str, str]:
    """The name and the detail of a result's first check that is not passed,
    for a refused one the first that refuses it. Of the detail only a word of
    ``PatchDetail`` is handed on."""
    failed = [check for check in patch.checks if check.passed is not True]
    if not patch.unverified_suggestion:
        refusing = [c for c in failed if not Outcome(False, c.detail).suggestion_only]
        failed = refusing or failed
    if not failed:
        return NO_FAILED_CHECK, NO_KNOWN_DETAIL
    first = failed[0]
    return first.name, first.detail if first.detail in _KNOWN_DETAILS else NO_KNOWN_DETAIL


def _counted(counts: Counter[str]) -> tuple[DroppedCount, ...]:
    return tuple(DroppedCount(reason, count) for reason, count in sorted(counts.items()))


def patch_counts(patches: Sequence[PatchVerification]) -> PatchCounts:
    """The counts of what ``verify_proposals`` returned.

    They are derived from the results alone, so a driver that stores the
    tuple, as the worker does, can compute them from what it stored. Read are
    ``accepted``, ``unverified_suggestion``, ``proof``, ``proof_holds`` and
    the names, results and details of the checks: all written by code, none
    of them text of a diff, a proof or a tool. A name or a detail that
    is not of the closed lists is replaced. A result that is both a
    suggestion and accepted counts as a suggestion, as the gate reads it.
    """
    refused: Counter[str] = Counter()
    refused_details: Counter[str] = Counter()
    unconfirmed: Counter[str] = Counter()
    accepted = suggestions = 0
    for patch in patches:
        failed, detail = _first_failed(patch)
        if patch.unverified_suggestion:
            suggestions += 1
            unconfirmed[detail] += 1
        elif patch.accepted is True:
            accepted += 1
        else:
            name = failed if failed in _KNOWN_CHECKS else NO_KNOWN_CHECK
            refused[name] += 1
            refused_details[f"{name}:{detail}"] += 1
    details = [_sandbox_detail(patch) for patch in patches]
    capped = PatchDetail.LEFT_OUT_BY_CAP.value
    not_called = (None, capped, PatchDetail.CHECK_ERROR.value)
    return PatchCounts(
        proposals=len(patches),
        accepted=accepted,
        suggestions=suggestions,
        refused=_counted(refused),
        refused_details=_counted(refused_details),
        unconfirmed_details=_counted(unconfirmed),
        sandbox_runs=sum(1 for detail in details if detail not in not_called),
        sandbox_errors=sum(1 for d in details if d == PatchDetail.SANDBOX_ERROR.value),
        left_out_by_cap=sum(1 for detail in details if detail == capped),
        proofs_sent=sum(1 for patch in patches if patch.proof is not None),
        proofs_held=sum(1 for patch in patches if patch.proof_holds is True),
    )
