"""verify: the quarantined model call (spec 5.2 step 5).

Code chooses what a model is shown and code reads what comes back. The stage
asks about the findings triage escalated, shows lines of the head checkout
inside delimited blocks, splits a large input into requests of whole files,
and keeps an answer only as a strict ``Verdict``, asked for at most three
times for each request and then reduced by checks that can only discard.

The making of a run's chunks and the steps for one chunk (the delimiter, the
request, the answers, the envelope) are the two functions of
``verifier.call``, which the stability step of the corroborate stage calls as
well. This module keeps the stage's own bookkeeping: what was not sent and
why, the counters, when a run stops, and whether analysis was obtained.

A model's raw output reaches control flow at one place: ``parse_verdict`` in
``verifier.validate``. After it, the stage goes by whether there is a verdict
and by the counts ``settle`` returns, and reads nothing of the answer's text.
Nothing here logs, prints or stores the raw output, and no exception text is
built from it.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass, field

from crossguard_contracts import (
    AnalysisNotObtainedReason,
    Eligibility,
    VerdictEnvelope,
    match_any,
)

from ..ports import LLMErrorKind, LLMProvider
from ..types import NotSent, NotSentReason, ReviewContext, TriageResult, VerifyResult
from ..verifier import call
from ..verifier.call import unsent
from ..verifier.chunks import Chunk
from ..verifier.options import DEFAULT_RUN_BUDGET_S, MAX_CHUNKS, VerifyOptions

_NEVER_MISSING = frozenset(
    {NotSentReason.SECRET_FILE, NotSentReason.SECRET_PATH, NotSentReason.UNREADABLE_FILE}
)


def _is_missing(entry: NotSent, needs_approval: Callable[[str | None], bool]) -> bool:
    """Whether the entry means that analysis which was called for is missing.

    A finding that could not be shown, because its file holds a secret, lies
    on a secret path or cannot be read, is not missing analysis: the gate has
    no verdict for it and leaves it open. Lines of a changed production file
    that were not shown are missing analysis whatever the reason, so a pull
    request cannot take a change out of a model's sight and still have the
    run count as obtained. Two reasons are exceptions: a file that is neither
    Python nor text, and lines of the merge base that the pull request removed,
    unless the file is on a path that needs a person's approval. Every other
    reason is missing analysis.
    """
    if entry.finding_id is None:
        if entry.reason is NotSentReason.REMOVED_LINES:
            return needs_approval(entry.file)
        return entry.reason is not NotSentReason.NOT_TEXT
    return entry.reason not in _NEVER_MISSING


@dataclass
class _Run:
    """One call of the stage: the provider, the options and what has happened so far."""

    llm: LLMProvider
    options: VerifyOptions
    deadline: float
    not_sent: list[NotSent]
    needs_approval: Callable[[str | None], bool]
    """Whether a path is on the default branch manifest's ``human_approval_paths``."""
    envelopes: list[VerdictEnvelope] = field(default_factory=list[VerdictEnvelope])
    waits: int = 0
    schema_retries: int = 0
    dropped_verdicts: int = 0
    dropped_net_new: int = 0
    never_valid: bool = False
    """A request got three answers and none was a valid verdict."""
    stopped: bool = False
    """No further request is made: a completer gave up, or the deadline passed."""
    out_of_time: bool = False
    """What stopped the run was the end of the waiting that was allowed."""

    def stop(self, *, out_of_time: bool) -> None:
        self.stopped = True
        self.out_of_time = out_of_time

    def ask(self, chunk: Chunk) -> None:
        """Send one chunk through the shared request path and keep its answer,
        or note why there is none."""
        parts = chunk.parts
        answer = call.ask_chunk(
            self.llm, parts, seed=self.options.seed, options=self.options, deadline=self.deadline
        )
        self.waits += answer.waits
        self.schema_retries += answer.schema_retries
        if answer.no_delimiter:
            self.not_sent.extend(unsent(parts, NotSentReason.DELIMITER_COLLISION))
            return
        if answer.envelope is None:
            withheld = answer.fallback_withheld
            reason = NotSentReason.FALLBACK_OVER_CAP if withheld else NotSentReason.NO_ANSWER
            self.not_sent.extend(unsent(parts, reason))
            self.stop(out_of_time=answer.error_kind is not LLMErrorKind.UNAVAILABLE)
            return
        if not answer.strict:
            self.never_valid = True
        self.dropped_verdicts += answer.dropped_verdicts
        self.dropped_net_new += answer.dropped_net_new
        if answer.over_cap:
            self.not_sent.append(NotSent(None, NotSentReason.ANSWER_OVER_CAP, None))
        self.not_sent.extend(
            NotSent(None, NotSentReason.CLAIM_WITHOUT_LINES, path) for path in answer.without_lines
        )
        self.envelopes.append(answer.envelope)

    def result(self) -> VerifyResult:
        """Obtained only when every request was sent and validly answered and
        nothing that was to be shown is missing.

        The reason otherwise: ``time_budget_exhausted`` when the waiting that
        was allowed ended the run (a completer gave up with a kind other than
        ``unavailable``, or the deadline had passed before a request), else
        ``provider_failed``.
        """
        obtained = (
            bool(self.envelopes)
            and not self.never_valid
            and not any(_is_missing(entry, self.needs_approval) for entry in self.not_sent)
        )
        if obtained:
            reason = None
        elif self.out_of_time:
            reason = AnalysisNotObtainedReason.TIME_BUDGET_EXHAUSTED
        else:
            reason = AnalysisNotObtainedReason.PROVIDER_FAILED
        return VerifyResult(
            envelopes=tuple(self.envelopes),
            obtained=obtained,
            not_obtained_reason=reason,
            not_sent=tuple(self.not_sent),
            schema_retries=self.schema_retries,
            error_retries=self.waits,
            dropped_verdicts=self.dropped_verdicts,
            dropped_net_new=self.dropped_net_new,
        )


def verify(
    ctx: ReviewContext,
    triaged: TriageResult,
    eligibility: Eligibility,
    llm: LLMProvider,
    *,
    options: VerifyOptions | None = None,
) -> VerifyResult:
    """Ask a model about the escalated findings and return what code could keep.

    No trigger: not called for, no call. A trigger and an ineligible pull
    request: ineligible, no call. Otherwise the provider is asked through
    ``options.completer``, for each chunk of whole files, at most
    ``MAX_CHUNKS`` chunks. With no completer in the options that is
    ``providers.complete_with_recovery``: a usage limit, a rate limit and a
    timeout are waited out on its schedule while the deadline allows, through
    the clock and the sleep of the options, and ``unavailable`` goes to the
    fallback of the options when there is one. The stage builds no provider:
    with no fallback only ``llm`` is asked. All waiting of one call of the
    stage ends at ``options.deadline``, which is ``DEFAULT_RUN_BUDGET_S`` after
    the start when the driver names none, so the defaults give a run that
    ends. An answer that is
    not a valid verdict is asked for again, at most twice; after that the
    chunk's findings are ``needs_human`` by code and the run is not obtained.
    An exception that is not ``LLMError`` is not caught.

    With a trigger, an eligible run and no escalated finding, one call is
    still made on the changed lines, with an empty list of findings: most
    triggers are about the diff itself, and a model can report a finding of
    its own there. When there is no line of the head to show, also when files
    were deleted or emptied, no call is made and
    the run is not obtained. ``not_called_for`` is not available then, because
    a trigger fired, so the reason is ``provider_failed`` and ``not_sent``
    says ``nothing_to_send``. The same reason stands for a file over the
    limit and for more chunks than a run sends; ``not_sent`` names each.

    Anchors: the findings to ask about are the ones triage escalated; the
    size limits, the surfaces and the manifest slice come from the default
    branch's manifest (the contract's defaults when there is none), which the
    pull request cannot write; the model's answer is read only through
    ``verifier.validate``. The pull request chooses none of these.
    """
    if not triaged.analysis_called_for:
        return VerifyResult(
            obtained=False, not_obtained_reason=AnalysisNotObtainedReason.NOT_CALLED_FOR
        )
    if not eligibility.eligible:
        return VerifyResult(
            obtained=False, not_obtained_reason=AnalysisNotObtainedReason.INELIGIBLE
        )
    opts = options if options is not None else VerifyOptions()
    deadline = opts.deadline if opts.deadline is not None else opts.clock() + DEFAULT_RUN_BUDGET_S
    plan = call.run_chunks(ctx, triaged, llm, opts)
    run = _Run(
        llm=llm,
        options=opts,
        deadline=deadline,
        not_sent=list(plan.not_sent),
        needs_approval=_approval_paths(ctx),
    )
    _send(run, plan.chunks)
    return run.result()


def _approval_paths(ctx: ReviewContext) -> Callable[[str | None], bool]:
    """Whether a changed file needs a person's approval, by its own path or the
    old name of a rename. A path that cannot be matched counts as one."""
    patterns = [] if ctx.manifest is None else ctx.manifest.human_approval_paths
    names: dict[str, set[str]] = {}
    for entry in ctx.changed_files:
        names.setdefault(entry.path, {entry.path}).update({entry.previous_path or entry.path})

    def needs(path: str | None) -> bool:
        try:
            return path is None or any(match_any(patterns, n) for n in names.get(path, {path}))
        except ValueError:
            return True

    return needs


def _send(run: _Run, chunks: Sequence[Chunk]) -> None:
    """Ask about each chunk in order; what is not asked about is listed with its reason."""
    for index, chunk in enumerate(chunks):
        if index >= MAX_CHUNKS:
            run.not_sent.extend(unsent(chunk.parts, NotSentReason.CHUNK_LIMIT))
            continue
        if not run.stopped and run.options.clock() >= run.deadline:
            run.stop(out_of_time=True)
        if run.stopped:
            run.not_sent.extend(unsent(chunk.parts, NotSentReason.NOT_ATTEMPTED))
        else:
            run.ask(chunk)
