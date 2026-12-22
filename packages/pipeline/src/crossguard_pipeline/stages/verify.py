"""verify: the quarantined model call (spec 5.2 step 5).

Code chooses what a model is shown and code reads what comes back. The stage
asks about the findings triage escalated, shows lines of the head checkout
inside delimited blocks, splits a large input into requests of whole files,
and keeps an answer only as a strict ``Verdict``, asked for at most three
times for each request and then reduced by checks that can only discard.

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
    LineRange,
    Manifest,
    MaterialRef,
    Provider,
    Verdict,
    VerdictEnvelope,
)

from ..ports import LLMError, LLMErrorKind, LLMProvider, LLMRequest, LLMResponse
from ..providers.recovery import complete_with_recovery
from ..types import NotSent, NotSentReason, ReviewContext, TriageResult, VerifyResult
from ..verifier.chunks import Chunk, plan_chunks
from ..verifier.material import build_material
from ..verifier.options import (
    DEFAULT_RUN_BUDGET_S,
    MAX_CHUNKS,
    MODEL_ID_UNREPORTED,
    VerifyOptions,
)
from ..verifier.prompt import (
    DELIMITER_RE,
    PROMPT_VERSION,
    SYSTEM_PROMPT,
    InputParts,
    input_digest,
    occurs_in_data,
    render,
)
from ..verifier.validate import needs_human_for, parse_verdict, settle

DELIMITER_DRAWS = 4
"""A delimiter that occurs in the data is drawn again, at most three more times."""

SCHEMA_ATTEMPTS = 3
"""Answers taken for one request: the first and at most two more (spec 5.2 step 5)."""

_SYSTEM_PROMPT_BYTES = len(SYSTEM_PROMPT.encode("utf-8"))

_NEVER_MISSING = frozenset(
    {NotSentReason.SECRET_FILE, NotSentReason.SECRET_PATH, NotSentReason.UNREADABLE_FILE}
)


def _is_missing(entry: NotSent) -> bool:
    """Whether the entry means that analysis which was called for is missing.

    A finding that could not be shown, because its file holds a secret, lies
    on a secret path or cannot be read, is not missing analysis: the gate has
    no verdict for it and leaves it open. Lines of a changed production file
    that were not shown are missing analysis whatever the reason, so a pull
    request cannot take a change out of a model's sight and still have the
    run count as obtained. The one exception is a file that is neither Python
    nor text. Every other reason is missing analysis.
    """
    if entry.finding_id is None:
        return entry.reason is not NotSentReason.NOT_TEXT
    return entry.reason not in _NEVER_MISSING


def _unsent(parts: InputParts, reason: NotSentReason) -> list[NotSent]:
    """One entry for each finding, and one for each file that has no finding here."""
    asked = {entry.file for entry in parts.findings}
    return [
        *(NotSent(entry.finding_id, reason, entry.file) for entry in parts.findings),
        *(NotSent(None, reason, file.path) for file in parts.files if file.path not in asked),
    ]


def _draw_delimiter(parts: InputParts, source: Callable[[], str]) -> str | None:
    """A delimiter of the sent shape that occurs nowhere in the data of
    ``parts``; ``None`` when ``DELIMITER_DRAWS`` draws gave none."""
    for _ in range(DELIMITER_DRAWS):
        drawn = source()
        if DELIMITER_RE.fullmatch(drawn) and not occurs_in_data(parts, drawn):
            return drawn
    return None


def _byte_limit(manifest: Manifest, llm: LLMProvider, options: VerifyOptions) -> int:
    """The most UTF-8 bytes of input one request may hold.

    Anchor: ``gate.limits.max_diff_bytes`` of the default branch's manifest.
    When the primary provider is ``ollama`` it is also at most the byte cap of
    ``options`` less the system prompt, because that cap is for both together.
    A fallback never makes it smaller.
    """
    limit = manifest.gate.limits.max_diff_bytes
    if llm.provider is Provider.OLLAMA:
        limit = min(limit, options.ollama_max_bytes - _SYSTEM_PROMPT_BYTES)
    return limit


def _envelope(
    parts: InputParts, request: LLMRequest, response: LLMResponse, verdict: Verdict
) -> VerdictEnvelope:
    """The verdict with what code knows about its call: what was asked, what
    was shown, and which provider and model answered."""
    return VerdictEnvelope(
        model_id=response.model_id or request.model_id or MODEL_ID_UNREPORTED,
        prompt_version=PROMPT_VERSION,
        input_digest=input_digest(parts),
        provider=response.provider,
        given_finding_ids=[entry.finding_id for entry in parts.findings],
        given_material=[
            MaterialRef(
                file=file.path,
                lines=[LineRange(start=start, end=end) for start, end in file.ranges],
            )
            for file in parts.files
        ],
        verdict=verdict,
    )


@dataclass
class _Run:
    """One call of the stage: the provider, the options and what has happened so far."""

    llm: LLMProvider
    options: VerifyOptions
    deadline: float
    not_sent: list[NotSent]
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

    def _sleep(self, seconds: float) -> None:
        self.waits += 1
        self.options.sleep(seconds)

    def stop(self, *, out_of_time: bool) -> None:
        self.stopped = True
        self.out_of_time = out_of_time

    def _answer(
        self, request: LLMRequest, fallback: LLMProvider | None
    ) -> tuple[LLMResponse, Verdict | None]:
        """The last response to ``request`` and its verdict, ``None`` when
        ``SCHEMA_ATTEMPTS`` answers were all invalid.

        The same request is sent again after an invalid answer. Each call of
        the completer may wait on typed errors; those waits are counted apart
        and are not among the attempts. An ``LLMError`` goes through.
        """
        chosen = self.options.completer
        complete = complete_with_recovery if chosen is None else chosen
        attempts = 0
        while True:
            response = complete(
                self.llm,
                request,
                deadline=self.deadline,
                clock=self.options.clock,
                sleep=self._sleep,
                call_timeout_s=self.options.call_timeout_s,
                fallback=fallback,
                backoff=self.options.backoff,
            )
            attempts += 1
            verdict = parse_verdict(response.raw_output)
            if verdict is not None or attempts == SCHEMA_ATTEMPTS:
                return response, verdict
            self.schema_retries += 1

    def _fallback_for(self, request: LLMRequest) -> tuple[LLMProvider | None, bool]:
        """The fallback to offer for ``request``, and whether one was withheld.

        An ``ollama`` fallback is not offered a request that is over its byte
        cap, so such a request is never sent to it.
        """
        fallback = self.options.fallback
        if fallback is None or fallback.provider is not Provider.OLLAMA:
            return fallback, False
        size = _SYSTEM_PROMPT_BYTES + len(request.input_text.encode("utf-8"))
        if size > self.options.ollama_max_bytes:
            return None, True
        return fallback, False

    def ask(self, chunk: Chunk) -> None:
        """Send one chunk and keep its answer, or note why there is none."""
        parts = chunk.parts
        delimiter = _draw_delimiter(parts, self.options.delimiter_source)
        if delimiter is None:
            self.not_sent.extend(_unsent(parts, NotSentReason.DELIMITER_COLLISION))
            return
        request = LLMRequest(
            purpose="verdict",
            system_prompt=SYSTEM_PROMPT,
            input_text=render(parts, delimiter),
            json_schema=Verdict.model_json_schema(),
            model_id=self.options.model_id,
            seed=self.options.seed,
        )
        fallback, withheld = self._fallback_for(request)
        try:
            response, verdict = self._answer(request, fallback)
        except LLMError as error:
            reason = NotSentReason.FALLBACK_OVER_CAP if withheld else NotSentReason.NO_ANSWER
            self.not_sent.extend(_unsent(parts, reason))
            self.stop(out_of_time=error.kind is not LLMErrorKind.UNAVAILABLE)
            return
        given = [entry.finding_id for entry in parts.findings]
        if verdict is None:
            self.never_valid = True
            stored = needs_human_for(given)
        else:
            settled = settle(verdict, given, frozenset(file.path for file in parts.files))
            self.dropped_verdicts += settled.dropped_verdicts
            self.dropped_net_new += settled.dropped_net_new
            stored = settled.verdict
        self.envelopes.append(_envelope(parts, request, response, stored))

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
            and not any(_is_missing(entry) for entry in self.not_sent)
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
    its own there. When there is nothing at all to show, no call is made and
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
    material = build_material(ctx, triaged, include_author_text=opts.include_author_text)
    plan = plan_chunks(material, _byte_limit(ctx.manifest or Manifest(), llm, opts))
    run = _Run(llm=llm, options=opts, deadline=deadline, not_sent=list(material.not_sent))
    for chunk in plan.left_out:
        run.not_sent.extend(_unsent(chunk.parts, NotSentReason.FILE_OVER_LIMIT))
    if not material.files:
        run.not_sent.append(NotSent(None, NotSentReason.NOTHING_TO_SEND))
    _send(run, plan.chunks)
    return run.result()


def _send(run: _Run, chunks: Sequence[Chunk]) -> None:
    """Ask about each chunk in order; what is not asked about is listed with its reason."""
    for index, chunk in enumerate(chunks):
        if index >= MAX_CHUNKS:
            run.not_sent.extend(_unsent(chunk.parts, NotSentReason.CHUNK_LIMIT))
            continue
        if not run.stopped and run.options.clock() >= run.deadline:
            run.stop(out_of_time=True)
        if run.stopped:
            run.not_sent.extend(_unsent(chunk.parts, NotSentReason.NOT_ATTEMPTED))
        else:
            run.ask(chunk)
