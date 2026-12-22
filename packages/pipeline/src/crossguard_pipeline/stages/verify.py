"""verify: the quarantined model call (spec 5.2 step 5).

Code chooses what a model is shown and code reads what comes back. The stage
asks about the findings triage escalated, shows lines of the head checkout
inside delimited blocks, splits a large input into requests of whole files,
and keeps an answer only as a strict ``Verdict``.

A model's raw output reaches control flow at one place: ``parse_verdict`` in
``verifier.validate``. Nothing here logs, prints or stores the raw output, and
no exception text is built from it.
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

from ..ports import LLMError, LLMProvider, LLMRequest, LLMResponse
from ..types import NotSent, NotSentReason, ReviewContext, TriageResult, VerifyResult
from ..verifier.chunks import Chunk, plan_chunks
from ..verifier.material import build_material
from ..verifier.options import (
    DEFAULT_RUN_BUDGET_S,
    MAX_CHUNKS,
    MODEL_ID_UNREPORTED,
    VerifyOptions,
    single_attempt,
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
from ..verifier.validate import parse_verdict

DELIMITER_DRAWS = 4
"""A delimiter that occurs in the data is drawn again, at most three more times."""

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
    stopped: bool = False
    """No further request is made: a provider did not answer."""

    def _sleep(self, seconds: float) -> None:
        self.waits += 1
        self.options.sleep(seconds)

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
        no_answer = NotSentReason.FALLBACK_OVER_CAP if withheld else NotSentReason.NO_ANSWER
        complete = self.options.completer or single_attempt
        try:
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
        except LLMError:
            self.not_sent.extend(_unsent(parts, no_answer))
            self.stopped = True
            return
        verdict = parse_verdict(response.raw_output)
        if verdict is None:
            self.not_sent.extend(_unsent(parts, no_answer))
            return
        self.envelopes.append(_envelope(parts, request, response, verdict))

    def result(self) -> VerifyResult:
        """Obtained only when at least one request was answered and nothing
        that was to be shown is missing."""
        obtained = bool(self.envelopes) and not any(_is_missing(e) for e in self.not_sent)
        return VerifyResult(
            envelopes=tuple(self.envelopes),
            obtained=obtained,
            not_obtained_reason=None if obtained else AnalysisNotObtainedReason.PROVIDER_FAILED,
            not_sent=tuple(self.not_sent),
            error_retries=self.waits,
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
    ``options.completer`` (``single_attempt`` when there is none), once for
    each chunk of whole files, at most ``MAX_CHUNKS`` times.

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
        elif run.stopped:
            run.not_sent.extend(_unsent(chunk.parts, NotSentReason.NOT_ATTEMPTED))
        else:
            run.ask(chunk)
