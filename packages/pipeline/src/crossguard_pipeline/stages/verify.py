"""verify: the quarantined model call (spec 5.2 step 5).

Code chooses what a model is shown and code reads what comes back. The stage
asks about the findings triage escalated, shows lines of the head checkout
inside delimited blocks, and keeps an answer only as a strict ``Verdict``.

A model's raw output reaches control flow at one place: ``parse_verdict`` in
``verifier.validate``. Nothing here logs, prints or stores the raw output, and
no exception text is built from it.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence

from crossguard_contracts import (
    AnalysisNotObtainedReason,
    Eligibility,
    LineRange,
    MaterialRef,
    Verdict,
    VerdictEnvelope,
)

from ..ports import LLMError, LLMProvider, LLMRequest, LLMResponse
from ..types import NotSent, NotSentReason, ReviewContext, TriageResult, VerifyResult
from ..verifier.material import build_material
from ..verifier.options import (
    DEFAULT_RUN_BUDGET_S,
    MODEL_ID_UNREPORTED,
    VerifyOptions,
    single_attempt,
)
from ..verifier.prompt import (
    DELIMITER_RE,
    PROMPT_VERSION,
    SYSTEM_PROMPT,
    FileLines,
    FindingEntry,
    InputParts,
    input_digest,
    occurs_in_data,
    render,
)
from ..verifier.validate import parse_verdict

DELIMITER_DRAWS = 4
"""A delimiter that occurs in the data is drawn again, at most three more times."""


def _draw_delimiter(parts: InputParts, source: Callable[[], str]) -> str | None:
    """A delimiter of the sent shape that occurs nowhere in the data of
    ``parts``; ``None`` when ``DELIMITER_DRAWS`` draws gave none."""
    for _ in range(DELIMITER_DRAWS):
        drawn = source()
        if DELIMITER_RE.fullmatch(drawn) and not occurs_in_data(parts, drawn):
            return drawn
    return None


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


def _unsent(
    findings: Sequence[FindingEntry], files: Sequence[FileLines], reason: NotSentReason
) -> list[NotSent]:
    """One entry for each finding, and one for each file that has no finding here."""
    asked = {entry.file for entry in findings}
    return [
        *(NotSent(entry.finding_id, reason, entry.file) for entry in findings),
        *(NotSent(None, reason, file.path) for file in files if file.path not in asked),
    ]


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
    ``options.completer`` (``single_attempt`` when there is none).

    Anchors: the findings to ask about are the ones triage escalated; the
    size limits and the manifest slice come from the default branch's
    manifest (the contract's defaults when there is none), which the pull
    request cannot write; the model's answer is read only through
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
    material = build_material(ctx, triaged, include_author_text=opts.include_author_text)
    not_sent = list(material.not_sent)
    waits = 0

    def sleep(seconds: float) -> None:
        nonlocal waits
        waits += 1
        opts.sleep(seconds)

    def failed(*envelopes: VerdictEnvelope) -> VerifyResult:
        return VerifyResult(
            envelopes=envelopes,
            obtained=False,
            not_obtained_reason=AnalysisNotObtainedReason.PROVIDER_FAILED,
            not_sent=tuple(not_sent),
            error_retries=waits,
        )

    if not material.files:
        not_sent.append(NotSent(None, NotSentReason.NOTHING_TO_SEND))
        return failed()
    parts = InputParts(fixed=material.fixed, findings=material.findings, files=material.files)
    delimiter = _draw_delimiter(parts, opts.delimiter_source)
    if delimiter is None:
        not_sent.extend(_unsent(parts.findings, parts.files, NotSentReason.DELIMITER_COLLISION))
        return failed()
    request = LLMRequest(
        purpose="verdict",
        system_prompt=SYSTEM_PROMPT,
        input_text=render(parts, delimiter),
        json_schema=Verdict.model_json_schema(),
        model_id=opts.model_id,
        seed=opts.seed,
    )
    complete = opts.completer if opts.completer is not None else single_attempt
    deadline = opts.deadline if opts.deadline is not None else opts.clock() + DEFAULT_RUN_BUDGET_S
    try:
        response = complete(
            llm,
            request,
            deadline=deadline,
            clock=opts.clock,
            sleep=sleep,
            call_timeout_s=opts.call_timeout_s,
            fallback=opts.fallback,
            backoff=opts.backoff,
        )
    except LLMError:
        return failed()
    verdict = parse_verdict(response.raw_output)
    if verdict is None:
        return failed()
    envelope = _envelope(parts, request, response, verdict)
    if any(_is_missing(entry) for entry in not_sent):
        return failed(envelope)
    return VerifyResult(
        envelopes=(envelope,),
        obtained=True,
        not_obtained_reason=None,
        not_sent=tuple(not_sent),
        error_retries=waits,
    )
