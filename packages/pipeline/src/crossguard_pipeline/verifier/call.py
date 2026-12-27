"""The one request path for a chunk, and the making of a run's chunks.

Two stages ask a model for a verdict: ``stages.verify`` for the first answer
and the stability step of ``stages.corroborate`` for two more. Both go
through the two functions here and through nothing else, so there is one
system prompt, one layout of the input, one delimiter rule, one reading of an
answer and one way an envelope is written. Neither stage builds an
``LLMRequest`` of its own.

``run_chunks`` makes the chunks of a run from what code holds. ``ask_chunk``
sends one chunk and says what came back. A caller reaches both as attributes
of this module (``call.ask_chunk``), so a test can put a recorder in their
place and see every request of a run.

Nothing here logs, prints or stores the raw output of a model, and no
exception text is built from it. The system prompt's text and a call's
delimiter are in no result.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Final

from crossguard_contracts import (
    LineRange,
    Manifest,
    MaterialRef,
    Provider,
    Verdict,
    VerdictEnvelope,
)

from ..ports import LLMError, LLMErrorKind, LLMProvider, LLMRequest, LLMResponse
from ..providers.recovery import complete_with_recovery
from ..types import NotSent, NotSentReason, ReviewContext, TriageResult
from .chunks import Chunk, plan_chunks
from .material import build_material
from .options import MODEL_ID_UNREPORTED, OLLAMA_REMOVED_MAX_BYTES, VerifyOptions
from .prompt import (
    COUNTED_PROMPT_BYTES,
    DELIMITER_RE,
    PROMPT_VERSION,
    SYSTEM_PROMPT,
    InputParts,
    input_digest,
    occurs_in_data,
    render,
)
from .validate import needs_human_for, over_caps, parse_verdict, settle

DELIMITER_DRAWS: Final = 4
"""A delimiter that occurs in the data is drawn again, at most three more times."""

SCHEMA_ATTEMPTS: Final = 3
"""Answers taken for one request: the first and at most two more (spec 5.2 step 5)."""


def unsent(parts: InputParts, reason: NotSentReason) -> list[NotSent]:
    """One entry for each finding, and one for each file that has no finding here."""
    asked = {entry.file for entry in parts.findings}
    return [
        *(NotSent(entry.finding_id, reason, entry.file) for entry in parts.findings),
        *(NotSent(None, reason, file.path) for file in parts.files if file.path not in asked),
    ]


def byte_limit(manifest: Manifest, llm: LLMProvider, options: VerifyOptions) -> int:
    """The most UTF-8 bytes of input one request may hold.

    Anchor: ``gate.limits.max_diff_bytes`` of the default branch's manifest.
    When the primary provider is ``ollama`` it is also at most the byte cap of
    ``options`` less the counted part of the system prompt
    (``COUNTED_PROMPT_BYTES``), because that cap is for both together.
    A fallback never makes it smaller.
    """
    limit = manifest.gate.limits.max_diff_bytes
    if llm.provider is Provider.OLLAMA:
        limit = min(limit, options.ollama_max_bytes - COUNTED_PROMPT_BYTES)
    return limit


@dataclass(frozen=True)
class RunChunks:
    """The input of one run, split into requests.

    ``chunks`` is in sending order and holds every chunk, also those past the
    number a run sends. ``not_sent`` lists what no chunk holds and why: what
    the input builder left out, each file that does not fit a request alone
    with the findings in it, and one entry when there is no line of the head
    to show. What files lost makes no request on its own.
    """

    chunks: tuple[Chunk, ...]
    not_sent: tuple[NotSent, ...]


def run_chunks(
    ctx: ReviewContext, triaged: TriageResult, llm: LLMProvider, options: VerifyOptions
) -> RunChunks:
    """The chunks a run with these arguments sends, built from what code holds.

    The material is ``build_material`` for the escalated findings and the
    changed lines, with or without the author's text as ``options`` says; the
    byte limit is ``byte_limit``; the split is ``plan_chunks``, with
    ``OLLAMA_REMOVED_MAX_BYTES`` for ``ollama``. Equal
    arguments and an unchanged checkout give equal chunks, which is what lets
    a later stage rebuild the input of an earlier call and compare it with
    the digest on that call's envelope.

    Anchors: the findings are the ones triage escalated; the lines are read by
    code from the head checkout; the limits, the surfaces and the manifest
    slice come from the default branch's manifest (the contract's defaults
    when there is none). The pull request writes the bytes of its files and
    its own text, and chooses none of the rest.
    """
    material = build_material(ctx, triaged, include_author_text=options.include_author_text)
    plan = plan_chunks(
        material,
        byte_limit(ctx.manifest or Manifest(), llm, options),
        removed_limit=OLLAMA_REMOVED_MAX_BYTES if llm.provider is Provider.OLLAMA else None,
    )
    not_sent = list(material.not_sent)
    not_sent.extend(NotSent(None, NotSentReason.REMOVED_LINES, path) for path in plan.held_back)
    for chunk in plan.left_out:
        not_sent.extend(unsent(chunk.parts, NotSentReason.FILE_OVER_LIMIT))
    if not plan.chunks and not plan.left_out:
        not_sent.append(NotSent(None, NotSentReason.NOTHING_TO_SEND))
    return RunChunks(chunks=plan.chunks, not_sent=tuple(not_sent))


@dataclass(frozen=True)
class ChunkAnswer:
    """What one call of ``ask_chunk`` gave.

    Exactly one of three: a delimiter could not be drawn and nothing was sent
    (``no_delimiter``); no provider gave an answer (``error_kind`` is set);
    or there is an ``envelope``. With an envelope, ``strict`` says whether a
    model's answer validated as a strict ``Verdict``; when it is false the
    envelope's verdict was written by code after the last attempt and says
    ``needs_human`` for every finding. The counts are of this call alone.
    """

    envelope: VerdictEnvelope | None = None
    strict: bool = False
    no_delimiter: bool = False
    error_kind: LLMErrorKind | None = None
    """The kind of the error the completer gave up with: ``unavailable`` means
    no provider answered, any other kind that the allowed waiting ended."""
    fallback_withheld: bool = False
    """An ``ollama`` fallback was not offered this request because of its size."""
    schema_retries: int = 0
    """Answers that were not a valid verdict and were asked for again."""
    waits: int = 0
    """Calls of the sleep of the options, made by the completer."""
    dropped_verdicts: int = 0
    dropped_net_new: int = 0
    over_cap: int = 0
    """Entries that were dropped because a text of theirs is over a cap, in the
    last answer that was asked for. They are among the dropped ones."""
    without_lines: tuple[str, ...] = ()
    """The files of the request without a line of the head, such as deleted
    ones, that a dropped finding of the model's own is about; sorted."""


def _draw_delimiter(parts: InputParts, source: Callable[[], str]) -> str | None:
    """A delimiter of the sent shape that occurs nowhere in the data of
    ``parts``; ``None`` when ``DELIMITER_DRAWS`` draws gave none."""
    for _ in range(DELIMITER_DRAWS):
        drawn = source()
        if DELIMITER_RE.fullmatch(drawn) and not occurs_in_data(parts, drawn):
            return drawn
    return None


def _fallback_for(request: LLMRequest, options: VerifyOptions) -> tuple[LLMProvider | None, bool]:
    """The fallback to offer for ``request``, and whether one was withheld.

    An ``ollama`` fallback is not offered a request that is over its byte
    cap, so such a request is never sent to it.
    """
    fallback = options.fallback
    if fallback is None or fallback.provider is not Provider.OLLAMA:
        return fallback, False
    size = COUNTED_PROMPT_BYTES + len(request.input_text.encode("utf-8"))
    if size > options.ollama_max_bytes:
        return None, True
    return fallback, False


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
            if file.ranges
        ],
        verdict=verdict,
    )


class _Counts:
    """What one call counted so far; kept apart so that an error keeps them."""

    def __init__(self, sleep: Callable[[float], None]) -> None:
        self._sleep = sleep
        self.waits = 0
        self.schema_retries = 0

    def sleep(self, seconds: float) -> None:
        self.waits += 1
        self._sleep(seconds)


def _answer(
    llm: LLMProvider,
    request: LLMRequest,
    fallback: LLMProvider | None,
    options: VerifyOptions,
    deadline: float,
    counts: _Counts,
) -> tuple[LLMResponse, Verdict | None]:
    """The response to ``request`` that counts and its verdict, ``None`` when
    ``SCHEMA_ATTEMPTS`` answers were all invalid.

    An answer in which an entry has a text over a cap is asked for again like
    an invalid one. When no better one comes, the last of these counts, and
    ``settle`` drops and counts the entry.

    The same request is sent again after an invalid answer. Each call of the
    completer may wait on typed errors; those waits are counted apart and are
    not among the attempts. An ``LLMError`` goes through.
    """
    chosen = options.completer
    complete = complete_with_recovery if chosen is None else chosen
    attempts = 0
    usable: tuple[LLMResponse, Verdict] | None = None
    while True:
        response = complete(
            llm,
            request,
            deadline=deadline,
            clock=options.clock,
            sleep=counts.sleep,
            call_timeout_s=options.call_timeout_s,
            fallback=fallback,
            backoff=options.backoff,
        )
        attempts += 1
        verdict = parse_verdict(response.raw_output)
        if verdict is not None:
            usable = response, verdict
            if not over_caps(verdict):
                return usable
        if attempts == SCHEMA_ATTEMPTS:
            return (response, None) if usable is None else usable
        counts.schema_retries += 1


def ask_chunk(
    llm: LLMProvider,
    parts: InputParts,
    *,
    seed: int | None,
    options: VerifyOptions,
    deadline: float,
) -> ChunkAnswer:
    """Send one chunk to a model and return what code could keep of the answer.

    The steps, in order: draw a delimiter that occurs nowhere in the data of
    ``parts`` (at most ``DELIMITER_DRAWS`` draws from the source of the
    options); build the one request, with the system prompt constant, the
    rendered input, the ``Verdict`` schema, the model id of the options and
    ``seed``; ask through ``options.completer`` (``complete_with_recovery``
    when there is none), which may wait and fall back inside ``deadline``;
    read the answer with ``parse_verdict``, and send the same request again
    after an invalid one or one with a text over a cap, ``SCHEMA_ATTEMPTS``
    answers at most; reduce a valid
    answer with ``settle``, or write ``needs_human`` for every finding when
    none was valid; write the envelope.

    ``seed`` is the one thing a caller sets besides the options: the verify
    stage passes the seed of its options and the stability step two others.
    Everything of a model's output that reaches the caller is on the
    envelope; the flags and counts of the result are written by code.

    Anchors: ``parts`` is built by code (``run_chunks``, or the same parts
    with lines blanked); the given finding ids and file paths that ``settle``
    reduces by are the ones in ``parts``; the system prompt is a constant.
    An exception that is not ``LLMError`` is not caught.
    """
    delimiter = _draw_delimiter(parts, options.delimiter_source)
    if delimiter is None:
        return ChunkAnswer(no_delimiter=True)
    request = LLMRequest(
        purpose="verdict",
        system_prompt=SYSTEM_PROMPT,
        input_text=render(parts, delimiter),
        json_schema=Verdict.model_json_schema(),
        model_id=options.model_id,
        seed=seed,
    )
    fallback, withheld = _fallback_for(request, options)
    counts = _Counts(options.sleep)
    kind: LLMErrorKind | None = None
    answered: tuple[LLMResponse, Verdict | None] | None = None
    try:
        answered = _answer(llm, request, fallback, options, deadline, counts)
    except LLMError as error:
        kind = error.kind
    if answered is None:
        return ChunkAnswer(
            error_kind=kind,
            fallback_withheld=withheld,
            schema_retries=counts.schema_retries,
            waits=counts.waits,
        )
    response, verdict = answered
    given = [entry.finding_id for entry in parts.findings]
    if verdict is None:
        return ChunkAnswer(
            envelope=_envelope(parts, request, response, needs_human_for(given)),
            strict=False,
            schema_retries=counts.schema_retries,
            waits=counts.waits,
        )
    shown = frozenset(file.path for file in parts.files if file.ranges)
    named = frozenset(file.path for file in parts.files) - shown
    settled = settle(verdict, given, shown, without_lines=named)
    return ChunkAnswer(
        envelope=_envelope(parts, request, response, settled.verdict),
        strict=True,
        schema_retries=counts.schema_retries,
        waits=counts.waits,
        dropped_verdicts=settled.dropped_verdicts,
        dropped_net_new=settled.dropped_net_new,
        over_cap=settled.over_cap,
        without_lines=settled.without_lines,
    )
