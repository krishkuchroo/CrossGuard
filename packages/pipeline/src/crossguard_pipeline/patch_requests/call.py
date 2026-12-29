"""The one request path of the proof call and the patch call.

``verifier.call.ask_chunk`` is the request path of the two verdict stages; it
is bound to the verdict prompt, the ``Verdict`` schema and the envelope. The
two calls of this package differ from it in the prompt, the schema and the
reader of the answer, so ``ask`` follows the same steps with those three as
arguments: a delimiter that occurs nowhere in the data, one request, the
completer of the options, at most ``SCHEMA_ATTEMPTS`` answers. The numbers of
draws and of answers are the verify stage's own constants.

A raw answer is handed to the parser and to nothing else. Nothing here logs,
prints or stores it, and no exception text is built from it. The system
prompt's text and a call's delimiter are in no result.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, replace
from typing import Literal

from crossguard_contracts import Manifest, Provider

from ..ports import LLMError, LLMErrorKind, LLMProvider, LLMRequest
from ..providers.recovery import complete_with_recovery
from ..verifier.call import DELIMITER_DRAWS, SCHEMA_ATTEMPTS
from ..verifier.options import VerifyOptions
from ..verifier.prompt import DELIMITER_RE, InputParts, occurs_in_data, render, rendered_bytes
from .material import NotAsked


@dataclass(frozen=True)
class Asked[T]:
    """What one call of ``ask`` gave.

    Either ``value`` is the parsed object, or ``reason`` says why there is
    none. ``error_kind`` is set when a provider error, or the end of the
    deadline, ended the call; the stage then makes no further request. The
    counts are of this call alone, and code wrote every field but ``value``.
    """

    value: T | None = None
    reason: NotAsked | None = None
    schema_retries: int = 0
    """Answers the parser refused and that were asked for again."""
    waits: int = 0
    """Calls of the sleep of the options, made by the completer."""
    error_kind: LLMErrorKind | None = None
    """``unavailable`` means no provider answered; any other kind that the
    waiting that was allowed has ended."""


def request_limit(
    manifest: Manifest, llm: LLMProvider, options: VerifyOptions, system_prompt: str
) -> int:
    """The most UTF-8 bytes of input one request of these calls may hold.

    Anchor: ``gate.limits.max_diff_bytes`` of the default branch's manifest,
    as for the verify stage. When the primary provider is ``ollama`` it is
    also at most the byte cap of the options less the system prompt, because
    that cap is for both together.
    """
    limit = manifest.gate.limits.max_diff_bytes
    if llm.provider is Provider.OLLAMA:
        limit = min(limit, options.ollama_max_bytes - len(system_prompt.encode("utf-8")))
    return limit


def _draw_delimiter(parts: InputParts, source: Callable[[], str]) -> str | None:
    """A delimiter of the sent shape that occurs nowhere in the data of
    ``parts``; ``None`` when ``DELIMITER_DRAWS`` draws gave none."""
    for _ in range(DELIMITER_DRAWS):
        drawn = source()
        if DELIMITER_RE.fullmatch(drawn) and not occurs_in_data(parts, drawn):
            return drawn
    return None


def _fallback_for(request: LLMRequest, options: VerifyOptions) -> LLMProvider | None:
    """The fallback to offer for ``request``. An ``ollama`` fallback is not
    offered a request that is over its byte cap with the system prompt counted."""
    fallback = options.fallback
    if fallback is None or fallback.provider is not Provider.OLLAMA:
        return fallback
    size = len(request.system_prompt.encode("utf-8")) + len(request.input_text.encode("utf-8"))
    return None if size > options.ollama_max_bytes else fallback


class _Counts:
    """What one call counted so far; kept apart so that an error keeps them."""

    def __init__(self, sleep: Callable[[float], None]) -> None:
        self._sleep = sleep
        self.waits = 0
        self.schema_retries = 0

    def sleep(self, seconds: float) -> None:
        self.waits += 1
        self._sleep(seconds)


def ask[T](
    llm: LLMProvider,
    parts: InputParts,
    *,
    purpose: Literal["proof", "patch"],
    system_prompt: str,
    schema: dict[str, object],
    parser: Callable[[str], T | None],
    options: VerifyOptions,
    deadline: float,
    max_bytes: int,
) -> Asked[T]:
    """Send one input to a model and return what ``parser`` kept of the answer.

    The steps, in order: refuse an input of more than ``max_bytes`` rendered
    bytes (``over-size``); draw a delimiter that occurs nowhere in the data of
    ``parts`` (``delimiter-collision`` after ``DELIMITER_DRAWS`` draws); build
    the one request with ``system_prompt``, the rendered input, ``schema``,
    and the model id and the seed of the options; ask through
    ``options.completer`` (``complete_with_recovery`` when there is none),
    which may wait and fall back inside ``deadline``; hand the raw answer to
    ``parser``, and send the same request again after a refused one,
    ``SCHEMA_ATTEMPTS`` answers at most (``no-valid-answer``). An ``LLMError``
    ends the call with ``no-answer`` and its kind. So does a deadline that
    has passed before an answer is asked for, with the kind ``timeout``.

    Every answer is asked for with a call timeout that is the smaller of the
    options' and the time left, on the request and as the completer's
    argument, so a completer that does no waiting of its own is bounded too.

    Anchors: ``parts`` is built by code (``material.finding_input``);
    ``system_prompt`` is a constant of ``prompts`` and ``schema`` that of a
    class code wrote (``ProofTest``, ``PatchAnswer``); ``max_bytes`` comes
    from ``request_limit``. An exception that is not ``LLMError`` is not caught.
    """
    if rendered_bytes(parts) > max_bytes:
        return Asked(reason=NotAsked.OVER_SIZE)
    delimiter = _draw_delimiter(parts, options.delimiter_source)
    if delimiter is None:
        return Asked(reason=NotAsked.DELIMITER_COLLISION)
    request = LLMRequest(
        purpose=purpose,
        system_prompt=system_prompt,
        input_text=render(parts, delimiter),
        json_schema=schema,
        model_id=options.model_id,
        seed=options.seed,
    )
    fallback = _fallback_for(request, options)
    chosen = options.completer
    complete = complete_with_recovery if chosen is None else chosen
    counts = _Counts(options.sleep)
    kind: LLMErrorKind | None = None
    value: T | None = None
    for attempt in range(SCHEMA_ATTEMPTS):
        left = deadline - options.clock()
        if not left > 0:
            kind = LLMErrorKind.TIMEOUT
            break
        timeout = min(options.call_timeout_s, left)
        try:
            response = complete(
                llm,
                replace(request, timeout_s=timeout),
                deadline=deadline,
                clock=options.clock,
                sleep=counts.sleep,
                call_timeout_s=timeout,
                fallback=fallback,
                backoff=options.backoff,
            )
        except LLMError as error:
            kind = error.kind
            break
        value = parser(response.raw_output)
        if value is not None:
            break
        if attempt + 1 < SCHEMA_ATTEMPTS:
            counts.schema_retries += 1
    if value is not None:
        return Asked(value=value, schema_retries=counts.schema_retries, waits=counts.waits)
    reason = NotAsked.NO_VALID_ANSWER if kind is None else NotAsked.NO_ANSWER
    return Asked(
        reason=reason,
        schema_retries=counts.schema_retries,
        waits=counts.waits,
        error_kind=kind,
    )
