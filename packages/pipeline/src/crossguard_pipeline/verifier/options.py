"""What a driver may set for one call of the verify stage, and the completer seam.

The stage calls a provider at one place only: through a ``Completer``. With
none in the options the stage uses ``providers.complete_with_recovery``, which
waits on typed errors inside the deadline and asks the fallback of the options
when there is one. ``single_attempt`` asks the primary provider once and is for
a driver that wants no waiting and no fallback. The stage itself never chooses
a second provider.
"""

from __future__ import annotations

import secrets
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Protocol

from ..ports import LLMProvider, LLMRequest, LLMResponse

DEFAULT_CALL_TIMEOUT_S = 180.0
"""Seconds one model call may take (spec 5.2, default limits)."""

DEFAULT_RUN_BUDGET_S = 600.0
"""Seconds all waiting of one stage call may take when the driver names no deadline.

The whole review has 900 seconds; a driver passes the time that is really left.
"""

MAX_CHUNKS = 64
"""The most requests' worth of input one stage call sends."""

MODEL_ID_UNREPORTED = "unreported"
"""The model id on an envelope when neither the response nor the request names one."""

DEFAULT_OLLAMA_MAX_BYTES = 32_000
"""System prompt and input together, in UTF-8 bytes, for a call to ``ollama``."""

OLLAMA_REMOVED_MAX_BYTES = 4_000
"""The most bytes of removed lines in one request to ``ollama``. They come on
top of a request that fits without them, and text such as a table of numbers
can take a token for each byte."""


class Completer(Protocol):
    """One answer for one request, with whatever waiting the caller allowed.

    ``backoff`` is the list of waits in seconds: ``None`` means the completer's
    own schedule, an empty list means no waiting at all. It raises ``LLMError``
    when it gives up: ``unavailable`` means no provider answered; any other
    kind means the waiting that was allowed has ended.
    """

    def __call__(
        self,
        primary: LLMProvider,
        request: LLMRequest,
        *,
        deadline: float,
        clock: Callable[[], float],
        sleep: Callable[[float], None],
        call_timeout_s: float,
        fallback: LLMProvider | None = None,
        backoff: Sequence[float] | None = None,
    ) -> LLMResponse: ...


def single_attempt(
    primary: LLMProvider,
    request: LLMRequest,
    *,
    deadline: float,
    clock: Callable[[], float],
    sleep: Callable[[float], None],
    call_timeout_s: float,
    fallback: LLMProvider | None = None,
    backoff: Sequence[float] | None = None,
) -> LLMResponse:
    """Ask the primary provider once: no waiting and no fallback.

    An ``LLMError`` goes through with its kind.
    """
    del deadline, clock, sleep, call_timeout_s, fallback, backoff
    return primary.complete(request)


def _draw_delimiter() -> str:
    return secrets.token_hex(16)


@dataclass(frozen=True)
class VerifyOptions:
    """Everything a driver may set for one call of ``stages.verify``."""

    model_id: str = ""
    """Empty means the provider's configured model."""
    call_timeout_s: float = DEFAULT_CALL_TIMEOUT_S
    deadline: float | None = None
    """Seconds of ``clock``. ``None`` means ``clock() + DEFAULT_RUN_BUDGET_S``,
    taken when the stage starts."""
    clock: Callable[[], float] = time.monotonic
    sleep: Callable[[float], None] = time.sleep
    fallback: LLMProvider | None = None
    """A second provider, asked only when the primary is ``unavailable``. ``None``
    means that no provider but the primary is ever asked."""
    seed: int | None = None
    backoff: tuple[float, ...] | None = None
    """Handed to the completer as it is. An empty tuple means the stage never
    waits, so a run ends at the first limit and can be continued later."""
    include_author_text: bool = True
    """Whether the pull request's body and commit messages are part of the input."""
    ollama_max_bytes: int = DEFAULT_OLLAMA_MAX_BYTES
    """The byte cap for ``ollama``. It shapes the chunks only when the primary
    provider is ``ollama``; a fallback never shrinks them."""
    delimiter_source: Callable[[], str] = _draw_delimiter
    completer: Completer | None = None
    """``None`` means ``providers.complete_with_recovery``."""
