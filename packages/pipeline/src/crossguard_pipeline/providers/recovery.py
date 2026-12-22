"""Wait, try again and fall back, inside the time budget of a run (spec 5.2 step 5).

A provider makes one call and raises a typed error. ``complete_with_recovery``
is what waits: ``usage_limit``, ``rate_limit`` and ``timeout`` are waited out
on a fixed schedule while the deadline allows, and ``unavailable`` goes to the
fallback at once, when the caller passed one.

The kind of the error it raises when it gives up is part of its contract,
because the stage tells ``provider_failed`` from ``time_budget_exhausted`` by
it:

- ``unavailable``: no provider answered. The provider in use said
  ``unavailable`` and there was no fallback left to ask, or one provider was
  called ``MAX_ATTEMPTS`` times.
- ``usage_limit``, ``rate_limit`` or ``timeout``: the waiting that was allowed
  has ended. The last error had that kind and the next wait was not allowed
  (an empty schedule, or the wait would end at or after the deadline); or the
  deadline had passed before a call could be made (``timeout``).

It decides nothing about whether a fallback model fits in memory: it uses a
fallback only when it is given one, and with none it asks no provider but
``primary``. It never reads a clock and never sleeps except through its
arguments. The schedule is fixed: a hint from a service about when to come
back is not read.

Every error raised here is built by ``errors.error`` after the ``except``
block has ended, so the text of a provider's error is never passed on.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import replace

from ..ports import LLMError, LLMErrorKind, LLMProvider, LLMRequest, LLMResponse
from . import errors

BACKOFF_SECONDS = (5.0, 15.0, 30.0, 60.0, 120.0)
"""Seconds to wait before the next try. After the last value every wait has that value."""

MAX_ATTEMPTS = 64
"""Calls of one provider for one request, so a clock that never moves cannot loop for ever."""

WAITED = frozenset({LLMErrorKind.USAGE_LIMIT, LLMErrorKind.RATE_LIMIT, LLMErrorKind.TIMEOUT})

_STILL = {
    LLMErrorKind.USAGE_LIMIT: errors.STILL_USAGE_LIMITED,
    LLMErrorKind.RATE_LIMIT: errors.STILL_RATE_LIMITED,
    LLMErrorKind.TIMEOUT: errors.STILL_TIMING_OUT,
}


def complete_with_recovery(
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
    """Return the first answer, or raise ``LLMError`` with the kind the module docstring gives.

    ``deadline`` is a reading of ``clock``. ``backoff`` ``None`` means
    ``BACKOFF_SECONDS``; an empty sequence means no waiting at all. Every
    request sent has ``timeout_s`` set to the smaller of ``call_timeout_s`` and
    the time left. The fallback gets the request with an empty model id, which
    means the model it was built with. An exception of a provider that is no
    ``LLMError`` is not caught.
    """
    schedule = BACKOFF_SECONDS if backoff is None else tuple(backoff)
    provider = primary
    outgoing = request
    on_fallback = False
    attempts = 0
    waits = 0
    while True:
        remaining = deadline - clock()
        if not remaining > 0:
            raise errors.error(LLMErrorKind.TIMEOUT, errors.BUDGET_ENDED)
        if attempts >= MAX_ATTEMPTS:
            raise errors.error(LLMErrorKind.UNAVAILABLE, errors.ATTEMPTS_ENDED)
        attempts += 1
        kind: LLMErrorKind
        try:
            return provider.complete(replace(outgoing, timeout_s=min(call_timeout_s, remaining)))
        except LLMError as caught:
            kind = caught.kind

        if kind in WAITED:
            wait = schedule[min(waits, len(schedule) - 1)] if schedule else None
            if wait is None or not clock() + wait < deadline:
                raise errors.error(kind, _STILL[kind])
            waits += 1
            sleep(wait)
        elif fallback is not None and not on_fallback:
            provider = fallback
            outgoing = replace(request, model_id="")
            on_fallback = True
            attempts = 0
            waits = 0
        else:
            raise errors.error(LLMErrorKind.UNAVAILABLE, errors.NO_PROVIDER)
