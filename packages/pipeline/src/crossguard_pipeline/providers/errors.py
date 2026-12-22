"""The closed list of error texts and the one way this package builds an ``LLMError``.

A provider failure reaches the rest of the pipeline as a kind (``LLMErrorKind``)
and one of the sentences below. Nothing a tool or a service printed, no reply
body, no token, no key and no input text is ever part of an error: no function
here takes free text, so there is no path by which such text could get in.

A provider notes the kind and the code inside its ``except`` block and raises
after the block has ended, so the caught exception, which may hold such text,
is on neither ``__cause__`` nor ``__context__``.
"""

from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType

from ..ports import LLMError, LLMErrorKind

TOOL_MISSING = "tool_missing"
TOOL_FAILED = "tool_failed"
BAD_OUTPUT = "bad_output"
NO_STRUCTURED_VALUE = "no_structured_value"
TOKEN_FILE_UNREADABLE = "token_file_unreadable"
TOKEN_FILE_MALFORMED = "token_file_malformed"
BAD_REQUEST = "bad_request"
TIMED_OUT = "timed_out"
USAGE_LIMITED = "usage_limited"
RATE_LIMITED = "rate_limited"
OVERLOADED = "overloaded"
UNREACHABLE = "unreachable"
SERVICE_ERROR = "service_error"
AUTH_REFUSED = "auth_refused"
BAD_REPLY = "bad_reply"
REPLY_TOO_LARGE = "reply_too_large"
NO_CONTENT = "no_content"
CONTEXT_FULL = "context_full"
ANSWER_INCOMPLETE = "answer_incomplete"
MODEL_DECLINED = "model_declined"
BUDGET_ENDED = "budget_ended"
ATTEMPTS_ENDED = "attempts_ended"
NO_PROVIDER = "no_provider"
STILL_USAGE_LIMITED = "still_usage_limited"
STILL_RATE_LIMITED = "still_rate_limited"
STILL_TIMING_OUT = "still_timing_out"

TEXTS: Mapping[str, str] = MappingProxyType(
    {
        TOOL_MISSING: "the tool could not be started",
        TOOL_FAILED: "the tool ended with an error",
        BAD_OUTPUT: "the output of the tool was not the expected JSON",
        NO_STRUCTURED_VALUE: "the result held no structured value",
        TOKEN_FILE_UNREADABLE: "the token file could not be read",
        TOKEN_FILE_MALFORMED: "the token file does not hold one token",
        BAD_REQUEST: "the request could not be sent as given",
        TIMED_OUT: "the call ran past its time limit",
        USAGE_LIMITED: "the usage limit of the account is reached",
        RATE_LIMITED: "the service limited the request rate",
        OVERLOADED: "the service is overloaded",
        UNREACHABLE: "the service could not be reached",
        SERVICE_ERROR: "the service answered with an error status",
        AUTH_REFUSED: "the service refused the credentials",
        BAD_REPLY: "the reply was not the expected JSON",
        REPLY_TOO_LARGE: "the reply was larger than the limit",
        NO_CONTENT: "the reply held no answer",
        CONTEXT_FULL: "the answer came from a full context window",
        ANSWER_INCOMPLETE: "the answer ended before it was complete",
        MODEL_DECLINED: "the model declined to answer",
        BUDGET_ENDED: "the time budget ended",
        ATTEMPTS_ENDED: "the attempt limit was reached",
        NO_PROVIDER: "no provider answered",
        STILL_USAGE_LIMITED: "the usage limit was still reached when the waiting ended",
        STILL_RATE_LIMITED: "the request rate was still limited when the waiting ended",
        STILL_TIMING_OUT: "the call was still timing out when the waiting ended",
    }
)
"""Code to sentence. Every ``LLMError`` of this package carries one of these sentences."""


def error(kind: LLMErrorKind, code: str) -> LLMError:
    """The error for ``kind`` with the fixed text of ``code``. An unknown code is a bug."""
    return LLMError(kind, TEXTS[code])
