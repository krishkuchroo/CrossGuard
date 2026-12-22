"""``anthropic_api``: one Messages API call with structured output for one request.

Built behind the port and unfunded: no test and no gate calls the service, and
nothing in this module has been tried against it.

Documentation read on 2026-12-22, and what this module relies on from it:

- ``https://platform.claude.com/docs/en/api/overview`` and
  ``.../manage-claude/api-keys``: a direct request is a POST to
  ``/v1/messages`` with the headers ``authorization`` (``Bearer`` and the
  key), ``anthropic-version`` and ``content-type``. ``x-api-key`` is described
  as the older place for a key; only one of the two is sent.
- ``https://platform.claude.com/docs/en/api/versioning``: the version sent is
  ``2026-10-21``. Under it a request that sends ``temperature``, ``top_p`` or
  ``top_k`` is refused, so none is sent, and the API has no seed.
- ``https://platform.claude.com/docs/en/api/messages``: request fields
  ``model``, ``max_tokens``, ``system`` and ``messages``; reply fields
  ``content`` (blocks; the text is in the blocks of type ``text``), ``model``,
  ``stop_reason`` and ``usage`` (``input_tokens``, ``output_tokens``,
  ``cache_creation_input_tokens``, ``cache_read_input_tokens``; the total
  input is the sum of the three input fields).
- ``https://platform.claude.com/docs/en/build-with-claude/structured-outputs``
  and its pages on schema rules, later models and output that never matches:
  the schema goes into ``output_config.format`` as
  ``{"type": "json_schema", "schema": ...}`` and the JSON comes back as the
  text of the reply. The text is to be parsed only when ``stop_reason`` is
  ``end_turn``: ``max_tokens``, ``refusal``, ``schema_enforcement_failed`` and
  every other reason mean it is not a full answer.
- ``https://platform.claude.com/docs/en/api/errors``: 401 and 403 are a
  refused credential or permission, 429 a rate limit, 529 an overloaded API. A
  429 that carries ``error.details.error_code`` equal to
  ``enforced_spend_limit_reached`` is a spend cap that keeps failing until
  access resumes; it is reported as ``usage_limit``. Nothing else of an error
  body is read, and nothing of it is copied.

JSON Schema keywords the documentation says are refused with a 400: numerical
constraints (``minimum``, ``maximum``, ``multipleOf`` and the exclusive forms)
and array constraints other than ``minItems`` of 0 or 1. The ``Verdict``
schema uses ``minimum`` (the two line numbers of a range). ``accepted_schema``
sends a copy without those keywords and changes nothing else; the stage's
strict validation of the answer is the check. ``minLength`` and ``maxLength``
are taken and not enforced by the service, and ``pattern`` is taken for simple
expressions. Whether the service takes the patterns and the size of the
contract schemas as they are is not known: it was never asked.

What the documentation says that the plan did not have: the key goes into
``authorization``; the API version above; no sampling parameter and no seed;
``end_turn`` as the only stop reason of a full answer; the spend-cap code; and
that thinking, which counts against ``max_tokens``, is on by default for the
current models, which is why the default limit here is 16000 and not 4096. A
504 (the request timed out on the server) is reported as ``unavailable`` like
every other status without a rule of its own, which is the plan's mapping.

The key comes only from the constructor. It is held in one private attribute,
is left out of ``repr``, and is put only into the headers handed to the
transport; the transport follows no redirect, so it is sent to one address.
This module reads nothing from the environment.
"""

from __future__ import annotations

from typing import cast

from crossguard_contracts import Provider

from ..ports import LLMErrorKind, LLMRequest, LLMResponse
from . import errors
from .http import (
    Failure,
    Transport,
    checked_url,
    count,
    default_transport,
    json_object,
    post_json,
    usable_timeout,
)

DEFAULT_BASE_URL = "https://api.anthropic.com"
MESSAGES_PATH = "/v1/messages"
API_VERSION = "2026-10-21"
DEFAULT_MAX_TOKENS = 16000
DEFAULT_TIMEOUT_S = 180.0

REFUSED_KEYWORDS = (
    "minimum",
    "maximum",
    "exclusiveMinimum",
    "exclusiveMaximum",
    "multipleOf",
    "maxItems",
    "uniqueItems",
    "minContains",
    "maxContains",
)
"""Keywords removed from the schema that is sent. ``minItems`` above 1 is removed too."""

_SPEND_CAP_CODE = "enforced_spend_limit_reached"
_FULL_ANSWER = "end_turn"
_REFUSAL = "refusal"
_STATUS_RATE_LIMIT = 429
_STATUS_OVERLOADED = 529
_STATUS_REFUSED_CREDENTIALS = (401, 403)

# Keys under which a schema holds a map from names to schemas, and keys whose
# value is data and no schema. Neither holds keywords at its first level.
_NAME_MAPS = ("properties", "$defs", "definitions", "patternProperties", "dependentSchemas")
_DATA = ("enum", "const", "default", "examples", "required")

_BAD_KEY = "api_key must be a non-empty key without spaces or control characters"
_BAD_MODEL = "model_id must not be empty"
_BAD_BASE_URL = "base_url must be an http or https address with a host and nothing after the path"
_BAD_MAX_TOKENS = "max_tokens must be a positive number of tokens"
_BAD_TIMEOUT = "timeout_s must be a positive, finite number of seconds"
CONSTRUCTOR_TEXTS = frozenset({_BAD_KEY, _BAD_MODEL, _BAD_BASE_URL, _BAD_MAX_TOKENS, _BAD_TIMEOUT})
"""Every text a ``ValueError`` of the constructor can have. None repeats a value."""


def accepted_schema(schema: dict[str, object]) -> dict[str, object]:
    """A copy of ``schema`` without the keywords the service refuses. ``schema`` is not changed."""
    return cast("dict[str, object]", _without_refused(schema, names=False))


def _without_refused(node: object, *, names: bool) -> object:
    if isinstance(node, dict):
        copy: dict[str, object] = {}
        for key, value in cast("dict[str, object]", node).items():
            if names:
                copy[key] = _without_refused(value, names=False)
            elif key in REFUSED_KEYWORDS or (key == "minItems" and value not in (0, 1)):
                continue
            elif key in _DATA:
                copy[key] = value
            else:
                copy[key] = _without_refused(value, names=key in _NAME_MAPS)
        return copy
    if isinstance(node, list):
        return [_without_refused(item, names=False) for item in cast("list[object]", node)]
    return node


def _classify(status: int, body: bytes) -> Failure | None:
    if status == _STATUS_RATE_LIMIT:
        if _error_code(body) == _SPEND_CAP_CODE:
            return (LLMErrorKind.USAGE_LIMIT, errors.USAGE_LIMITED)
        return (LLMErrorKind.RATE_LIMIT, errors.RATE_LIMITED)
    if status == _STATUS_OVERLOADED:
        return (LLMErrorKind.RATE_LIMIT, errors.OVERLOADED)
    if status in _STATUS_REFUSED_CREDENTIALS:
        return (LLMErrorKind.UNAVAILABLE, errors.AUTH_REFUSED)
    return None


def _error_code(body: bytes) -> object:
    """``error.details.error_code`` of an error body, or ``None``. Compared, never copied."""
    node: object = json_object(body)
    for key in ("error", "details", "error_code"):
        node = cast("dict[object, object]", node).get(key) if isinstance(node, dict) else None
    return node


class AnthropicApiProvider:
    """``LLMProvider`` over the Messages API. One call for one request; it never waits."""

    def __init__(
        self,
        *,
        api_key: str,
        model_id: str,
        base_url: str = DEFAULT_BASE_URL,
        max_tokens: int = DEFAULT_MAX_TOKENS,
        transport: Transport | None = None,
        timeout_s: float = DEFAULT_TIMEOUT_S,
    ) -> None:
        if not api_key or not all("!" <= ch <= "~" for ch in api_key):
            raise ValueError(_BAD_KEY)
        if not model_id:
            raise ValueError(_BAD_MODEL)
        if max_tokens <= 0:
            raise ValueError(_BAD_MAX_TOKENS)
        if not usable_timeout(timeout_s):
            raise ValueError(_BAD_TIMEOUT)
        self._api_key = api_key
        self._model_id = model_id
        self._url = _messages_url(base_url)
        self._max_tokens = max_tokens
        self._transport: Transport = transport if transport is not None else default_transport
        self._timeout_s = float(timeout_s)

    def __repr__(self) -> str:
        return f"AnthropicApiProvider(model_id={self._model_id!r}, url={self._url!r})"

    @property
    def provider(self) -> Provider:
        return Provider.ANTHROPIC_API

    @property
    def model_id(self) -> str:
        """The model this provider was built with (the requested model id)."""
        return self._model_id

    def complete(self, request: LLMRequest) -> LLMResponse:
        """Make the one call. Every expected failure is an ``LLMError``; see ``errors``."""
        timeout_s = self._timeout_s if request.timeout_s is None else request.timeout_s
        requested = request.model_id or self._model_id
        payload: dict[str, object] = {
            "model": requested,
            "max_tokens": self._max_tokens,
            "messages": [{"role": "user", "content": request.input_text}],
            "output_config": {
                "format": {"type": "json_schema", "schema": accepted_schema(request.json_schema)}
            },
        }
        if request.system_prompt:
            payload["system"] = request.system_prompt
        headers = {"authorization": f"Bearer {self._api_key}", "anthropic-version": API_VERSION}
        reply = post_json(
            self._transport, self._url, headers, payload, timeout_s, classify=_classify
        )

        stop_reason = reply.get("stop_reason")
        if stop_reason == _REFUSAL:
            raise errors.error(LLMErrorKind.UNAVAILABLE, errors.MODEL_DECLINED)
        if stop_reason != _FULL_ANSWER:
            raise errors.error(LLMErrorKind.UNAVAILABLE, errors.ANSWER_INCOMPLETE)
        text = _text_of(reply.get("content"))
        if not text:
            raise errors.error(LLMErrorKind.UNAVAILABLE, errors.NO_STRUCTURED_VALUE)
        usage_field = reply.get("usage")
        usage = cast("dict[object, object]", usage_field) if isinstance(usage_field, dict) else {}
        named = reply.get("model")
        return LLMResponse(
            raw_output=text,
            model_id=named if isinstance(named, str) and named else requested,
            provider=Provider.ANTHROPIC_API,
            input_tokens=count(usage.get("input_tokens"))
            + count(usage.get("cache_creation_input_tokens"))
            + count(usage.get("cache_read_input_tokens")),
            output_tokens=count(usage.get("output_tokens")),
            cost_usd_estimate=None,
        )


def _text_of(content: object) -> str:
    """The text of the ``text`` blocks of a reply, in order."""
    if not isinstance(content, list):
        return ""
    parts: list[str] = []
    for block in cast("list[object]", content):
        if not isinstance(block, dict):
            continue
        fields = cast("dict[object, object]", block)
        text = fields.get("text")
        if fields.get("type") == "text" and isinstance(text, str):
            parts.append(text)
    return "".join(parts)


def _messages_url(base_url: str) -> str:
    parts = None
    try:
        parts = checked_url(base_url)
    except ValueError:
        parts = None
    if parts is None or parts.query:
        raise ValueError(_BAD_BASE_URL)
    return f"{parts.scheme}://{parts.netloc}{parts.path.rstrip('/')}{MESSAGES_PATH}"
