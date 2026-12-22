"""``ollama``: one call to the native chat endpoint of a local server for one request.

Settings of the design spec, 5.6: the schema of the request as ``format``,
temperature 0, the seed of the request, a context window of 16384 tokens and
thinking off unless the driver turns it on.

Documentation read on 2026-12-22, and what this module relies on from it:

- ``https://docs.ollama.com/api/chat`` (generate a chat message). Request
  fields used: ``model``, ``messages`` (objects with ``role`` and ``content``;
  ``system`` and ``user`` are roles), ``format`` (``json`` or a JSON schema),
  ``options`` (``temperature``, ``seed``, ``num_ctx``), ``stream`` and
  ``think``. Reply fields relied on, for a call that does not stream:
  ``message.content``, ``model``, ``done``, ``done_reason``,
  ``prompt_eval_count`` (tokens of the prompt) and ``eval_count`` (tokens of
  the answer).
- ``https://docs.ollama.com/capabilities/structured-outputs``: a JSON schema
  goes into ``format``; the answer is the text of ``message.content``.
- ``https://docs.ollama.com/capabilities/thinking``: ``think`` false asks for
  no thinking output; the reasoning and the answer are separate fields.
- ``https://docs.ollama.com/api/errors``: errors come with an HTTP status and
  an ``error`` text in the body; 429 is a request rate or usage limit, 503 an
  overloaded server or a full queue.

What the documentation says that the plan did not have:

- It does not list which JSON Schema keywords ``format`` takes, so it is not
  known from it whether every keyword of the ``Verdict`` schema is used by the
  server. The schema is sent unchanged; the stage's strict validation of the
  answer is the check.
- ``think`` also takes a level name for some models; this provider sends a
  boolean only.
- A 429 can carry a ``Retry-After`` header. It is not read: the waiting
  schedule of ``recovery`` is fixed (context ruling D-11).
- 503 means the server is busy. It is reported as ``unavailable`` like every
  other status that is neither 200 nor 429, which is the plan's mapping.
- ``done_reason`` can say ``length``, an answer cut at a limit. Such an answer,
  and one whose ``done`` is false, is reported as ``unavailable``.
- The structured-outputs page says the hosted service does not take a schema;
  this provider is meant for a local server.

The server can shorten a long prompt without an error. The only sign of it is
a token count at the size of the window, so an answer whose reported prompt
and answer tokens together reach ``num_ctx`` is not handed on (context ruling
D-24). Keeping prompts under the window is the stage's part; this module cuts
nothing and waits for nothing.

Nothing here has been run against a real server or model. The tests use an
injected transport and a stand-in server on the loopback address.
"""

from __future__ import annotations

from typing import cast

from crossguard_contracts import Provider

from ..ports import LLMErrorKind, LLMRequest, LLMResponse
from . import errors
from .http import Transport, checked_url, count, default_transport, post_json, usable_timeout

DEFAULT_BASE_URL = "http://127.0.0.1:11434"
DEFAULT_NUM_CTX = 16384
DEFAULT_TIMEOUT_S = 180.0
CHAT_PATH = "/api/chat"

_BAD_MODEL = "model_id must not be empty"
_BAD_BASE_URL = "base_url must be an http or https address with a host and nothing after the path"
_BAD_NUM_CTX = "num_ctx must be a positive number of tokens"
_BAD_TIMEOUT = "timeout_s must be a positive, finite number of seconds"


class OllamaProvider:
    """``LLMProvider`` over a local Ollama server. One call for one request; it never waits."""

    def __init__(
        self,
        *,
        model_id: str,
        base_url: str = DEFAULT_BASE_URL,
        think: bool = False,
        num_ctx: int = DEFAULT_NUM_CTX,
        transport: Transport | None = None,
        timeout_s: float = DEFAULT_TIMEOUT_S,
    ) -> None:
        if not model_id:
            raise ValueError(_BAD_MODEL)
        if num_ctx <= 0:
            raise ValueError(_BAD_NUM_CTX)
        if not usable_timeout(timeout_s):
            raise ValueError(_BAD_TIMEOUT)
        self._model_id = model_id
        self._url = _chat_url(base_url)
        self._think = think
        self._num_ctx = num_ctx
        self._transport: Transport = transport if transport is not None else default_transport
        self._timeout_s = float(timeout_s)

    def __repr__(self) -> str:
        return f"OllamaProvider(model_id={self._model_id!r}, url={self._url!r})"

    @property
    def provider(self) -> Provider:
        return Provider.OLLAMA

    @property
    def model_id(self) -> str:
        """The model this provider was built with (the requested model id)."""
        return self._model_id

    def complete(self, request: LLMRequest) -> LLMResponse:
        """Make the one call. Every expected failure is an ``LLMError``; see ``errors``."""
        timeout_s = self._timeout_s if request.timeout_s is None else request.timeout_s
        requested = request.model_id or self._model_id
        options: dict[str, object] = {"temperature": 0, "num_ctx": self._num_ctx}
        if request.seed is not None:
            options["seed"] = request.seed
        payload: dict[str, object] = {
            "model": requested,
            "messages": [
                {"role": "system", "content": request.system_prompt},
                {"role": "user", "content": request.input_text},
            ],
            "stream": False,
            "format": request.json_schema,
            "think": self._think,
            "options": options,
        }
        reply = post_json(self._transport, self._url, {}, payload, timeout_s)

        prompt_tokens = count(reply.get("prompt_eval_count"))
        answer_tokens = count(reply.get("eval_count"))
        if prompt_tokens + answer_tokens >= self._num_ctx:
            raise errors.error(LLMErrorKind.UNAVAILABLE, errors.CONTEXT_FULL)
        if reply.get("done") is False or reply.get("done_reason") == "length":
            raise errors.error(LLMErrorKind.UNAVAILABLE, errors.ANSWER_INCOMPLETE)
        message = reply.get("message")
        content = (
            cast("dict[object, object]", message).get("content")
            if isinstance(message, dict)
            else None
        )
        if not isinstance(content, str) or not content:
            raise errors.error(LLMErrorKind.UNAVAILABLE, errors.NO_CONTENT)
        named = reply.get("model")
        return LLMResponse(
            raw_output=content,
            model_id=named if isinstance(named, str) and named else requested,
            provider=Provider.OLLAMA,
            input_tokens=prompt_tokens,
            output_tokens=answer_tokens,
            cost_usd_estimate=None,
        )


def _chat_url(base_url: str) -> str:
    parts = None
    try:
        parts = checked_url(base_url)
    except ValueError:
        parts = None
    if parts is None or parts.query:
        raise ValueError(_BAD_BASE_URL)
    return f"{parts.scheme}://{parts.netloc}{parts.path.rstrip('/')}{CHAT_PATH}"
