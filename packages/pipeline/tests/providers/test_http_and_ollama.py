"""The HTTP transport and the ollama provider.

Most tests inject a transport that records what it was given. The default
transport is run against a stand-in server on ``127.0.0.1`` port 0; nothing
here leaves the machine or reaches a model.
"""

from __future__ import annotations

import json
import socket
import threading
import time
from collections.abc import Iterator, Mapping
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import pytest

from crossguard_contracts import Provider, Verdict
from crossguard_pipeline.ports import LLMError, LLMErrorKind, LLMRequest
from crossguard_pipeline.providers import errors, http
from crossguard_pipeline.providers.http import default_transport, post_json
from crossguard_pipeline.providers.ollama import OllamaProvider

REPLY_MARKER = "okapi-in-the-reply"
INPUT_MARKER = "tapir-in-the-input"
ERROR_MARKER = "quokka-in-the-error"
MARKERS = (REPLY_MARKER, INPUT_MARKER, ERROR_MARKER)

SCHEMA: dict[str, object] = Verdict.model_json_schema()
VERDICT_TEXT = Verdict().model_dump_json()


def _request(**over: Any) -> LLMRequest:
    fields: dict[str, Any] = {
        "purpose": "verdict",
        "system_prompt": "system prompt of the test",
        "input_text": f"input of the test {INPUT_MARKER}",
        "json_schema": SCHEMA,
        "model_id": "",
    }
    fields.update(over)
    return LLMRequest(**fields)


def _reply(**over: Any) -> dict[str, Any]:
    """A reply in the documented shape of a chat call that does not stream."""
    reply: dict[str, Any] = {
        "model": "model-named-by-the-reply",
        "created_at": "2026-12-22T00:00:00Z",
        "message": {"role": "assistant", "content": VERDICT_TEXT},
        "done": True,
        "done_reason": "stop",
        "prompt_eval_count": 900,
        "eval_count": 60,
    }
    reply.update(over)
    return reply


class RecordingTransport:
    """An injected transport: records its arguments and returns a canned reply."""

    def __init__(self, reply: tuple[int, bytes] | BaseException) -> None:
        self._reply = reply
        self.calls: list[dict[str, Any]] = []

    def __call__(
        self, url: str, headers: Mapping[str, str], body: bytes, timeout_s: float
    ) -> tuple[int, bytes]:
        self.calls.append(
            {"url": url, "headers": dict(headers), "body": body, "timeout_s": timeout_s}
        )
        if isinstance(self._reply, BaseException):
            raise self._reply
        return self._reply

    @property
    def sent(self) -> dict[str, Any]:
        return json.loads(self.calls[-1]["body"])


def _answering(reply: dict[str, Any] | None = None, status: int = 200) -> RecordingTransport:
    return RecordingTransport((status, json.dumps(reply or _reply()).encode()))


def _assert_fixed_text(error: LLMError) -> None:
    assert str(error) in errors.TEXTS.values()
    for text in (str(error), repr(error), repr(error.args), repr(vars(error))):
        for marker in MARKERS:
            assert marker not in text
    assert error.__cause__ is None
    assert error.__context__ is None


# --- the request ------------------------------------------------------------------------------


def test_request_body_has_the_settings_of_the_spec() -> None:
    transport = _answering()

    OllamaProvider(model_id="model-of-the-constructor", transport=transport).complete(
        _request(seed=7)
    )

    assert transport.calls[0]["url"] == "http://127.0.0.1:11434/api/chat"
    assert transport.sent == {
        "model": "model-of-the-constructor",
        "messages": [
            {"role": "system", "content": "system prompt of the test"},
            {"role": "user", "content": f"input of the test {INPUT_MARKER}"},
        ],
        "stream": False,
        "format": SCHEMA,
        "think": False,
        "options": {"temperature": 0, "num_ctx": 16384, "seed": 7},
    }
    assert transport.calls[0]["headers"]["content-type"] == "application/json"


def test_request_without_a_seed_has_no_seed_key() -> None:
    transport = _answering()

    OllamaProvider(model_id="m", transport=transport).complete(_request())

    assert transport.sent["options"] == {"temperature": 0, "num_ctx": 16384}


def test_seed_zero_is_sent() -> None:
    transport = _answering()

    OllamaProvider(model_id="m", transport=transport).complete(_request(seed=0))

    assert transport.sent["options"]["seed"] == 0


def test_think_and_base_address_and_model_of_the_request() -> None:
    transport = _answering()
    provider = OllamaProvider(
        model_id="m", base_url="http://ollama.internal:9999/", think=True, transport=transport
    )

    provider.complete(_request(model_id="model-of-the-request"))

    assert transport.calls[0]["url"] == "http://ollama.internal:9999/api/chat"
    assert transport.sent["think"] is True
    assert transport.sent["model"] == "model-of-the-request"
    assert provider.model_id == "m"
    assert provider.provider is Provider.OLLAMA


def test_timeout_is_the_requests_when_set_else_the_constructors() -> None:
    transport = _answering()

    OllamaProvider(model_id="m", transport=transport).complete(_request())
    OllamaProvider(model_id="m", transport=transport, timeout_s=40.0).complete(_request())
    OllamaProvider(model_id="m", transport=transport, timeout_s=40.0).complete(
        _request(timeout_s=3.5)
    )

    assert [call["timeout_s"] for call in transport.calls] == [180.0, 40.0, 3.5]


@pytest.mark.parametrize("timeout_s", [0.0, -2.0, float("nan"), float("inf")])
def test_request_with_no_usable_time_is_a_timeout_and_sends_nothing(timeout_s: float) -> None:
    transport = _answering()

    with pytest.raises(LLMError) as caught:
        OllamaProvider(model_id="m", transport=transport).complete(_request(timeout_s=timeout_s))

    assert caught.value.kind is LLMErrorKind.TIMEOUT
    assert transport.calls == []
    _assert_fixed_text(caught.value)


# --- the reply ---------------------------------------------------------------------------------


def test_reply_becomes_a_response() -> None:
    response = OllamaProvider(model_id="m", transport=_answering()).complete(_request())

    assert response.raw_output == VERDICT_TEXT
    assert Verdict.model_validate_json(response.raw_output) == Verdict()
    assert response.provider is Provider.OLLAMA
    assert response.model_id == "model-named-by-the-reply"
    assert (response.input_tokens, response.output_tokens) == (900, 60)
    assert response.cost_usd_estimate is None


def test_reply_that_names_no_model_gives_the_requested_id() -> None:
    reply = {k: v for k, v in _reply().items() if k != "model"}

    built = OllamaProvider(model_id="model-of-the-constructor", transport=_answering(reply))

    assert built.complete(_request()).model_id == "model-of-the-constructor"
    assert built.complete(_request(model_id="other")).model_id == "other"


@pytest.mark.parametrize(
    ("prompt_tokens", "answer_tokens"),
    [(16000, 384), (16384, 0), (20000, 50), (0, 16384)],
)
def test_reply_from_a_full_context_window_is_no_answer(
    prompt_tokens: int, answer_tokens: int
) -> None:
    reply = _reply(prompt_eval_count=prompt_tokens, eval_count=answer_tokens)

    with pytest.raises(LLMError) as caught:
        OllamaProvider(model_id="m", transport=_answering(reply)).complete(_request())

    assert caught.value.kind is LLMErrorKind.UNAVAILABLE
    assert str(caught.value) == errors.TEXTS[errors.CONTEXT_FULL]
    _assert_fixed_text(caught.value)


def test_reply_one_token_under_the_window_is_returned() -> None:
    reply = _reply(prompt_eval_count=16000, eval_count=383)

    response = OllamaProvider(model_id="m", transport=_answering(reply)).complete(_request())

    assert (response.input_tokens, response.output_tokens) == (16000, 383)


def test_window_of_the_constructor_is_the_one_checked() -> None:
    reply = _reply(prompt_eval_count=900, eval_count=124)
    transport = _answering(reply)

    with pytest.raises(LLMError) as caught:
        OllamaProvider(model_id="m", num_ctx=1024, transport=transport).complete(_request())

    assert str(caught.value) == errors.TEXTS[errors.CONTEXT_FULL]
    assert transport.sent["options"]["num_ctx"] == 1024


def test_reply_that_reports_no_token_count_is_returned() -> None:
    reply = {k: v for k, v in _reply().items() if k not in ("prompt_eval_count", "eval_count")}

    response = OllamaProvider(model_id="m", transport=_answering(reply)).complete(_request())

    assert response.raw_output == VERDICT_TEXT
    assert (response.input_tokens, response.output_tokens) == (0, 0)


@pytest.mark.parametrize(
    "over",
    [{"done": False}, {"done_reason": "length"}],
)
def test_reply_that_was_cut_short_is_no_answer(over: dict[str, Any]) -> None:
    with pytest.raises(LLMError) as caught:
        OllamaProvider(model_id="m", transport=_answering(_reply(**over))).complete(_request())

    assert caught.value.kind is LLMErrorKind.UNAVAILABLE
    _assert_fixed_text(caught.value)


# --- failures ----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("status", "kind"),
    [
        (429, LLMErrorKind.RATE_LIMIT),
        (500, LLMErrorKind.UNAVAILABLE),
        (503, LLMErrorKind.UNAVAILABLE),
        (599, LLMErrorKind.UNAVAILABLE),
        (400, LLMErrorKind.UNAVAILABLE),
        (404, LLMErrorKind.UNAVAILABLE),
        (201, LLMErrorKind.UNAVAILABLE),
        (302, LLMErrorKind.UNAVAILABLE),
    ],
)
def test_status_that_is_not_200_is_typed(status: int, kind: LLMErrorKind) -> None:
    body = json.dumps({"error": f"model failed {ERROR_MARKER}", "note": REPLY_MARKER}).encode()
    transport = RecordingTransport((status, body))

    with pytest.raises(LLMError) as caught:
        OllamaProvider(model_id="m", transport=transport).complete(_request())

    assert caught.value.kind is kind
    _assert_fixed_text(caught.value)


@pytest.mark.parametrize(
    ("raised", "kind"),
    [
        (TimeoutError(ERROR_MARKER), LLMErrorKind.TIMEOUT),
        (ConnectionRefusedError(61, ERROR_MARKER), LLMErrorKind.UNAVAILABLE),
        (OSError(ERROR_MARKER), LLMErrorKind.UNAVAILABLE),
    ],
)
def test_no_reply_is_typed(raised: BaseException, kind: LLMErrorKind) -> None:
    with pytest.raises(LLMError) as caught:
        OllamaProvider(model_id="m", transport=RecordingTransport(raised)).complete(_request())

    assert caught.value.kind is kind
    _assert_fixed_text(caught.value)


@pytest.mark.parametrize(
    "body",
    [
        f"not json {REPLY_MARKER}".encode(),
        json.dumps([_reply()]).encode(),
        json.dumps(REPLY_MARKER).encode(),
        b"",
        b"\xff\xfe",
        b"[" * 100_000,
        json.dumps({k: v for k, v in _reply().items() if k != "message"}).encode(),
        json.dumps(_reply(message={"role": "assistant"})).encode(),
        json.dumps(_reply(message={"role": "assistant", "content": ""})).encode(),
        json.dumps(_reply(message={"role": "assistant", "content": 7})).encode(),
        json.dumps(_reply(message=REPLY_MARKER)).encode(),
    ],
    ids=[
        "not-json",
        "a-list",
        "a-string",
        "empty",
        "not-text",
        "nested-too-deep",
        "no-message",
        "no-content",
        "empty-content",
        "content-not-text",
        "message-not-an-object",
    ],
)
def test_body_without_an_answer_is_unavailable(body: bytes) -> None:
    with pytest.raises(LLMError) as caught:
        OllamaProvider(model_id="m", transport=RecordingTransport((200, body))).complete(_request())

    assert caught.value.kind is LLMErrorKind.UNAVAILABLE
    _assert_fixed_text(caught.value)


def test_body_over_the_size_limit_is_unavailable(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(http, "MAX_RESPONSE_BYTES", 32)

    with pytest.raises(LLMError) as caught:
        OllamaProvider(model_id="m", transport=_answering()).complete(_request())

    assert caught.value.kind is LLMErrorKind.UNAVAILABLE
    assert str(caught.value) == errors.TEXTS[errors.REPLY_TOO_LARGE]
    _assert_fixed_text(caught.value)


def test_error_of_another_kind_from_the_transport_reaches_the_caller() -> None:
    class Odd(Exception):
        pass

    with pytest.raises(Odd):
        OllamaProvider(model_id="m", transport=RecordingTransport(Odd())).complete(_request())


# --- the constructor ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "over",
    [
        {"base_url": "file:///etc/hosts"},
        {"base_url": "ftp://127.0.0.1/"},
        {"base_url": "127.0.0.1:11434"},
        {"base_url": "http://"},
        {"base_url": "http://user:value-that-must-not-show@127.0.0.1:11434"},
        {"base_url": "http://127.0.0.1:port"},
        {"base_url": "http://127.0.0.1:11434/?q=value-that-must-not-show"},
        {"model_id": ""},
        {"num_ctx": 0},
        {"timeout_s": 0.0},
    ],
)
def test_constructor_argument_that_cannot_be_used_is_a_value_error(over: dict[str, Any]) -> None:
    fields: dict[str, Any] = {"model_id": "m"}
    fields.update(over)

    with pytest.raises(ValueError) as caught:
        OllamaProvider(**fields)

    assert "value-that-must-not-show" not in str(caught.value)


# --- post_json ---------------------------------------------------------------------------------


def test_post_json_returns_the_decoded_object_and_can_be_told_a_kind() -> None:
    transport = RecordingTransport((529, b"{}"))

    def classify(status: int, body: bytes) -> tuple[LLMErrorKind, str] | None:
        return (LLMErrorKind.RATE_LIMIT, errors.OVERLOADED) if status == 529 else None

    with pytest.raises(LLMError) as caught:
        post_json(transport, "http://127.0.0.1:1/x", {}, {"a": 1}, 5.0, classify=classify)
    answered = post_json(
        RecordingTransport((200, b'{"a": [1, 2]}')), "http://127.0.0.1:1/x", {}, {"a": 1}, 5.0
    )

    assert caught.value.kind is LLMErrorKind.RATE_LIMIT
    assert answered == {"a": [1, 2]}
    assert json.loads(transport.calls[0]["body"]) == {"a": 1}


# --- the default transport against a loopback stand-in server ----------------------------------


class _StandIn(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self) -> None:
        super().__init__(("127.0.0.1", 0), _Handler)
        self.paths: list[str] = []
        self.bodies: list[bytes] = []
        self.headers_seen: list[dict[str, str]] = []
        self.release = threading.Event()

    @property
    def base(self) -> str:
        return f"http://127.0.0.1:{self.server_address[1]}"


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:
        return

    def _send(self, status: int, body: bytes, headers: Mapping[str, str] | None = None) -> None:
        self.send_response(status)
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:
        server = self.server
        assert isinstance(server, _StandIn)
        length = int(self.headers.get("Content-Length", "0"))
        server.paths.append(self.path)
        server.bodies.append(self.rfile.read(length))
        server.headers_seen.append({k.lower(): v for k, v in self.headers.items()})
        if self.path == "/ok":
            self._send(200, json.dumps({"seen": REPLY_MARKER}).encode())
        elif self.path == "/limited":
            self._send(429, json.dumps({"error": ERROR_MARKER}).encode())
        elif self.path == "/moved":
            self._send(302, b"", {"Location": f"{server.base}/ok"})
        elif self.path == "/large":
            self._send(200, b"x" * 4096)
        elif self.path == "/silent":
            server.release.wait(30.0)
        elif self.path == "/drip":
            self.send_response(200)
            self.send_header("Content-Length", "100000")
            self.end_headers()
            for _ in range(300):
                if server.release.is_set():
                    break
                try:
                    self.wfile.write(b"x")
                    self.wfile.flush()
                except OSError:
                    break
                server.release.wait(0.1)
        else:
            self._send(404, json.dumps({"error": ERROR_MARKER}).encode())


@pytest.fixture
def stand_in() -> Iterator[_StandIn]:
    server = _StandIn()
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05})
    thread.daemon = True
    thread.start()
    try:
        yield server
    finally:
        server.release.set()
        server.shutdown()
        server.server_close()
        thread.join(5.0)


def test_default_transport_returns_a_200_reply(stand_in: _StandIn) -> None:
    status, body = default_transport(
        f"{stand_in.base}/ok",
        {"content-type": "application/json", "x-test": "one"},
        b'{"q": 1}',
        5.0,
    )

    assert status == 200
    assert json.loads(body) == {"seen": REPLY_MARKER}
    assert stand_in.bodies == [b'{"q": 1}']
    assert stand_in.headers_seen[0]["x-test"] == "one"
    assert stand_in.headers_seen[0]["content-type"] == "application/json"


def test_default_transport_reports_a_429_as_a_status(stand_in: _StandIn) -> None:
    status, body = default_transport(f"{stand_in.base}/limited", {}, b"{}", 5.0)

    assert status == 429
    assert json.loads(body) == {"error": ERROR_MARKER}


def test_default_transport_follows_no_redirect(stand_in: _StandIn) -> None:
    status, _ = default_transport(f"{stand_in.base}/moved", {}, b"{}", 5.0)

    assert status == 302
    assert stand_in.paths == ["/moved"]


def test_default_transport_uses_no_proxy_of_the_environment(
    stand_in: _StandIn, monkeypatch: pytest.MonkeyPatch
) -> None:
    closed = socket.socket()
    closed.bind(("127.0.0.1", 0))
    dead = f"http://127.0.0.1:{closed.getsockname()[1]}"
    closed.close()
    for name in ("HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "ALL_PROXY"):
        monkeypatch.setenv(name, dead)
    monkeypatch.delenv("NO_PROXY", raising=False)
    monkeypatch.delenv("no_proxy", raising=False)

    status, _ = default_transport(f"{stand_in.base}/ok", {}, b"{}", 5.0)

    assert status == 200


def test_default_transport_closed_port_is_a_refused_connection() -> None:
    closed = socket.socket()
    closed.bind(("127.0.0.1", 0))
    port = closed.getsockname()[1]
    closed.close()

    with pytest.raises(OSError) as caught:
        default_transport(f"http://127.0.0.1:{port}/api/chat", {}, b"{}", 5.0)

    assert not isinstance(caught.value, TimeoutError)


def test_default_transport_server_that_never_answers_ends_at_the_timeout(
    stand_in: _StandIn,
) -> None:
    started = time.monotonic()
    with pytest.raises(TimeoutError):
        default_transport(f"{stand_in.base}/silent", {}, b"{}", 0.5)

    assert time.monotonic() - started < 5.0


def test_default_transport_slow_reply_ends_at_the_total_timeout(stand_in: _StandIn) -> None:
    started = time.monotonic()
    with pytest.raises(TimeoutError):
        default_transport(f"{stand_in.base}/drip", {}, b"{}", 0.6)

    assert time.monotonic() - started < 5.0


def test_default_transport_reads_one_byte_over_the_limit_at_most(
    stand_in: _StandIn, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(http, "MAX_RESPONSE_BYTES", 100)

    status, body = default_transport(f"{stand_in.base}/large", {}, b"{}", 5.0)

    assert status == 200
    assert len(body) == 101


@pytest.mark.parametrize(
    "url",
    ["file:///etc/hosts", "ftp://127.0.0.1/x", "http://user:pw@127.0.0.1/x", "//127.0.0.1/x"],
)
def test_default_transport_takes_only_plain_http_and_https_addresses(url: str) -> None:
    with pytest.raises(ValueError) as caught:
        default_transport(url, {}, b"{}", 5.0)

    assert "pw" not in str(caught.value)


def test_provider_with_the_default_transport_against_the_stand_in(stand_in: _StandIn) -> None:
    provider = OllamaProvider(model_id="m", base_url=stand_in.base, timeout_s=5.0)

    with pytest.raises(LLMError) as caught:
        provider.complete(_request())

    # The stand-in answers 404 on the chat path: an error status, typed, with a fixed text.
    assert stand_in.paths == ["/api/chat"]
    assert json.loads(stand_in.bodies[0])["model"] == "m"
    assert caught.value.kind is LLMErrorKind.UNAVAILABLE
    _assert_fixed_text(caught.value)


def test_provider_against_a_closed_port_is_unavailable() -> None:
    closed = socket.socket()
    closed.bind(("127.0.0.1", 0))
    port = closed.getsockname()[1]
    closed.close()
    provider = OllamaProvider(model_id="m", base_url=f"http://127.0.0.1:{port}", timeout_s=5.0)

    with pytest.raises(LLMError) as caught:
        provider.complete(_request())

    assert caught.value.kind is LLMErrorKind.UNAVAILABLE
    assert str(caught.value) == errors.TEXTS[errors.UNREACHABLE]
    _assert_fixed_text(caught.value)
