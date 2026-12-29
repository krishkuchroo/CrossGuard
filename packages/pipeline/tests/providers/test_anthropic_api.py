"""The anthropic_api provider against an injected transport.

The provider is unfunded: no test here, and no gate, calls the service. The
key of every test is built at run time.
"""

from __future__ import annotations

import ast
import json
import secrets
from collections.abc import Mapping
from pathlib import Path
from typing import Any, cast

import pytest

from crossguard_contracts import ProofTest, Provider, Verdict
from crossguard_pipeline.patch_requests import PatchAnswer
from crossguard_pipeline.ports import LLMError, LLMErrorKind, LLMRequest
from crossguard_pipeline.providers import anthropic_api, errors, select
from crossguard_pipeline.providers.anthropic_api import AnthropicApiProvider, accepted_schema

REPLY_MARKER = "okapi-in-the-reply"
INPUT_MARKER = "tapir-in-the-input"
ERROR_MARKER = "quokka-in-the-error"
MARKERS = (REPLY_MARKER, INPUT_MARKER, ERROR_MARKER)

SCHEMA: dict[str, object] = Verdict.model_json_schema()
VERDICT_TEXT = Verdict().model_dump_json()


def _key() -> str:
    return secrets.token_hex(24)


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
    """A reply in the documented shape of a Messages call."""
    reply: dict[str, Any] = {
        "id": "msg_of_the_test",
        "type": "message",
        "role": "assistant",
        "model": "model-named-by-the-reply",
        "content": [{"type": "text", "text": VERDICT_TEXT}],
        "stop_reason": "end_turn",
        "usage": {
            "input_tokens": 700,
            "output_tokens": 55,
            "cache_creation_input_tokens": 0,
            "cache_read_input_tokens": 0,
        },
    }
    reply.update(over)
    return reply


class RecordingTransport:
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


def _provider(transport: RecordingTransport, key: str | None = None, **over: Any) -> Any:
    fields: dict[str, Any] = {"model_id": "model-of-the-constructor"}
    fields.update(over)
    return AnthropicApiProvider(api_key=key or _key(), transport=transport, **fields)


def _assert_fixed_text(error: LLMError, *secret_values: str) -> None:
    assert str(error) in errors.TEXTS.values()
    for text in (str(error), repr(error), repr(error.args), repr(vars(error))):
        for marker in (*MARKERS, *secret_values):
            assert marker not in text
    assert error.__cause__ is None
    assert error.__context__ is None


# --- the request ------------------------------------------------------------------------------


def test_request_goes_to_the_messages_address_with_the_documented_headers() -> None:
    key = _key()
    transport = _answering()

    _provider(transport, key).complete(_request())

    call = transport.calls[0]
    assert call["url"] == "https://api.anthropic.com/v1/messages"
    assert call["headers"] == {
        "authorization": f"Bearer {key}",
        "anthropic-version": anthropic_api.API_VERSION,
        "content-type": "application/json",
    }
    assert key not in call["url"]
    assert key.encode() not in call["body"]


def test_request_body_has_model_limit_system_message_and_schema() -> None:
    transport = _answering()

    _provider(transport, max_tokens=2048).complete(_request())

    assert transport.sent == {
        "model": "model-of-the-constructor",
        "max_tokens": 2048,
        "system": "system prompt of the test",
        "messages": [{"role": "user", "content": f"input of the test {INPUT_MARKER}"}],
        "output_config": {
            "format": {"type": "json_schema", "schema": accepted_schema(SCHEMA)},
        },
    }


def test_base_address_and_model_of_the_request() -> None:
    transport = _answering()
    provider = _provider(transport, base_url="https://gateway.internal:8443/anthropic/")

    provider.complete(_request(model_id="model-of-the-request"))

    assert transport.calls[0]["url"] == "https://gateway.internal:8443/anthropic/v1/messages"
    assert transport.sent["model"] == "model-of-the-request"
    assert provider.model_id == "model-of-the-constructor"
    assert provider.provider is Provider.ANTHROPIC_API


def test_timeout_is_the_requests_when_set_else_the_constructors() -> None:
    transport = _answering()

    _provider(transport).complete(_request())
    _provider(transport, timeout_s=50.0).complete(_request(timeout_s=4.0))

    assert [call["timeout_s"] for call in transport.calls] == [180.0, 4.0]


# --- the schema that is sent -------------------------------------------------------------------


def _keywords(node: object, *, names: bool = False) -> set[str]:
    """Every schema keyword in ``node``; the keys of a map of names are not keywords."""
    found: set[str] = set()
    if isinstance(node, dict):
        for key, value in cast("dict[str, object]", node).items():
            if not names:
                found.add(key)
            if not names and key in ("enum", "const", "default", "required"):
                continue
            found |= _keywords(value, names=not names and key in ("properties", "$defs"))
    elif isinstance(node, list):
        for item in cast("list[object]", node):
            found |= _keywords(item)
    return found


@pytest.mark.parametrize("contract", [Verdict, PatchAnswer, ProofTest])
def test_sent_schema_has_no_keyword_the_documentation_says_is_refused(contract: Any) -> None:
    schema: dict[str, object] = contract.model_json_schema()

    sent = accepted_schema(schema)

    assert not _keywords(sent) & set(anthropic_api.REFUSED_KEYWORDS)
    assert _keywords(schema) - _keywords(sent) <= set(anthropic_api.REFUSED_KEYWORDS)
    assert schema == contract.model_json_schema()


def test_only_the_refused_keywords_are_removed_from_the_verdict_schema() -> None:
    sent = accepted_schema(SCHEMA)

    assert _keywords(SCHEMA) - _keywords(sent) == {"minimum"}
    restored = json.loads(json.dumps(sent))
    for name in ("start", "end"):
        restored["$defs"]["LineRange"]["properties"][name]["minimum"] = 1
    assert restored == json.loads(json.dumps(SCHEMA))


def test_property_named_like_a_refused_keyword_is_kept() -> None:
    schema: dict[str, object] = {
        "type": "object",
        "properties": {
            "minimum": {"type": "integer", "minimum": 3, "maximum": 9, "multipleOf": 3},
            "items": {"type": "array", "minItems": 1, "maxItems": 4, "uniqueItems": True},
            "many": {"type": "array", "minItems": 2},
        },
        "required": ["minimum", "items"],
        "additionalProperties": False,
    }

    assert accepted_schema(schema) == {
        "type": "object",
        "properties": {
            "minimum": {"type": "integer"},
            "items": {"type": "array", "minItems": 1},
            "many": {"type": "array"},
        },
        "required": ["minimum", "items"],
        "additionalProperties": False,
    }


# --- the reply ---------------------------------------------------------------------------------


def test_reply_becomes_a_response() -> None:
    response = _provider(_answering()).complete(_request())

    assert response.raw_output == VERDICT_TEXT
    assert Verdict.model_validate_json(response.raw_output) == Verdict()
    assert response.provider is Provider.ANTHROPIC_API
    assert response.model_id == "model-named-by-the-reply"
    assert (response.input_tokens, response.output_tokens) == (700, 55)
    assert response.cost_usd_estimate is None


def test_text_is_read_past_blocks_of_another_type() -> None:
    content = [
        {"type": "thinking", "thinking": "", "signature": "s"},
        {"type": "text", "text": VERDICT_TEXT},
    ]

    response = _provider(_answering(_reply(content=content))).complete(_request())

    assert response.raw_output == VERDICT_TEXT


def test_input_tokens_count_cached_tokens_too() -> None:
    usage = {
        "input_tokens": 5,
        "output_tokens": 9,
        "cache_creation_input_tokens": 100,
        "cache_read_input_tokens": 1000,
    }

    response = _provider(_answering(_reply(usage=usage))).complete(_request())

    assert (response.input_tokens, response.output_tokens) == (1105, 9)


def test_reply_that_names_no_model_gives_the_requested_id() -> None:
    reply = {k: v for k, v in _reply().items() if k != "model"}
    provider = _provider(_answering(reply))

    assert provider.complete(_request()).model_id == "model-of-the-constructor"
    assert provider.complete(_request(model_id="other")).model_id == "other"


# --- failures ----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("status", "body", "kind"),
    [
        (429, {"type": "error", "error": {"type": "rate_limit_error"}}, LLMErrorKind.RATE_LIMIT),
        (
            429,
            {
                "type": "error",
                "error": {
                    "type": "rate_limit_error",
                    "message": ERROR_MARKER,
                    "details": {"error_code": "enforced_spend_limit_reached"},
                },
            },
            LLMErrorKind.USAGE_LIMIT,
        ),
        (429, {"error": {"details": {"error_code": ERROR_MARKER}}}, LLMErrorKind.RATE_LIMIT),
        (429, {"error": ERROR_MARKER}, LLMErrorKind.RATE_LIMIT),
        (529, {"type": "error", "error": {"type": "overloaded_error"}}, LLMErrorKind.RATE_LIMIT),
        (
            401,
            {"type": "error", "error": {"type": "authentication_error"}},
            LLMErrorKind.UNAVAILABLE,
        ),
        (403, {"type": "error", "error": {"type": "permission_error"}}, LLMErrorKind.UNAVAILABLE),
        (
            400,
            {"type": "error", "error": {"type": "invalid_request_error"}},
            LLMErrorKind.UNAVAILABLE,
        ),
        (404, {}, LLMErrorKind.UNAVAILABLE),
        (413, {}, LLMErrorKind.UNAVAILABLE),
        (500, {}, LLMErrorKind.UNAVAILABLE),
        (504, {}, LLMErrorKind.UNAVAILABLE),
        (302, {}, LLMErrorKind.UNAVAILABLE),
    ],
)
def test_status_that_is_not_200_is_typed(
    status: int, body: dict[str, Any], kind: LLMErrorKind
) -> None:
    key = _key()
    body = {**body, "note": REPLY_MARKER, "echo": key}
    transport = RecordingTransport((status, json.dumps(body).encode()))

    with pytest.raises(LLMError) as caught:
        _provider(transport, key).complete(_request())

    assert caught.value.kind is kind
    _assert_fixed_text(caught.value, key)


def test_error_body_that_is_not_json_still_gives_the_kind_of_the_status() -> None:
    transport = RecordingTransport((429, f"<html>{ERROR_MARKER}</html>".encode()))

    with pytest.raises(LLMError) as caught:
        _provider(transport).complete(_request())

    assert caught.value.kind is LLMErrorKind.RATE_LIMIT
    _assert_fixed_text(caught.value)


@pytest.mark.parametrize(
    ("raised", "kind"),
    [
        (TimeoutError(ERROR_MARKER), LLMErrorKind.TIMEOUT),
        (ConnectionResetError(54, ERROR_MARKER), LLMErrorKind.UNAVAILABLE),
    ],
)
def test_no_reply_is_typed(raised: BaseException, kind: LLMErrorKind) -> None:
    key = _key()

    with pytest.raises(LLMError) as caught:
        _provider(RecordingTransport(raised), key).complete(_request())

    assert caught.value.kind is kind
    _assert_fixed_text(caught.value, key)


@pytest.mark.parametrize(
    "over",
    [
        {"stop_reason": "max_tokens"},
        {"stop_reason": "refusal", "stop_details": {"type": "refusal", "category": None}},
        {"stop_reason": "schema_enforcement_failed"},
        {"stop_reason": "model_context_window_exceeded"},
        {"stop_reason": "pause_turn"},
        {"stop_reason": None},
        {"content": []},
        {"content": [{"type": "thinking", "thinking": REPLY_MARKER}]},
        {"content": [{"type": "text", "text": ""}]},
        {"content": [{"type": "text", "text": 7}]},
        {"content": REPLY_MARKER},
        {"content": None},
    ],
)
def test_reply_without_a_full_structured_text_is_unavailable(over: dict[str, Any]) -> None:
    key = _key()

    with pytest.raises(LLMError) as caught:
        _provider(_answering(_reply(**over)), key).complete(_request())

    assert caught.value.kind is LLMErrorKind.UNAVAILABLE
    _assert_fixed_text(caught.value, key)


def test_refusal_and_cut_answer_have_their_own_texts() -> None:
    with pytest.raises(LLMError) as declined:
        _provider(_answering(_reply(stop_reason="refusal"))).complete(_request())
    with pytest.raises(LLMError) as cut:
        _provider(_answering(_reply(stop_reason="max_tokens"))).complete(_request())

    assert str(declined.value) == errors.TEXTS[errors.MODEL_DECLINED]
    assert str(cut.value) == errors.TEXTS[errors.ANSWER_INCOMPLETE]


# --- the key -----------------------------------------------------------------------------------


def test_key_is_in_no_repr_and_no_error(monkeypatch: pytest.MonkeyPatch) -> None:
    key = _key()
    other = _key()
    monkeypatch.setenv("ANTHROPIC_API_KEY", other)
    transport = RecordingTransport((401, json.dumps({"echo": key}).encode()))
    provider = _provider(transport, key)

    with pytest.raises(LLMError) as caught:
        provider.complete(_request())

    assert transport.calls[0]["headers"]["authorization"] == f"Bearer {key}"
    assert other not in repr(transport.calls)
    for text in (repr(provider), str(provider)):
        assert key not in text
    _assert_fixed_text(caught.value, key, other)


@pytest.mark.parametrize("key", ["", "two words", "line\nbreak", "tab\tinside", "k\u00e9y"])
def test_key_that_cannot_be_a_header_value_is_a_value_error(key: str) -> None:
    with pytest.raises(ValueError) as caught:
        AnthropicApiProvider(api_key=key, model_id="m")

    assert str(caught.value) in anthropic_api.CONSTRUCTOR_TEXTS
    if key:
        assert key not in str(caught.value)


@pytest.mark.parametrize(
    "over",
    [
        {"model_id": ""},
        {"max_tokens": 0},
        {"timeout_s": float("nan")},
        {"base_url": "ftp://api.invalid"},
        {"base_url": "https://user:value-that-must-not-show@api.invalid"},
        {"base_url": "https://api.invalid/?key=value-that-must-not-show"},
    ],
)
def test_constructor_argument_that_cannot_be_used_is_a_value_error(over: dict[str, Any]) -> None:
    fields: dict[str, Any] = {"api_key": _key(), "model_id": "m"}
    fields.update(over)

    with pytest.raises(ValueError) as caught:
        AnthropicApiProvider(**fields)

    assert str(caught.value) in anthropic_api.CONSTRUCTOR_TEXTS
    assert fields["api_key"] not in str(caught.value)


def test_modules_hold_no_read_of_the_environment() -> None:
    for module in (anthropic_api, select):
        source = Path(module.__file__ or "").read_text(encoding="utf-8")
        tree = ast.parse(source)
        imported = {
            alias.name
            for node in ast.walk(tree)
            if isinstance(node, ast.Import | ast.ImportFrom)
            for alias in node.names
        }
        attributes = {node.attr for node in ast.walk(tree) if isinstance(node, ast.Attribute)}
        names = {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)}

        assert not {"environ", "getenv", "environb", "putenv"} & (imported | attributes | names)
        assert "os" not in imported
