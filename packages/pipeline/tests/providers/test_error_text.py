"""Error texts across the three providers, and what the modules may call.

The sweep drives every failure path of every provider through an injected
runner or transport that plants one marker in the error output, one in the
reply and one in the input. No marker may reach an error.
"""

from __future__ import annotations

import ast
import json
import secrets
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

import pytest

from crossguard_contracts import Verdict
from crossguard_pipeline import providers
from crossguard_pipeline.ports import LLMError, LLMErrorKind, LLMProvider, LLMRequest
from crossguard_pipeline.providers import (
    AnthropicApiProvider,
    ClaudeSubscriptionProvider,
    OllamaProvider,
    errors,
)
from crossguard_pipeline.providers.claude_cli import Completed

ERROR_MARKER = "quokka-in-the-error-output"
REPLY_MARKER = "okapi-in-the-reply"
INPUT_MARKER = "tapir-in-the-input"
MARKERS = (ERROR_MARKER, REPLY_MARKER, INPUT_MARKER)

UNAVAILABLE = LLMErrorKind.UNAVAILABLE
TIMEOUT = LLMErrorKind.TIMEOUT
RATE = LLMErrorKind.RATE_LIMIT
USAGE = LLMErrorKind.USAGE_LIMIT

VERDICT_TEXT = Verdict().model_dump_json()
REQUEST = LLMRequest(
    purpose="verdict",
    system_prompt=f"system prompt of the test {INPUT_MARKER}",
    input_text=f"input of the test {INPUT_MARKER}",
    json_schema=Verdict.model_json_schema(),
    model_id="",
)

Case = tuple[str, LLMErrorKind, Callable[[], LLMProvider]]


def _dump(value: object) -> bytes:
    return json.dumps(value).encode()


# --- claude_subscription ------------------------------------------------------------------------


def _claude(outcome: Completed | BaseException, **over: Any) -> Callable[[], LLMProvider]:
    def runner(
        argv: Sequence[str], stdin: bytes, env: Mapping[str, str], cwd: Path, timeout_s: float
    ) -> Completed:
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome

    def build() -> LLMProvider:
        return ClaudeSubscriptionProvider(
            model_id="m", home=Path("/srv/home"), runner=runner, **over
        )

    return build


def _claude_result(**over: Any) -> dict[str, Any]:
    result: dict[str, Any] = {
        "type": "result",
        "subtype": "success",
        "is_error": False,
        "result": f"text of the result {REPLY_MARKER}",
        "structured_output": {"note": REPLY_MARKER},
        "errors": [ERROR_MARKER],
    }
    result.update(over)
    return result


def _claude_cases() -> list[Case]:
    limit_text = f"You've hit your session limit {ERROR_MARKER}"
    return [
        ("claude/timeout", TIMEOUT, _claude(TimeoutError(ERROR_MARKER))),
        ("claude/missing", UNAVAILABLE, _claude(FileNotFoundError(2, ERROR_MARKER))),
        ("claude/not-runnable", UNAVAILABLE, _claude(PermissionError(13, ERROR_MARKER))),
        ("claude/exit-no-json", UNAVAILABLE, _claude(Completed(1, ERROR_MARKER.encode()))),
        ("claude/exit-with-result", UNAVAILABLE, _claude(Completed(2, _dump(_claude_result())))),
        (
            "claude/usage-limit",
            USAGE,
            _claude(Completed(1, _dump(_claude_result(is_error=True, result=limit_text)))),
        ),
        (
            "claude/rate-limit",
            RATE,
            _claude(
                Completed(
                    1,
                    _dump(_claude_result(is_error=True, api_error_status=429, result=ERROR_MARKER)),
                )
            ),
        ),
        (
            "claude/overloaded",
            RATE,
            _claude(
                Completed(
                    0,
                    _dump(_claude_result(is_error=True, api_error_status=529, result=ERROR_MARKER)),
                )
            ),
        ),
        (
            "claude/error-result",
            UNAVAILABLE,
            _claude(Completed(0, _dump(_claude_result(is_error=True, result=ERROR_MARKER)))),
        ),
        (
            "claude/error-subtype",
            UNAVAILABLE,
            _claude(Completed(0, _dump(_claude_result(subtype="error_during_execution")))),
        ),
        ("claude/not-json", UNAVAILABLE, _claude(Completed(0, REPLY_MARKER.encode()))),
        ("claude/not-an-object", UNAVAILABLE, _claude(Completed(0, _dump([REPLY_MARKER])))),
        (
            "claude/no-structured-value",
            UNAVAILABLE,
            _claude(Completed(0, _dump(_claude_result(structured_output=None)))),
        ),
        (
            "claude/token-file-missing",
            UNAVAILABLE,
            _claude(
                Completed(0, _dump(_claude_result())),
                oauth_token_file=Path(f"/nonexistent/{ERROR_MARKER}/token"),
            ),
        ),
    ]


# --- the two HTTP providers ---------------------------------------------------------------------


def _transport(
    outcome: tuple[int, bytes] | BaseException,
) -> Callable[[str, Mapping[str, str], bytes, float], tuple[int, bytes]]:
    def transport(
        url: str, headers: Mapping[str, str], body: bytes, timeout_s: float
    ) -> tuple[int, bytes]:
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome

    return transport


def _ollama(outcome: tuple[int, bytes] | BaseException) -> Callable[[], LLMProvider]:
    return lambda: OllamaProvider(model_id="m", transport=_transport(outcome))


def _ollama_reply(**over: Any) -> dict[str, Any]:
    reply: dict[str, Any] = {
        "model": "m",
        "message": {"role": "assistant", "content": f"{REPLY_MARKER} {VERDICT_TEXT}"},
        "done": True,
        "done_reason": "stop",
        "prompt_eval_count": 10,
        "eval_count": 10,
    }
    reply.update(over)
    return reply


def _ollama_cases() -> list[Case]:
    error_body = _dump({"error": ERROR_MARKER, "note": REPLY_MARKER})
    return [
        ("ollama/timeout", TIMEOUT, _ollama(TimeoutError(ERROR_MARKER))),
        ("ollama/refused", UNAVAILABLE, _ollama(ConnectionRefusedError(61, ERROR_MARKER))),
        ("ollama/429", RATE, _ollama((429, error_body))),
        ("ollama/500", UNAVAILABLE, _ollama((500, error_body))),
        ("ollama/503", UNAVAILABLE, _ollama((503, error_body))),
        ("ollama/404", UNAVAILABLE, _ollama((404, error_body))),
        ("ollama/not-json", UNAVAILABLE, _ollama((200, REPLY_MARKER.encode()))),
        ("ollama/not-an-object", UNAVAILABLE, _ollama((200, _dump([REPLY_MARKER])))),
        ("ollama/no-content", UNAVAILABLE, _ollama((200, _dump(_ollama_reply(message={}))))),
        (
            "ollama/context-full",
            UNAVAILABLE,
            _ollama((200, _dump(_ollama_reply(prompt_eval_count=16384)))),
        ),
        ("ollama/not-done", UNAVAILABLE, _ollama((200, _dump(_ollama_reply(done=False))))),
        ("ollama/cut", UNAVAILABLE, _ollama((200, _dump(_ollama_reply(done_reason="length"))))),
        ("ollama/too-large", UNAVAILABLE, _ollama((200, b"x" * (5 * 1024 * 1024)))),
    ]


def _anthropic(outcome: tuple[int, bytes] | BaseException) -> Callable[[], LLMProvider]:
    return lambda: AnthropicApiProvider(
        api_key=secrets.token_hex(24), model_id="m", transport=_transport(outcome)
    )


def _anthropic_reply(**over: Any) -> dict[str, Any]:
    reply: dict[str, Any] = {
        "model": "m",
        "content": [{"type": "text", "text": f"{REPLY_MARKER} {VERDICT_TEXT}"}],
        "stop_reason": "end_turn",
        "usage": {"input_tokens": 1, "output_tokens": 1},
    }
    reply.update(over)
    return reply


def _anthropic_cases() -> list[Case]:
    def body(kind: str, **details: Any) -> bytes:
        error: dict[str, Any] = {"type": kind, "message": ERROR_MARKER}
        if details:
            error["details"] = details
        return _dump({"type": "error", "error": error, "note": REPLY_MARKER})

    return [
        ("anthropic/timeout", TIMEOUT, _anthropic(TimeoutError(ERROR_MARKER))),
        ("anthropic/reset", UNAVAILABLE, _anthropic(ConnectionResetError(54, ERROR_MARKER))),
        ("anthropic/401", UNAVAILABLE, _anthropic((401, body("authentication_error")))),
        ("anthropic/403", UNAVAILABLE, _anthropic((403, body("permission_error")))),
        ("anthropic/429", RATE, _anthropic((429, body("rate_limit_error")))),
        (
            "anthropic/spend-cap",
            USAGE,
            _anthropic((429, body("rate_limit_error", error_code="enforced_spend_limit_reached"))),
        ),
        ("anthropic/529", RATE, _anthropic((529, body("overloaded_error")))),
        ("anthropic/500", UNAVAILABLE, _anthropic((500, body("api_error")))),
        ("anthropic/400", UNAVAILABLE, _anthropic((400, body("invalid_request_error")))),
        ("anthropic/not-json", UNAVAILABLE, _anthropic((200, REPLY_MARKER.encode()))),
        (
            "anthropic/refusal",
            UNAVAILABLE,
            _anthropic((200, _dump(_anthropic_reply(stop_reason="refusal")))),
        ),
        (
            "anthropic/max-tokens",
            UNAVAILABLE,
            _anthropic((200, _dump(_anthropic_reply(stop_reason="max_tokens")))),
        ),
        (
            "anthropic/no-text",
            UNAVAILABLE,
            _anthropic((200, _dump(_anthropic_reply(content=[{"type": "other", "x": 1}])))),
        ),
    ]


CASES: list[Case] = [*_claude_cases(), *_ollama_cases(), *_anthropic_cases()]


@pytest.mark.parametrize(("kind", "build"), [case[1:] for case in CASES], ids=[c[0] for c in CASES])
def test_no_error_of_any_provider_carries_text_it_did_not_write(
    kind: LLMErrorKind, build: Callable[[], LLMProvider]
) -> None:
    provider = build()

    with pytest.raises(LLMError) as caught:
        provider.complete(REQUEST)

    error = caught.value
    assert error.kind is kind
    assert str(error) in errors.TEXTS.values()
    for text in (str(error), repr(error), repr(error.args), repr(vars(error))):
        for marker in MARKERS:
            assert marker not in text
    assert error.__cause__ is None
    assert error.__context__ is None
    for marker in MARKERS:
        assert marker not in repr(provider)


def test_sweep_covers_the_three_providers() -> None:
    prefixes = {case[0].split("/")[0] for case in CASES}

    assert prefixes == {"claude", "ollama", "anthropic"}
    assert len(set(errors.TEXTS.values())) == len(errors.TEXTS)


# --- what the modules may call ------------------------------------------------------------------


def _modules() -> dict[str, ast.Module]:
    folder = Path(providers.__file__).parent
    return {
        path.name: ast.parse(path.read_text(encoding="utf-8"))
        for path in sorted(folder.glob("*.py"))
    }


def _called_names(tree: ast.AST) -> list[tuple[str, ast.Call]]:
    calls: list[tuple[str, ast.Call]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            target = node.func
            if isinstance(target, ast.Name):
                calls.append((target.id, node))
            elif isinstance(target, ast.Attribute):
                calls.append((target.attr, node))
    return calls


def _imported(tree: ast.AST) -> set[str]:
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            names.add(node.module or "")
            names.update(alias.name for alias in node.names)
    return names


def test_modules_of_the_package_are_the_expected_ones() -> None:
    assert set(_modules()) == {
        "__init__.py",
        "anthropic_api.py",
        "claude_cli.py",
        "errors.py",
        "http.py",
        "ollama.py",
        "recovery.py",
        "select.py",
    }


def test_llm_error_is_built_only_in_errors() -> None:
    for name, tree in _modules().items():
        built = [call for called, call in _called_names(tree) if called == "LLMError"]
        assert (name == "errors.py") == bool(built), name


def test_no_module_logs_or_prints() -> None:
    for name, tree in _modules().items():
        assert "logging" not in _imported(tree), name
        assert "print" not in {called for called, _ in _called_names(tree)}, name
        assert "warnings" not in _imported(tree), name


def test_only_recovery_sleeps_and_only_through_its_argument() -> None:
    for name, tree in _modules().items():
        sleeps = [call for called, call in _called_names(tree) if called == "sleep"]
        if name != "recovery.py":
            assert sleeps == [], name
            assert "sleep" not in _imported(tree), name
            continue
        assert len(sleeps) == 1
        assert all(isinstance(call.func, ast.Name) for call in sleeps)
        assert not {"time", "datetime", "sleep", "asyncio", "threading"} & _imported(tree)
        (function,) = [
            node
            for node in ast.walk(tree)
            if isinstance(node, ast.FunctionDef) and node.name == "complete_with_recovery"
        ]
        assert "sleep" in {argument.arg for argument in function.args.kwonlyargs}
        assert "clock" in {argument.arg for argument in function.args.kwonlyargs}
        assigned = {
            target.id
            for node in ast.walk(tree)
            if isinstance(node, ast.Assign)
            for target in node.targets
            if isinstance(target, ast.Name)
        }
        assert not {"sleep", "clock"} & assigned


def test_public_names_of_the_package() -> None:
    for name in (
        "ClaudeSubscriptionProvider",
        "OllamaProvider",
        "AnthropicApiProvider",
        "select_provider",
        "requested_model_id",
        "ProviderConfigError",
        "complete_with_recovery",
        "BACKOFF_SECONDS",
        "Transport",
        "Runner",
    ):
        assert name in providers.__all__
        assert getattr(providers, name) is not None
