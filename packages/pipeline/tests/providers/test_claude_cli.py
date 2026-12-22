"""claude_subscription against a stand-in executable and an injected runner.

No test here starts the real tool or reaches a model. The stand-in is a small
Python script written into ``tmp_path``; it records what it was started with
and prints a canned result.
"""

from __future__ import annotations

import ast
import json
import os
import secrets
import sys
import time
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

import pytest

from crossguard_contracts import Provider, Verdict
from crossguard_pipeline.ports import LLMError, LLMErrorKind, LLMRequest
from crossguard_pipeline.providers import claude_cli, errors
from crossguard_pipeline.providers.claude_cli import ClaudeSubscriptionProvider, Completed

STDERR_MARKER = "quokka-on-stderr"
STDOUT_MARKER = "okapi-on-stdout"
INPUT_MARKER = "tapir-in-the-input"
MARKERS = (STDERR_MARKER, STDOUT_MARKER, INPUT_MARKER)

# Names an interpreter adds to its own environment at start (locale coercion on
# Linux, CoreFoundation on macOS). The stand-in is such an interpreter; the
# provider never sets them, which the injected-runner tests show exactly.
RETRIES = "CLAUDE_CODE_MAX_RETRIES"
INTERPRETER_NAMES = {"LC_CTYPE", "__CF_USER_TEXT_ENCODING"}

SCHEMA: dict[str, object] = Verdict.model_json_schema()

_STAND_IN = """#!{python}
import json, os, sys, time

record_path = {record!r}
stdin = sys.stdin.buffer.read() if {read_stdin!r} else b""
record = {{
    "pid": os.getpid(),
    "argv": sys.argv,
    "env": dict(os.environ),
    "cwd": os.getcwd(),
    "listing": sorted(os.listdir(".")),
    "stdin": stdin.decode("utf-8"),
}}
with open(record_path, "a", encoding="utf-8") as handle:
    handle.write(json.dumps(record) + "\\n")
if {sleep_s!r}:
    time.sleep({sleep_s!r})
out = {stdout!r}
err = {stderr!r}
for name in {echo_env!r}:
    out = out.replace("@" + name + "@", os.environ.get(name, ""))
    err = err.replace("@" + name + "@", os.environ.get(name, ""))
sys.stderr.write(err)
sys.stdout.write(out)
sys.exit({exit_code!r})
"""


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


def _verdict_value() -> dict[str, Any]:
    return Verdict().model_dump(mode="json")


def _result(**over: Any) -> dict[str, Any]:
    """A result object in the documented shape of ``--output-format json``."""
    result: dict[str, Any] = {
        "type": "result",
        "subtype": "success",
        "is_error": False,
        "result": "",
        "stop_reason": "end_turn",
        "total_cost_usd": 0.0125,
        "usage": {
            "input_tokens": 1200,
            "output_tokens": 80,
            "cache_creation_input_tokens": 0,
            "cache_read_input_tokens": 0,
        },
        "modelUsage": {"model-named-by-the-result": {"inputTokens": 1200, "outputTokens": 80}},
        "structured_output": _verdict_value(),
    }
    result.update(over)
    return result


def _stand_in(
    tmp_path: Path,
    *,
    stdout: str,
    stderr: str = "",
    exit_code: int = 0,
    sleep_s: float = 0.0,
    read_stdin: bool = True,
    echo_env: Sequence[str] = (),
) -> tuple[Path, Path]:
    """Write the stand-in; return its path and the file it appends its records to."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    record = tmp_path / "records.jsonl"
    script = bin_dir / "stand-in"
    script.write_text(
        _STAND_IN.format(
            python=sys.executable,
            record=str(record),
            stdout=stdout,
            stderr=stderr,
            exit_code=exit_code,
            sleep_s=sleep_s,
            read_stdin=read_stdin,
            echo_env=list(echo_env),
        ),
        encoding="utf-8",
    )
    script.chmod(0o755)
    return script, record


def _records(record: Path) -> list[dict[str, Any]]:
    if not record.exists():
        return []
    return [json.loads(line) for line in record.read_text(encoding="utf-8").splitlines()]


def _provider(tmp_path: Path, script: Path, **over: Any) -> ClaudeSubscriptionProvider:
    home = tmp_path / "home"
    home.mkdir(exist_ok=True)
    fields: dict[str, Any] = {"model_id": "model-of-the-constructor", "home": home}
    fields.update(over)
    return ClaudeSubscriptionProvider(executable=str(script), **fields)


class RecordingRunner:
    """An injected runner: records its arguments and returns a canned result."""

    def __init__(self, completed: Completed | BaseException) -> None:
        self._completed = completed
        self.calls: list[dict[str, Any]] = []

    def __call__(
        self,
        argv: Sequence[str],
        stdin: bytes,
        env: Mapping[str, str],
        cwd: Path,
        timeout_s: float,
    ) -> Completed:
        self.calls.append(
            {
                "argv": list(argv),
                "stdin": stdin,
                "env": dict(env),
                "cwd": cwd,
                "cwd_existed": cwd.is_dir(),
                "timeout_s": timeout_s,
            }
        )
        if isinstance(self._completed, BaseException):
            raise self._completed
        return self._completed


def _ok_runner() -> RecordingRunner:
    return RecordingRunner(Completed(returncode=0, stdout=json.dumps(_result()).encode()))


def _injected(runner: RecordingRunner, **over: Any) -> ClaudeSubscriptionProvider:
    fields: dict[str, Any] = {"model_id": "model-of-the-constructor", "home": Path("/srv/home")}
    fields.update(over)
    return ClaudeSubscriptionProvider(runner=runner, **fields)


def _assert_fixed_text(error: LLMError, *secret_values: str) -> None:
    assert str(error) in errors.TEXTS.values()
    for text in (str(error), repr(error), repr(error.args), repr(vars(error))):
        for marker in (*MARKERS, *secret_values):
            assert marker not in text
    assert error.__cause__ is None
    assert error.__context__ is None


# --- the argument list (spec 5.2 step 5, Appendix A) -------------------------------------


def test_argument_list_is_the_one_of_the_spec_element_by_element() -> None:
    provider = _injected(_ok_runner(), executable="/opt/tool/claude")
    request = _request()

    argv = provider.build_argv(request)

    assert argv[:19] == [
        "/opt/tool/claude",
        "-p",
        "--restricted",
        "--tools",
        "",
        "--strict-mcp-config",
        "--setting-sources",
        "",
        "--disable-slash-commands",
        "--permission-mode",
        "dontAsk",
        "--permission-prompts",
        "none",
        "--no-session-persistence",
        "--system-prompt",
        request.system_prompt,
        "--output-format",
        "json",
        "--json-schema",
    ]
    assert json.loads(argv[19]) == SCHEMA
    assert argv[20:] == ["--model", "model-of-the-constructor"]


def test_appendix_a_mistake_1_no_tool_denying_flag() -> None:
    argv = _injected(_ok_runner()).build_argv(_request())

    assert not [element for element in argv if element.lower().startswith("--disallowed")]


def test_appendix_a_mistake_2_setting_sources_is_present_and_empty() -> None:
    argv = _injected(_ok_runner()).build_argv(_request())

    assert argv.count("--setting-sources") == 1
    assert argv[argv.index("--setting-sources") + 1] == ""


def test_appendix_a_mistake_3_system_prompt_is_present() -> None:
    request = _request(system_prompt="the verifier prompt of this test")

    argv = _injected(_ok_runner()).build_argv(request)

    assert argv.count("--system-prompt") == 1
    assert argv[argv.index("--system-prompt") + 1] == "the verifier prompt of this test"


def test_model_is_the_requests_when_set_else_the_constructors() -> None:
    provider = _injected(_ok_runner())

    assert provider.build_argv(_request(model_id="model-of-the-request"))[-2:] == [
        "--model",
        "model-of-the-request",
    ]
    assert provider.build_argv(_request(model_id=""))[-2:] == [
        "--model",
        "model-of-the-constructor",
    ]
    assert provider.model_id == "model-of-the-constructor"
    assert provider.provider is Provider.CLAUDE_SUBSCRIPTION


def test_input_text_is_in_no_argument() -> None:
    request = _request()

    argv = _injected(_ok_runner()).build_argv(request)

    assert all(INPUT_MARKER not in element for element in argv)
    assert request.input_text not in argv


# --- the call against the stand-in executable ---------------------------------------------


def test_stand_in_gets_input_on_stdin_in_a_new_empty_directory(tmp_path: Path) -> None:
    script, record = _stand_in(tmp_path, stdout=json.dumps(_result()))
    provider = _provider(tmp_path, script)

    provider.complete(_request())
    provider.complete(_request())

    first, second = _records(record)
    assert first["stdin"] == _request().input_text
    assert first["argv"][1:3] == ["-p", "--restricted"]
    assert first["listing"] == [] and second["listing"] == []
    assert first["cwd"] != second["cwd"]
    for seen in (first["cwd"], second["cwd"]):
        assert not Path(seen).exists()
        assert Path(seen).resolve() not in (tmp_path.resolve(), Path.cwd().resolve())


def test_stand_in_environment_is_home_and_path_only(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("ANTHROPIC_API_KEY", secrets.token_hex(16))
    monkeypatch.setenv("CLAUDE_CODE_OAUTH_TOKEN", secrets.token_hex(16))
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path / "elsewhere"))
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.invalid:3128")
    script, record = _stand_in(tmp_path, stdout=json.dumps(_result()))
    provider = _provider(tmp_path, script)

    provider.complete(_request())

    (seen,) = _records(record)
    assert set(seen["env"]) - INTERPRETER_NAMES == {"HOME", "PATH", RETRIES}
    assert seen["env"]["HOME"] == str(tmp_path / "home")
    assert seen["env"]["PATH"] == claude_cli.DEFAULT_PATH


def test_result_becomes_a_response(tmp_path: Path) -> None:
    script, _ = _stand_in(tmp_path, stdout=json.dumps(_result()))

    response = _provider(tmp_path, script).complete(_request())

    assert json.loads(response.raw_output) == _verdict_value()
    assert Verdict.model_validate_json(response.raw_output) == Verdict()
    assert response.provider is Provider.CLAUDE_SUBSCRIPTION
    assert response.model_id == "model-named-by-the-result"
    assert response.input_tokens == 1200
    assert response.output_tokens == 80
    assert response.cost_usd_estimate == 0.0125


def test_input_tokens_count_cached_tokens_too() -> None:
    usage = {
        "input_tokens": 10,
        "output_tokens": 7,
        "cache_creation_input_tokens": 300,
        "cache_read_input_tokens": 2000,
    }
    runner = RecordingRunner(Completed(0, json.dumps(_result(usage=usage)).encode()))

    response = _injected(runner).complete(_request())

    assert response.input_tokens == 2310
    assert response.output_tokens == 7


def test_result_that_names_no_model_gives_the_requested_id() -> None:
    no_model: tuple[Any, ...] = ({}, None, "text")
    for model_usage in no_model:
        runner = RecordingRunner(Completed(0, json.dumps(_result(modelUsage=model_usage)).encode()))

        response = _injected(runner).complete(_request(model_id="model-of-the-request"))

        assert response.model_id == "model-of-the-request"


def test_result_that_names_several_models() -> None:
    several = {
        "helper-model": {"outputTokens": 3},
        "main-model": {"outputTokens": 90},
    }
    runner = RecordingRunner(Completed(0, json.dumps(_result(modelUsage=several)).encode()))

    assert _injected(runner).complete(_request()).model_id == "main-model"
    assert _injected(runner).complete(_request(model_id="helper-model")).model_id == "helper-model"


def test_a_requested_model_that_was_not_used_shows_in_the_response() -> None:
    """A caller that compares the two ids sees a switch; it is never reported as the requested."""
    for used in ({"another-model": {"outputTokens": 5}}, {"a": {}, "b": {"outputTokens": 1}}):
        runner = RecordingRunner(Completed(0, json.dumps(_result(modelUsage=used)).encode()))
        provider = _injected(runner)

        response = provider.complete(_request(model_id=""))

        assert provider.model_id not in used
        assert response.model_id in used
        assert response.model_id != provider.model_id


def test_cost_and_counts_that_are_not_numbers_are_left_out() -> None:
    odd = _result(total_cost_usd="free", usage={"input_tokens": "many", "output_tokens": True})
    runner = RecordingRunner(Completed(0, json.dumps(odd).encode()))

    response = _injected(runner).complete(_request())

    assert response.cost_usd_estimate is None
    assert (response.input_tokens, response.output_tokens) == (0, 0)


# --- failures ------------------------------------------------------------------------------


def test_missing_executable_is_unavailable(tmp_path: Path) -> None:
    provider = _provider(tmp_path, tmp_path / "bin" / "no-such-tool")

    with pytest.raises(LLMError) as caught:
        provider.complete(_request())

    assert caught.value.kind is LLMErrorKind.UNAVAILABLE
    _assert_fixed_text(caught.value)


def test_executable_that_cannot_be_run_is_unavailable(tmp_path: Path) -> None:
    script, record = _stand_in(tmp_path, stdout=json.dumps(_result()))
    script.chmod(0o644)

    with pytest.raises(LLMError) as caught:
        _provider(tmp_path, script).complete(_request())

    assert caught.value.kind is LLMErrorKind.UNAVAILABLE
    assert _records(record) == []
    _assert_fixed_text(caught.value)


def test_call_past_its_timeout_is_timeout_and_the_child_is_gone(tmp_path: Path) -> None:
    script, record = _stand_in(
        tmp_path, stdout=STDOUT_MARKER, stderr=STDERR_MARKER, sleep_s=60.0, read_stdin=False
    )
    provider = _provider(tmp_path, script, timeout_s=2.0)

    started = time.monotonic()
    with pytest.raises(LLMError) as caught:
        provider.complete(_request())
    elapsed = time.monotonic() - started

    assert caught.value.kind is LLMErrorKind.TIMEOUT
    assert elapsed < 20.0
    (seen,) = _records(record)
    with pytest.raises(ProcessLookupError):
        os.kill(seen["pid"], 0)
    assert not Path(seen["cwd"]).exists()
    _assert_fixed_text(caught.value)


@pytest.mark.parametrize(
    ("result", "kind"),
    [
        (
            {"is_error": True, "api_error_status": 429, "result": "You've hit your session limit"},
            LLMErrorKind.USAGE_LIMIT,
        ),
        (
            {"is_error": True, "result": "You've hit your weekly limit · resets Mon 12:00am"},
            LLMErrorKind.USAGE_LIMIT,
        ),
        (
            {
                "is_error": True,
                "api_error_status": 429,
                "result": "Server is temporarily limiting requests (not your usage limit)",
            },
            LLMErrorKind.RATE_LIMIT,
        ),
        (
            {"is_error": True, "api_error_status": 429, "result": "API Error: Request rejected"},
            LLMErrorKind.RATE_LIMIT,
        ),
        ({"is_error": True, "api_error_status": 529, "result": ""}, LLMErrorKind.RATE_LIMIT),
        ({"is_error": True, "api_error_status": 401, "result": "x"}, LLMErrorKind.UNAVAILABLE),
        ({"is_error": True, "result": f"{STDOUT_MARKER}"}, LLMErrorKind.UNAVAILABLE),
        ({}, LLMErrorKind.UNAVAILABLE),
    ],
)
def test_non_zero_exit_gives_the_kind_the_result_names(
    tmp_path: Path, result: dict[str, Any], kind: LLMErrorKind
) -> None:
    body = json.dumps(_result(**result) | {"note": STDOUT_MARKER})
    script, _ = _stand_in(tmp_path, stdout=body, stderr=STDERR_MARKER, exit_code=1)

    with pytest.raises(LLMError) as caught:
        _provider(tmp_path, script).complete(_request())

    assert caught.value.kind is kind
    _assert_fixed_text(caught.value)


def test_error_result_with_exit_status_zero_is_no_answer(tmp_path: Path) -> None:
    body = json.dumps(_result(is_error=True, api_error_status=429, result="Request rejected"))
    script, _ = _stand_in(tmp_path, stdout=body)

    with pytest.raises(LLMError) as caught:
        _provider(tmp_path, script).complete(_request())

    assert caught.value.kind is LLMErrorKind.RATE_LIMIT
    _assert_fixed_text(caught.value)


@pytest.mark.parametrize(
    "over",
    [
        {"subtype": "error_max_structured_output_retries"},
        {"subtype": "error_during_execution"},
        {"type": "assistant"},
        {"is_error": None},
        {"is_error": "false"},
    ],
)
def test_result_that_does_not_say_success_is_unavailable(over: dict[str, Any]) -> None:
    runner = RecordingRunner(Completed(0, json.dumps(_result(**over)).encode()))

    with pytest.raises(LLMError) as caught:
        _injected(runner).complete(_request())

    assert caught.value.kind is LLMErrorKind.UNAVAILABLE
    _assert_fixed_text(caught.value)


@pytest.mark.parametrize(
    "stdout",
    [
        f"not json at all {STDOUT_MARKER}",
        json.dumps([_result()]),
        json.dumps(f"a string {STDOUT_MARKER}"),
        "",
        "[" * 100_000,
        json.dumps({k: v for k, v in _result().items() if k != "structured_output"}),
        json.dumps(_result(structured_output=None)),
    ],
    ids=["not-json", "a-list", "a-string", "empty", "nested-too-deep", "no-value", "null-value"],
)
def test_output_without_a_structured_value_is_unavailable(tmp_path: Path, stdout: str) -> None:
    script, _ = _stand_in(tmp_path, stdout=stdout, stderr=STDERR_MARKER)

    with pytest.raises(LLMError) as caught:
        _provider(tmp_path, script).complete(_request())

    assert caught.value.kind is LLMErrorKind.UNAVAILABLE
    _assert_fixed_text(caught.value)


def test_output_over_the_size_limit_is_unavailable(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(claude_cli, "MAX_STDOUT_BYTES", 64)
    runner = RecordingRunner(Completed(0, json.dumps(_result()).encode()))

    with pytest.raises(LLMError) as caught:
        _injected(runner).complete(_request())

    assert caught.value.kind is LLMErrorKind.UNAVAILABLE
    _assert_fixed_text(caught.value)


def test_usage_limit_is_raised_from_the_first_call(tmp_path: Path) -> None:
    body = json.dumps(_result(is_error=True, result="You've hit your session limit · resets 3pm"))
    script, record = _stand_in(tmp_path, stdout=body, exit_code=1)

    started = time.monotonic()
    with pytest.raises(LLMError) as caught:
        _provider(tmp_path, script).complete(_request())

    assert caught.value.kind is LLMErrorKind.USAGE_LIMIT
    assert len(_records(record)) == 1
    assert time.monotonic() - started < 20.0


def test_module_calls_no_sleep() -> None:
    source = Path(claude_cli.__file__).read_text(encoding="utf-8")
    names: set[str] = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Call):
            target = node.func
            names.add(target.attr if isinstance(target, ast.Attribute) else ast.unparse(target))
        if isinstance(node, ast.Import):
            names.update(f"import {alias.name}" for alias in node.names)

    assert "sleep" not in names
    assert "import time" not in names


# --- the timeout ----------------------------------------------------------------------------


def test_timeout_is_the_requests_when_set_else_the_constructors() -> None:
    runner = _ok_runner()

    _injected(runner).complete(_request())
    _injected(runner, timeout_s=75.0).complete(_request())
    _injected(runner, timeout_s=75.0).complete(_request(timeout_s=12.5))

    assert [call["timeout_s"] for call in runner.calls] == [180.0, 75.0, 12.5]


@pytest.mark.parametrize("timeout_s", [0.0, -1.0, float("nan"), float("inf")])
def test_request_with_no_usable_time_is_a_timeout_and_starts_nothing(timeout_s: float) -> None:
    runner = _ok_runner()

    with pytest.raises(LLMError) as caught:
        _injected(runner).complete(_request(timeout_s=timeout_s))

    assert caught.value.kind is LLMErrorKind.TIMEOUT
    assert runner.calls == []
    _assert_fixed_text(caught.value)


def test_runner_that_times_out_or_cannot_start() -> None:
    late = RecordingRunner(TimeoutError(STDERR_MARKER))
    absent = RecordingRunner(FileNotFoundError(STDERR_MARKER))

    with pytest.raises(LLMError) as timed_out:
        _injected(late).complete(_request())
    with pytest.raises(LLMError) as missing:
        _injected(absent).complete(_request())

    assert timed_out.value.kind is LLMErrorKind.TIMEOUT
    assert missing.value.kind is LLMErrorKind.UNAVAILABLE
    _assert_fixed_text(timed_out.value)
    _assert_fixed_text(missing.value)
    for runner in (late, absent):
        assert runner.calls[0]["cwd_existed"] is True
        assert not runner.calls[0]["cwd"].exists()


def test_error_of_another_kind_from_the_runner_reaches_the_caller() -> None:
    class Odd(Exception):
        pass

    with pytest.raises(Odd):
        _injected(RecordingRunner(Odd())).complete(_request())


def test_request_that_cannot_be_sent_is_typed() -> None:
    runner = _ok_runner()

    for request in (
        _request(model_id="--dangerous-flag"),
        _request(model_id="two words"),
        _request(input_text="lone surrogate \udc80 in the input"),
    ):
        with pytest.raises(LLMError) as caught:
            _injected(runner).complete(request)
        assert caught.value.kind is LLMErrorKind.UNAVAILABLE
        _assert_fixed_text(caught.value)
    assert runner.calls == []


# --- the constructor ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "over",
    [
        {"model_id": ""},
        {"model_id": "-m"},
        {"model_id": "a b"},
        {"home": Path("relative/home")},
        {"executable": ""},
        {"path": ""},
        {"timeout_s": 0.0},
        {"timeout_s": float("inf")},
        {"oauth_token_file": Path("relative/token")},
        {"proxy_env": {"ANTHROPIC_API_KEY": "value-that-must-not-show"}},
        {
            "proxy_env": {
                "HTTPS_PROXY": "http://proxy.invalid:3128\nINJECTED=value-that-must-not-show"
            }
        },
    ],
)
def test_constructor_argument_that_cannot_be_used_is_a_value_error(over: dict[str, Any]) -> None:
    with pytest.raises(ValueError) as caught:
        _injected(_ok_runner(), **over)

    assert "value-that-must-not-show" not in str(caught.value)
    assert str(caught.value) in claude_cli.CONSTRUCTOR_TEXTS


# --- the environment (D-30) ---------------------------------------------------------------------


def _token_file(tmp_path: Path, content: bytes) -> Path:
    path = tmp_path / "secrets" / "oauth-token"
    path.parent.mkdir(exist_ok=True)
    path.write_bytes(content)
    return path


def _env_names(runner: RecordingRunner) -> set[str]:
    return set(runner.calls[-1]["env"])


def test_environment_names_without_token_and_proxy(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ANTHROPIC_API_KEY", secrets.token_hex(16))
    monkeypatch.setenv("CLAUDE_CODE_OAUTH_TOKEN", secrets.token_hex(16))
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.invalid:3128")
    monkeypatch.setenv("NO_PROXY", "localhost")
    runner = _ok_runner()

    _injected(runner, home=Path("/srv/claude-home"), path="/opt/bin:/usr/bin").complete(_request())

    assert runner.calls[0]["env"] == {
        "HOME": "/srv/claude-home",
        "PATH": "/opt/bin:/usr/bin",
        "CLAUDE_CODE_MAX_RETRIES": "2",
    }


def test_environment_names_with_the_token_file(tmp_path: Path) -> None:
    token = secrets.token_hex(24)
    runner = _ok_runner()
    provider = _injected(runner, oauth_token_file=_token_file(tmp_path, f"{token}\n".encode()))

    provider.complete(_request())

    assert _env_names(runner) == {"HOME", "PATH", RETRIES, "CLAUDE_CODE_OAUTH_TOKEN"}
    assert runner.calls[0]["env"]["CLAUDE_CODE_OAUTH_TOKEN"] == token
    assert all(token not in element for element in runner.calls[0]["argv"])
    assert token.encode() not in runner.calls[0]["stdin"]
    assert token not in repr(provider)


@pytest.mark.parametrize("name", ["HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY"])
def test_environment_names_with_one_proxy_variable(name: str) -> None:
    runner = _ok_runner()

    _injected(runner, proxy_env={name: "http://proxy.invalid:3128"}).complete(_request())

    assert _env_names(runner) == {"HOME", "PATH", RETRIES, name}
    assert runner.calls[0]["env"][name] == "http://proxy.invalid:3128"


def test_environment_names_with_every_input(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("ANTHROPIC_API_KEY", secrets.token_hex(16))
    token = secrets.token_hex(24)
    proxy_env = {
        "HTTPS_PROXY": "http://proxy.invalid:3128",
        "HTTP_PROXY": "http://proxy.invalid:3128",
        "NO_PROXY": "localhost,.internal",
    }
    runner = _ok_runner()

    _injected(
        runner, oauth_token_file=_token_file(tmp_path, token.encode()), proxy_env=proxy_env
    ).complete(_request())

    assert _env_names(runner) == {
        "HOME",
        "PATH",
        "CLAUDE_CODE_MAX_RETRIES",
        "CLAUDE_CODE_OAUTH_TOKEN",
        "HTTPS_PROXY",
        "HTTP_PROXY",
        "NO_PROXY",
    }


def test_empty_proxy_value_is_not_passed() -> None:
    runner = _ok_runner()

    _injected(runner, proxy_env={"HTTPS_PROXY": "", "NO_PROXY": "localhost"}).complete(_request())

    assert _env_names(runner) == {"HOME", "PATH", RETRIES, "NO_PROXY"}


def test_token_file_is_read_at_call_time(tmp_path: Path) -> None:
    path = _token_file(tmp_path, b"")
    runner = _ok_runner()
    provider = _injected(runner, oauth_token_file=path)
    first, second = secrets.token_hex(24), secrets.token_hex(24)

    path.write_text(first, encoding="ascii")
    provider.complete(_request())
    path.write_text(second, encoding="ascii")
    provider.complete(_request())

    assert [call["env"]["CLAUDE_CODE_OAUTH_TOKEN"] for call in runner.calls] == [first, second]


@pytest.mark.parametrize(
    "content",
    [
        b"",
        b"  \n\t\n",
        b"first-part second-part",
        b"line-one\nline-two\n",
        "t\u00f6ken".encode(),
        b"\xff\xfe\x00",
        b"with\x00nul",
        b"x" * (claude_cli.MAX_TOKEN_FILE_BYTES + 1),
    ],
    ids=["empty", "blank", "two-words", "two-lines", "not-ascii", "not-text", "nul", "too-large"],
)
def test_token_file_that_holds_no_single_token_is_unavailable(
    tmp_path: Path, content: bytes
) -> None:
    runner = _ok_runner()
    provider = _injected(runner, oauth_token_file=_token_file(tmp_path, content))

    with pytest.raises(LLMError) as caught:
        provider.complete(_request())

    assert caught.value.kind is LLMErrorKind.UNAVAILABLE
    assert runner.calls == []
    _assert_fixed_text(caught.value)
    if len(content) > 8:
        assert content.decode("latin-1") not in repr(caught.value)


def test_token_file_that_is_missing_or_no_file_is_unavailable(tmp_path: Path) -> None:
    runner = _ok_runner()
    directory = tmp_path / "a-directory"
    directory.mkdir()

    for path in (tmp_path / "no-such-file", directory):
        with pytest.raises(LLMError) as caught:
            _injected(runner, oauth_token_file=path).complete(_request())
        assert caught.value.kind is LLMErrorKind.UNAVAILABLE
        assert str(path) not in str(caught.value)
        _assert_fixed_text(caught.value)
    assert runner.calls == []


@pytest.mark.skipif(os.geteuid() == 0, reason="the superuser can read any file")
def test_token_file_that_cannot_be_read_is_unavailable(tmp_path: Path) -> None:
    path = _token_file(tmp_path, secrets.token_hex(24).encode())
    path.chmod(0o000)
    runner = _ok_runner()

    with pytest.raises(LLMError) as caught:
        _injected(runner, oauth_token_file=path).complete(_request())

    assert caught.value.kind is LLMErrorKind.UNAVAILABLE
    assert runner.calls == []
    _assert_fixed_text(caught.value)


def test_token_and_proxy_address_are_in_no_error_and_no_repr(tmp_path: Path) -> None:
    token = secrets.token_hex(24)
    proxy_secret = secrets.token_hex(12)
    proxy_env = {"HTTPS_PROXY": f"http://user:{proxy_secret}@proxy.invalid:3128"}
    token_file = _token_file(tmp_path, f"{token}\n".encode())
    echo = "@CLAUDE_CODE_OAUTH_TOKEN@ @HTTPS_PROXY@"
    variants: list[dict[str, Any]] = [
        {"stdout": f"not json {echo}", "stderr": echo, "exit_code": 1},
        {"stdout": f"not json {echo}", "stderr": echo},
        {"stdout": json.dumps(_result(structured_output=None, result=echo)), "stderr": echo},
        {
            "stdout": json.dumps(_result(is_error=True, api_error_status=429, result=echo)),
            "stderr": echo,
            "exit_code": 1,
        },
        {"stdout": echo, "stderr": echo, "sleep_s": 60.0, "read_stdin": False},
    ]

    for number, variant in enumerate(variants):
        case_dir = tmp_path / f"case-{number}"
        case_dir.mkdir()
        script, record = _stand_in(
            case_dir, echo_env=("CLAUDE_CODE_OAUTH_TOKEN", "HTTPS_PROXY"), **variant
        )
        provider = _provider(
            case_dir, script, oauth_token_file=token_file, proxy_env=proxy_env, timeout_s=2.0
        )

        with pytest.raises(LLMError) as caught:
            provider.complete(_request())

        (seen,) = _records(record)
        assert seen["env"]["CLAUDE_CODE_OAUTH_TOKEN"] == token
        assert seen["env"]["HTTPS_PROXY"] == proxy_env["HTTPS_PROXY"]
        assert all(token not in element for element in seen["argv"])
        assert token not in seen["stdin"]
        _assert_fixed_text(caught.value, token, proxy_secret)
        for text in (repr(provider), str(provider), repr(vars(caught.value))):
            assert token not in text
            assert proxy_secret not in text


def test_answer_with_token_and_proxy_set_names_neither(tmp_path: Path) -> None:
    token = secrets.token_hex(24)
    proxy_secret = secrets.token_hex(12)
    script, _ = _stand_in(tmp_path, stdout=json.dumps(_result()))
    provider = _provider(
        tmp_path,
        script,
        oauth_token_file=_token_file(tmp_path, token.encode()),
        proxy_env={"HTTP_PROXY": f"http://user:{proxy_secret}@proxy.invalid:3128"},
    )

    response = provider.complete(_request())

    for text in (repr(response), repr(provider)):
        assert token not in text
        assert proxy_secret not in text
